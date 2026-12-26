"""What every adapter shares: settings, the store, the client's address, the Oluso request, and Oluso's own answers.

An adapter turns its framework's request into a Request with Runtime.request, asks Runtime.check for a decision,
sends Runtime.answer when the request stops there, and passes the app's status to Runtime.record. Requests to the
challenge path go to Runtime.challenge_endpoint instead.

Settings are the same for every adapter:

    POLICY            path to the policy file (required)
    RULEPACK          path to a rule pack; the default pack when unset
    STORE             "memory", "sqlite:///var/lib/oluso/state.db", or "redis://host:6379/0"; memory when unset
    REDIS_TIMEOUT     seconds to wait for Redis before failing open (0.5)
    TRUSTED_PROXIES   networks of the proxies in front of the app, allowed to set the headers below
    TRUST_SOCKET_PEER let a peer with no address (a proxy on a Unix socket) set them too (False)
    CLIENT_IP_HEADER  header holding the client's address, set by those proxies ("X-Forwarded-For")
    COUNTRY_HEADER    header holding the client's country, such as "CF-IPCountry" (none)
    ASN_HEADER        header holding the client network's AS number (none)
    TARGET_FIELDS     body fields that name the account a sign-in or reset is for
    KEY_FIELDS        body fields for each of the policy's keys, as in {"code": ["coupon", "promo_code"]}
    KEY_HEADERS       a request header for each key, as in {"api_key": "X-API-Key"}
    KEY_PROVIDER      called with the framework's request; returns more keys, such as {"card": fingerprint}
    MAX_BODY          bytes of body Oluso reads (1 MB)
    CHECK_EVERY       seconds between checks for a changed policy or rule pack (30)
    TARGET_SALT       salt for account and session hashes; set it, and keep it, in production
    CHALLENGE_SECRET  16 bytes or more; lets a person pass a challenge. Also read from OLUSO_CHALLENGE_SECRET.
    CHALLENGE_PATH    where the puzzle is fetched and answered ("/.oluso/challenge")
    PROVIDER_SECRETS  the secret of the challenge provider the policy names, as in {"turnstile": "0x..."}. Also read
                      from OLUSO_TURNSTILE_SECRET, OLUSO_HCAPTCHA_SECRET, OLUSO_RECAPTCHA_V2_SECRET, and
                      OLUSO_RECAPTCHA_V3_SECRET.
    CHALLENGE_PROVIDERS  challenge providers of your own: classes, instances, or dotted paths (see oluso.providers)
    OUTCOME_HEADER    response header the app sets to failure, success, not_found, or an outcome the policy
                      declares ("X-Oluso-Outcome")
    RETRY_AFTER       seconds a client is told to wait after a challenge it can't pass (120)
    LOG_EVENTS        log every verdict other than allow as JSON (True)
    ALERTS            hooks that get an alert per attack: an object, JSON text, or a JSON file's path (none)
    FAIL_OPEN         let requests through when Oluso itself fails (True)

Header names can be written as HTTP headers ("CF-Connecting-IP") or as Django and WSGI write them
("HTTP_CF_CONNECTING_IP").
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import os
import secrets
import threading
import time
from dataclasses import dataclass, field
from importlib import import_module
from typing import Callable, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import parse_qsl

from ..alerts import Alerter, chain, load_alerts
from ..body import load_json, multipart_fields
from ..challenge import page, page_policy, pass_cookie
from ..engine import Decision
from ..live import Watcher, build_engine
from ..providers import MAX_TOKEN, load_providers
from ..request import Request, canonical_path, clean_text
from ..store import MemoryStore, RedisStore, SQLiteStore

log = logging.getLogger("oluso")

DEFAULTS = {
    "POLICY": None, "RULEPACK": None, "STORE": None, "REDIS_URL": None, "REDIS_TIMEOUT": 0.5,
    "TRUSTED_PROXIES": [], "TRUST_SOCKET_PEER": False, "CLIENT_IP_HEADER": "X-Forwarded-For", "COUNTRY_HEADER": None, "ASN_HEADER": None,
    "TARGET_FIELDS": ["username", "email", "phone", "phone_number"], "TRUST_PROVIDER": None,
    "KEY_FIELDS": {}, "KEY_HEADERS": {}, "KEY_PROVIDER": None,
    "MAX_BODY": 1024 * 1024, "CHECK_EVERY": 30, "TARGET_SALT": None, "LOG_EVENTS": True, "FAIL_OPEN": True,
    "RETRY_AFTER": 120,  # above the 10 to 60 second retry cap of agent pentest harnesses, so they give up
    "CHALLENGE_SECRET": None, "CHALLENGE_PATH": "/.oluso/challenge", "PROVIDER_SECRETS": {},
    "CHALLENGE_PROVIDERS": [], "OUTCOME_HEADER": "X-Oluso-Outcome", "ALERTS": None,
}
BODY_METHODS = ("POST", "PUT", "PATCH", "DELETE")
MAX_SUBMIT = 2048  # bytes; a token and an answer fit in a tenth of this
MAX_PROVIDER_SUBMIT = MAX_TOKEN + MAX_SUBMIT  # providers' tokens run to thousands of characters
DOWN_FOR = 5.0  # seconds to skip Oluso once its store keeps failing, so a dead store doesn't slow every request
FAILURES_TO_REST, FAILURE_WINDOW = 3, 10.0  # store failures within this many seconds before that rest
_warned_memory = threading.Event()


def header_name(name: Optional[str]) -> str:
    """A header name as Oluso stores it: lowercase, with dashes. HTTP_CF_CONNECTING_IP becomes cf-connecting-ip."""
    if not name:
        return ""
    if name.upper().startswith("HTTP_"):
        name = name[5:].replace("_", "-")
    return name.lower()


def settings_from(values: Mapping) -> dict:
    """The adapter settings over the defaults. An unknown name is refused, so a typo can't switch a setting off."""
    unknown = sorted(set(values) - set(DEFAULTS))
    if unknown:
        raise ValueError(f"unknown Oluso settings: {', '.join(unknown)}")
    conf = dict(DEFAULTS)
    conf.update(values)
    if not conf["POLICY"]:
        raise ValueError("the POLICY setting names the policy file, and it is required")
    fields = conf["KEY_FIELDS"]
    if not isinstance(fields, Mapping) or not all(
            isinstance(names, (list, tuple)) and all(isinstance(n, str) and n for n in names)
            for names in fields.values()):
        raise ValueError('KEY_FIELDS maps each key to a list of body fields, as in {"code": ["coupon"]}')
    headers = conf["KEY_HEADERS"]
    if not isinstance(headers, Mapping) or not all(isinstance(h, str) and h for h in headers.values()):
        raise ValueError('KEY_HEADERS maps each key to a request header, as in {"api_key": "X-API-Key"}')
    return conf


def open_store(url: Optional[str], timeout: float = 0.5):
    """The store a STORE setting names: memory, sqlite:///path, or redis:// (and rediss://)."""
    if not url or url == "memory":
        return MemoryStore()
    if url.startswith("sqlite://"):
        path = url[len("sqlite://"):]
        if not path or path == "/":
            raise ValueError("a sqlite store needs a file path, as in sqlite:///var/lib/oluso/state.db")
        return SQLiteStore(path)
    if url.startswith(("redis://", "rediss://", "unix://")):
        try:
            import redis  # optional dependency
        except ImportError as exc:
            raise ValueError("a redis store needs the redis package: pip install redis") from exc
        return RedisStore(redis.Redis.from_url(url, socket_timeout=timeout, socket_connect_timeout=timeout))
    raise ValueError("STORE must be memory, sqlite:///path, or redis://host:port/db")


def import_dotted(dotted: str):
    module, _, name = dotted.rpartition(".")
    return getattr(import_module(module), name)


def networks(values: Iterable[str]) -> tuple:
    return tuple(ipaddress.ip_network(n, strict=False) for n in values)


def in_networks(nets, ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr.version == n.version and addr in n for n in nets)


def is_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def peer_trusted(remote: str, proxies, socket_trusted: bool = False) -> bool:
    """True when the peer may set the client's address and country: one of our proxies, or, with socket_trusted,
    a peer with no address. A server listening on a Unix socket reports no address, or a path, and only a process
    on the same host can connect to it."""
    if not is_address(remote):
        return socket_trusted
    return in_networks(proxies, remote)


def pick_client_ip(remote: str, header_value: str, proxies, socket_trusted: bool = False) -> str:
    """The client's address. The header counts only when the peer is one of our proxies, and then its rightmost
    address that isn't ours: a client can write anything at the left of X-Forwarded-For."""
    if not header_value or not peer_trusted(remote, proxies, socket_trusted):
        return remote if is_address(remote) else ""
    for entry in reversed(header_value.split(",")):
        entry = entry.strip()
        try:
            ipaddress.ip_address(entry)
        except ValueError:
            return remote
        if not in_networks(proxies, entry):
            return entry
    return remote


def body_fields(body: str, content_type: str) -> Optional[dict]:
    """A body's top-level fields, read the way frameworks read them: the content type in any case, and the last
    value of a repeated form field."""
    sent_type = content_type or ""
    content_type = sent_type.lower()
    data = None
    if "json" in content_type:
        data = load_json(body)
    elif "x-www-form-urlencoded" in content_type:
        data = dict(parse_qsl(body, keep_blank_values=True))  # a later value replaces an earlier one
    elif content_type.startswith("multipart/"):  # split on the boundary as sent, since it's case-sensitive
        data = {name: value for name, value, is_file in multipart_fields(body, sent_type) if not is_file}
    return data if isinstance(data, dict) else None


def target_from(body: str, content_type: str, fields: Sequence[str], data: Optional[dict] = None) -> Optional[str]:
    """The account a sign-in or reset names."""
    data = body_fields(body, content_type) if data is None else data
    if not isinstance(data, dict):
        return None
    for name in fields:
        value = data.get(name)
        if isinstance(value, str) and value.strip():
            return value
    return None


def _clean_keys(keys: Optional[Mapping]) -> Optional[Mapping]:
    return {name: clean_text(value) for name, value in keys.items()} if isinstance(keys, Mapping) else keys


def log_event(event: dict) -> None:
    log.warning("oluso %s", json.dumps(event, separators=(",", ":"), default=str))


class StoreUnavailable(RuntimeError):
    """The store failed: Redis is down, or the SQLite file is locked past its timeout."""


class GuardedStore:
    """The store, with every failure raised as StoreUnavailable, so a store outage can be told apart from a
    request that breaks a check."""

    def __init__(self, inner):
        self.inner = inner

    def __getattr__(self, name):
        method = getattr(self.inner, name)
        if not callable(method):
            return method

        def call(*args, **kwargs):
            try:
                return method(*args, **kwargs)
            except Exception as exc:
                raise StoreUnavailable(f"{type(exc).__name__}: {exc}") from exc

        return call


@dataclass
class Answer:
    """A response Oluso sends itself."""
    status: int
    headers: List[Tuple[str, str]] = field(default_factory=list)
    body: bytes = b""


def _json(status: int, data: dict, *headers: Tuple[str, str]) -> Answer:
    return Answer(status, [("Content-Type", "application/json"), ("Cache-Control", "no-store"), *headers],
                  json.dumps(data, separators=(",", ":")).encode())


def _wants_page(req: Request) -> bool:
    """A browser loading a page, rather than a script or an API call."""
    mode = req.header("sec-fetch-mode")
    if mode:
        return mode == "navigate"
    return req.method in ("GET", "HEAD") and "text/html" in req.header("accept")


@dataclass(frozen=True)
class _HostOnly:
    host: str


class Runtime:
    """The engine and everything around it that an adapter needs. One per app, shared by its threads."""

    def _site(self, host: str) -> str:
        """The policy's site for a host, which only the host decides."""
        return self.engine.policy.site(_HostOnly(host))

    def __init__(self, values: Mapping, secret_fallback: Optional[bytes] = None,
                 salt_fallback: Optional[bytes] = None, clock: Callable[[], float] = time.time):
        conf = self.conf = settings_from(values)
        store_url = conf["STORE"] or conf["REDIS_URL"]
        if not store_url and not _warned_memory.is_set():
            _warned_memory.set()
            log.warning("oluso: counters are in this process's memory. With several workers each counts on its own; "
                        "set STORE to sqlite:///path or redis://host/db to share them.")
        store = GuardedStore(open_store(store_url, conf["REDIS_TIMEOUT"]))
        salt = conf["TARGET_SALT"] or salt_fallback or b""
        secret = self._secret(conf, secret_fallback)
        providers = conf["CHALLENGE_PROVIDERS"]
        if not isinstance(providers, (list, tuple)):
            raise ValueError('CHALLENGE_PROVIDERS is a list, as in ["myapp.oluso.AcmeProvider"]')
        hooks = load_alerts(conf["ALERTS"])
        self.alerter = Alerter(hooks, clock=clock, site=self._site) if hooks else None
        self.engine, self.watcher = build_engine(
            conf["POLICY"], conf["RULEPACK"], store=store,
            sink=chain(log_event if conf["LOG_EVENTS"] else None, self.alerter),
            clock=clock, check_every=conf["CHECK_EVERY"], target_salt=salt.encode() if isinstance(salt, str) else salt,
            challenge_secret=secret, provider_secrets=self._provider_secrets(conf["PROVIDER_SECRETS"], providers),
            providers=providers)
        if secret is None and self.engine.policy.challenge.provider is not None:
            log.warning("oluso: the policy names a challenge provider, but there's no CHALLENGE_SECRET, so nobody can "
                        "pass a challenge")
        self.proxies = networks(conf["TRUSTED_PROXIES"])
        self.ip_header = header_name(conf["CLIENT_IP_HEADER"])
        self.country_header = header_name(conf["COUNTRY_HEADER"])
        self.asn_header = header_name(conf["ASN_HEADER"])
        self.outcome_header = header_name(conf["OUTCOME_HEADER"])
        self.challenge_path = canonical_path(conf["CHALLENGE_PATH"])
        self.trust = import_dotted(conf["TRUST_PROVIDER"]) if isinstance(conf["TRUST_PROVIDER"], str) \
            else conf["TRUST_PROVIDER"]
        self.key_provider = import_dotted(conf["KEY_PROVIDER"]) if isinstance(conf["KEY_PROVIDER"], str) \
            else conf["KEY_PROVIDER"]
        self.socket_trusted = bool(conf["TRUST_SOCKET_PEER"])
        self.clock = clock
        self._down_until = 0.0
        self._failures: List[float] = []
        self._warned_socket = threading.Event()

    @staticmethod
    def _secret(conf: dict, fallback: Optional[bytes]) -> Optional[bytes]:
        secret = conf["CHALLENGE_SECRET"] or os.environ.get("OLUSO_CHALLENGE_SECRET")
        if isinstance(secret, str):
            secret = secret.encode()
        if secret:
            return secret
        if fallback:  # a framework's own secret, such as Django's SECRET_KEY, through a one-way step
            return hmac.new(fallback, b"oluso challenge secret", hashlib.sha256).digest()
        return None

    @staticmethod
    def _provider_secrets(given, providers) -> dict:
        """Each known provider's secret, from the setting or the environment. All of them are read, so a policy that
        changes provider while the app runs finds its secret."""
        names = load_providers(providers)
        if not isinstance(given, Mapping) or not all(isinstance(value, str) for value in given.values()):
            raise ValueError('PROVIDER_SECRETS maps a provider to its secret, as in {"turnstile": "0x..."}')
        unknown = sorted(set(given) - set(names))
        if unknown:
            raise ValueError(f"PROVIDER_SECRETS names {', '.join(unknown)}, which isn't one of {', '.join(names)}")
        secrets_ = {name: given.get(name) or os.environ.get(f"OLUSO_{name.upper()}_SECRET") for name in names}
        return {name: value for name, value in secrets_.items() if value}

    # The request

    def request(self, method: str, host: str, path: str, query: str, headers: Iterable[Tuple[str, str]],
                remote: str, body: str = "", body_complete: bool = True, scheme: str = "",
                named_client: bool = False, edge_headers: bool = False, fragment: bool = False) -> Request:
        """The Oluso request. Address, country, ASN, and scheme headers count only from a trusted peer.

        named_client means remote is the client's address as a trusted caller names it, so no header replaces it. The
        headers are still the client's own, so the country, ASN, and scheme ones count only with edge_headers, which
        says that an edge in front of the caller sets them. fragment says the raw target held a # (see
        oluso.request.split_target)."""
        pairs = [(str(k).lower(), str(v)) for k, v in headers]
        values = {}
        for name, value in pairs:
            values[name] = f"{values[name]}, {value}" if name in values else value
        if not is_address(remote) and not self.socket_trusted and not self._warned_socket.is_set():
            self._warned_socket.set()
            log.warning("oluso: a request came from a peer with no address, such as a Unix socket, so Oluso can't "
                        "tell who sent it and skips its per-address limits. If a proxy on this host connects over "
                        "the socket, set TRUST_SOCKET_PEER to True.")
        trusted = edge_headers if named_client else peer_trusted(remote, self.proxies, self.socket_trusted)
        ip = remote if named_client else pick_client_ip(
            remote, values.get(self.ip_header, "") if self.ip_header else "", self.proxies, self.socket_trusted)
        country = values.get(self.country_header, "") if trusted and self.country_header else ""
        asn = None
        if trusted and self.asn_header and values.get(self.asn_header, "").strip().isdigit():
            asn = int(values[self.asn_header].strip())
        forwarded = values.get("x-forwarded-proto", "").split(",")[0].strip().lower()
        if trusted and forwarded in ("http", "https"):
            scheme = forwarded
        return Request.build(method, host, path, pairs, query=query, ip=ip, country=country[:8], asn=asn, body=body,
                             ts=time.time(), scheme=scheme, body_complete=body_complete, fragment=fragment)

    def target(self, req: Request) -> Optional[str]:
        return target_from(req.body, req.header("content-type"), self.conf["TARGET_FIELDS"]) if req.body else None

    def keys(self, req: Request, request=None) -> dict:
        """The policy's keys this request carries: from KEY_FIELDS in the body, KEY_HEADERS, and KEY_PROVIDER,
        which is called with the framework's request. Nothing is read when the policy declares no keys."""
        declared = self.engine.policy.keys
        if not declared:
            return {}
        found: dict = {}
        fields = {k: v for k, v in self.conf["KEY_FIELDS"].items() if k in declared}
        data = body_fields(req.body, req.header("content-type")) if fields and req.body else None
        for key, names in fields.items():
            values = [data.get(name) for name in names] if data else []
            value = next((v for v in values if isinstance(v, (str, int)) and not isinstance(v, bool)
                          and str(v).strip()), None)
            if value is not None:
                found[key] = value
        for key, header in self.conf["KEY_HEADERS"].items():
            if key in declared and req.header(header_name(header)):
                found[key] = req.header(header_name(header))
        if self.key_provider is not None and request is not None:
            extra = self.key_provider(request)
            if isinstance(extra, Mapping):
                found.update(extra)
        return found

    def needs_account(self, req: Request) -> bool:
        """True when the request's action has a trust floor, or a custom rule on trust could fire, so the adapter
        should look the account up."""
        return self.trust is not None and self.engine.needs_account(req)

    # The decision

    def check(self, req: Request, target: Optional[str] = None, account=None,
              action: Optional[str] = None, keys: Optional[Mapping] = None,
              not_actions: Tuple[str, ...] = ()) -> Optional[Decision]:
        """The decision, or None when Oluso failed and FAIL_OPEN lets the request through.

        A request that breaks a check passes on its own. Only a store that keeps failing makes Oluso rest for a
        few seconds, so a crafted request can't switch it off for everyone. While the store can't answer, Oluso still
        judges what each request carries (see Engine.decide_alone): one that earns a block on that alone is blocked,
        and every other request goes through. So slowing the store down opens nothing a request's own content
        closes."""
        now = self.clock()
        barred = {"not_actions": tuple(not_actions)} if not_actions else {}  # an engine of the app's may not take it
        asked = dict(action=action, target=clean_text(target), account=account, keys=_clean_keys(keys), **barred)
        if self.conf["FAIL_OPEN"] and now < self._down_until:
            return self._alone(req, asked)
        try:
            self.watcher.maybe_reload()
            return self.engine.decide(req, **asked)
        except StoreUnavailable:
            if not self.conf["FAIL_OPEN"]:
                raise
            self._failures = [t for t in self._failures if t > now - FAILURE_WINDOW] + [now]
            if len(self._failures) >= FAILURES_TO_REST:
                self._failures, self._down_until = [], now + DOWN_FOR
                log.exception("oluso: the store keeps failing; judging requests on what they carry alone for %g "
                              "seconds", DOWN_FOR)
            else:
                log.exception("oluso: the store failed; judging this request on what it carries alone")
            return self._alone(req, asked)
        except Exception:
            if not self.conf["FAIL_OPEN"]:
                raise
            log.exception("oluso: check failed; letting this request through")
            return None

    def _alone(self, req: Request, asked: Mapping) -> Optional[Decision]:
        """The engine's decision on what the request carries alone, or None, which lets it through."""
        alone = getattr(self.engine, "decide_alone", None)  # an engine of the app's may not have it
        if alone is None:
            return None
        try:
            return alone(req, **asked)
        except Exception:
            log.exception("oluso: check failed; letting this request through")
            return None

    def record(self, req: Request, decision: Optional[Decision], status: int, outcome: Optional[str] = None,
               keys: Optional[Mapping] = None) -> None:
        """Count the app's answer. keys holds what the app learned while answering, such as a declined card."""
        if decision is None:
            return
        names = self.engine.policy.outcome_names
        if outcome is not None and outcome not in names:
            log.warning("oluso: ignored the outcome %r; use one of %s", str(outcome)[:40], ", ".join(names))
            outcome = None
        try:
            self.engine.record_outcome(req, decision, status, outcome,
                                       keys=_clean_keys(keys) if isinstance(keys, Mapping) else None)
        except Exception:
            log.exception("oluso: couldn't record the outcome")

    def take_outcome(self, headers: Iterable[Tuple[str, str]]) -> Tuple[Optional[str], List[Tuple[str, str]]]:
        """The outcome the app named in its response headers, and the headers without it, so it never leaves."""
        outcome, kept = None, []
        for name, value in headers:
            if self.outcome_header and str(name).lower() == self.outcome_header:
                outcome = str(value).strip().lower()
            else:
                kept.append((name, value))
        return outcome, kept

    # Oluso's own responses

    @property
    def submit_limit(self) -> int:
        """Bytes an answer to a challenge may take."""
        return MAX_SUBMIT if self.engine.policy.challenge.provider is None else MAX_PROVIDER_SUBMIT

    def is_challenge_path(self, req: Request) -> bool:
        return self.engine.challenges is not None and req.canonical_path == self.challenge_path

    def _puzzle(self, req: Request, prefix: str) -> dict:
        return dict(self.engine.issue_challenge(req), submit=prefix + self.conf["CHALLENGE_PATH"])

    def answer(self, decision: Decision, req: Request, prefix: str = "", status: Optional[int] = None) -> Answer:
        """What to send when a request stops at Oluso. A challenge solving can lift gets the puzzle, or the provider's
        widget: a page for a browser, JSON for anything else. Any other challenge gets a 429, and a hold or a block a
        403."""
        reference = decision.reference
        if decision.verdict == "challenge" and decision.passable:
            try:
                return self.puzzle(req, reference, prefix, status or 429)
            except StoreUnavailable:
                log.exception("oluso: couldn't issue a puzzle; answering with a plain 429")
        if decision.verdict == "challenge":
            return _json(status or 429, {"error": "Too many attempts", "reference": reference},
                         ("Retry-After", str(self.conf["RETRY_AFTER"])))
        error = "On hold" if decision.verdict == "hold" else "Blocked"
        return _json(status or 403, {"error": error, "reference": reference})

    def puzzle(self, req: Request, reference: str, prefix: str = "", status: int = 429) -> Answer:
        """A puzzle for the client: the page for a browser loading a page, JSON for anything else."""
        puzzle = self._puzzle(req, prefix)
        if _wants_page(req):
            nonce = secrets.token_urlsafe(16)
            named = puzzle.get("provider")
            provider = self.engine.challenges.providers[named["name"]] if named else None
            html = page(puzzle, reference, puzzle["submit"], req.method in ("GET", "HEAD"), nonce, provider)
            return Answer(status, [("Content-Type", "text/html; charset=utf-8"), ("Cache-Control", "no-store"),
                                   ("Content-Security-Policy", page_policy(nonce, provider)),
                                   ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer")],
                          html.encode())
        return _json(status, {"error": "Challenge", "reference": reference, "challenge": puzzle})

    def challenge_endpoint(self, req: Request, prefix: str = "") -> Answer:
        """GET: a puzzle as JSON. POST {"token", "answer"} as JSON: a pass cookie for a right answer, or a fresh
        puzzle to solve instead. With a provider, POST {"token", "provider_token"}; this then waits for the provider,
        so an async adapter calls it in a thread."""
        if req.method == "GET":
            return _json(200, {"challenge": self._puzzle(req, prefix)})
        if req.method != "POST":
            return _json(405, {"error": "Method not allowed"}, ("Allow", "GET, POST"))
        data = load_json(req.body) if req.body and len(req.body) <= self.submit_limit else None
        data = data if isinstance(data, dict) else {}
        token = data.get("token")
        value = self.engine.submit_challenge(req, token, data.get("answer"),
                                             data.get("provider_token")) if token is not None else None
        if value is None:
            return _json(403, {"error": "Not verified", "challenge": self._puzzle(req, prefix)})
        cookie = pass_cookie(value, self.engine.policy.challenge, secure=req.scheme == "https")
        return _json(200, {"ok": True}, ("Set-Cookie", cookie))
