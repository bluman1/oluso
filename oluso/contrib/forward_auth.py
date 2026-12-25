"""Oluso as a sidecar: a reverse proxy's auth check, and an HTTP API for an app in any language.

    python -m oluso.contrib.forward_auth --settings /etc/oluso/sidecar.json --port 9180

The proxy asks the sidecar about each request before it forwards it: nginx with auth_request, Caddy with
forward_auth, Traefik with forwardAuth, Envoy with ext_authz. The sidecar answers 200 to let it through, 403 for a
block or a hold, and CHALLENGE_STATUS (429) for a challenge, with the puzzle page or JSON in the body. Caddy,
Traefik, and Envoy send that answer on to the client. Route the challenge path (/.oluso/challenge), and nothing else
under /.oluso, from the proxy straight to the sidecar, so a browser can send its answer.

nginx accepts only 401 and 403 from an auth check and sends the client the status alone, so with PROXY nginx a
challenge answers 401, and error_page 401 points at the sidecar's page path (/.oluso/challenge/page), which
answers with the puzzle for the request named in X-Original-URI. A challenge that solving can't lift answers 403 in that mode, so
nginx never loops a person through the puzzle. docs/adapters.md has the settings for each proxy.

Envoy sends the request itself, with ENVOY_PREFIX (/.oluso/envoy) in front of its path, and the body when
with_request_body is set, so body checks run. nginx, Caddy, and Traefik send the request line and headers without the
body. No proxy shows the sidecar the app's response, so limits on failures and not-founds don't count from an auth
check. Where those matter, run an app adapter (Django, WSGI, or ASGI), or call the API.

The API is for an app that asks Oluso itself. POST /.oluso/api/check describes a request and gets the verdict, with
the answer to send when the request stops there. POST /.oluso/api/record says how the app answered. It works with
any PROXY, on the same port. docs/adapters.md has the contract.

The sidecar listens on 127.0.0.1 and trusts its peer to name the client, so keep it there, or list the proxy in
TRUSTED_PROXIES and set API_TOKEN, without which it won't listen on another address. Settings are those of
oluso.contrib.common, plus:

    PROXY             nginx, caddy, traefik, or envoy (required); says where the request is named
    CHALLENGE_STATUS  the status of a challenge in an auth check (401 for nginx, 429 otherwise)
    API_TOKEN         the bearer token API calls must send. Also read from OLUSO_API_TOKEN.
    API_TRUST_EDGE_HEADERS  read the country, ASN, and X-Forwarded-Proto headers in API calls, for apps whose
                      edge always sets them (False)
    RECORD_TTL        seconds a checked request waits for its record call (300)
    RECORD_MAX        checked requests kept at once; past it the oldest goes (50000)
"""
from __future__ import annotations

import argparse
import base64
import dataclasses
import hmac
import ipaddress
import json
import logging
import math
import os
import re
import socket
import threading
import time
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import List, Mapping, Optional, Tuple

from ..engine import Decision
from ..request import Request, canonical_path, split_target
from ..trust import Account
from .common import BODY_METHODS, Answer, Runtime, clean_text, is_address

log = logging.getLogger("oluso")

# Where each proxy names the request it asks about: the URI, the method, and the host. The sidecar reads only its
# own proxy's headers. Caddy and Traefik pass the client's headers along too, so a client could otherwise name a
# harmless request in nginx's headers while the real one goes on to the app.
PROXIES = {
    "nginx": ("x-original-uri", "x-original-method", "host"),
    "caddy": ("x-forwarded-uri", "x-forwarded-method", "x-forwarded-host"),
    "traefik": ("x-forwarded-uri", "x-forwarded-method", "x-forwarded-host"),
    "envoy": None,  # sends the request's own method, path, and Host, so no header names it
}
# Envoy's path_prefix setting puts this in front of the path of every check, which tells a check from a browser's
# call to the challenge path.
ENVOY_PREFIX = "/.oluso/envoy"
API_PATH = "/.oluso/api"
# Dropped before Oluso judges the request, whichever proxy sent them, so they don't change its fingerprint.
_NAMING = ("x-original-uri", "x-original-method", "x-original-url", "x-forwarded-uri", "x-forwarded-method",
           "x-forwarded-host", "host")
_PARTIAL = "x-envoy-auth-partial-body"  # true when Envoy sent only the start of the body
_LOOPBACK = ["127.0.0.0/8", "::1/128"]
_REFERENCE = re.compile(r"ol_[0-9a-f]{12}")
# After refusing a body it won't read, the sidecar reads and drops what the client still sends, for up to this many
# seconds in all and this many without a byte, so the client gets the answer instead of a reset mid-send.
_LINGER_TIME, _LINGER_IDLE = 2.0, 0.5


def _error(status: int, message: str, *headers: Tuple[str, str]) -> Answer:
    return Answer(status, [("Content-Type", "application/json"), *headers], json.dumps({"error": message}).encode())


class BadCall(ValueError):
    """An API call that doesn't follow the contract. The message goes back to the caller."""


def _text(data: Mapping, name: str, required: bool = False) -> Optional[str]:
    value = data.get(name)
    if value is None and not required:
        return None
    if not isinstance(value, str) or (required and not value):
        raise BadCall(f"{name} must be text" + (", and it is required" if required else ""))
    return clean_text(value)


def _mapping(data: Mapping, name: str) -> Optional[dict]:
    value = data.get(name)
    if value is not None and not isinstance(value, dict):
        raise BadCall(f"{name} must be an object")
    return value


def _names(data: Mapping, name: str) -> List[str]:
    value = data.get(name)
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise BadCall(f"{name} must be a list of text")
    return value


def _load_call(body: bytes) -> dict:
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        raise BadCall("the body must be JSON") from None
    if not isinstance(data, dict):
        raise BadCall("the body must be a JSON object")
    return data


def _edge_values(data: Mapping) -> dict:
    """The country, ASN, and scheme an API call names, which the app knows from its own edge."""
    country, asn, scheme = _text(data, "country"), data.get("asn"), _text(data, "scheme")
    if asn is not None and (isinstance(asn, bool) or not isinstance(asn, int) or asn < 0):
        raise BadCall("asn must be a whole number, zero or more")
    if scheme not in (None, "http", "https"):
        raise BadCall("scheme must be http or https")
    values = {"country": None if country is None else country[:8], "asn": asn, "scheme": scheme}
    return {name: value for name, value in values.items() if value is not None}


def _account(data: Mapping) -> Optional[Account]:
    """The Account an API call describes. A misspelled or mistyped field is refused, since an account taken for less
    or more than it has proven gets the wrong verdict."""
    values = _mapping(data, "account")
    if values is None:
        return None
    for spec in dataclasses.fields(Account):
        value = values.get(spec.name, spec.default)
        if isinstance(spec.default, bool):
            valid = isinstance(value, bool)
        elif isinstance(spec.default, str):
            valid = isinstance(value, str)
        else:
            valid = isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)
        if not valid:
            raise BadCall(f"account.{spec.name} has the wrong type")
    unknown = sorted(set(values) - {spec.name for spec in dataclasses.fields(Account)})
    if unknown:
        raise BadCall(f"account has unknown fields: {', '.join(unknown)[:200]}")
    return Account(**values)


def _call_body(data: Mapping, headers, limit: int) -> Tuple[str, bool]:
    """The request's body in an API call, and False when it isn't whole: over the limit, shorter than the
    Content-Length the request came with, or marked body_complete false by a caller that cut a body with no
    Content-Length, such as a chunked one. The part a caller sent is still checked when it fits the limit, since
    an attack in it counts all the same."""
    text, encoded = data.get("body"), _text(data, "body_base64")
    if text is not None and encoded is not None:
        raise BadCall("send body or body_base64, not both")
    whole = data.get("body_complete", True)
    if not isinstance(whole, bool):
        raise BadCall("body_complete must be true or false")
    if encoded is not None:
        try:
            raw = base64.b64decode(encoded, validate=True)
        except ValueError:
            raise BadCall("body_base64 isn't base64") from None
    elif text is not None:
        raw = _text(data, "body").encode("utf-8")
    else:
        return "", whole
    if len(raw) > limit:
        return "", False
    declared = [v.strip() for k, v in headers if k.lower() == "content-length"]
    cut = any(re.fullmatch(r"[0-9]{1,18}", v) and int(v) > len(raw) for v in declared)
    return raw.decode("utf-8", "replace"), whole and not cut


_MAX_KEPT_IDS = 8192  # characters


def _without_body(req: Request) -> Request:
    """The request as record needs it: the body goes, except the id fields of a JSON body, which limits on records
    count (see engine.object_ids). Thousands of checked requests wait in memory, and a body can be a megabyte."""
    if not req.body:
        return req

    def ids(fields: dict) -> dict:
        return {k: v for k, v in fields.items() if k.lower().endswith("id") and isinstance(v, (str, int))}

    data, kept = req.parsed.data, {}
    if isinstance(data, dict):
        kept = ids(data)
        if isinstance(data.get("variables"), dict):
            kept["variables"] = ids(data["variables"])
    body = json.dumps(kept) if kept else ""
    return dataclasses.replace(req, body=body if len(body) <= _MAX_KEPT_IDS else "")


class Checked:
    """Checked requests waiting for their record call, by reference. Each is taken once, and goes after ttl seconds
    or when there are more than limit."""

    def __init__(self, ttl: float, limit: int):
        self.ttl, self.limit = ttl, limit
        self._entries: "OrderedDict[str, Tuple[float, Request, Decision]]" = OrderedDict()  # oldest first
        self._lock = threading.Lock()

    def __len__(self) -> int:
        return len(self._entries)

    def _expire(self, now: float) -> None:
        while self._entries and next(iter(self._entries.values()))[0] <= now:
            self._entries.popitem(last=False)

    def add(self, req: Request, decision: Decision, now: float) -> None:
        with self._lock:
            self._expire(now)
            self._entries[decision.reference] = (now + self.ttl, req, decision)
            while len(self._entries) > self.limit:
                self._entries.popitem(last=False)

    def take(self, reference: str, now: float) -> Optional[Tuple[Request, Decision]]:
        with self._lock:
            self._expire(now)
            entry = self._entries.pop(reference, None)
        return entry[1:] if entry else None


class Sidecar:
    def __init__(self, settings: Mapping, runtime: Optional[Runtime] = None):
        values = dict(settings)
        self.proxy = values.pop("PROXY", None)
        if self.proxy not in PROXIES:
            raise ValueError(f"PROXY must be one of {', '.join(PROXIES)}: the sidecar reads only the headers it sets")
        self.challenge_status = int(values.pop("CHALLENGE_STATUS", 401 if self.proxy == "nginx" else 429))
        if self.challenge_status not in (401, 403, 429):
            raise ValueError("CHALLENGE_STATUS must be 401, 403, or 429")
        token = values.pop("API_TOKEN", None) or os.environ.get("OLUSO_API_TOKEN") or ""
        if not isinstance(token, str):
            raise ValueError("API_TOKEN must be text")
        self.api_token = token.encode("utf-8")
        self.edge_headers = values.pop("API_TRUST_EDGE_HEADERS", False)
        if not isinstance(self.edge_headers, bool):  # the text "false" would count as true
            raise ValueError("API_TRUST_EDGE_HEADERS must be true or false")
        ttl, limit = float(values.pop("RECORD_TTL", 300)), int(values.pop("RECORD_MAX", 50_000))
        if not ttl > 0 or limit < 1:
            raise ValueError("RECORD_TTL and RECORD_MAX must be above zero")
        self.checked = Checked(ttl, limit)
        values.setdefault("TRUSTED_PROXIES", _LOOPBACK)
        self.runtime = runtime or Runtime(values)

    def answer(self, method: str, target: str, headers, remote: str, body: str = "",
               body_complete: bool = True) -> Answer:
        """The answer for one call from the proxy: an auth check, which names the request in the proxy's own
        headers (X-Original-URI for nginx, X-Forwarded-Uri for Caddy and Traefik) or behind ENVOY_PREFIX, or a
        browser's call to the challenge path, which the proxy forwards as it is."""
        rt = self.runtime
        pairs = [(k.lower(), v) for k, v in headers]
        named = dict(pairs)
        if self.proxy == "envoy":
            page = False
            check = target.startswith(ENVOY_PREFIX)
            host = named.get("host", "")
            if check:
                target = target[len(ENVOY_PREFIX):]
                if "true" in named.get(_PARTIAL, "").lower():
                    body, body_complete = "", False
            pairs = [(k, v) for k, v in pairs if not k.startswith("x-envoy-")]
        else:
            uri_header, method_header, host_header = PROXIES[self.proxy]
            page = canonical_path(split_target(target)[0]) == rt.challenge_path + "/page"
            uri = named.get(uri_header)
            check = uri is not None
            if check:
                method = named.get(method_header) or "GET"
                target, body = uri, ""  # these proxies send no body with an auth check
                host = named.get(host_header, "")
            else:  # forwarded as it is, so the proxy set X-Forwarded-Host, or kept the client's Host
                host = named.get("x-forwarded-host") or named.get("host", "")
        path, query, fragment = split_target(target)
        kept = [(k, v) for k, v in pairs if k not in _NAMING]
        req = rt.request(method, host, path, query, kept + [("host", host)], remote, body=body,
                         body_complete=body_complete, fragment=fragment)
        if check and page and rt.engine.challenges is not None:
            # nginx's error_page, after a 401: the puzzle for the request it names, without deciding again.
            reference = named.get("x-oluso-reference", "")
            return rt.puzzle(req, reference if _REFERENCE.fullmatch(reference) else "")
        # A check that answers 200 lets the request on to wherever the proxy sends it, so in a check only the
        # challenge path exactly as written is the sidecar's own. Any other spelling, such as /.oluso/Challenge or
        # /x#/../.oluso/challenge, is judged like any other request, since the app may read it as another path.
        # Envoy sends every request here except the ones its challenge route matches, so its checks have none.
        if rt.is_challenge_path(req) and not (check and (self.proxy == "envoy"
                                                         or target.partition("?")[0] != rt.conf["CHALLENGE_PATH"])):
            return rt.challenge_endpoint(req)
        if not check:
            where = f"a path behind path_prefix {ENVOY_PREFIX}" if self.proxy == "envoy" else PROXIES[self.proxy][0]
            return _error(400, f"No request named. {self.proxy} sends it in {where}.")
        decision = rt.check(req, target=rt.target(req), keys=rt.keys(req))
        if decision is None or not decision.blocked:
            return Answer(200, [("X-Oluso-Reference", decision.reference)] if decision else [])
        status = None
        if decision.verdict == "challenge":
            firm = not decision.passable and self.challenge_status == 401
            status = 403 if firm else self.challenge_status
        answer = rt.answer(decision, req, status=status)
        answer.headers.append(("X-Oluso-Reference", decision.reference))
        return answer

    # The API

    def authorized(self, header: Optional[str]) -> bool:
        if not self.api_token:
            return True
        scheme, _, token = (header or "").partition(" ")
        # http.server reads header bytes as Latin-1, so this gives back the bytes the caller sent.
        return scheme.lower() == "bearer" and hmac.compare_digest(token.strip().encode("latin-1", "replace"),
                                                                  self.api_token)

    def api_limit(self) -> int:
        """Bytes an API call may take: a MAX_BODY body with every byte written as \\u0001, and the headers."""
        return 6 * self.runtime.conf["MAX_BODY"] + 256 * 1024

    def api(self, name: str, body: bytes) -> Answer:
        try:
            return self.api_check(_load_call(body)) if name == "check" else self.api_record(_load_call(body))
        except BadCall as exc:
            return _error(400, str(exc))

    def api_check(self, data: Mapping) -> Answer:
        """The verdict on the request an API call describes, and what to send when the request stops there."""
        rt = self.runtime
        method, url = _text(data, "method", True), _text(data, "url", True)
        if not url.startswith("/") and "://" not in url and url != "*":
            raise BadCall("url must be the path and query as received, starting with /")
        client = _text(data, "client_ip", True)
        if not is_address(client):
            raise BadCall("client_ip must be an IP address, without a port")
        pairs = data.get("headers")
        if pairs is None:
            pairs = []
        if not isinstance(pairs, list) or not all(
                isinstance(p, list) and len(p) == 2 and all(isinstance(v, str) for v in p) for p in pairs):
            raise BadCall("headers must be a list of [name, value] pairs of text")
        headers = [(clean_text(k), clean_text(v)) for k, v in pairs]
        own_host = next((v for k, v in headers if k.lower() == "host"), None)
        host = _text(data, "host") or own_host or ""
        if own_host is None and host:
            headers.append(("host", host))
        body, complete = _call_body(data, headers, rt.conf["MAX_BODY"])
        action, prefer = _text(data, "action"), _text(data, "prefer_action")
        target, given, barred = _text(data, "target"), _mapping(data, "keys"), _names(data, "not_actions")
        account, edge = _account(data), _edge_values(data)
        try:
            path, query, fragment = split_target(url)
            req = rt.request(method, host, path, query, headers, client, body=body, body_complete=complete,
                             named_client=True, edge_headers=self.edge_headers, fragment=fragment)
            req = dataclasses.replace(req, **edge)
            if rt.is_challenge_path(req):
                return self._verdict(None, "challenge", True, answer=rt.challenge_endpoint(req))
            if prefer in rt.engine.policy.actions:  # a caller newer than the policy names both
                action = prefer
            decision = rt.check(req, target=target or rt.target(req), account=account, action=action or None,
                                keys={**rt.keys(req), **(given or {})}, not_actions=tuple(barred or ()))
            if decision is None:
                return self._verdict(None, "allow", False)
            if decision.blocked:
                return self._verdict(decision.reference, decision.verdict, True, answer=rt.answer(decision, req))
            record = decision.kind != "trusted"  # the engine counts nothing for a trusted network
            if record:
                self.checked.add(_without_body(req), decision, rt.clock())
            return self._verdict(decision.reference, decision.verdict, decision.enforced, record)
        except Exception:
            if rt.conf["FAIL_OPEN"]:
                log.exception("oluso: an API check failed; letting the request through")
                return self._verdict(None, "allow", False)
            log.exception("oluso: an API check failed")
            return _error(503, "Oluso couldn't check the request")

    @staticmethod
    def _verdict(reference: Optional[str], verdict: str, enforced: bool, record: bool = False,
                 answer: Optional[Answer] = None) -> Answer:
        data = {"reference": reference, "verdict": verdict, "enforced": enforced, "stop": answer is not None,
                "record": record}
        if answer is not None:
            data["answer"] = {"status": answer.status, "headers": [list(h) for h in answer.headers],
                              "body": answer.body.decode("utf-8")}
        return Answer(200, [("Content-Type", "application/json"), ("Cache-Control", "no-store")],
                      json.dumps(data, separators=(",", ":")).encode())

    def api_record(self, data: Mapping) -> Answer:
        reference, status = _text(data, "reference", True), data.get("status")
        if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
            raise BadCall("status must be the HTTP status the app answered with")
        outcome, prefer, keys = _text(data, "outcome"), _text(data, "prefer_outcome"), _mapping(data, "keys")
        if prefer in self.runtime.engine.policy.outcome_names:
            outcome = prefer
        found = self.checked.take(reference, self.runtime.clock())
        if found is None:
            return _error(404, "unknown reference")
        self.runtime.record(*found, status, outcome or None, keys=keys)
        return Answer(204)

    def handler(self):
        sidecar = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            server_version = "oluso"
            sys_version = ""
            disable_nagle_algorithm = True  # the head and the body are two writes, which would wait on each other

            def _length(self) -> int:
                """The body's length, or -1 when it can't be read by length."""
                value = self.headers.get("Content-Length") or "0"
                if self.headers.get("Transfer-Encoding") or not re.fullmatch(r"[0-9]{1,18}", value.strip()):
                    return -1
                return int(value)

            def _drop(self, length: int) -> None:
                while length > 0:
                    chunk = self.rfile.read(min(length, 65536))
                    if not chunk:
                        break
                    length -= len(chunk)

            def _refuse(self, status: int, message: str) -> Answer:
                # A body the sidecar won't read would be taken for the next request on this connection.
                self.close_connection = self.linger = True
                return _error(status, message, ("Connection", "close"))

            def _linger(self) -> None:
                """Drops what the client still sends, as nginx's lingering close does: closing with unread bytes
                waiting resets the connection, and a client still sending loses the answer."""
                try:
                    self.connection.shutdown(socket.SHUT_WR)
                    self.connection.settimeout(_LINGER_IDLE)
                    end = time.monotonic() + _LINGER_TIME
                    while time.monotonic() < end and self.connection.recv(65536):
                        pass
                except OSError:
                    pass

            def _api(self, name: str) -> Answer:
                length, limit = self._length(), sidecar.api_limit()
                if length < 0:
                    return self._refuse(400, "Send a Content-Length and no Transfer-Encoding")
                if length > limit:
                    return self._refuse(413, "Body too large")
                early = None
                if not sidecar.authorized(self.headers.get("Authorization")):
                    early = _error(401, "Send the API token as Authorization: Bearer",
                                   ("WWW-Authenticate", "Bearer"))
                elif name not in ("check", "record"):
                    early = _error(404, "No such API call")
                elif self.command != "POST":
                    early = _error(405, "Method not allowed", ("Allow", "POST"))
                if early is not None:
                    self._drop(length)
                    return early
                return sidecar.api(name, self.rfile.read(length))

            def _proxied(self) -> Answer:
                length = self._length()
                envoy_check = sidecar.proxy == "envoy" and self.path.startswith(ENVOY_PREFIX)
                if length < 0 or (length > sidecar.runtime.submit_limit and not envoy_check):
                    return self._refuse(413, "Body too large")
                body, complete = b"", True
                if self.command in BODY_METHODS and length <= sidecar.runtime.conf["MAX_BODY"]:
                    body = self.rfile.read(length)
                else:
                    self._drop(length)
                    complete = length == 0 or self.command not in BODY_METHODS
                return sidecar.answer(self.command, self.path, list(self.headers.items()), self.client_address[0],
                                      body.decode("utf-8", "replace"), complete)

            def _serve(self):
                # The path as it was sent: one that only normalizes to the API is a client's request, in a check.
                path = self.path.partition("?")[0]
                if path == API_PATH or path.startswith(API_PATH + "/"):
                    answer = self._api(path[len(API_PATH) + 1:])
                else:
                    answer = self._proxied()
                self.send_response(answer.status)
                for name, value in answer.headers:
                    self.send_header(name, value)
                if answer.status != 204:
                    self.send_header("Content-Length", str(len(answer.body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(answer.body)
                if getattr(self, "linger", False):
                    self._linger()

            def __getattr__(self, name):
                # Every method gets a verdict, PROPFIND too. http.server answers 501 to a method it finds no do_ for,
                # which Envoy takes for a failed check, and failure_mode_allow lets a failed check through.
                if name.startswith("do_"):
                    return self._serve
                raise AttributeError(name)

            def log_message(self, fmt, *args):  # the proxy logs requests; the sidecar logs its verdicts
                pass

        return Handler


def make_server(settings: Mapping, host: str = "127.0.0.1", port: int = 9180) -> ThreadingHTTPServer:
    """The sidecar's server. On an address other than loopback, anyone who can reach it could call the API, so there
    it needs API_TOKEN."""
    sidecar = Sidecar(settings)
    if not sidecar.api_token and not ipaddress.ip_address(socket.gethostbyname(host)).is_loopback:
        raise ValueError("set API_TOKEN (or OLUSO_API_TOKEN) to listen on an address other than loopback, because "
                         "anyone who can reach it could call the API")
    server = ThreadingHTTPServer((host, port), sidecar.handler())
    server.sidecar = sidecar
    server.daemon_threads = True
    return server


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m oluso.contrib.forward_auth",
                                     description="Answer a reverse proxy's auth checks, and an app's API calls, with "
                                                 "Oluso's verdicts.")
    parser.add_argument("--settings", required=True, help="JSON file of adapter settings (POLICY is required)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9180)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    with open(args.settings, encoding="utf-8") as fh:
        settings = json.load(fh)
    server = make_server(settings, args.host, args.port)
    log.warning("oluso: answering auth checks and API calls on %s:%s", args.host, args.port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
