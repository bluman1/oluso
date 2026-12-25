"""The decision: request checks, counters across requests, trust, and the policy's thresholds, in that order.

Every input is data (a rule pack and a policy) and every step is a plain rule, so the same request, state, and
versions always give the same verdict, and each verdict lists the reasons behind it.
"""
from __future__ import annotations

import hashlib
import logging
import re
import secrets
import time
import unicodedata
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Tuple
from urllib.parse import parse_qsl, unquote_to_bytes

from .challenge import PASS_COOKIE, Challenges
from .fingerprint import client_id, fingerprint
from .policy import CAUGHT_RETENTION, ActionConfig, Limit, Policy, Route, VERDICTS, key_digits, key_value, severity
from .request import Request, network_block, network_key
from .rulepack import Rulepack
from .rules import UNKNOWN, Facts
from .signals import (ATTACK_SIGNALS, CLIENT_SIGNALS, PROBE_SIGNALS, Signal, SignalSet, cgi_script,
                      is_page_asset, request_signals)
from .store import PASSABLE, MemoryStore
from .trust import Account, trust_tier


log = logging.getLogger("oluso")


ELSEWHERE = "caught_elsewhere"
_SHADOW = "|shadow"  # after a site's name: caught there in shadow mode
MAX_SESSION_NAMES = 8  # cookie names read for one session key; a browser holds one or two
MAX_SESSIONS = 8  # sessions counted for a request, or every copy an app could read when those are more


def _worst(a: str, b: str) -> str:
    return a if severity(a) >= severity(b) else b


def _effect(decision: "Decision") -> tuple:
    """How hard a decision stops the request: an enforced stop first, then the worse verdict, then the higher score."""
    return decision.enforced and decision.verdict != "allow", severity(decision.verdict), decision.score


_OBJECT_ID = re.compile(
    r"\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}"
    r"|[a-z]{2,5}_(?=[0-9a-z]*\d)[0-9a-z]{8,}")  # prefixed ids such as cus_n8f2klm9q, which carry a digit


def _is_object_id_key(key: str) -> bool:
    lower = key.lower()
    return lower == "id" or lower.endswith(("_id", "-id")) or key.endswith("Id")


_FORMAT_SUFFIX = re.compile(r"\.[a-z]{2,5}$")  # /orders/5.json, which many frameworks serve as /orders/5
MAX_OBJECTS = 100


def _id_segment(segment: str) -> Optional[str]:
    if _OBJECT_ID.fullmatch(segment):
        return segment
    bare = _FORMAT_SUFFIX.sub("", segment)
    return bare if bare != segment and _OBJECT_ID.fullmatch(bare) else None


def _body_id_pairs(req: Request) -> List[Tuple[str, str]]:
    """Id fields in a JSON body: top-level ones, and GraphQL's variables."""
    data = req.parsed.data if req.body else None
    if not isinstance(data, dict):
        return []
    scopes = [data] + ([data["variables"]] if isinstance(data.get("variables"), dict) else [])
    return [(str(k), str(v)) for scope in scopes for k, v in scope.items()
            if isinstance(v, (str, int)) and not isinstance(v, bool)]


def object_ids(req: Request) -> List[str]:
    """The records a request names, for object limits to count. The numeric, UUID, or hex segments of the path
    (5.json counts as 5), and the values of id parameters (id, order_id, userId) in the query or a JSON body, form
    one record. A list such as ?id=1,2,3 names one record per item."""
    parts = [seg for seg in (_id_segment(s) for s in req.canonical_path.split("/")) if seg]
    listed: List[str] = []
    for key, value in parse_qsl(req.query) + _body_id_pairs(req):
        if not _is_object_id_key(key):
            continue
        items = [v.strip().lower() for v in value.split(",")]
        items = [v for v in items if _OBJECT_ID.fullmatch(v)]
        if len(items) > 1:
            listed.extend(items)
        elif items:
            parts.append(items[0])
    head = "/".join(parts)
    if listed:
        return [f"{head}/{item}" if head else item for item in dict.fromkeys(listed)][:MAX_OBJECTS]
    return [head] if head else []


def object_id(req: Request) -> Optional[str]:
    """object_ids joined into one string, or None when the request names no record."""
    return "/".join(object_ids(req)) or None


@dataclass
class Decision:
    reference: str
    verdict: str
    enforced: bool
    score: int
    signals: List[Signal]
    limits: List[str]
    trust: Optional[int]
    route: str
    action: str
    kind: str
    policy: str
    rulepack: str
    rulepack_digest: str
    fingerprint: str
    target_hash: str = ""
    ts: float = 0.0
    notes: List[str] = field(default_factory=list)
    # A challenge that solving the proof of work would lift. When it's False, showing the puzzle only sends the
    # person round in a loop, so an adapter answers with a plain 429.
    passable: bool = False
    key_hashes: Dict[str, str] = field(default_factory=dict)  # salted hashes of the keys the request named
    shadow_rules: List[str] = field(default_factory=list)  # custom rules that fired in shadow, at weight 0

    @property
    def blocked(self) -> bool:
        """True when the caller should stop the request now."""
        return self.enforced and self.verdict != "allow"

    def event(self, req: Request) -> dict:
        event = {
            "ts": round(self.ts, 3), "reference": self.reference, "host": req.host, "method": req.method,
            "path": req.path[:200], "ip": req.ip, "country": req.country, "asn": req.asn, "route": self.route,
            "action": self.action, "verdict": self.verdict, "enforced": self.enforced, "score": self.score,
            "signals": [s.key for s in self.signals], "limits": list(self.limits), "trust": self.trust,
            "fingerprint": self.fingerprint, "policy": self.policy, "rulepack": self.rulepack,
            "rulepack_digest": self.rulepack_digest[:12], "passable": self.passable,
        }
        if self.shadow_rules:
            event["shadow_rules"] = list(self.shadow_rules)
        return event


class _Repeat:
    """How long this decision's flags on an address last (the policy's repeat_flags).

    A flag set while none is on the address is a strike, and each strike makes the next flags factor times longer. A
    sender that never lets up mustn't do better than one that waits its flag out, so abuse that goes on for longer than
    its flag, on new requests alone, lengthens the flag too. How far depends on who else could be behind it:

    - Attacks go on lengthening the sender's own flag, and the one on its address that a solved challenge lifts: once
      more each time they outlast the length the last one gave.
    - Real people who share an address can keep a limit tripped all day. So a limit lengthens only a flag they can pass,
      by one step, and that is no strike: it adds nothing to the next flag.
    - A flag that stops everyone at an address, with no way past it, goes by the strikes alone."""

    def __init__(self, store, key: str, config, record: Optional[str], flagged: bool, now: float):
        self.store, self.key, self.config, self.now = store, key, config, now
        self.strikes, self.outlasted, since = _strikes(record, now)
        self.fresh = not flagged or not self.strikes  # the next flag is a strike
        self.running = 0 if self.fresh else now - since  # seconds since the last strike, while a flag is on
        self.wrote = False

    def limit(self, base: int, window: int, passable: bool) -> int:
        """The length of the flag that a tripped limit sets."""
        if not self.key:
            return base
        self._strike()
        if not passable:
            return self._length(base, self.strikes)
        return self._length(base, max(self.strikes + self.outlasted, 2 if self.running >= max(base, window) else 1))

    def attack(self, base: int, window: int) -> Tuple[int, int]:
        """The lengths of the flags on a sender caught doing what no visitor does: one that stops only the sender, or
        that people can pass, and one that stops everyone at the address. window is how far back the count that set the
        flag looks."""
        if not self.key or not base:
            return base, base
        self._strike()
        if not self.wrote and self.running >= max(self._length(base, self.strikes + self.outlasted), window):
            self.outlasted += 1
            self._write()
        return self._length(base, self.strikes + self.outlasted), self._length(base, self.strikes)

    def _strike(self) -> None:
        if self.fresh and not self.wrote:
            self.strikes += 1
            self._write()

    def _write(self) -> None:
        self.wrote = True
        self.store.flag(self.key, self.config.window,
                        f"allow|since {int(self.now)} outlasted {self.outlasted} strikes {self.strikes}", self.now)

    def _length(self, base: int, strikes: int) -> int:
        return min(base * self.config.factor ** min(strikes - 1, 64), max(self.config.max_ttl, base))


# Engines from before the rest was kept may share the store. They write the strikes alone, and read them from the end.
_STRIKES = re.compile(r"allow\|(?:since ([0-9]+) outlasted ([0-9]+) )?strikes ([0-9]+)")


def _strikes(record: Optional[str], now: float) -> Tuple[int, int, float]:
    """An address's strikes, the times attacks outlasted a flag, and when either last happened: now, when the record
    doesn't say, so nothing counts as having outlasted a flag."""
    found = _STRIKES.fullmatch(record or "")
    if not found:
        return 0, 0, 0
    return int(found[3]), int(found[2] or 0), int(found[1]) if found[1] else now


def _only_busy(limit: Limit) -> bool:
    """True for a limit that says no more than that many requests came at once, and holds nothing against the address
    afterwards: one that counts every request and no distinct values (accounts, targets, and the like), that people
    can pass, and that flags nobody else there. An office trips these by chance; it doesn't try many accounts."""
    return (limit.passable and limit.outcome == "any" and not limit.confirmed_by and not limit.member
            and (not limit.flag_ttl or limit.subject == "session"))


def _assets_are_cheap(action) -> bool:
    """Whether a page asset on this action uses only part of a pass: true when each of the action's own limits that
    counts requests counts page assets at a discount too (assets_as_one). An action with a rate limit of its own and
    no discount takes asset-looking paths as pages, as a search route takes /search/x.png. A limit that counts distinct
    paths or values of every request is such a limit too. Limits that count only failures or missing files say nothing
    about it, so files that WordPress plugins load keep the discount."""
    return all(limit.assets_as_one for limit in action.limits if limit.outcome == "any")


_PHP_UNDERSCORES = str.maketrans(" .[", "___")


def _cookie_name(name: str) -> str:
    """A cookie's name as PHP reads it: a space, a dot, and a [ become an underscore."""
    return name.lower().translate(_PHP_UNDERSCORES)


# The note on a decision made while the store couldn't answer (see Engine.decide_alone).
ALONE_NOTE = "the store didn't answer, so Oluso judged the request on what it carries alone"


class Engine:
    def __init__(self, policy: Policy, rulepack: Rulepack, store=None, sink: Optional[Callable[[dict], None]] = None,
                 clock: Callable[[], float] = time.time, target_salt: bytes = b"",
                 challenge_secret: Optional[bytes] = None, provider_secrets: Optional[Mapping[str, str]] = None,
                 providers: Iterable = ()):
        """With a challenge_secret, a challenge verdict can be passed (see oluso.challenge); without one, a
        challenge stops the request like a block, with a 429 instead of a 403. When the policy names a challenge
        provider, provider_secrets holds that provider's secret, as in {"turnstile": "0x..."}. providers adds ones of
        your own (see oluso.providers)."""
        self.policy = policy
        self.rulepack = rulepack
        self.store = store if store is not None else MemoryStore()
        self.sink = sink
        self.clock = clock
        self.target_salt = target_salt
        self.challenges = Challenges(challenge_secret, self.store, clock, provider_secrets,
                                     providers) if challenge_secret else None
        if self.challenges is not None:
            self.challenges.ready(policy.challenge)

    def swap(self, rulepack: Optional[Rulepack] = None, policy: Optional[Policy] = None) -> None:
        """Replace the rule pack or policy. Requests already in decide() finish on the versions they started with.
        Raises PolicyError, and keeps what runs, when the policy names a challenge provider with no secret here."""
        if policy is not None and self.challenges is not None:
            self.challenges.ready(policy.challenge)
        if rulepack is not None:
            self.rulepack = rulepack
        if policy is not None:
            self.policy = policy

    # Keys

    def _target_hash(self, host: str, target: str) -> str:
        # NFKC first, as Django does for usernames, so a full-width ａ counts as a.
        name = unicodedata.normalize("NFKC", target).strip().lower()
        material = self.target_salt + f"{host}\n{name}".encode("utf-8", "replace")
        return hashlib.sha256(material).hexdigest()[:20]

    def _keys(self, policy: Policy, site: str,
              keys: Optional[Mapping]) -> Tuple[Dict[str, str], Dict[str, str], frozenset]:
        """The keys the policy declares, from what the app named: their values as compared (for key_values), their
        salted hashes (for counters and flags), and the names the app gave a value Oluso can't read, such as a
        list, or a number too short for its prefix. Prefix keys come from their source key's digits. Values
        themselves are never stored."""
        values: Dict[str, str] = {}
        unreadable = set()
        for name, spec in policy.keys.items():
            if not spec.prefix_of and keys and keys.get(name) not in (None, ""):
                value = key_value(keys[name], spec.normalize)
                if value:
                    values[name] = value
                else:
                    unreadable.add(name)
        for name, spec in policy.keys.items():
            if spec.prefix_of and spec.prefix_of in values:
                value = key_digits(values[spec.prefix_of], spec.digits)
                if value:
                    values[name] = value
                else:
                    unreadable.add(name)
            elif spec.prefix_of in unreadable:
                unreadable.add(name)
        hashes = {}
        for name, value in values.items():
            material = self.target_salt + f"{site}\nkey\n{name}\n{value}".encode("utf-8", "replace")
            hashes[name] = hashlib.sha256(material).hexdigest()[:20]
        return values, hashes, frozenset(unreadable)

    @staticmethod
    def _limits(policy: Policy, action: ActionConfig, kind: str) -> Iterable[Tuple[str, Limit]]:
        # Global limits are for people. A machine route's caller (a telco gateway, a payment processor) sends
        # everyone's traffic from a few addresses, so only the route's own action limits apply to it, and of those not
        # the ones about what a person can do.
        if kind != "machine":
            for limit in policy.global_limits:
                yield "*", limit
        for limit in action.limits:
            if kind != "machine" or not limit.people_only:
                yield action.name, limit

    def _session_hashes(self, req: Request, site: str) -> Tuple[List[str], str]:
        """Salted hashes of every session the request sends: each value of each of the policy's session_keys, as a
        cookie or a header. A cookie sent twice, or a junk cookie beside a bearer token, can't hide the real one,
        because frameworks disagree on which value wins. The values an app reads (the last copy of a cookie, as Django
        does, the first, as PHP does, and the header) all count, and copies between them only up to MAX_SESSIONS. A key
        that ends in * is every cookie whose name starts with the rest of it. A cookie counts under every spelling that
        PHP reads as the same one: a dot for an underscore in its name, or %61 for an a in its value. Session values
        themselves are never stored.

        Second, the key that more than MAX_SESSION_NAMES cookie names match, or "": which one the app reads is then
        past telling, so the request gets session_padding."""
        cookies = [(key, _cookie_name(key), value) for key, value in req.cookies()]
        last: List[Tuple[str, str, bool]] = []  # the key, the value, and whether it came in a cookie
        first: List[Tuple[str, str, bool]] = []
        rest: List[Tuple[str, str, bool]] = []
        padded = ""
        for name in self.policy.session_keys:
            wanted, start = _cookie_name(name), _cookie_name(name[:-1]) if name.endswith("*") else ""
            copies: Dict[str, List[str]] = {}  # by the name as sent, since apps other than PHP read only one spelling
            for sent, known, value in cookies:
                if value and (known.startswith(start) if start else known == wanted):
                    copies.setdefault(sent, []).append(value)
            if len(copies) > MAX_SESSION_NAMES:
                padded = padded or name
            kept = list(copies.values())[:MAX_SESSION_NAMES]
            last += [(name, values[-1], True) for values in kept]
            last.append((name, req.header(name), False))
            first += [(name, values[0], True) for values in kept]
            rest += [(name, value, True) for values in kept for value in values]
        hashes: List[str] = []
        read = last + first
        for number, (name, value, cookie) in enumerate(read + rest):
            if number >= len(read) and len(hashes) >= MAX_SESSIONS:
                break
            if value and value.upper() != "REDACTED":  # Caddy and others log a redacted Cookie or Authorization
                sent = value.encode("utf-8", "replace")
                material = self.target_salt + f"{site}\nsession\n{name}\n".encode("utf-8", "replace")
                digest = hashlib.sha256(material + (unquote_to_bytes(sent) if cookie else sent)).hexdigest()[:20]
                if digest not in hashes:
                    hashes.append(digest)
        return hashes, padded

    @staticmethod
    def _one(name: str, req: Request, fp: str, target_hash: str, sessions: List[str],
             keys: Mapping[str, str], block: str) -> List[str]:
        """The values of a subject or member for this request. Addresses count by network_key, so IPv6 counts
        by /64. A client is the user agent and client hints only. block is the address's network block."""
        if name == "all":
            return ["all"]
        if name == "ip":
            return [network_key(req.ip)] if req.ip else []
        if name == "ip_network":
            return [block] if block else []
        if name == "fingerprint":
            return [fp]
        if name == "session":
            return sessions
        if name == "target":
            return [target_hash] if target_hash else []
        if name == "object":
            return object_ids(req)
        if name == "client":
            return [client_id(req)]
        if name == "path":
            return [req.canonical_path]
        return [keys[name]] if name in keys else []

    @classmethod
    def _subjects(cls, limit: Limit, req: Request, fp: str, target_hash: str, sessions: List[str],
                  keys: Mapping[str, str], block: str) -> List[str]:
        """Whom a limit counts."""
        return cls._one(limit.subject, req, fp, target_hash, sessions, keys, block)

    @classmethod
    def _members(cls, limit: Limit, req: Request, fp: str, target_hash: str, sessions: List[str],
                 keys: Mapping[str, str], block: str) -> List[str]:
        """The distinct values a limit counts, or needs min_distinct of."""
        return cls._one(limit.member, req, fp, target_hash, sessions, keys, block) if limit.member else []

    @staticmethod
    def _counter_key(site: str, scope: str, limit: Limit, subject: str) -> str:
        return f"{site}|{scope}|{limit.name}|{subject}"

    @staticmethod
    def _ip_flag(host: str, ip: str) -> str:
        return f"flag|{host}|ip|{network_key(ip)}"

    @staticmethod
    def _ip_passable_flag(host: str, ip: str) -> str:
        """The flag on an address that a solved challenge lifts. It has its own key, because a store drops a milder
        flag for a stronger one, and a short flag nobody can pass mustn't end a long one early."""
        return f"flag|{host}|ip_passable|{network_key(ip)}"

    @staticmethod
    def _strikes_key(host: str, ip: str) -> str:
        return f"{host}|strikes|{network_key(ip)}"

    @staticmethod
    def _network_flag(host: str, block: str) -> str:
        return f"flag|{host}|ip_network|{block}"

    @staticmethod
    def _block(policy: Policy, ip: str) -> str:
        return network_block(ip, *policy.network_prefixes) if ip else ""

    @staticmethod
    def _fp_flag(host: str, action: str, fp: str, ip: str) -> str:
        # With the network, so a block holds the networks a client was caught on, not every user of that browser.
        return f"flag|{host}|{action}|fp|{fp}|{network_key(ip)}"

    @staticmethod
    def _fp_anywhere_flag(host: str, action: str, fp: str) -> str:
        """The client on every network, for that action. A fingerprint limit counts one client across addresses,
        so moving to a fresh one mustn't end its flag; this one carries at most a challenge, because many people
        share a browser setup."""
        return f"flag|{host}|{action}|fp|{fp}"

    @staticmethod
    def _client_flag(host: str, ip: str, fp: str) -> str:
        """One client on one address. A carrier or office address carries many people, so the address alone gets
        the policy's milder address_flag_verdict and this pair gets the block."""
        return f"flag|{host}|client|{network_key(ip)}|{fp}"

    def _flag_address(self, site: str, req: Request, fp: str, reason: str, ttl: int, now: float,
                      repeat: Optional[_Repeat] = None, window: int = 0) -> None:
        """window is how far back the count that set the flag looks, 0 when one request is enough. An empty fp flags
        the address alone, for what everyone there added up to."""
        if not req.ip:
            return
        verdict, caught = self.policy.address_flag_verdict, 0
        if verdict != "block" and fp:
            caught = self.store.add_member(f"{site}|caught|{network_key(req.ip)}", fp, ttl, now)
        long, short = repeat.attack(ttl, window) if repeat is not None else (ttl, ttl)
        if caught >= 2:
            # A second client caught on the same address is one sender that changed its user agent, or one box
            # running several tools, so the address itself is blocked. Neighbors can't pass that, so it stays short.
            self.store.flag(self._ip_flag(site, req.ip), short, f"block|{reason} ({caught} clients on one address)",
                            now)
        if verdict == "challenge":
            # The address alone stands for everyone behind it, so a challenge on it is one a person there can pass.
            self.store.flag(self._ip_passable_flag(site, req.ip), long, f"challenge|{reason}{PASSABLE}", now)
        elif caught < 2:
            # A policy that blocks an address says that nobody shares it. A hold makes no such claim.
            self.store.flag(self._ip_flag(site, req.ip), long if verdict == "block" else short, f"{verdict}|{reason}",
                            now)
        if fp:
            self.store.flag(self._client_flag(site, req.ip, fp), long, f"block|{reason}", now)

    @staticmethod
    def _session_flag(host: str, session: str) -> str:
        return f"flag|{host}|session|{session}"

    @staticmethod
    def _key_flag(host: str, name: str, key_hash: str) -> str:
        return f"flag|{host}|key|{name}|{key_hash}"

    # Caught on another site

    @staticmethod
    def _caught_key(ip: str) -> str:
        # Shared by every site on the store. A host name can't hold @, so this is never one site's own key.
        return f"@every-site|caught|{network_key(ip)}"

    def _caught_on(self, site: str, ip: str, ttl: int, enforced: bool, now: float) -> List[str]:
        """The other sites that caught this address lately. One in shadow mode only counts for others in shadow
        mode, so trying a policy out on one site stops nobody on another."""
        found = set()
        for name in self.store.member_names(self._caught_key(ip), ttl, now):
            other, shadow, _ = name.partition(_SHADOW)
            if other != site and not (shadow and enforced):
                found.add(other)
        return sorted(found)

    # Clients an endpoint-wide limit spares

    @staticmethod
    def _success_key(site: str, outcome: str, ip: str) -> str:
        return f"{site}|succeeded|{outcome}|{network_key(ip)}"

    def _spared(self, limit: Limit, site: str, ip: str, tier: Optional[int], now: float) -> bool:
        spare = limit.spare
        if spare is None:
            return False
        if spare.min_trust and tier is not None and tier >= spare.min_trust:
            return True
        # member_names only reads. members prunes in Redis, and another limit may look further back than this one.
        return bool(spare.within and ip
                    and self.store.member_names(self._success_key(site, spare.outcome, ip), spare.within, now))

    # Custom rules

    @staticmethod
    def _custom(rp: Rulepack, config: ActionConfig, facts: Facts, extra: SignalSet) -> List[Signal]:
        """A signal for each of the rule pack's custom rules that fires. A shadow rule's weighs nothing, whatever
        the policy says."""
        found = []
        for rule in rp.rules:
            if rule.id in config.disabled:
                continue
            try:
                fired = rule.test(facts)
            except Exception:  # as for a built-in check, one rule failing must not stop the others
                log.exception("oluso: the rule %s failed on this request; the other rules still ran", rule.id)
                extra.add("check_error", f"the rule {rule.id} failed on this input")
                continue
            if fired:
                weight = 0 if rule.shadow else int(config.weights.get(rule.id, rule.weight))
                found.append(Signal(rule.id, weight, rule.description))
        return found

    def needs_account(self, req: Request) -> bool:
        """True when the decision depends on who is signed in, on any route the request reaches: the action has a
        trust floor or a limit that spares trusted accounts, or a custom rule on trust would fire or not depending on
        the account."""
        return any(self._needs_account_on(req, route) for route in self.policy.readings(req))

    def _needs_account_on(self, req: Request, route: Route) -> bool:
        policy, rules = self.policy, [r for r in self.rulepack.rules if "trust" in r.fields]
        config = policy.action(route.action)
        if any(limit.spare and limit.spare.min_trust for _, limit in self._limits(policy, config, route.kind)):
            return True
        if config.min_trust or not rules:
            return bool(config.min_trust)
        # The keys aren't known here either, so a rule that needs both counts as one that needs the account.
        facts = Facts(req, route.name, route.action, trust=UNKNOWN)
        return any(r.id not in config.disabled and r.test(facts) is None for r in rules)

    # Decide

    def decide(self, req: Request, action: Optional[str] = None, target: Optional[str] = None,
               account: Optional[Account] = None, keys: Optional[Mapping[str, str]] = None,
               not_actions: Tuple[str, ...] = ()) -> Decision:
        """keys holds what the app names for this request, by the names in the policy's keys: a card's
        fingerprint, a phone number, an API key, a code. Names the policy doesn't declare are ignored.

        not_actions are actions the app knows this sender mustn't get, as an editor's for someone who isn't one. When
        the request's route has one, and the app names no action, the request gets the next route that fits: its
        action, mode, kind, and limits.

        A POST whose X-HTTP-Method-Override names GET or HEAD can reach two routes (see Policy.readings). It's judged
        under each, so each route's limits count and its checks apply, and the stricter decision is the one returned.
        Of equals, the POST's own route's."""
        policy, rp, store = self.policy, self.rulepack, self.store
        site = policy.site(req)
        now = self.clock()
        if policy.is_trusted(req.ip):
            return Decision(reference="ol_" + secrets.token_hex(6), verdict="allow", enforced=policy.mode == "enforce",
                            score=0, signals=[], limits=[], trust=None, route="trusted", action=action or "default",
                            kind="trusted", policy=policy.version, rulepack=rp.label, rulepack_digest=rp.digest,
                            fingerprint="", ts=now, notes=["trusted network"])
        besides = tuple(not_actions) if not_actions and not action else ()
        made = [self._decide_on(req, route, action, target, account, keys, site, now)
                for route in policy.readings(req, besides)]
        decision = max(made, key=_effect)
        if len(made) > 1:
            decision.notes.append(f"X-HTTP-Method-Override: {req.method_override}, also judged on {made[1].route}")
        if self.sink is not None and (decision.verdict != "allow" or decision.shadow_rules):
            self.sink(decision.event(req))
        return decision

    def decide_alone(self, req: Request, action: Optional[str] = None, target: Optional[str] = None,
                     account: Optional[Account] = None, keys: Optional[Mapping[str, str]] = None,
                     not_actions: Tuple[str, ...] = ()) -> Optional[Decision]:
        """What the request says on its own, for when the store can't answer: a block when what it carries is enough
        for one, and otherwise None. It never touches the store.

        The request is judged as decide() would judge it on an empty store, and the decision is kept only when it's a
        block that no limit made. What a store holds only adds flags, strikes, and counts, and none of those lifts a
        block, so this blocks nothing a working store would let through. A challenge goes through instead, since only
        the store knows how often a pass was used."""
        empty = Engine(self.policy, self.rulepack, MemoryStore(), clock=self.clock, target_salt=self.target_salt)
        decision = empty.decide(req, action=action, target=target, account=account, keys=keys,
                                not_actions=not_actions)
        if decision.verdict != "block" or (decision.limits and not self._blocks_alone(decision)):
            return None
        decision.notes.append(ALONE_NOTE)
        if self.sink is not None:
            self.sink(decision.event(req))
        return decision

    def _blocks_alone(self, decision: Decision) -> bool:
        """Whether what the request carries, or the account's trust, blocks it whatever its limits say."""
        config = self.policy.action(decision.action)
        trust_blocks = config.below_trust == "block" and decision.trust is not None and decision.trust < config.min_trust
        return any(s.hard for s in decision.signals) or decision.score >= config.block_at or trust_blocks

    def _decide_on(self, req: Request, route: Route, action: Optional[str], target: Optional[str],
                   account: Optional[Account], keys: Optional[Mapping[str, str]], site: str, now: float) -> Decision:
        policy, rp, store = self.policy, self.rulepack, self.store
        config = policy.action(action or route.action)
        action_name = action or route.action
        enforced = (route.mode or policy.mode) == "enforce"
        fp = fingerprint(req)
        block = self._block(policy, req.ip)
        target_hash = self._target_hash(site, target) if target else ""
        sessions, padded = self._session_hashes(req, site)
        key_values, key_hashes, unreadable = self._keys(policy, site, keys)

        signals = request_signals(req, rp, config.weights, config.disabled, route.kind, config.forbidden_fields,
                                  route_prefix=route.declared(req), fetches_urls=config.fetches_urls)
        extra = SignalSet(config.weights, set(config.disabled) | {s.key for s in signals})
        notes: List[str] = []
        if route.kind != "machine":
            crawler, verified = rp.crawler_claim(req.ip, req.user_agent)
            if verified:
                notes.append(f"verified crawler {crawler.name}")
            elif not policy.knows_path(req):  # a crawler comes back to links that no longer work
                extra.add("unknown_path", "the policy's known_paths has no such path")
        elsewhere: List[str] = []
        shared = policy.caught_elsewhere if route.kind != "machine" and req.ip else None
        if shared and ELSEWHERE not in config.disabled:
            elsewhere = self._caught_on(site, req.ip, shared.ttl, enforced, now)
            if elsewhere:
                extra.add(ELSEWHERE, f"caught earlier on {', '.join(elsewhere[:3])}")
        if route.path_prefix and not route.matches_literally(req):
            extra.add("path_variant", f"reached {route.name} through another spelling of its path")
        if padded:
            extra.add("session_padding", f"more than {MAX_SESSION_NAMES} cookies match the session key {padded}")
        if route.decoy:
            extra.add("decoy", f"requested the decoy route {route.name}, which no real user visits")
        if route.kind == "machine" and not route.source_allowed(req.ip, req.asn):
            extra.add("source_not_allowed", f"{route.name} accepts calls only from its listed networks")
        for name, allowed in config.key_values.items():
            value = key_values.get(name)
            prefix = policy.keys[name].prefix_of
            if name in unreadable:
                # Fail closed: a value Oluso can't read may still be one the app reads and acts on.
                extra.add("key_not_listed", f"{name} can't be read, so it can't be checked against the values "
                          f"{action_name} accepts")
            elif value and not (any(value.startswith(p) for p in allowed) if prefix else value in allowed):
                extra.add("key_not_listed", f"{name} isn't one of the values {action_name} accepts")

        # firm is the part of the verdict a solved challenge can't lift: limits that aren't passable, flags they set,
        # and trust. What a request carries, the address flag, the network block's flag, and the client-wide flag stay
        # passable.
        floor = firm = own_floor = "allow"
        flags = ([self._ip_flag(site, req.ip), self._ip_passable_flag(site, req.ip),
                  self._client_flag(site, req.ip, fp)] if req.ip else [])
        on_address = {*flags, self._fp_flag(site, action_name, fp, req.ip)} if req.ip else set()
        network_flag = self._network_flag(site, block) if block and route.kind != "machine" else None
        if network_flag:
            flags.append(network_flag)
        flags += [self._fp_flag(site, action_name, fp, req.ip), self._fp_anywhere_flag(site, action_name, fp)]
        flags += [self._session_flag(site, session) for session in sessions]
        flags += [self._key_flag(site, name, key_hash) for name, key_hash in key_hashes.items()]
        # The strikes ride along with the flags, so knowing them costs no extra trip to the store.
        strikes_key = self._strikes_key(site, req.ip) if req.ip and policy.repeat_flags.factor > 1 else ""
        values = store.flag_reasons(flags + ([strikes_key] if strikes_key else []), now)
        repeat = _Repeat(store, strikes_key, policy.repeat_flags, values.pop() if strikes_key else None,
                         any(value for key, value in zip(flags, values) if key in on_address), now)
        own_flagged = False  # a flag that counts toward what this site holds against the address: see own below
        session_flags = {self._session_flag(site, session) for session in sessions}
        for key, value in zip(flags, values):
            if value:
                flag_verdict, _, flag_name = value.partition("|")
                passable = flag_name.endswith(PASSABLE)
                if passable:
                    flag_name = flag_name[:-len(PASSABLE)]
                extra.add("flagged_actor", f"flagged earlier by {flag_name}")
                holds = key != network_flag and not (passable and key in session_flags)
                own_flagged = own_flagged or holds
                if flag_verdict in VERDICTS:
                    floor = _worst(floor, flag_verdict)
                    if holds:
                        own_floor = _worst(own_floor, flag_verdict)
                    if not passable:
                        firm = _worst(firm, flag_verdict)
        tier = trust_tier(account, rp) if account is not None else None
        custom: List[Signal] = []
        if rp.rules:
            facts = Facts(req, route.name, action_name, None if keys is None else key_values, unreadable,
                          policy.keys, tier)
            custom = self._custom(rp, config, facts, extra)
        signals = signals + extra.items + custom

        score, verdict = self._judge(signals, config)
        # What this site itself holds against the address. Only that marks it as caught here, so two sites can't keep an
        # address caught by pointing at each other. A limit with spare and a trust floor stay out of it too: they stop
        # people for being new, which is nothing for other sites to act on. So do the network block's limit and its
        # flag, which say the neighborhood looks bad when real people share it, a limit that only says the address is
        # busy (see _only_busy) and the flag it leaves on a session, and signals about how the client looks, which
        # every site checks for itself.
        local = [s for s in signals if s.key != ELSEWHERE]
        own = _worst(self._judge([s for s in local if s.key not in CLIENT_SIGNALS
                                  and (own_flagged or s.key != "flagged_actor")], config)[1], own_floor)
        # What the request says for itself, for the probe count below. A flag that a solved challenge lifts can be there
        # for what a neighbor did, so its weight mustn't turn an editor's allowed saves into probes. So far, firm holds
        # only the flags that none lifts.
        content_verdict = self._judge([s for s in local if firm != "allow" or s.key != "flagged_actor"], config)[1]
        verdict = _worst(verdict, floor)
        if elsewhere:
            verdict = _worst(verdict, shared.verdict)
            if shared.verdict != "challenge":
                firm = _worst(firm, shared.verdict)

        tripped: List[str] = []
        attempts: List[Tuple[str, int]] = []  # confirmed_by counters, marked stopped if Oluso stops the request
        for scope, limit in self._limits(policy, config, route.kind):
            members = self._members(limit, req, fp, target_hash, sessions, key_hashes, block)
            # A distinct count of attempts needs something to count. A limit on an outcome checks what the subject has
            # already piled up, so a card the app names only once the processor declines it still counts.
            if limit.distinct and not members and limit.outcome == "any":
                continue
            for subject in self._subjects(limit, req, fp, target_hash, sessions, key_hashes, block):
                key = self._counter_key(site, scope, limit, subject)
                if limit.outcome == "any":
                    if limit.min_distinct:
                        for member in members:
                            store.add_member(key + "|spread", member, limit.window, now)
                    if limit.distinct:
                        n = 0
                        for member in members:
                            n = store.add_member(key, member, limit.window, now)
                    elif limit.confirmed_by:
                        # Every attempt takes its count at once, so attempts sent together can't all slip under
                        # max. One that Oluso stops is marked stopped once the verdict is known: it never reached
                        # the app, so it isn't one the app failed to confirm, and counting it would let a block feed
                        # itself. A race can only count a stopped attempt a moment too long, which stops more.
                        n = max(1, store.hit(key, limit.window, now) - store.count(key + "|stopped", limit.window, now))
                        attempts.append((key, limit.window))
                    elif limit.assets_as_one:
                        n = self._with_assets(key, limit, is_page_asset(req), now)
                    else:
                        n = store.hit(key, limit.window, now)
                    over = n > limit.max
                    if limit.confirmed_by:
                        # Attempts the app never confirmed: codes sent and never entered, holds never bought.
                        unconfirmed = max(0, n - store.count(key + "|confirmed", limit.window, now))
                        over = unconfirmed > limit.max
                        if over and limit.min_unconfirmed_ratio:
                            over = unconfirmed / n >= limit.min_unconfirmed_ratio
                    elif over and limit.surge_factor:
                        over = n > limit.surge_factor * self._baseline(key, limit, n, now, add=True)
                    elif limit.surge_factor:
                        self._baseline(key, limit, n, now, add=True)
                else:
                    n = (store.members(key, limit.window, now) if limit.distinct
                         else store.count(key, limit.window, now))
                    over = n >= limit.max
                    if over and limit.surge_factor:
                        over = n >= limit.surge_factor * self._baseline(key, limit, n, now, add=False)
                    if limit.min_failure_ratio and over:
                        # Compare with every answered attempt, so a popular client with a few typos doesn't trip it.
                        seen_key = key + "|seen"
                        seen = (store.members(seen_key, limit.window, now) if limit.distinct
                                else store.count(seen_key, limit.window, now))
                        over = n / max(seen, 1) >= limit.min_failure_ratio
                if over and limit.min_distinct:
                    over = store.members(key + "|spread", limit.window, now) >= limit.min_distinct
                if not over or self._spared(limit, site, req.ip, tier, now):
                    continue
                if limit.spare is None and limit.subject != "ip_network" and not _only_busy(limit):
                    own = _worst(own, limit.verdict)
                if limit.name not in tripped:
                    tripped.append(limit.name)
                verdict = _worst(verdict, limit.verdict)
                if not limit.passable:
                    firm = _worst(firm, limit.verdict)
                if limit.flag_ttl:
                    value = f"{limit.verdict}|{limit.name}" + (PASSABLE if limit.passable else "")
                    if limit.subject == "ip":
                        flag = self._ip_passable_flag if limit.passable else self._ip_flag
                        store.flag(flag(site, req.ip), repeat.limit(limit.flag_ttl, limit.window, limit.passable),
                                   value, now)
                    elif limit.subject == "ip_network":
                        # Real people share a block with whoever tripped this, so its flag is one they can pass.
                        store.flag(self._network_flag(site, subject), limit.flag_ttl,
                                   f"challenge|{limit.name}{PASSABLE}", now)
                    elif limit.subject == "fingerprint":
                        store.flag(self._fp_flag(site, action_name, fp, req.ip),
                                   repeat.limit(limit.flag_ttl, limit.window, limit.passable), value, now)
                        mild = "challenge" if severity(limit.verdict) > severity("challenge") else limit.verdict
                        store.flag(self._fp_anywhere_flag(site, action_name, fp), limit.flag_ttl,
                                   f"{mild}|{limit.name}" + (PASSABLE if mild == "challenge" else ""), now)
                    elif limit.subject == "session":
                        store.flag(self._session_flag(site, subject), limit.flag_ttl, value, now)
                    elif limit.subject in policy.keys:
                        store.flag(self._key_flag(site, limit.subject, subject), limit.flag_ttl, value, now)

        if route.decoy:
            self._flag_address(site, req, fp, f"decoy {route.name}", policy.decoy_flag_ttl, now, repeat)
            for session in sessions:
                store.flag(self._session_flag(site, session), policy.decoy_flag_ttl, f"block|decoy {route.name}", now)

        # A sender stopped for what its requests carry, again and again, is trying variants until one passes. After
        # probe_limit of them in probe_window, its address and sessions stay blocked for probe_flag_ttl, so the
        # variant that finally slips past the checks is blocked too. Test strings in a URL that each stay under the
        # challenge line, such as one <script> tag, add up the same way after url_probe_limit of them: a scanner
        # sends thousands. Bodies don't count there, because an editor saving a page with HTML in it sends them.
        # Machine routes are left out: their callers carry everyone's traffic.
        attack = route.kind != "machine" and any(s.key in ATTACK_SIGNALS for s in signals)
        if attack and policy.probe_limit and content_verdict != "allow":
            counter, most = "probes", policy.probe_limit
        elif attack and policy.url_probe_limit and content_verdict == "allow" and req.method in ("GET", "HEAD"):
            counter, most = "url-probes", policy.url_probe_limit
        else:
            counter = ""
        if counter:
            subjects = ([("ip", network_key(req.ip))] if req.ip else []) + [("session", s) for s in sessions]
            for kind, subject in subjects:
                if store.hit(f"{site}|{counter}|{kind}|{subject}", policy.probe_window, now) >= most:
                    if kind == "ip":
                        self._flag_address(site, req, fp, "probe-limit", policy.probe_flag_ttl, now, repeat,
                                           policy.probe_window)
                    else:
                        store.flag(self._session_flag(site, subject), policy.probe_flag_ttl, "block|probe-limit", now)
                    if "probe-limit" not in tripped:
                        tripped.append("probe-limit")

        if account is not None or config.min_trust:
            tier = trust_tier(account, rp)
            if tier < config.min_trust:
                verdict = _worst(verdict, config.below_trust)
                firm = _worst(firm, config.below_trust)
                notes.append(f"{action_name} needs trust tier {config.min_trust}; this account has {tier}")

        # A pass from a solved challenge lets a passable challenge through. A block, a hold, or a firm challenge
        # never takes one.
        passable = verdict == "challenge" and firm == "allow" and self.challenges is not None
        if passable and req.cookies(PASS_COOKIE):
            if self.challenges.redeem(req, site, policy.challenge,
                                      asset=is_page_asset(req) and _assets_are_cheap(config)):
                verdict, passable = "allow", False
                notes.append("passed a challenge")
        elif verdict == "challenge" and self.challenges is not None and req.cookies(PASS_COOKIE):
            notes.append("carries a pass, which this challenge doesn't take")

        if enforced and verdict != "allow":
            for key, window in attempts:
                store.hit(key + "|stopped", window, now)
        if shared and verdict != "allow" and own != "allow":
            store.add_member(self._caught_key(req.ip), site if enforced else site + _SHADOW,
                             CAUGHT_RETENTION, now)

        decision = Decision(
            reference="ol_" + secrets.token_hex(6), verdict=verdict,
            enforced=enforced, score=score, signals=signals, limits=tripped,
            trust=tier, route=route.name, action=action_name, kind=route.kind, policy=policy.version,
            rulepack=rp.label, rulepack_digest=rp.digest, fingerprint=fp, target_hash=target_hash, ts=now,
            notes=notes, passable=passable, key_hashes=key_hashes,
            shadow_rules=[r.id for r in rp.rules if r.shadow and any(s.key == r.id for s in custom)],
        )
        return decision

    @staticmethod
    def _judge(signals: List[Signal], config: ActionConfig) -> Tuple[int, str]:
        """The score of a set of signals, and the verdict the action gives it."""
        score = min(100, sum(s.weight for s in signals))
        if any(s.hard for s in signals) or score >= config.block_at:
            return score, "block"
        return score, "challenge" if score >= config.challenge_at else "allow"

    def issue_challenge(self, req: Request) -> Optional[dict]:
        """A puzzle for the client to solve: token, difficulty, algorithm, and seconds until it expires. When the
        policy names a provider, provider describes its widget in the puzzle's place. None when the engine has no
        challenge secret."""
        if self.challenges is None:
            return None
        return self.challenges.issue(req, self.policy.site(req), self.policy.challenge)

    def submit_challenge(self, req: Request, token, answer=None, provider_token=None) -> Optional[str]:
        """The pass cookie's value for a correct answer, or None. provider_token is what a provider's widget gave the
        client; checking it calls the provider and waits, so an async app runs this in a thread."""
        if self.challenges is None:
            return None
        policy = self.policy
        if provider_token is not None:
            return self.challenges.verify(req, policy.site(req), policy.challenge, token, provider_token)
        return self.challenges.solve(req, policy.site(req), policy.challenge, token, answer)

    def _with_assets(self, key: str, limit: Limit, asset: bool, now: float) -> int:
        """Counts this request, and returns how many the limit has, with every assets_as_one page assets, or part of
        that many, as one. Assets have a counter of their own beside the limit's. The other counter is read only when
        it can matter, because reading one that a flood filled is slow in some stores."""
        store, window, each = self.store, limit.window, limit.assets_as_one
        if asset:
            assets = -(-store.hit(key + "|assets", window, now) // each)
            return assets if assets > limit.max else assets + store.count(key, window, now)
        others = store.hit(key, window, now)
        return others if others > limit.max else others + -(-store.count(key + "|assets", window, now) // each)

    def _baseline(self, key: str, limit: Limit, n: int, now: float, add: bool) -> float:
        """The average count per window over the previous baseline_windows - 1 windows, from a second counter that
        spans them all. With no history yet it is 0, so a surge limit starts as a plain cap at max."""
        span = limit.window * limit.baseline_windows
        long_key = key + "|baseline"
        total = self.store.hit(long_key, span, now) if add else self.store.count(long_key, span, now)
        return max(0, total - n) / (limit.baseline_windows - 1)

    def _count_guess(self, site: str, req: Request, fp: str, sessions: List[str], now: float) -> None:
        """Counts a script in /cgi-bin/ that the app doesn't have. A sender that asks for more than probe_limit of them
        in probe_window is guessing names. Scripts that answer never count, so an old site can have any number, and one
        name counts once. A client is flagged for its own guesses. What everyone at its address asked for flags the
        address alone, so a visitor who follows one dead link isn't taken for a neighbor who guesses."""
        policy, store = self.policy, self.store
        name, ttl = self._target_hash(site, cgi_script(req)), policy.probe_flag_ttl

        def guessing(kind: str, subject: str) -> bool:
            return store.add_member(f"{site}|cgi-names|{kind}|{subject}", name, policy.probe_window,
                                    now) > policy.probe_limit
        if req.ip:
            network = network_key(req.ip)
            everyone, alone = guessing("ip", network), guessing("client", f"{network}|{fp}")
            if everyone:
                self._flag_address(site, req, fp if alone else "", "probe-limit", ttl, now)
        for session in sessions:
            if guessing("session", session):
                store.flag(self._session_flag(site, session), ttl, "block|probe-limit", now)

    OUTCOMES = ("failure", "success", "not_found")  # what every policy accepts; Policy.outcome_names adds its own

    @staticmethod
    def _confirming(policy: Policy, outcome: str) -> Iterable[Tuple[str, Limit]]:
        """Every limit an outcome confirms, in each scope it counts in."""
        for limit in policy.global_limits:
            if limit.confirmed_by == outcome:
                yield "*", limit
        for name, config in policy.actions.items():
            for limit in config.limits:
                if limit.confirmed_by == outcome:
                    yield name, limit

    def record_outcome(self, req: Request, decision: Decision, status: int, outcome: Optional[str] = None,
                       keys: Optional[Mapping[str, str]] = None) -> None:
        """Count a failed, not-found, or server-error response, or an outcome the app names. A response Oluso
        produced itself is not counted.

        An action's own failure_statuses, when it names them, replace the policy's. When the status can't tell (a
        sign-in form that re-renders with 200), the app names the outcome: failure, success, not_found, or one the
        policy declares in outcomes, such as declined. A declared outcome counts for the limits that name it and
        for the ones that count what it counts as. keys adds keys the app learned while answering, such as the
        fingerprint of the card a payment processor declined.

        An outcome that a limit's confirmed_by names confirms that limit's attempts by the same subject, on every
        action.

        An injection probe that the app answers with a server error found a weak spot, so its sender is flagged
        for the policy's probe_flag_ttl. So is a sender that asks for more than probe_limit different scripts in
        /cgi-bin/ that the app doesn't have (see _count_guess)."""
        policy, store = self.policy, self.store
        if outcome is not None and outcome not in policy.outcome_names:
            raise ValueError(f"outcome must be one of {', '.join(policy.outcome_names)}")
        if decision.blocked or decision.kind == "trusted":
            return
        site = policy.site(req)
        key_hashes = dict(decision.key_hashes)
        if keys:
            key_hashes.update(self._keys(policy, site, keys)[1])
        failures = policy.action(decision.action).failure_statuses or policy.failure_statuses
        named = outcome if outcome in policy.outcomes else None
        succeeded = outcome is None and 200 <= status < 400 and status not in failures
        if outcome is not None:
            counts_as = policy.outcomes.get(outcome, outcome)
            succeeded = counts_as == "success"
            outcome = "other" if counts_as == "success" else counts_as
        elif status in failures:
            outcome = "failure"
        elif status in policy.not_found_statuses:
            outcome = "not_found"
        elif status >= 500:
            outcome = "error"
        else:
            outcome = "other"
        now = self.clock()
        sessions = self._session_hashes(req, site)[0]
        if (outcome == "error" and policy.probe_flag_ttl
                and any(s.key in PROBE_SIGNALS for s in decision.signals)):
            self._flag_address(site, req, decision.fingerprint, "error-probe", policy.probe_flag_ttl, now)
            for session in sessions:
                store.flag(self._session_flag(site, session), policy.probe_flag_ttl, "block|error-probe", now)
        # Some servers answer 403, and not 404, for a script they don't have.
        if (policy.probe_limit and policy.probe_flag_ttl and decision.kind != "machine"
                and (outcome == "not_found" or status == 403) and any(s.key == "cgi_path" for s in decision.signals)):
            self._count_guess(site, req, decision.fingerprint, sessions, now)
        if succeeded and req.ip and decision.kind != "machine":
            for name, window in policy.success_windows.items():
                if name in ("success", named):
                    store.add_member(self._success_key(site, name, req.ip), "1", window, now)
        fp, target_hash, block = decision.fingerprint, decision.target_hash, self._block(policy, req.ip)
        for scope, limit in self._limits(policy, policy.action(decision.action), decision.kind):
            counted = limit.outcome in (outcome, named)
            if limit.outcome == "any" or (not counted and not limit.min_failure_ratio):
                continue
            members = self._members(limit, req, fp, target_hash, sessions, key_hashes, block)
            if limit.distinct and not members:
                continue
            for subject in self._subjects(limit, req, fp, target_hash, sessions, key_hashes, block):
                key = self._counter_key(site, scope, limit, subject)
                counters = [key + "|seen"] if limit.min_failure_ratio else []
                if counted:
                    counters.append(key)
                    if limit.min_distinct:
                        for member in members:
                            store.add_member(key + "|spread", member, limit.window, now)
                    if limit.surge_factor:
                        counters.append(key + "|baseline")
                for k in counters:
                    window = limit.window * limit.baseline_windows if k.endswith("|baseline") else limit.window
                    if limit.distinct:
                        for member in members:
                            store.add_member(k, member, window, now)
                    else:
                        store.hit(k, window, now)
        if named is not None:
            for scope, limit in self._confirming(policy, named):
                for subject in self._subjects(limit, req, fp, target_hash, sessions, key_hashes, block):
                    store.hit(self._counter_key(site, scope, limit, subject) + "|confirmed", limit.window, now)
