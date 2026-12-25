"""Policies: one business's routes, the action each route performs, and the limits on each action.

A rule pack says what attacks look like everywhere. A policy says what this business protects and how
strictly. Both are data, and both are versioned.
"""
from __future__ import annotations

import ipaddress
import json
import re
import unicodedata
from dataclasses import dataclass, field, replace
from functools import cached_property, lru_cache
from typing import Dict, List, Mapping, Optional, Pattern, Tuple, Union

from .body import out_of_reach
from .request import Request, canonical_path, has_dot_segments

VERDICTS = ("allow", "challenge", "hold", "block")
SUBJECTS = ("ip", "ip_network", "fingerprint", "target", "session", "all")
MEMBERS = ("ip", "ip_network", "fingerprint", "client", "object", "target", "session", "path")
# The older names for a distinct count: what each counts, and the distinct values it counts.
COMPOUND = {"fingerprint_ips": ("fingerprint", "ip"), "target_ips": ("target", "ip"), "ip_objects": ("ip", "object"),
            "fingerprint_objects": ("fingerprint", "object"), "ip_fingerprints": ("ip", "fingerprint"),
            "session_clients": ("session", "client")}
LIMIT_BY = SUBJECTS[:-1] + tuple(COMPOUND) + ("all",)
OUTCOMES = ("any", "failure", "not_found", "error")
# What an app can report itself, besides the outcomes a policy declares.
REPORTED = ("failure", "success", "not_found")
_NAME = re.compile(r"[a-z][a-z0-9_]{0,31}")
_RESERVED_KEYS = frozenset(SUBJECTS) | frozenset(MEMBERS) | frozenset(COMPOUND)
_RESERVED_OUTCOMES = frozenset(OUTCOMES) | frozenset(REPORTED) | {"other"}
MAX_KEY_VALUE = 1024
_TOP = {"version", "mode", "routes", "actions", "global_limits", "failure_statuses", "not_found_statuses",
        "decoy_flag_ttl", "description", "trusted_networks", "probe_flag_ttl", "session_keys", "probe_limit",
        "url_probe_limit", "probe_window", "hosts", "address_flag_verdict", "challenge", "outcomes", "keys",
        "caught_elsewhere", "known_paths", "network_prefixes", "repeat_flags"}
_ROUTE = {"name", "hosts", "path_prefix", "path_ends", "fields", "cookies", "unread", "methods", "action", "kind",
          "allow_asns", "allow_networks", "decoy", "mode", "description"}
_ACTION = {"challenge_at", "block_at", "limits", "min_trust", "below_trust", "weights", "disabled",
           "forbidden_fields", "failure_statuses", "fetches_urls", "key_values", "description"}
_LIMIT = {"name", "by", "outcome", "max", "window", "verdict", "flag_ttl", "min_failure_ratio", "surge_factor",
          "baseline_windows", "passable", "distinct", "confirmed_by", "min_unconfirmed_ratio", "min_distinct",
          "spare", "assets_as_one", "people_only", "description"}
_SPARE = {"within", "outcome", "min_trust"}
_CAUGHT_ELSEWHERE = {"verdict", "ttl"}
_REPEAT_FLAGS = {"factor", "window", "max_ttl", "description"}
REPEAT_MAX = 7 * 86400
# How long the store keeps a catch that sites share. Every site writes with this one window, so a site with a short ttl
# never prunes a mark that another still wants; each applies its own ttl when it reads.
CAUGHT_RETENTION = 7 * 86400
_KNOWN_PATHS = {"hosts", "paths", "description"}
# The prefix lengths a network block may have: the narrowest is what counts as one sender anyway (see network_key).
_NETWORK_PREFIXES = {"ipv4": (8, 32), "ipv6": (16, 64)}
_KEY = {"prefix_of", "digits", "normalize", "description"}
NORMALIZE = ("text", "digits")
_CHALLENGE = {"difficulty", "token_ttl", "pass_ttl", "max_uses", "provider"}
_PROVIDER = {"name", "site_key", "hosts", "size", "min_score", "send_ip", "timeout", "allow_puzzle", "test_keys",
             "max_checks_per_client_minute", "max_checks_per_minute", "max_concurrent_checks"}
# The sizes each provider that ships with Oluso can show its widget in. Another provider takes any of them.
SIZES = {"turnstile": ("normal", "flexible", "compact"), "hcaptcha": ("normal", "compact"),
         "recaptcha_v2": ("normal", "compact", "invisible"), "recaptcha_v3": ()}
MAX_CONCURRENT_CHECKS = 64  # the most a policy can ask for; the ASGI adapter keeps a thread for each
ANY_SIZE = ("normal", "flexible", "compact", "invisible")
_SITE_KEY = re.compile(r"[A-Za-z0-9._-]{1,200}")
_PARAM = re.compile(r"\{[a-z_][a-z0-9_]*\}", re.I)


class PolicyError(ValueError):
    pass


def severity(verdict: str) -> int:
    return VERDICTS.index(verdict)


def ascii_digits(value: str) -> str:
    """Every decimal digit in a value, as ASCII and in order, without leading zeros: +1 (268) 555-0100 gives
    12685550100, and so do the same digits written in another script. Leading zeros go, so an international number
    written 0044 reads like +44."""
    return "".join(str(unicodedata.decimal(ch)) for ch in value if ch.isdecimal()).lstrip("0")


def key_value(value, normalize: str = "text") -> str:
    """A key's value as Oluso compares it: NFKC, trimmed, and lowercase, so SAVE10 and " save10 " are one code. A
    digits key keeps only its digits, so +44 7700 900123 and 447700900123 are one number. An empty string for a
    value that isn't text or a number."""
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return ""
    text = unicodedata.normalize("NFKC", str(value)[:MAX_KEY_VALUE]).strip().lower()
    return ascii_digits(text) if normalize == "digits" else text


def key_digits(value: str, digits: int) -> str:
    """The first digits of a value, for a prefix key: +1 (268) 555-0100 starts 1268. Empty when the value has too
    few digits."""
    found = ascii_digits(value)
    return found[:digits] if len(found) >= digits else ""


@dataclass(frozen=True)
class KeySpec:
    """A key the app names: a card, a phone number, an API key, a code. A prefix key is the first digits of
    another key, such as a phone number's country and area code."""
    prefix_of: str = ""
    digits: int = 0
    normalize: str = "text"  # digits: compare only the digits, for phone numbers and the like


@dataclass(frozen=True)
class Spare:
    """Whom an endpoint-wide limit leaves alone: an address with a recent success on the site, or a proven account."""
    within: int = 0  # seconds since the address's last success; 0 when only min_trust counts
    outcome: str = "success"  # any 2xx or 3xx, or an outcome only the app can report, such as signed_in
    min_trust: int = 0


@dataclass(frozen=True)
class Limit:
    name: str
    by: str
    max: int
    window: int
    outcome: str = "any"
    verdict: str = "challenge"
    flag_ttl: int = 0
    min_failure_ratio: float = 0.0
    surge_factor: float = 0.0  # trip only past this many times the average of the previous windows
    baseline_windows: int = 24
    # A solved challenge lets the client through this limit's challenge. Off by default: most limits count one
    # sender, and work doesn't change what it's doing. Turn it on for limits that also catch people who share an
    # address, such as a carrier's, or an office's.
    passable: bool = False
    distinct_of: str = ""  # the distinct values counted per subject, when by doesn't name them itself
    confirmed_by: str = ""  # an outcome that confirms an attempt; the limit counts attempts never confirmed
    min_unconfirmed_ratio: float = 0.0
    min_distinct: int = 0  # max counts requests, and they must also come with this many distinct values
    spare: Optional[Spare] = None
    assets_as_one: int = 0  # this many page assets (see signals.is_page_asset) count as one request; 0: each counts
    people_only: bool = False  # leave machine routes out, as every global limit does

    @property
    def subject(self) -> str:
        """Whom the limit counts: ip, fingerprint, target, session, all, or a key the policy declares."""
        return COMPOUND.get(self.by, (self.by, ""))[0]

    @property
    def member(self) -> str:
        """The distinct values counted per subject, or an empty string when the limit counts only requests."""
        return self.distinct_of or COMPOUND.get(self.by, ("", ""))[1]

    @property
    def distinct(self) -> bool:
        """Counts distinct values (addresses, records, fingerprints, clients, accounts, sessions, or a key's
        values), not requests. With min_distinct it counts requests, and the values have a counter beside it."""
        return bool(self.member) and not self.min_distinct

    @property
    def counts_objects(self) -> bool:
        return self.member == "object"


@lru_cache(maxsize=1024)
def _prefix(path_prefix: str) -> str:
    return canonical_path(path_prefix).rstrip("/") if path_prefix else ""


# One path segment as a client wrote it, with no encoded or bare separator inside it.
_LITERAL_SEGMENT = r"(?:(?!%(?:25)*(?i:2f|5c))[^/\\])+"


@lru_cache(maxsize=1024)
def _param_pattern(prefix: str, literal: bool = False) -> Pattern:
    """A path prefix with {name} segments, each standing for one path segment."""
    parts = _PARAM.split(prefix)
    segment = _LITERAL_SEGMENT if literal else "[^/]+"
    return re.compile("".join(re.escape(p) + (segment if i < len(parts) - 1 else "") for i, p in enumerate(parts)))


# A folder that only names a version, so an ending can leave it out: api/token also finds /api/v1/token.
_VERSION_FOLDER = re.compile(r"/v[0-9]{1,3}(?:\.[0-9]{1,3})?(?=/)")
# A last segment with one extension, so login also finds /login.php. Any extension will do, because some frameworks
# take whatever follows the dot as a format: with a list, /login.xyz would reach the form and miss the route.
_EXTENSION = re.compile(r"(/[^/.]+)\.[^/.]+\Z")
# A script's file name, which can have more path after it.
_SCRIPT = re.compile(r"\.(?:php[0-9]?|phtml|aspx?|ashx|jspx?|jsf|cfm|cgi|pl|py|do|action|html?|json)(?=/|\Z)")
# What can follow the last segment without making it another path: whitespace, any other control character, and the
# slash. $ in a regular expression also matches before a final newline, so Django and WordPress's REST API take
# /login%0a for /login.
_AFTER_PATH = "".join(map(chr, range(0x21))) + "\x7f/"


def _pages(path: str) -> List[str]:
    """The ways to write a path that an ending in path_ends is compared with: as it is, without the characters of
    _AFTER_PATH at its end, each without version folders, and each of those without the file extension. A server runs a
    script whatever follows its name, so /login.php/x is /login.php too.

    Only an ending needs the second. Every other route matches the start of a path, whatever follows."""
    out: List[str] = []
    spellings = (path, path.rstrip(_AFTER_PATH))
    for whole in dict.fromkeys((*spellings, *(_VERSION_FOLDER.sub("", spelling) for spelling in spellings))):
        out += [whole, _EXTENSION.sub(r"\1", whole)]
        script = _SCRIPT.search(whole)
        if script:
            out += [whole[:script.end()], whole[:script.start()]]
    return out


def host_matches(pattern: str, host: str) -> bool:
    """A host name, or *.example.com for every name under example.com (and not example.com itself)."""
    if pattern.startswith("*."):
        return host.endswith(pattern[1:]) and len(host) > len(pattern) - 1
    return host == pattern


@dataclass(frozen=True)
class Route:
    name: str
    action: str = "default"
    hosts: Tuple[str, ...] = ()
    path_prefix: str = ""
    # In canonical form. One that starts with / is the whole path, and one that ends in /* takes what follows it too.
    path_ends: Tuple[str, ...] = ()
    fields: Tuple[str, ...] = ()  # with path_ends: the request has to carry one of these, squashed as in signals
    cookies: Tuple[str, ...] = ()  # the request has to send one of these, lowercase; one that ends in * is a start
    unread: bool = False  # with path_ends: only a request whose body could hold a field that Oluso can't see
    methods: Tuple[str, ...] = ()
    kind: str = "human"
    allow_asns: Tuple[int, ...] = ()
    allow_networks: Tuple = ()
    decoy: bool = False
    mode: Optional[str] = None

    @property
    def canonical_prefix(self) -> str:
        return _prefix(self.path_prefix)

    @property
    def has_params(self) -> bool:
        return bool(_PARAM.search(self.path_prefix))

    def matches(self, req: Request, path: Optional[str] = None, method: Optional[str] = None) -> bool:
        """path is the reading of the request's path to match: canonical_path unless another is given. method, when
        given, is the one method to match, for reading a request as the method its override names."""
        path = req.canonical_path if path is None else path
        if self.hosts and not any(host_matches(h, req.host) for h in self.hosts):
            return False
        # Some frameworks run a GET as the POST that X-HTTP-Method-Override names, so either method matches. An override
        # to GET or HEAD doesn't make a POST a reader here, since a server that ignores the header runs the POST;
        # Policy.route_for reads it as the override separately.
        override = "" if req.method_override in ("GET", "HEAD") else req.method_override
        if method is not None:
            if self.methods and method not in self.methods:
                return False
        elif self.methods and req.method not in self.methods and override not in self.methods:
            return False
        if self.path_ends and not self.ending(path):
            return False
        if self.has_params:
            if _param_pattern(_prefix(self.path_prefix)).match(path) is None:
                return False
        elif not path.startswith(_prefix(self.path_prefix)):
            return False
        if self.cookies and not self._sends_a_cookie(req):
            return False
        return (not self.fields or self._carries_a_field(req)) and (not self.unread or out_of_reach(req))

    def _sends_a_cookie(self, req: Request) -> bool:
        """The name alone, since Oluso can't tell a real session from a made-up one. An empty value is no session."""
        sent = [name.lower() for name, value in req.cookies() if value]
        return any(name.startswith(want[:-1]) if want.endswith("*") else name == want
                   for want in self.cookies for name in sent)

    def _carries_a_field(self, req: Request) -> bool:
        """However much padding is around the field. A body Oluso wasn't given, or can't read, carries none, because
        some clients can't pass one on; a route with unread takes those."""
        from .signals import _FIELD_SPLIT, _squash  # signals reads rule packs, which read this module
        # As signals.field_names divides them, but all at once, because a padded body can hold 100,000 names.
        return not set(_FIELD_SPLIT.split(_squash(req.every_name))).isdisjoint(self.fields)

    def goes_before(self, named: "Route") -> bool:
        """Whether this route, which has path_ends, comes before one that has none. It does when its own path_prefix
        names as much of the path or more, so a sign-in under /api/ can be told from the rest of a route for /api/.
        A decoy always comes first."""
        return (not named.decoy and bool(self.canonical_prefix)
                and self.canonical_prefix.startswith(named.canonical_prefix))

    def ending(self, path: str) -> str:
        """The first of path_ends that the path ends with, on whole segments, or an empty string. Without the /* of one
        that has it, since what comes after the ending isn't a path the policy names."""
        pages = _pages(path)
        for end in self.path_ends:
            if end.endswith("/*"):
                end = end[:-2]
                found = any((page + "/").startswith(end + "/") if end.startswith("/") else f"/{end}/" in page + "/"
                            for page in pages)
            else:
                found = any(page == end if end.startswith("/") else page.endswith("/" + end) for page in pages)
            if found:
                return end
        return ""

    def declared(self, req: Request) -> str:
        """The part of the request's path that the policy names, in canonical form: the path_prefix, and the ending
        that matched. A scanner list's entry inside it is the site's own path."""
        if not self.path_ends:
            return self.canonical_prefix
        ending = self.ending(req.canonical_path) or self.ending(req.segment_path)
        return f"{self.canonical_prefix}/{ending.lstrip('/')}"

    def matches_literally(self, req: Request) -> bool:
        """True when the raw path, give or take a trailing slash, starts with the prefix as the policy wrote it.
        False for a request that matches only once canonical_path has respelled its path."""
        if self.has_params:
            literal = _param_pattern(self.path_prefix, literal=True)
            return bool(literal.match(req.path) or literal.match(req.path + "/"))
        return req.path.startswith(self.path_prefix) or (req.path + "/").startswith(self.path_prefix)

    def source_allowed(self, ip: str, asn: Optional[int]) -> bool:
        if not self.allow_asns and not self.allow_networks:
            return True
        if asn is not None and asn in self.allow_asns:
            return True
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr.version == n.version and addr in n for n in self.allow_networks)


@dataclass(frozen=True)
class ActionConfig:
    name: str
    challenge_at: int = 60
    block_at: int = 100
    limits: Tuple[Limit, ...] = ()
    min_trust: int = 0
    below_trust: str = "hold"
    weights: Mapping[str, int] = field(default_factory=dict)
    disabled: Tuple[str, ...] = ()
    forbidden_fields: Tuple[str, ...] = ()
    failure_statuses: Optional[frozenset] = None  # None: the policy's
    fetches_urls: bool = False  # the server fetches URLs this action is sent, so internal URLs are attacks
    key_values: Mapping[str, frozenset] = field(default_factory=dict)  # the only values a key may take here


@dataclass(frozen=True)
class ProviderConfig:
    """The outside service that judges a challenged visitor in place of the puzzle. See oluso.providers."""
    name: str
    site_key: str
    hosts: Tuple[str, ...]  # where the widget may be answered; never read from the request, whose Host anyone can write
    size: str = "normal"
    min_score: float = 0.5  # reCAPTCHA v3
    send_ip: bool = False  # tell the provider the visitor's address
    timeout: int = 5  # seconds to wait for the provider
    allow_puzzle: bool = False  # hand API clients the puzzle too, which makes it the way in for anyone
    test_keys: bool = False  # accept the provider's published test secret, which lets anyone through
    max_checks_per_client_minute: int = 10  # answers from one client that Oluso asks the provider about
    max_checks_per_minute: int = 60  # the same for one network, against a sender that keeps changing its client
    max_concurrent_checks: int = 8  # calls to the provider at once, in one process


@dataclass(frozen=True)
class ChallengeConfig:
    """The challenge a person's browser answers to pass a challenge verdict: a proof of work, or a provider's."""
    difficulty: int = 16  # leading zero bits; each doubles the work; 16 took the page 0.02 s in Chrome on a 2023 laptop
    token_ttl: int = 300
    pass_ttl: int = 1800
    max_uses: int = 30  # challenged requests one pass lets through, so a solved pass can't carry a long attack
    provider: Optional[ProviderConfig] = None


DEFAULT_ROUTE = Route(name="default")


@dataclass(frozen=True)
class CaughtElsewhere:
    """What an address caught on one site gets on the others that share the store."""
    verdict: str = "challenge"  # one a solved challenge lifts
    ttl: int = 86400


@dataclass(frozen=True)
class RepeatFlags:
    """How much longer an address's flag lasts when it comes back within window of the last one, or when the abuse goes
    on for longer than the flag: factor times longer, up to max_ttl. factor 1 turns it off. docs/how-it-works.md says
    which flags grow how far."""
    factor: int = 4
    window: int = 86400
    max_ttl: int = 86400


@dataclass(frozen=True)
class KnownPaths:
    """The paths some hosts have. A path is matched whole, with {name} for one segment, and one ending in /* also
    covers everything under it."""
    hosts: Tuple[str, ...]
    paths: Tuple[str, ...]  # in canonical form
    exact: frozenset
    pattern: Optional[Pattern]

    def covers(self, host: str) -> bool:
        return not self.hosts or any(host_matches(h, host) for h in self.hosts)

    def has(self, path: str) -> bool:
        return path in self.exact or (self.pattern is not None and self.pattern.fullmatch(path) is not None)

    def leads_to(self, prefix: str) -> bool:
        """True when the list has a path that a route with this prefix could match."""
        plain = _PARAM.sub("{}", prefix)
        return self.has(plain or "/") or any(_PARAM.sub("{}", p).startswith(plain) for p in self.paths)


@dataclass(frozen=True)
class Policy:
    version: str
    mode: str
    routes: Tuple[Route, ...]
    actions: Mapping[str, ActionConfig]
    global_limits: Tuple[Limit, ...]
    failure_statuses: frozenset
    not_found_statuses: frozenset
    decoy_flag_ttl: int
    trusted_networks: Tuple = ()
    probe_flag_ttl: int = 3600
    session_keys: Tuple[str, ...] = ()
    probe_limit: int = 3
    probe_window: int = 3600
    url_probe_limit: int = 10
    known_hosts: frozenset = frozenset()
    address_flag_verdict: str = "block"
    challenge: ChallengeConfig = ChallengeConfig()
    outcomes: Mapping[str, str] = field(default_factory=dict)  # a named outcome, and what it also counts as
    keys: Mapping[str, KeySpec] = field(default_factory=dict)
    caught_elsewhere: Optional[CaughtElsewhere] = None
    known_paths: Tuple[KnownPaths, ...] = ()
    network_prefixes: Tuple[int, int] = (24, 48)  # IPv4 and IPv6
    repeat_flags: RepeatFlags = RepeatFlags()

    @cached_property
    def success_windows(self) -> Dict[str, int]:
        """The outcomes that a limit's spare looks for, and how long to remember each per address."""
        windows: Dict[str, int] = {}
        for limit in self.every_limit():
            if limit.spare and limit.spare.within:
                windows[limit.spare.outcome] = max(limit.spare.within, windows.get(limit.spare.outcome, 0))
        return windows

    def every_limit(self) -> List[Limit]:
        return list(self.global_limits) + [limit for config in self.actions.values() for limit in config.limits]

    def knows_path(self, req: Request) -> bool:
        """False when the policy lists the paths of the request's site and this isn't one of them. Either reading of
        the path will do (see route_for): here the laxer one is right, because an app that splits before it decodes
        does have /files/a%2fb. With a dot segment only the canonical reading counts, since /orders/..%2fadmin would
        pass for an order while an app that decodes first serves /admin.

        Only a host the policy names in full can go without a list. The sender picks the Host header, so a name that
        fits just a wildcard is held to the lists for hosts under it, and any other name to every list."""
        if not self.known_paths:
            return True
        lists = [known for known in self.known_paths if known.covers(req.host)]
        if not lists:
            if req.host in self.known_hosts:
                return True
            wildcards = [h for h in self.known_hosts if h.startswith("*.") and host_matches(h, req.host)]
            lists = [known for known in self.known_paths
                     if any(host_matches(w, h) for w in wildcards for h in known.hosts)] or list(self.known_paths)
        paths = [req.canonical_path] + ([] if has_dot_segments(req.path) else [req.segment_path])
        return any(known.has(path) for known in lists for path in paths)

    @property
    def outcome_names(self) -> Tuple[str, ...]:
        """Every outcome an app can report: failure, success, not_found, and the ones the policy declares."""
        return REPORTED + tuple(self.outcomes)

    def site(self, req: Request) -> str:
        """What counters and flags are scoped to. A host the policy names (in hosts or a route's hosts) is its own
        site. Every other host shares one, and so does every host when the policy names none, because an app that
        answers any Host name would otherwise let a sender reset every counter by changing the header."""
        if not self.known_hosts:
            return "*"
        if req.host in self.known_hosts:
            return req.host
        # A *.example.com pattern is one site, so inventing subdomains can't reset a counter.
        covering = [h for h in self.known_hosts if h.startswith("*.") and host_matches(h, req.host)]
        return max(covering, key=len) if covering else "*other"

    def warnings(self, rule_keys=frozenset()) -> List[str]:
        """Things that load but are often mistakes, for check to print. rule_keys names the keys that a rule pack's
        custom rules read."""
        out = []
        for route in self.routes:
            if route.action not in self.actions:
                out.append(f"route {route.name}: action {route.action} has no settings of its own, so it uses "
                           "default's; check the spelling")
            lists = [known for known in self.known_paths if not route.hosts or not known.hosts
                     or any(known.covers(h) or h in known.hosts for h in route.hosts)]
            if (lists and route.kind == "human" and not route.decoy
                    and not any(known.leads_to(route.canonical_prefix) for known in lists)):
                out.append(f"route {route.name}: known_paths has no path under {route.path_prefix}, so requests to it "
                           "get unknown_path")
        for host in sorted(h for h in self.known_hosts if h.startswith("*.")):
            if self.known_paths and not any(known.covers(host) or host in known.hosts for known in self.known_paths):
                out.append(f"known_paths: no list covers all of {host}, so a name under it with no list of its own is "
                           "held to other sites' lists; add a list for it, or name in hosts each site that has none")
        if self.caught_elsewhere is not None:
            if self.caught_elsewhere.verdict != "challenge":
                out.append(f"caught_elsewhere: a {self.caught_elsewhere.verdict} can't be passed, so one caught device "
                           "shuts out everyone behind its address on every other site; a challenge lets them through")
            if not self.known_hosts:
                out.append("caught_elsewhere: the policy names no hosts, so everything is one site; list each site in "
                           "hosts")
        limits = self.every_limit()
        used = {limit.subject for limit in limits} | {limit.member for limit in limits}
        used |= {key for config in self.actions.values() for key in config.key_values}
        used |= rule_keys
        used |= {self.keys[key].prefix_of for key in used if key in self.keys and self.keys[key].prefix_of}
        for key in self.keys:
            if key not in used:
                out.append(f"key {key}: no limit or key_values uses it")
        for limit in limits:
            spec = self.keys.get(limit.subject)
            if spec is not None and spec.prefix_of and not (limit.verdict == "challenge" and limit.passable):
                out.append(f"limit {limit.name}: anyone can trip a limit on {limit.subject} for everyone whose "
                           f"{spec.prefix_of} shares those digits; make it a challenge with passable true")
            if (limit.subject == "ip_network" or limit.spare) and not (limit.verdict == "challenge"
                                                                       and limit.passable):
                whom = ("everyone in a network block" if limit.subject == "ip_network"
                        else "every client it doesn't spare, new customers included")
                out.append(f"limit {limit.name}: it stops {whom}; make it a challenge with passable true")
        counted = {limit.outcome for limit in limits} | {limit.confirmed_by for limit in limits}
        counted |= {limit.spare.outcome for limit in limits if limit.spare}
        for outcome in self.outcomes:
            if outcome not in counted:
                out.append(f"outcome {outcome}: no limit counts it or is confirmed by it")
        provider = self.challenge.provider
        if provider is not None and provider.name not in SIZES:
            out.append(f"challenge.provider: {provider.name} doesn't ship with Oluso, so list it in the "
                       "CHALLENGE_PROVIDERS setting; without it, Oluso won't start")
        if provider is not None and provider.test_keys:
            out.append("challenge.provider: test_keys accepts the provider's published test secret, which lets anyone "
                       "through. Use it for tests only")
        return out

    def knows_host(self, host: str) -> bool:
        return any(host_matches(h, host) for h in self.known_hosts)

    def is_trusted(self, ip: str) -> bool:
        if not self.trusted_networks or not ip:
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr.version == n.version and addr in n for n in self.trusted_networks)

    def readings(self, req: Request, besides: Tuple[str, ...] = ()) -> Tuple[Route, ...]:
        """The routes a request reaches: one, or two for a POST whose X-HTTP-Method-Override names GET or HEAD when the
        read reaches another route. A server that ignores the header runs the POST, and one that honors it runs the
        read, so the engine judges the request under both and the stricter decision stands. besides are actions the
        app knows the sender mustn't get, as an editor's for someone who isn't one: the routes that give them are left
        out, so the request gets the next route that fits."""
        policy = self._without(besides) if besides else self
        best = policy._pick(req)
        if req.method_override in ("GET", "HEAD") and req.method not in ("GET", "HEAD"):
            read = policy._pick(req, req.method_override)
            if read is not best:
                return best, read
        return (best,)

    def _without(self, actions: Tuple[str, ...]) -> "Policy":
        key = tuple(sorted(set(actions)))
        kept = self.__dict__.setdefault("_without_actions", {})  # an app sends the same few lists
        if key not in kept:
            if len(kept) >= 16:
                kept.clear()
            kept[key] = replace(self, routes=tuple(route for route in self.routes if route.action not in key))
        return kept[key]

    def route_for(self, req: Request) -> Route:
        """The first route the request matches. A path with an encoded / or \\ inside a segment reads two ways:
        decoded, as most frameworks route it, and split first, as raw-path routers do (see segment_path). When the
        two readings reach different routes, the request gets the stricter, so the sender can't pick the laxer one.
        A route with path_ends goes by what a path looks like, so one that names the path in either reading comes
        before it. With a dot segment it has to be the stricter one or a decoy, since /checkout%2f..%2flogin would
        pass for a checkout while an app that decodes first serves /login.

        A POST whose X-HTTP-Method-Override names GET or HEAD gets the POST's route here, and readings has the read's
        as well."""
        return self._pick(req)

    def _pick(self, req: Request, method: Optional[str] = None) -> Route:
        picks = [self._route_on(req, path, method) for path in dict.fromkeys((req.canonical_path, req.segment_path))]
        named = [route for route in picks if route is not DEFAULT_ROUTE and not route.path_ends]
        if named and (any(route.decoy for route in named) or not has_dot_segments(req.path)):
            picks = [route for route in picks if not route.path_ends or all(map(route.goes_before, named))]
        # Of equals, a route a reading matched beats the default one, and then the first reading wins.
        return max(picks, key=lambda route: (self._strictness(route), route is not DEFAULT_ROUTE))

    def _route_on(self, req: Request, path: str, method: Optional[str] = None) -> Route:
        named = self._first([route for route in self.routes if not route.path_ends], req, path, method)
        guesses = [route for route in self.routes if route.path_ends and (named is None or route.goes_before(named))]
        return self._first(guesses, req, path, method) or named or DEFAULT_ROUTE

    def _first(self, routes: List[Route], req: Request, path: str, method: Optional[str] = None) -> Optional[Route]:
        for route in routes:
            if route.matches(req, path, method):
                return route
        # A host no route covers still gets a route its path matches, because one app often answers many names
        # and the sender picks the Host header: changing it mustn't dodge a sign-in limit or a machine route's
        # network list. Of several matches the sender gets the one that stops the most, and a route's own shadow
        # mode stays on the hosts it names. A decoy stays on its hosts when the policy names this host too, since
        # a path one host doesn't serve can be real on another.
        known = self.knows_host(req.host)
        matches = [route for route in routes if route.hosts and not (route.decoy and known)
                   and replace(route, hosts=()).matches(req, path, method)]
        if matches:
            best = max(matches, key=self._strictness)  # max keeps the first listed of equals
            return replace(best, mode=None) if best.mode == "shadow" else best
        return None

    def _strictness(self, route: Route) -> tuple:
        config = self.action(route.action)
        return ((route.mode or self.mode) == "enforce", bool(route.allow_asns or route.allow_networks),
                route.kind != "machine", -config.block_at, -config.challenge_at)

    def action(self, name: str) -> ActionConfig:
        return self.actions.get(name) or self.actions["default"]


def _hosts(data: Mapping, where: str) -> Tuple[str, ...]:
    value = data.get("hosts", [])
    if not isinstance(value, list) or not all(isinstance(h, str) and h.strip() for h in value):
        raise PolicyError(f"{where}: hosts must be a list of host names")
    hosts = tuple(h.strip().lower().rstrip(".") for h in value)
    for host in hosts:
        if "*" in host and not (host.startswith("*.") and "*" not in host[1:] and len(host) > 2):
            raise PolicyError(f"{where}: hosts can use * only as a whole first label, as in *.example.com: {host}")
    return hosts


def _check_keys(data: Mapping, allowed: set, where: str) -> None:
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise PolicyError(f"{where}: unknown field {', '.join(unknown)}")


def _limit(data: Mapping, where: str, keys: Mapping[str, KeySpec] = None,
           outcomes: Mapping[str, str] = None) -> Limit:
    if not isinstance(data, Mapping):
        raise PolicyError(f"{where}: a limit is an object")
    _check_keys(data, _LIMIT, where)
    name = data.get("name")
    if not isinstance(name, str) or not name or "|" in name:
        raise PolicyError(f"{where}: limit name is required and can't contain |")
    keys, outcomes = keys or {}, outcomes or {}
    subjects = LIMIT_BY + tuple(keys)
    if data.get("by") not in subjects:
        raise PolicyError(f"{where} {name}: by must be one of {', '.join(subjects)}")
    distinct = data.get("distinct", "")
    if distinct:
        members = MEMBERS + tuple(keys)
        if data["by"] in COMPOUND:
            raise PolicyError(f"{where} {name}: {data['by']} already names what it counts; write it as by and "
                              "distinct, or leave distinct out")
        if distinct not in members:
            raise PolicyError(f"{where} {name}: distinct must be one of {', '.join(members)}")
        if distinct == data["by"]:
            raise PolicyError(f"{where} {name}: distinct must name something other than by")
    outcome = data.get("outcome", "any")
    allowed = OUTCOMES + tuple(outcomes)
    if outcome not in allowed:
        raise PolicyError(f"{where} {name}: outcome must be one of {', '.join(allowed)}")
    verdict = data.get("verdict", "challenge")
    if verdict not in VERDICTS[1:]:
        raise PolicyError(f"{where} {name}: verdict must be challenge, hold, or block")
    for key in ("max", "window"):
        if not isinstance(data.get(key), int) or data[key] < 1:
            raise PolicyError(f"{where} {name}: {key} must be a whole number above 0")
    flag_ttl = data.get("flag_ttl", 0)
    if not isinstance(flag_ttl, int) or flag_ttl < 0:
        raise PolicyError(f"{where} {name}: flag_ttl must be a whole number of seconds")
    ratio = data.get("min_failure_ratio", 0)
    if not isinstance(ratio, (int, float)) or not 0 <= ratio <= 1:
        raise PolicyError(f"{where} {name}: min_failure_ratio must be between 0 and 1")
    if ratio and outcome == "any":
        raise PolicyError(f"{where} {name}: min_failure_ratio needs outcome failure or not_found")
    surge = data.get("surge_factor", 0)
    if not isinstance(surge, (int, float)) or isinstance(surge, bool) or (surge and surge < 1):
        raise PolicyError(f"{where} {name}: surge_factor must be 1 or more")
    windows = data.get("baseline_windows", 24)
    if not isinstance(windows, int) or isinstance(windows, bool) or windows < 2:
        raise PolicyError(f"{where} {name}: baseline_windows must be a whole number, 2 or more")
    passable = data.get("passable", False)
    if not isinstance(passable, bool):
        raise PolicyError(f"{where} {name}: passable must be true or false")
    if passable and verdict != "challenge":
        raise PolicyError(f"{where} {name}: only a challenge can be passable")
    if surge and data["by"] != "all":
        raise PolicyError(f"{where} {name}: a surge limit compares the whole endpoint with its usual rate, so by "
                          "must be all")
    if surge and distinct:
        raise PolicyError(f"{where} {name}: a surge limit counts requests, so it can't count distinct values")
    confirmed = data.get("confirmed_by", "")
    if confirmed:
        if confirmed not in outcomes:
            raise PolicyError(f"{where} {name}: confirmed_by must be an outcome the policy declares in outcomes")
        if outcome != "any":
            raise PolicyError(f"{where} {name}: a confirmed_by limit counts every attempt, so outcome must be any")
        if distinct or data["by"] in COMPOUND:
            raise PolicyError(f"{where} {name}: a confirmed_by limit counts attempts, not distinct values")
        if ratio or surge:
            raise PolicyError(f"{where} {name}: a confirmed_by limit takes min_unconfirmed_ratio, not "
                              "min_failure_ratio or surge_factor")
    unconfirmed = data.get("min_unconfirmed_ratio", 0)
    if not isinstance(unconfirmed, (int, float)) or isinstance(unconfirmed, bool) or not 0 <= unconfirmed <= 1:
        raise PolicyError(f"{where} {name}: min_unconfirmed_ratio must be between 0 and 1")
    if unconfirmed and not confirmed:
        raise PolicyError(f"{where} {name}: min_unconfirmed_ratio needs confirmed_by")
    least = data.get("min_distinct", 0)
    if "min_distinct" in data:
        if not isinstance(least, int) or isinstance(least, bool) or least < 2:
            raise PolicyError(f"{where} {name}: min_distinct must be a whole number, 2 or more")
        if not distinct and data["by"] not in COMPOUND:
            raise PolicyError(f"{where} {name}: min_distinct needs distinct, to say what it counts")
    spare = _spare(data["spare"], f"{where} {name}", outcomes) if "spare" in data else None
    if spare and data["by"] != "all":
        raise PolicyError(f"{where} {name}: spare is for a limit that stops every client, so by must be all")
    assets = data.get("assets_as_one", 0)
    if "assets_as_one" in data:
        if not _whole(assets, 2):
            raise PolicyError(f"{where} {name}: assets_as_one must be a whole number, 2 or more")
        if outcome != "any" or distinct or data["by"] in COMPOUND or confirmed or surge:
            raise PolicyError(f"{where} {name}: assets_as_one is for a limit that counts requests, so it can't go with "
                              "outcome, distinct, confirmed_by, or surge_factor")
    people = data.get("people_only", False)
    if not isinstance(people, bool):
        raise PolicyError(f"{where} {name}: people_only must be true or false")
    return Limit(name=name, by=data["by"], max=data["max"], window=data["window"], outcome=outcome,
                 verdict=verdict, flag_ttl=flag_ttl, min_failure_ratio=float(ratio), surge_factor=float(surge),
                 baseline_windows=windows, passable=passable, distinct_of=distinct, confirmed_by=confirmed,
                 min_unconfirmed_ratio=float(unconfirmed), min_distinct=least, spare=spare, assets_as_one=assets,
                 people_only=people)


def _whole(value, low: int, high: int = 2 ** 31) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


def _spare(data, where: str, outcomes: Mapping[str, str]) -> Spare:
    if not isinstance(data, Mapping):
        raise PolicyError(f"{where}: spare is an object")
    _check_keys(data, _SPARE, f"{where}: spare")
    if "within" not in data and "min_trust" not in data:
        raise PolicyError(f"{where}: spare needs within, min_trust, or both")
    if "within" in data and not _whole(data["within"], 1):
        raise PolicyError(f"{where}: spare.within must be a whole number of seconds above 0")
    if "min_trust" in data and not _whole(data["min_trust"], 1, 5):
        raise PolicyError(f"{where}: spare.min_trust must be a trust tier from 1 to 5")
    outcome = data.get("outcome", "success")
    if "outcome" in data and "within" not in data:
        raise PolicyError(f"{where}: spare.outcome needs within, to say how recent it must be")
    if outcome != "success" and outcomes.get(outcome) != "success":
        raise PolicyError(f"{where}: spare.outcome must be success, or an outcome the policy declares as a success")
    return Spare(within=data.get("within", 0), outcome=outcome, min_trust=data.get("min_trust", 0))


def _caught_elsewhere(data) -> CaughtElsewhere:
    if not isinstance(data, Mapping):
        raise PolicyError("caught_elsewhere must be an object, {} for the defaults")
    _check_keys(data, _CAUGHT_ELSEWHERE, "caught_elsewhere")
    if data.get("verdict", "challenge") not in VERDICTS[1:]:
        raise PolicyError("caught_elsewhere.verdict must be challenge, hold, or block")
    if "ttl" in data and not _whole(data["ttl"], 1, CAUGHT_RETENTION):
        raise PolicyError(f"caught_elsewhere.ttl must be a whole number of seconds from 1 to {CAUGHT_RETENTION}")
    return CaughtElsewhere(**data)


def _repeat_flags(data) -> RepeatFlags:
    if not isinstance(data, Mapping):
        raise PolicyError("repeat_flags must be an object, {} for the defaults")
    _check_keys(data, _REPEAT_FLAGS, "repeat_flags")
    if "factor" in data and not _whole(data["factor"], 1, 16):
        raise PolicyError("repeat_flags.factor must be a whole number from 1 to 16 (1 turns it off)")
    for name in ("window", "max_ttl"):
        if name in data and not _whole(data[name], 1, REPEAT_MAX):
            raise PolicyError(f"repeat_flags.{name} must be a whole number of seconds from 1 to {REPEAT_MAX}")
    return RepeatFlags(**{k: v for k, v in data.items() if k != "description"})


def _network_prefixes(data) -> Tuple[int, int]:
    if not isinstance(data, Mapping):
        raise PolicyError("network_prefixes must be an object")
    _check_keys(data, set(_NETWORK_PREFIXES), "network_prefixes")
    values = dict({"ipv4": 24, "ipv6": 48}, **data)
    for name, (low, high) in _NETWORK_PREFIXES.items():
        if not _whole(values[name], low, high):
            raise PolicyError(f"network_prefixes.{name} must be a whole number from {low} to {high}")
    return values["ipv4"], values["ipv6"]


def _known_path(path, where: str) -> Tuple[str, bool]:
    """One path of a list in canonical form, and whether it covers everything under it too."""
    if not isinstance(path, str) or not path.startswith("/"):
        raise PolicyError(f"{where}: {path!r} must be a path that starts with /")
    under = path.endswith("/*")
    whole = path[:-2] if under else path
    if any(ch in _PARAM.sub("", whole) for ch in "*{}?#"):
        raise PolicyError(f"{where}: {path} can use {{name}} for a segment and /* at the end, and no query string")
    whole = canonical_path(whole)
    if under and whole == "/":
        raise PolicyError(f"{where}: {path} covers every path, so the list would do nothing")
    return whole, under


def _known_paths(value, known_hosts: frozenset) -> Tuple[KnownPaths, ...]:
    if not isinstance(value, list):
        raise PolicyError("known_paths must be a list of objects with paths, and hosts when they differ by host")
    out = []
    for i, item in enumerate(value):
        where = f"known_paths[{i}]"
        if not isinstance(item, Mapping):
            raise PolicyError(f"{where}: an entry is an object")
        _check_keys(item, _KNOWN_PATHS, where)
        hosts = _hosts(item, where)
        for host in hosts:
            if host not in known_hosts and not any(host_matches(h, host) for h in known_hosts):
                raise PolicyError(f"{where}: {host} isn't in the policy's hosts or a route's hosts")
        if not isinstance(item.get("paths"), list) or not item["paths"]:
            raise PolicyError(f"{where}: paths must be a list of paths")
        paths = [_known_path(path, where) for path in item["paths"]]
        patterns = [_param_pattern(path).pattern + ("(?:/.*)?" if under else "") for path, under in paths
                    if under or _PARAM.search(path)]
        out.append(KnownPaths(
            hosts=hosts, paths=tuple(path for path, _ in paths),
            exact=frozenset(path for path, under in paths if not under and not _PARAM.search(path)),
            pattern=re.compile("|".join(patterns), re.S) if patterns else None))
    return tuple(out)


def _path_ends(value, where: str) -> Tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise PolicyError(f"{where}: path_ends must be a list of path endings, such as login or oauth/token")
    out = []
    for item in value:
        end = item[:-2] if isinstance(item, str) and item.endswith("/*") else item
        whole = canonical_path(end) if isinstance(end, str) else "/"
        if whole == "/" or any(ch in end for ch in "*{}?#"):
            raise PolicyError(f"{where}: path_ends holds {item!r}; an ending is one or more path segments, such as "
                              "login or oauth/token. /login is that whole path, and login/* takes what follows it too")
        out.append((whole if end.startswith("/") else whole[1:]) + item[len(end):])
    return tuple(out)


def _fields(data: Mapping, where: str) -> Tuple[str, ...]:
    from .signals import _squash  # signals reads rule packs, which read this module
    value = data["fields"]
    if not isinstance(value, list) or not value or not all(isinstance(n, str) and _squash(n) for n in value):
        raise PolicyError(f"{where}: fields must be a list of field names, such as password")
    if "path_ends" not in data:
        raise PolicyError(f"{where}: fields goes with path_ends; a route that names its path takes every request "
                          "there, or a sender could leave the route by renaming a field")
    return tuple(_squash(name) for name in value)


def _cookies(value, where: str) -> Tuple[str, ...]:
    if not isinstance(value, list) or not value or not all(isinstance(n, str) and n for n in value):
        raise PolicyError(f"{where}: cookies must be a list of cookie names, such as sessionid")
    if any("*" in name[:-1] or name == "*" for name in value):
        raise PolicyError(f"{where}: cookies can use * only at the end of a name, as in wordpress_logged_in_*")
    return tuple(name.lower() for name in value)


def _unread(data: Mapping, where: str) -> bool:
    if not isinstance(data["unread"], bool):
        raise PolicyError(f"{where}: unread must be true or false")
    if data["unread"] and "path_ends" not in data:
        raise PolicyError(f"{where}: unread goes with path_ends; a route that names its path takes every request "
                          "there, or a sender could leave the route by padding a body")
    return data["unread"]


def _route(data: Mapping, index: int) -> Route:
    where = f"routes[{index}]"
    if not isinstance(data, Mapping):
        raise PolicyError(f"{where}: a route is an object")
    _check_keys(data, _ROUTE, where)
    if not isinstance(data.get("name"), str) or not data["name"]:
        raise PolicyError(f"{where}: name is required")
    kind = data.get("kind", "human")
    if kind not in ("human", "machine"):
        raise PolicyError(f"{where}: kind must be human or machine")
    mode = data.get("mode")
    if mode not in (None, "shadow", "enforce"):
        raise PolicyError(f"{where}: mode must be shadow or enforce")
    try:
        networks = tuple(ipaddress.ip_network(n, strict=False) for n in data.get("allow_networks", []))
    except (TypeError, ValueError) as exc:
        raise PolicyError(f"{where}: allow_networks has a bad network ({exc})") from exc
    try:
        asns = tuple(int(a) for a in data.get("allow_asns", []))
    except (TypeError, ValueError) as exc:
        raise PolicyError(f"{where}: allow_asns must be numbers") from exc
    return Route(
        name=data["name"], action=data.get("action", "default"),
        hosts=_hosts(data, where), path_prefix=data.get("path_prefix", ""),
        path_ends=_path_ends(data["path_ends"], where) if "path_ends" in data else (),
        fields=_fields(data, where) if "fields" in data else (),
        cookies=_cookies(data["cookies"], where) if "cookies" in data else (),
        unread=_unread(data, where) if "unread" in data else False,
        methods=tuple(m.upper() for m in data.get("methods", [])), kind=kind, allow_asns=asns,
        allow_networks=networks, decoy=bool(data.get("decoy", False)), mode=mode,
    )


def _action(name: str, data: Mapping, base: Optional[ActionConfig], keys: Mapping[str, KeySpec] = None,
            outcomes: Mapping[str, str] = None) -> ActionConfig:
    where = f"actions.{name}"
    if not isinstance(data, Mapping):
        raise PolicyError(f"{where}: an action is an object")
    _check_keys(data, _ACTION, where)
    merged = {} if base is None else {
        "challenge_at": base.challenge_at, "block_at": base.block_at, "limits": base.limits,
        "min_trust": base.min_trust, "below_trust": base.below_trust, "weights": dict(base.weights),
        "disabled": base.disabled, "forbidden_fields": base.forbidden_fields,
        "failure_statuses": base.failure_statuses, "fetches_urls": base.fetches_urls,
        "key_values": dict(base.key_values),
    }
    for key in ("challenge_at", "block_at"):
        if key in data:
            if not _whole(data[key], 0):
                raise PolicyError(f"{where}: {key} must be a whole number")
            merged[key] = data[key]
    if "min_trust" in data:
        if not _whole(data["min_trust"], 0, 5):
            raise PolicyError(f"{where}: min_trust must be a trust tier from 0 to 5")
        merged["min_trust"] = data["min_trust"]
    if "below_trust" in data:
        if data["below_trust"] not in VERDICTS[1:]:
            raise PolicyError(f"{where}: below_trust must be challenge, hold, or block")
        merged["below_trust"] = data["below_trust"]
    if "limits" in data:
        merged["limits"] = tuple(_limit(item, f"{where}.limits", keys, outcomes) for item in data["limits"])
    if "weights" in data:
        weights = data["weights"]
        if not isinstance(weights, Mapping) or not all(isinstance(k, str) and k for k in weights):
            raise PolicyError(f"{where}: weights maps a signal's name or a custom rule's id to its weight")
        for signal, weight in weights.items():
            if not _whole(weight, 0, 100):
                raise PolicyError(f"{where}: weights.{signal} must be a whole number from 0 to 100")
        merged["weights"] = {**merged.get("weights", {}), **weights}
    if "disabled" in data:
        names = data["disabled"]
        if not isinstance(names, list) or not all(isinstance(n, str) and n for n in names):
            raise PolicyError(f"{where}: disabled must be a list of signal names and custom rule ids")
        merged["disabled"] = tuple(names)
    if "forbidden_fields" in data:
        names = data["forbidden_fields"]
        if not isinstance(names, list) or not all(isinstance(n, str) and n for n in names):
            raise PolicyError(f"{where}: forbidden_fields must be a list of field names")
        merged["forbidden_fields"] = tuple(n.lower() for n in names)
    if "failure_statuses" in data:
        merged["failure_statuses"] = _statuses(data["failure_statuses"], f"{where}.failure_statuses")
    if "fetches_urls" in data:
        if not isinstance(data["fetches_urls"], bool):
            raise PolicyError(f"{where}: fetches_urls must be true or false")
        merged["fetches_urls"] = data["fetches_urls"]
    if "key_values" in data:
        merged["key_values"] = _key_values(data["key_values"], where, keys or {})
    return ActionConfig(name=name, **merged)


def _key_values(value, where: str, keys: Mapping[str, KeySpec]) -> Dict[str, frozenset]:
    if not isinstance(value, Mapping):
        raise PolicyError(f"{where}: key_values maps a key's name to the list of values it may take")
    out = {}
    for key, values in value.items():
        if key not in keys:
            raise PolicyError(f"{where}: key_values names {key}, which isn't in the policy's keys")
        spec = keys[key]
        if (not isinstance(values, list) or not values
                or not all(isinstance(v, str) and key_value(v, spec.normalize) for v in values)):
            raise PolicyError(f"{where}: key_values.{key} must be a list of values"
                              + (" with digits in each" if spec.normalize == "digits" else ""))
        if spec.digits and not all(v.isdigit() and v.isascii() and len(v) <= spec.digits for v in values):
            # A prefix key's list holds starting digits, so ["44", "1"] covers every number under +44 and +1.
            raise PolicyError(f"{where}: key_values.{key} lists the digits a value may start with, up to "
                              f"{spec.digits}")
        out[key] = frozenset(key_value(v, spec.normalize) for v in values)
    return out


def _outcomes(value) -> Dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise PolicyError("outcomes maps each outcome's name to what it also counts as: failure, success, or "
                          "not_found")
    out = {}
    for name, counts_as in value.items():
        if not isinstance(name, str) or not _NAME.fullmatch(name) or name in _RESERVED_OUTCOMES:
            raise PolicyError(f"outcomes: {name!r} must be a lowercase name such as declined or invalid_code, and "
                              f"not one of {', '.join(sorted(_RESERVED_OUTCOMES))}")
        if counts_as not in REPORTED:
            raise PolicyError(f"outcomes.{name} counts as failure, success, or not_found")
        out[name] = counts_as
    return out


def _keys(value) -> Dict[str, KeySpec]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise PolicyError("keys maps each key's name to its settings, {} for none")
    out = {}
    for name, spec in value.items():
        if not isinstance(name, str) or not _NAME.fullmatch(name) or name in _RESERVED_KEYS:
            raise PolicyError(f"keys: {name!r} must be a lowercase name such as card or api_key, and not one of "
                              f"{', '.join(sorted(_RESERVED_KEYS))}")
        if not isinstance(spec, Mapping):
            raise PolicyError(f"keys.{name}: a key's settings are an object, {{}} for none")
        _check_keys(spec, _KEY, f"keys.{name}")
        source, digits = spec.get("prefix_of", ""), spec.get("digits", 0)
        if source or digits:
            other = value.get(source)
            if (not isinstance(source, str) or source == name or not isinstance(other, Mapping)
                    or other.get("prefix_of")):
                raise PolicyError(f"keys.{name}: prefix_of must name another key in keys that isn't a prefix itself")
            if not isinstance(digits, int) or isinstance(digits, bool) or not 1 <= digits <= 15:
                raise PolicyError(f"keys.{name}: digits must be a whole number from 1 to 15")
            if "normalize" in spec:
                raise PolicyError(f"keys.{name}: a prefix key is digits already, so it takes no normalize")
        normalize = spec.get("normalize", "text")
        if normalize not in NORMALIZE:
            raise PolicyError(f"keys.{name}: normalize must be text or digits")
        out[name] = KeySpec(prefix_of=source, digits=digits, normalize=normalize)
    return out


def _statuses(value, where: str) -> frozenset:
    if not isinstance(value, list) or not all(isinstance(v, int) and not isinstance(v, bool) and 100 <= v <= 599
                                              for v in value):
        raise PolicyError(f"{where}: failure_statuses must be a list of HTTP status codes")
    return frozenset(value)


def _challenge(data) -> ChallengeConfig:
    if data is None:
        return ChallengeConfig()
    if not isinstance(data, Mapping):
        raise PolicyError("challenge must be an object")
    _check_keys(data, _CHALLENGE, "challenge")
    values = {}
    for key, low, high in (("difficulty", 8, 28), ("token_ttl", 30, 3600), ("pass_ttl", 60, 86400 * 7),
                           ("max_uses", 1, 10000)):
        if key in data:
            v = data[key]
            if not isinstance(v, int) or isinstance(v, bool) or not low <= v <= high:
                raise PolicyError(f"challenge.{key} must be a whole number from {low} to {high}")
            values[key] = v
    if data.get("provider") is not None:
        values["provider"] = _provider(data["provider"])
    return ChallengeConfig(**values)


def _provider(data) -> ProviderConfig:
    where = "challenge.provider"
    if not isinstance(data, Mapping):
        raise PolicyError(f"{where} must be an object")
    name = data.get("name")
    if not isinstance(name, str) or not _NAME.fullmatch(name) or name == "challenge":
        raise PolicyError(f"{where}: name must be one of {', '.join(SIZES)}, or a provider of your own")
    if any("secret" in str(key).lower() for key in data):
        raise PolicyError(f"{where}: a policy is no place for a secret, since policies get committed. Set the "
                          f"OLUSO_{name.upper()}_SECRET environment variable instead")
    _check_keys(data, _PROVIDER, where)
    if not isinstance(data.get("site_key"), str) or not _SITE_KEY.fullmatch(data["site_key"]):
        raise PolicyError(f"{where}: site_key is the public key the provider gave you, and it is required")
    values = {"name": name, "site_key": data["site_key"], "hosts": _hosts(data, where)}
    if not values["hosts"]:
        raise PolicyError(f"{where}: hosts is required. List each host whose pages show the widget, as in "
                          '["www.example.com"]')
    if "size" in data:
        sizes = SIZES.get(name, ANY_SIZE)
        if data["size"] not in sizes:
            raise PolicyError(f"{where}: size must be one of {', '.join(sizes)}" if sizes
                              else f"{where}: {name} shows no widget, so it takes no size")
        values["size"] = data["size"]
    if "min_score" in data:
        score = data["min_score"]
        if name in SIZES and name != "recaptcha_v3":
            raise PolicyError(f"{where}: {name} gives no score, so it takes no min_score")
        if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 1:
            raise PolicyError(f"{where}: min_score must be between 0 and 1")
        values["min_score"] = float(score)
    for key, high in (("timeout", 10), ("max_checks_per_client_minute", 10_000), ("max_checks_per_minute", 10_000),
                      ("max_concurrent_checks", MAX_CONCURRENT_CHECKS)):
        if key in data:
            number = data[key]
            if isinstance(number, bool) or not isinstance(number, int) or not 1 <= number <= high:
                raise PolicyError(f"{where}: {key} must be a whole number from 1 to {high}")
            values[key] = number
    for key in ("send_ip", "allow_puzzle", "test_keys"):
        if key in data:
            if not isinstance(data[key], bool):
                raise PolicyError(f"{where}: {key} must be true or false")
            values[key] = data[key]
    return ProviderConfig(**values)


def load_policy(source: Union[str, Mapping]) -> Policy:
    if isinstance(source, Mapping):
        data = dict(source)
    else:
        try:
            with open(source, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, json.JSONDecodeError) as exc:
            raise PolicyError(f"can't read policy {source}: {exc}") from exc
    if not isinstance(data, dict):
        raise PolicyError("a policy is a JSON object")
    _check_keys(data, _TOP, "policy")
    if not isinstance(data.get("version"), str) or not data["version"]:
        raise PolicyError("version is required")
    mode = data.get("mode", "shadow")
    if mode not in ("shadow", "enforce"):
        raise PolicyError("mode must be shadow or enforce")

    outcomes = _outcomes(data.get("outcomes"))
    keys = _keys(data.get("keys"))
    raw_actions = dict(data.get("actions", {}))
    default = _action("default", raw_actions.pop("default", {}), None, keys, outcomes)
    actions: Dict[str, ActionConfig] = {"default": default}
    for name, item in raw_actions.items():
        actions[name] = _action(name, item, default, keys, outcomes)
    for name, config in actions.items():
        if config.challenge_at > config.block_at:
            raise PolicyError(f"actions.{name}: challenge_at is above block_at")

    routes: List[Route] = [_route(item, i) for i, item in enumerate(data.get("routes", []))]
    address_verdict = data.get("address_flag_verdict", "block")
    if address_verdict not in VERDICTS[1:]:
        raise PolicyError("address_flag_verdict must be challenge, hold, or block")
    try:
        trusted = tuple(ipaddress.ip_network(n, strict=False) for n in data.get("trusted_networks", []))
    except (TypeError, ValueError) as exc:
        raise PolicyError(f"trusted_networks has a bad network ({exc})") from exc
    global_limits = tuple(_limit(item, "global_limits", keys, outcomes) for item in data.get("global_limits", []))
    probe_flag_ttl = data.get("probe_flag_ttl", 3600)
    if not isinstance(probe_flag_ttl, int) or probe_flag_ttl < 0:
        raise PolicyError("probe_flag_ttl must be a whole number of seconds")
    probe_limit = data.get("probe_limit", 3)
    if not isinstance(probe_limit, int) or probe_limit < 0:
        raise PolicyError("probe_limit must be a whole number (0 turns it off)")
    url_probe_limit = data.get("url_probe_limit", 10)
    if not isinstance(url_probe_limit, int) or url_probe_limit < 0:
        raise PolicyError("url_probe_limit must be a whole number (0 turns it off)")
    probe_window = data.get("probe_window", 3600)
    if not isinstance(probe_window, int) or probe_window < 1:
        raise PolicyError("probe_window must be a whole number of seconds above 0")
    for limit in global_limits:
        if limit.by == "all" and not limit.spare:
            raise PolicyError(f"global_limits {limit.name}: an endpoint-wide limit (by all) belongs to one action, "
                              "unless spare names the clients it leaves alone")
    hosts = _hosts(data, "policy")
    session_keys = data.get("session_keys", [])
    if not isinstance(session_keys, list) or not all(isinstance(k, str) and k for k in session_keys):
        raise PolicyError("session_keys must be a list of cookie or header names")
    if any("*" in k[:-1] or k == "*" for k in session_keys):
        raise PolicyError("session_keys can use * only at the end of a cookie's name, as in wordpress_logged_in_*")
    every_limit = list(global_limits) + [limit for config in actions.values() for limit in config.limits]
    for limit in every_limit:
        if "session" in (limit.subject, limit.member) and not session_keys:
            raise PolicyError(f"limit {limit.name}: a session limit needs session_keys, the cookies or headers "
                              "that carry a session")
    known_hosts = frozenset(hosts).union(*(r.hosts for r in routes))
    return Policy(
        version=data["version"], mode=mode, routes=tuple(routes), actions=actions,
        global_limits=global_limits,
        failure_statuses=_statuses(data.get("failure_statuses", [401, 403, 429]), "policy"),
        not_found_statuses=frozenset(data.get("not_found_statuses", [404, 405])),
        decoy_flag_ttl=int(data.get("decoy_flag_ttl", 86400)), trusted_networks=trusted,
        probe_flag_ttl=probe_flag_ttl, session_keys=tuple(k.lower() for k in session_keys),
        probe_limit=probe_limit, probe_window=probe_window, url_probe_limit=url_probe_limit,
        known_hosts=known_hosts,
        address_flag_verdict=address_verdict, challenge=_challenge(data.get("challenge")),
        outcomes=outcomes, keys=keys,
        caught_elsewhere=_caught_elsewhere(data["caught_elsewhere"]) if "caught_elsewhere" in data else None,
        known_paths=_known_paths(data.get("known_paths", []), known_hosts),
        network_prefixes=_network_prefixes(data.get("network_prefixes", {})),
        repeat_flags=_repeat_flags(data.get("repeat_flags", {})),
    )
