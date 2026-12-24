"""Custom rules: named conditions on what a request carries, written as data in a rule pack.

A rule holds no code. Its when is a tree of all, any, and not over leaves such as {"field": "body:amount", "op":
"gt", "value": 5000}. Each leaf is true, false, or unknown. A comparison on something the request doesn't carry is
unknown, not of unknown is unknown, and a rule fires only when its whole tree is true. So "not in these countries"
never fires on a request whose country nobody knows, and "this header is missing" never fires on a log that didn't
keep headers.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, field, replace
from typing import Callable, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import parse_qsl

try:
    from re import _constants as _sre, _parser as _sre_parser
except ImportError:  # Python 3.10
    import sre_constants as _sre
    import sre_parse as _sre_parser

from .body import MAX_PARSE, multipart_fields
from .policy import _NAME, _RESERVED_KEYS, _prefix, key_value
from .request import Request, canonical_path, clean_ip

MAX_RULES = 500
MAX_CONDITIONS = 50      # leaves in one rule
MAX_DEPTH = 8            # all, any, and not inside each other
MAX_LIST = 1000          # values in one in or in_network list
MAX_VALUE = 1024         # characters in one value a rule compares with
MAX_EXAMPLES = 50        # stops or passes in one rule
MAX_TEXT = 16 * 1024     # characters of a request's value that prefix, suffix, and contains look at
MAX_PATTERN = 200        # characters in a matches pattern
MAX_MATCHED = 512        # characters of a request's value that matches looks at
MAX_STEPS = 1_000_000    # the most ways one pattern may have to try a value of MAX_MATCHED characters
MAX_TOTAL_STEPS = 5_000_000  # the same, for every pattern in a rule pack together
EDGE_VALUES = 5          # of a repeated parameter, the first and last this many are judged

_RULE = {"id", "version", "description", "weight", "when", "examples", "mode", "replaces", "origin"}
_ORIGIN = {"id", "fingerprint"}
_EXAMPLES = {"stops", "passes"}
_EXAMPLE = {"note", "method", "host", "path", "query", "headers", "body", "ip", "country", "asn", "keys", "trust",
            "action", "route"}
_LEAF = {"field", "op", "value", "ignore_case"}
_UPSTREAM = {"pack", "version", "reviewed"}
_REVIEWED = {"fingerprint", "weight", "mode", "replaces", "origin"}
_OVERRIDE = {"weight", "mode", "enabled", "description"}
MODES = ("active", "shadow")
JOINS = ("all", "any", "not")

FIELDS = ("method", "host", "path", "route", "action", "country", "asn", "ip", "user_agent", "trust")
NAMED_FIELDS = ("query", "header", "body", "key")  # written query:<name>, header:<name>, and so on
_TEXT_OPS = ("equals", "in", "prefix", "suffix", "contains", "matches", "longer_than")
_NUMBER_OPS = ("gt", "gte", "lt", "lte")
_PRESENCE_OPS = ("exists", "missing")
OPS = _TEXT_OPS + _NUMBER_OPS + _PRESENCE_OPS + ("in_network",)
_FIELD_OPS = {"asn": ("equals", "in"), "trust": ("equals", "in") + _NUMBER_OPS, "ip": ("equals", "in", "in_network"),
              **{kind: _TEXT_OPS + _NUMBER_OPS for kind in NAMED_FIELDS}}
# Fields that have one spelling, so rules and requests are both put in it, and ignore_case has nothing to add.
_ONE_SPELLING = frozenset({"method", "host", "path", "country", "key", "ip"})

_ID = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?/)?[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?")
_FINGERPRINT = re.compile(r"[0-9a-f]{16}")
_HEADER_NAME = re.compile(r"[a-z0-9!#$%&'*+.^_`|~-]{1,100}")
_NUMBER = re.compile(r"[+-]?(?:[0-9]{1,300}(?:\.[0-9]{0,100})?|\.[0-9]{1,100})(?:[eE][+-]?[0-9]{1,3})?")

Test = Callable[["Facts"], Optional[bool]]


class RuleError(ValueError):
    pass


def _short(value) -> str:
    text = repr(value)
    return text if len(text) <= 60 else text[:57] + "..."


def _unknown_fields(data: Mapping, allowed: set, where: str) -> None:
    unknown = sorted(str(k) for k in set(data) - allowed)
    if unknown:
        raise RuleError(f"{where}: unknown field {', '.join(unknown)}")


def _whole(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and value == value \
        and value not in (float("inf"), float("-inf"))


# What a request carries

UNKNOWN = object()  # an account nobody has looked up yet


def _text(value) -> Optional[str]:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value) if isinstance(value, (str, int, float)) else None


def _number(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value if value == value else None
    if isinstance(value, str) and len(value) <= 500 and _NUMBER.fullmatch(value.strip()):
        return float(value)
    return None


class Facts:
    """One request's fields, read once each. get returns (present, values): present is True, False, or None when
    nobody can say, and values holds what a comparison can judge."""

    def __init__(self, req: Request, route: str, action: str, keys: Optional[Mapping[str, str]] = None,
                 unreadable: FrozenSet[str] = frozenset(), declared: Sequence[str] = (), trust=None):
        """keys is None when the caller named none at all, as a log replay does."""
        self.req, self.route, self.action, self.trust = req, route, action, trust
        self.keys, self.unreadable, self.declared = keys, unreadable, declared
        self._found: Dict[str, Tuple[Optional[bool], tuple]] = {}
        self._form: Optional[Dict[str, list]] = None
        self._query: Optional[Dict[str, list]] = None

    def get(self, name: str) -> Tuple[Optional[bool], tuple]:
        found = self._found.get(name)
        if found is None:
            found = self._found[name] = self._read(name)
        return found

    def _read(self, name: str) -> Tuple[Optional[bool], tuple]:
        kind, _, rest = name.partition(":")
        req = self.req
        if kind == "query":
            if self._query is None:
                self._query = _grouped(parse_qsl(req.query, keep_blank_values=True))
            return _present(self._query.get(rest, []))
        if kind == "header":
            if rest in req.headers:
                return _present([req.headers[rest]])
            # A log that kept only some headers can't say this one was missing.
            return (False if req.headers_complete or rest == "user-agent" else None), ()
        if kind == "body":
            return self._body(rest)
        if kind == "key":
            if self.keys is None or rest not in self.declared:
                return None, ()
            if rest in self.unreadable:
                return True, ()
            return _present([self.keys.get(rest)])
        if kind == "method":
            return _present([req.method, req.method_override])
        if kind == "country":
            country = req.country.strip().upper()
            return _present(["" if country == "XX" else country])  # XX is a CDN saying it doesn't know
        if kind == "trust":
            return (None, ()) if self.trust is UNKNOWN else _present([self.trust])
        return _present([{"host": req.host, "path": req.canonical_path, "route": self.route, "action": self.action,
                          "asn": req.asn, "ip": req.ip, "user_agent": req.user_agent}[kind]])

    def _body(self, name: str) -> Tuple[Optional[bool], tuple]:
        """A top-level field, read by content type as the app reads it. With no body at all Oluso can't tell a
        request that had none from a log or a proxy's auth check that dropped it, so nothing counts as missing."""
        req = self.req
        if not req.body.strip():
            return None, ()
        parsed = req.parsed
        content_type = req.header("content-type").lower()
        values = []
        if isinstance(parsed.data, dict) and name in parsed.data:
            value = parsed.data[name]
            values = value if isinstance(value, list) and value else [value]
        if not isinstance(parsed.data, (dict, list)) or "x-www-form-urlencoded" in content_type:
            if self._form is None:
                body = req.body[:MAX_PARSE]
                if content_type.startswith("multipart/"):
                    # The boundary is case-sensitive, so it's read from the header as sent.
                    self._form = _grouped([(k, v) for k, v, is_file
                                           in multipart_fields(body, req.header("content-type")) if not is_file])
                else:
                    self._form = _grouped(parse_qsl(body.strip(), keep_blank_values=True))
            values = values + self._form.get(name, [])
        present, found = _present(values)
        if not present and (not req.body_complete or parsed.deep or len(req.body) > MAX_PARSE):
            return None, ()
        return present, found


def _grouped(pairs) -> Dict[str, list]:
    out: Dict[str, list] = {}
    for name, value in pairs:
        out.setdefault(name, []).append(value)
    return out


def _present(values: Sequence) -> Tuple[bool, tuple]:
    """Blank text and null count as missing. An object is present, with nothing to compare. Of many values, the
    first and last few are judged: those are the ones a framework reads."""
    if len(values) > 2 * EDGE_VALUES:
        values = list(values[:EDGE_VALUES]) + list(values[-EDGE_VALUES:])
    kept = [v for v in values if v is not None and not (isinstance(v, str) and not v.strip())]
    return bool(kept), tuple(v for v in kept if isinstance(v, (str, int, float)))


# Patterns

def _pattern(value, ignore_case: bool) -> Tuple[re.Pattern, bool, int]:
    """The compiled pattern, whether it's tied to the end of the value, and its worst-case steps.

    Python's re backtracks, so a pattern such as (a+)+$ can take exponential time on a value the attacker writes.
    Rather than look for known bad shapes, this counts the ways a pattern can split a value of MAX_MATCHED
    characters: each repeat multiplies the count by the number of lengths it can take, each choice adds its
    branches, a repeated group raises its own count to the number of repeats, and a pattern that can start
    anywhere multiplies by the start positions. Nested repeats explode in that count and are refused, and so are
    several open repeats in a row. Look-around and back-references, which the count doesn't cover, are refused."""
    if not isinstance(value, str) or not value or len(value) > MAX_PATTERN:
        raise RuleError(f"matches takes a pattern of 1 to {MAX_PATTERN} characters")
    try:
        compiled = re.compile(value, re.IGNORECASE if ignore_case else 0)
        tree = _sre_parser.parse(value, compiled.flags)
    except (re.error, OverflowError, RecursionError) as exc:
        raise RuleError(f"matches has a bad pattern ({exc})") from exc
    items = list(tree)
    anchored = bool(items) and items[0][0] is _sre.AT and (
        items[0][1] is _sre.AT_BEGINNING_STRING
        or (items[0][1] is _sre.AT_BEGINNING and not compiled.flags & re.MULTILINE))
    ends: List[bool] = []
    steps = _steps(items, ends) * (1 if anchored else MAX_MATCHED + 1)
    if steps > MAX_STEPS:
        raise RuleError(f"matches can take too long on a crafted value: {_short(value)}. Start it with ^, give each "
                        "repeat a small upper bound such as {1,20}, and don't put a repeat inside a repeat")
    return compiled, bool(ends), steps


def _steps(items, ends: List[bool]) -> int:
    total = 1
    for op, arg in items:
        if op in (_sre.LITERAL, _sre.NOT_LITERAL, _sre.ANY, _sre.IN):
            continue
        if op is _sre.AT:
            if arg in (_sre.AT_END, _sre.AT_END_STRING):
                ends.append(True)
            continue
        if op is _sre.BRANCH:
            ways = sum(_steps(branch, ends) for branch in arg[1])
        elif op is _sre.SUBPATTERN:
            ways = _steps(arg[-1], ends)
        elif op in (_sre.MAX_REPEAT, _sre.MIN_REPEAT):
            low, high, inner = arg
            once = _steps(inner, ends)
            low, high = min(int(low), MAX_MATCHED), min(int(high), MAX_MATCHED)
            ways = high - low + 1
            if once > 1:
                ways, power = 0, 1
                for count in range(high + 1):
                    ways += power if count >= low else 0
                    if ways + power > MAX_STEPS:
                        return MAX_STEPS + 1
                    power *= once
        else:
            raise RuleError("matches can't use look-around, back-references, or possessive groups")
        total *= ways
        if total > MAX_STEPS:
            return MAX_STEPS + 1
    return total


# Conditions

def _field(name, where: str) -> Tuple[str, str]:
    """A field's kind and its full name, as compared."""
    if isinstance(name, str):
        kind, sep, rest = name.partition(":")
        if not sep and kind in FIELDS:
            return kind, kind
        if kind in NAMED_FIELDS and rest:
            if kind == "header" and _HEADER_NAME.fullmatch(rest.lower()):
                return kind, f"header:{rest.lower()}"
            if kind == "key" and _NAME.fullmatch(rest) and rest not in _RESERVED_KEYS:
                return kind, name
            if kind in ("query", "body") and len(rest) <= 128:
                return kind, name
    raise RuleError(f"{where}: field must be one of {', '.join(FIELDS)}, or {':<name>, '.join(NAMED_FIELDS)}:<name>, "
                    f"not {_short(name)}")


def _compared(kind: str, op: str, value, where: str, fold: bool):
    """A rule's value in the one spelling requests are compared in."""
    if kind in ("asn", "trust"):
        if not _whole(value):
            raise RuleError(f"{where}: {kind} compares with a whole number, not {_short(value)}")
        return value
    if kind in NAMED_FIELDS and op in ("equals", "in"):
        if isinstance(value, bool):
            return "true" if value else "false"
        if _is_number(value):
            return int(value) if value == int(value) else value
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_VALUE:
        raise RuleError(f"{where}: {op} needs a value of 1 to {MAX_VALUE} characters, not {_short(value)}")
    if kind in ("method", "country"):
        return value.strip().upper()
    if kind == "path":
        if op in ("equals", "in", "prefix") and not value.startswith("/"):
            raise RuleError(f"{where}: a path starts with /, not {_short(value)}")
        return canonical_path(value) if op in ("equals", "in") else _prefix(value) if op == "prefix" else value.lower()
    if kind == "ip":
        try:
            return clean_ip(str(ipaddress.ip_address(value.strip())))
        except ValueError as exc:
            raise RuleError(f"{where}: {_short(value)} isn't an address; use in_network for a network") from exc
    if kind == "key":
        return key_value(value)
    return value.lower() if kind == "host" or fold else value


def _listed(value, op: str, where: str) -> list:
    if not isinstance(value, list) or not value or len(value) > MAX_LIST:
        raise RuleError(f"{where}: {op} needs a list of 1 to {MAX_LIST} values")
    return value


def _on_values(name: str, judge: Callable) -> Test:
    """True when any value passes, False when none does, None when there is nothing to judge."""
    def test(facts: Facts) -> Optional[bool]:
        verdict: Optional[bool] = None
        for value in facts.get(name)[1]:
            one = judge(value)
            if one:
                return True
            if one is False:
                verdict = False
        return verdict
    return test


def _on_text(name: str, fold: bool, judge: Callable[[str], Optional[bool]]) -> Test:
    if fold:
        return _on_values(name, lambda v: judge(_text(v).lower()))
    return _on_values(name, lambda v: judge(_text(v)))


def _leaf(data: Mapping, where: str, info: dict) -> Tuple[dict, Test]:
    _unknown_fields(data, _LEAF, where)
    kind, name = _field(data.get("field"), where)
    op = data.get("op")
    if op not in OPS:
        raise RuleError(f"{where}: op must be one of {', '.join(OPS)}, not {_short(op)}")
    allowed = _FIELD_OPS.get(kind, _TEXT_OPS) + _PRESENCE_OPS
    if op not in allowed:
        raise RuleError(f"{where}: {kind} takes {', '.join(allowed)}, not {op}")
    fold = data.get("ignore_case", False)
    if not isinstance(fold, bool):
        raise RuleError(f"{where}: ignore_case must be true or false")
    if fold and op not in ("equals", "in", "prefix", "suffix", "contains", "matches"):
        raise RuleError(f"{where}: ignore_case works with equals, in, prefix, suffix, contains, and matches")
    fold = fold and kind not in _ONE_SPELLING | {"asn", "trust"}
    info["conditions"] += 1
    info["fields"].add(name)
    canonical = {"field": name, "op": op}
    if fold:
        canonical["ignore_case"] = True
    if op in _PRESENCE_OPS:
        if "value" in data:
            raise RuleError(f"{where}: {op} takes no value")
        want = op == "exists"

        def test(facts):
            present = facts.get(name)[0]
            return None if present is None else present is want
        return canonical, test
    if "value" not in data:
        raise RuleError(f"{where}: {op} needs a value")
    value = data["value"]

    if op == "in_network":
        try:
            nets = [ipaddress.ip_network(str(n).strip(), strict=False) for n in _listed(value, op, where)]
        except ValueError as exc:
            raise RuleError(f"{where}: in_network has a bad network ({exc})") from exc
        canonical["value"] = sorted({str(n) for n in nets})

        def inside(ip):
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                return None
            return any(addr.version == n.version and addr in n for n in nets)
        return canonical, _on_values(name, inside)
    if op in _NUMBER_OPS:
        if not _is_number(value):
            raise RuleError(f"{where}: {op} compares with a number, not {_short(value)}")
        canonical["value"] = value = int(value) if value == int(value) else value
        compare = {"gt": lambda n: n > value, "gte": lambda n: n >= value,
                   "lt": lambda n: n < value, "lte": lambda n: n <= value}[op]

        def number(raw):
            n = _number(raw)
            return None if n is None else compare(n)
        return canonical, _on_values(name, number)
    if op == "longer_than":
        if not _whole(value) or value < 0:
            raise RuleError(f"{where}: longer_than needs a whole number of characters")
        canonical["value"] = value
        return canonical, _on_text(name, False, lambda text: len(text) > value)
    if op == "matches":
        pattern, to_end, steps = _pattern_at(value, fold or kind in _ONE_SPELLING, where)
        info["steps"] += steps
        canonical["value"] = value

        def matches(text):
            if len(text) > MAX_MATCHED and to_end:
                return None  # the end of the value is past what's read
            return pattern.search(text[:MAX_MATCHED]) is not None
        return canonical, _on_text(name, False, matches)
    if op in ("equals", "in"):
        raw = _listed(value, op, where) if op == "in" else [value]
        wanted = [_compared(kind, op, v, where, fold) for v in raw]
        canonical["value"] = (sorted(set(wanted), key=lambda v: (isinstance(v, str), v)) if op == "in"
                              else wanted[0])
        texts = frozenset(v for v in wanted if isinstance(v, str))
        numbers = frozenset(v for v in wanted if not isinstance(v, str))

        def equals(raw_value):
            if numbers and _number(raw_value) in numbers:
                return True
            text = _text(raw_value)
            if fold and len(text) <= MAX_TEXT:
                text = text.lower()
            return text in texts
        return canonical, _on_values(name, equals)
    canonical["value"] = value = _compared(kind, op, value, where, fold)
    judge = {"prefix": lambda text: text.startswith(value), "suffix": lambda text: text.endswith(value),
             "contains": lambda text: value in text}[op]
    cut = slice(-MAX_TEXT, None) if op == "suffix" else slice(MAX_TEXT)
    if fold:
        return canonical, _on_values(name, lambda v: judge(_text(v)[cut].lower()))
    return canonical, _on_values(name, lambda v: judge(_text(v)[cut]))


def _pattern_at(value, ignore_case: bool, where: str):
    try:
        return _pattern(value, ignore_case)
    except RuleError as exc:
        raise RuleError(f"{where}: {exc}") from None


def _condition(data, where: str, info: dict, depth: int = 0) -> Tuple[dict, Test]:
    """A condition's canonical form, for the fingerprint, and the function that judges it."""
    if not isinstance(data, Mapping):
        raise RuleError(f"{where}: a condition is an object")
    if depth > MAX_DEPTH:
        raise RuleError(f"{where}: conditions are nested more than {MAX_DEPTH} deep")
    joins = [k for k in JOINS if k in data]
    if not joins:
        return _leaf(data, where, info)
    if len(data) != 1:
        raise RuleError(f"{where}: a condition has one of all, any, not, or a field and an op, and nothing beside it")
    join = joins[0]
    if join == "not":
        canonical, test = _condition(data["not"], f"{where}.not", info, depth + 1)

        def negated(facts):
            result = test(facts)
            return None if result is None else not result
        return {"not": canonical}, negated
    if not isinstance(data[join], list) or not data[join]:
        raise RuleError(f"{where}.{join}: must be a list of one or more conditions")
    parts = [_condition(item, f"{where}.{join}[{i}]", info, depth + 1) for i, item in enumerate(data[join])]
    if info["conditions"] > MAX_CONDITIONS:
        raise RuleError(f"{where}: a rule has at most {MAX_CONDITIONS} conditions")
    tests = [test for _, test in parts]
    unique = {json.dumps(c, sort_keys=True): c for c, _ in parts}
    canonical = [unique[k] for k in sorted(unique)]
    stop = join == "any"  # one true settles an any, and one false settles an all

    def joined(facts):
        verdict: Optional[bool] = not stop
        for test in tests:
            result = test(facts)
            if result is stop:
                return stop
            if result is None:
                verdict = None
        return verdict
    return (canonical[0] if len(canonical) == 1 else {join: canonical}), joined


# Rules

@dataclass(frozen=True)
class Rule:
    id: str
    version: int
    description: str
    weight: int
    mode: str
    fingerprint: str
    fields: FrozenSet[str]
    test: Test = field(compare=False, repr=False)
    replaces: Tuple[str, ...] = ()
    origin_id: str = ""
    origin_fingerprint: str = ""
    upstream: bool = False
    steps: int = 0
    data: Mapping = field(default_factory=dict, compare=False, repr=False)  # as written, examples included

    @property
    def shadow(self) -> bool:
        return self.mode == "shadow"

    @property
    def links(self) -> dict:
        """What ties this rule to others, and so decides which of them runs. The fingerprint doesn't cover it."""
        return {"replaces": sorted(set(self.replaces)),
                "origin": {"id": self.origin_id, "fingerprint": self.origin_fingerprint} if self.origin_id else None}

    @property
    def record(self) -> dict:
        """What a review of this rule covers: everything about it that can change a verdict."""
        return {"fingerprint": self.fingerprint, "weight": self.weight, "mode": self.mode, **self.links}

    def examples(self, kind: str) -> Sequence[Mapping]:
        return self.data["examples"].get(kind, [])


def rule_id(value) -> bool:
    return isinstance(value, str) and _ID.fullmatch(value) is not None


def _weight(value) -> bool:
    return _whole(value) and 0 <= value <= 100


def _check_example(data, where: str) -> None:
    if not isinstance(data, Mapping):
        raise RuleError(f"{where}: an example is an object that describes a request")
    _unknown_fields(data, _EXAMPLE, where)
    for name in ("note", "method", "host", "path", "ip", "country", "action", "route"):
        if name in data and not isinstance(data[name], str):
            raise RuleError(f"{where}: {name} must be text")
    if "path" in data and not data["path"].startswith("/"):
        raise RuleError(f"{where}: path starts with /")
    if "asn" in data and not _whole(data["asn"]):
        raise RuleError(f"{where}: asn must be a whole number")
    if "trust" in data and (not _whole(data["trust"]) or not 1 <= data["trust"] <= 5):
        raise RuleError(f"{where}: trust must be a tier from 1 to 5; leave it out for a visitor with no account")
    for name in ("headers", "query", "keys"):
        value = data.get(name, {})
        if name == "query" and isinstance(value, str):
            continue
        if not isinstance(value, Mapping) or not all(isinstance(v, (str, int, float)) for v in value.values()):
            raise RuleError(f"{where}: {name} must be an object of names and values")
    if "body" in data and not isinstance(data["body"], (str, Mapping)):
        raise RuleError(f"{where}: body must be text, or an object to send as JSON")


def load_rule(data, index: int, upstream: bool = False) -> Rule:
    if not isinstance(data, Mapping):
        raise RuleError(f"rules[{index}]: a rule is an object")
    name = data.get("id")
    if not rule_id(name):
        raise RuleError(f"rules[{index}]: id must be lowercase letters, digits, and hyphens, with an optional "
                        f"namespace, such as acme/large-transfer, not {_short(name)}")
    where = f"rule {name}"
    from .signals import DEFAULT_WEIGHTS  # signals reads rule packs, so it can't be imported at the top
    if name in DEFAULT_WEIGHTS or name == "trust":
        raise RuleError(f"{where}: that's the name of a built-in signal; add a namespace, such as acme/{name}")
    _unknown_fields(data, _RULE, where)
    if not _whole(data.get("version")) or data["version"] < 1:
        raise RuleError(f"{where}: version must be a whole number, 1 or more")
    if not isinstance(data.get("description"), str) or not data["description"].strip():
        raise RuleError(f"{where}: description is required")
    if not _weight(data.get("weight")):
        raise RuleError(f"{where}: weight must be a whole number from 0 to 100")
    mode = data.get("mode", "active")
    if mode not in MODES:
        raise RuleError(f"{where}: mode must be active or shadow")
    replaces = data.get("replaces", [])
    if not isinstance(replaces, list) or not all(rule_id(r) and r != name for r in replaces):
        raise RuleError(f"{where}: replaces must be a list of other rules' ids")
    origin = data.get("origin", {})
    if "origin" in data and not _is_origin(origin):
        raise RuleError(f"{where}: origin needs the contributed rule's id and fingerprint")
    examples = data.get("examples")
    if not isinstance(examples, Mapping):
        raise RuleError(f"{where}: examples needs stops, a list of requests the rule fires on, and can have passes")
    _unknown_fields(examples, _EXAMPLES, f"{where}: examples")
    for kind in ("stops", "passes"):
        listed = examples.get(kind, [])
        if not isinstance(listed, list) or len(listed) > MAX_EXAMPLES or (kind == "stops" and not listed):
            raise RuleError(f"{where}: examples.{kind} must be a list of {'1' if kind == 'stops' else '0'} to "
                            f"{MAX_EXAMPLES} requests")
        for i, example in enumerate(listed):
            _check_example(example, f"{where}: examples.{kind}[{i}]")
    if "when" not in data:
        raise RuleError(f"{where}: when is required")
    info = {"conditions": 0, "fields": set(), "steps": 0}
    canonical, test = _condition(data["when"], f"{where}: when", info)
    text = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return Rule(id=name, version=data["version"], description=data["description"].strip(), weight=data["weight"],
                mode=mode, fingerprint=hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:16],
                fields=frozenset(info["fields"]), test=test, replaces=tuple(replaces),
                origin_id=origin.get("id", ""), origin_fingerprint=origin.get("fingerprint", ""),
                upstream=upstream, steps=info["steps"], data=data)


def _is_fingerprint(value) -> bool:
    return isinstance(value, str) and _FINGERPRINT.fullmatch(value) is not None


def _is_origin(value) -> bool:
    return (isinstance(value, Mapping) and set(value) == _ORIGIN and rule_id(value["id"])
            and _is_fingerprint(value["fingerprint"]))


# Layers: the business's own rules over the ones that ship with Oluso

@dataclass(frozen=True)
class Duplicate:
    """An upstream rule that is the same as one of the business's own. The local one runs."""
    upstream: str
    local: str
    reason: str


@dataclass(frozen=True)
class RuleSet:
    active: Tuple[Rule, ...] = ()          # what runs, shadow rules included, with overrides applied
    local: Tuple[Rule, ...] = ()           # the business's own rules
    upstream: Tuple[Rule, ...] = ()        # every rule from a pack that ships with Oluso, as shipped
    duplicates: Tuple[Duplicate, ...] = ()
    pending: Mapping[str, str] = field(default_factory=dict)  # upstream rules held in shadow: new or changed
    held: Tuple[str, ...] = ()             # upstream rules whose new weight or mode waits for a review
    off: Tuple[str, ...] = ()              # rules an override switched off
    overrides: Mapping[str, Mapping] = field(default_factory=dict)
    reviewed: Optional[Mapping[str, Mapping]] = None  # None: the pack has no upstream section
    upstream_pack: str = ""
    upstream_version: str = ""


def check_upstream(data) -> Optional[Mapping[str, Mapping]]:
    if data is None:
        return None
    if not isinstance(data, Mapping):
        raise RuleError("upstream must be an object with pack, version, and reviewed")
    _unknown_fields(data, _UPSTREAM, "upstream")
    for name in ("pack", "version"):
        if not isinstance(data.get(name, ""), str):
            raise RuleError(f"upstream: {name} must be text")
    reviewed = data.get("reviewed")
    if not isinstance(reviewed, Mapping):
        raise RuleError("upstream: reviewed maps each upstream rule's id to what was reviewed, {} for none")
    for name, seen in reviewed.items():
        where = f"upstream.reviewed.{name}"
        if not rule_id(name) or not isinstance(seen, Mapping):
            raise RuleError(f"{where}: must be a rule's id with its fingerprint, weight, and mode")
        _unknown_fields(seen, _REVIEWED, where)
        if (not _is_fingerprint(seen.get("fingerprint")) or not _weight(seen.get("weight"))
                or seen.get("mode") not in MODES):
            raise RuleError(f"{where}: needs a fingerprint, a weight from 0 to 100, and a mode, active or shadow")
        replaces, origin = seen.get("replaces", []), seen.get("origin")
        if not isinstance(replaces, list) or not all(rule_id(r) for r in replaces):
            raise RuleError(f"{where}: replaces must be a list of rules' ids")
        if origin is not None and not _is_origin(origin):
            raise RuleError(f"{where}: origin must be null, or the contributed rule's id and fingerprint")
    return reviewed


def check_overrides(data) -> Mapping[str, Mapping]:
    if data is None:
        return {}
    if not isinstance(data, Mapping):
        raise RuleError("overrides maps a rule's id to the settings that change")
    for name, change in data.items():
        where = f"overrides.{name}"
        if not rule_id(name) or not isinstance(change, Mapping):
            raise RuleError(f"{where}: must be a rule's id with weight, mode, or enabled")
        _unknown_fields(change, _OVERRIDE, where)
        if "weight" in change and not _weight(change["weight"]):
            raise RuleError(f"{where}: weight must be a whole number from 0 to 100")
        if "mode" in change and change["mode"] not in MODES:
            raise RuleError(f"{where}: mode must be active or shadow")
        if not isinstance(change.get("enabled", True), bool):
            raise RuleError(f"{where}: enabled must be true or false")
        if not isinstance(change.get("description", ""), str):
            raise RuleError(f"{where}: description must be text")
    return data


def _load_layer(raw, upstream: bool) -> List[Rule]:
    if not isinstance(raw, list) or len(raw) > MAX_RULES:
        raise RuleError(f"rules must be a list of at most {MAX_RULES} rules")
    rules = [load_rule(item, i, upstream) for i, item in enumerate(raw)]
    seen = set()
    for r in rules:
        if r.id in seen:
            raise RuleError(f"rule {r.id} is listed twice")
        seen.add(r.id)
    return rules


def _check_circles(rules: Mapping[str, Rule]) -> None:
    for start in rules:
        seen, waiting = set(), list(rules[start].replaces)
        while waiting:
            name = waiting.pop()
            if name == start:
                raise RuleError(f"rule {start}: replaces goes in a circle, which would drop every rule in it")
            if name in rules and name not in seen:
                seen.add(name)
                waiting += rules[name].replaces


def _family(rule: Rule, side: Mapping[str, Rule]) -> Tuple[set, set]:
    """Every id and fingerprint a rule goes by: its own, its origin's, and those of the rules it replaces."""
    names, prints, waiting, seen = set(), set(), [rule], set()
    while waiting:
        r = waiting.pop()
        if r.id in seen:
            continue
        seen.add(r.id)
        names |= {r.id, *r.replaces} | ({r.origin_id} if r.origin_id else set())
        prints |= {r.fingerprint} | ({r.origin_fingerprint} if r.origin_fingerprint else set())
        waiting += [side[n] for n in r.replaces if n in side]
    return names, prints


def links_changed(up: Rule, seen: Mapping) -> bool:
    """True when a reviewed rule's replaces or origin isn't what was reviewed, or the record predates them."""
    return ("replaces" not in seen or "origin" not in seen or sorted(set(seen["replaces"])) != up.links["replaces"]
            or seen["origin"] != up.links["origin"])


def _same(up: Rule, local: Rule, ups: Mapping[str, Rule], locals_: Mapping[str, Rule]) -> str:
    """Why an upstream rule and a local one are the same rule, or an empty string."""
    if up.id == local.id:
        return "same id"
    if local.id in up.replaces:
        return "the upstream rule replaces the local one"
    if up.origin_id == local.id:
        return "the upstream rule came from the local one"
    if up.fingerprint == local.fingerprint:
        return "same conditions"
    up_names, up_prints = _family(up, ups)
    names, prints = _family(local, locals_)
    if up_names & names or up_prints & prints:
        return "linked by replaces or origin"
    return ""


def resolve(layers: Sequence[Tuple[bool, list]], upstream=None, overrides=None, pack: str = "",
            version: str = "") -> RuleSet:
    """The rules that run. layers holds (shipped with Oluso, rules) for each pack, the innermost first."""
    reviewed, overrides = check_upstream(upstream), check_overrides(overrides)
    sides: Dict[bool, Dict[str, Rule]] = {True: {}, False: {}}
    for shipped, raw in layers:
        for r in _load_layer(raw, shipped):
            sides[shipped].pop(r.id, None)  # an outer pack's rule replaces an inner pack's with the same id
            sides[shipped][r.id] = r
    ups, locals_ = sides[True], sides[False]
    _check_circles(ups)
    _check_circles(locals_)

    gone = {name for r in locals_.values() for name in r.replaces}
    running = [r for r in locals_.values() if r.id not in gone]
    duplicates, pending, held, candidates = [], {}, [], []
    waiting = {}
    if reviewed is not None:
        for up in ups.values():
            seen = reviewed.get(up.id)
            if seen is None:
                waiting[up.id] = "new"
            elif seen["fingerprint"] != up.fingerprint or links_changed(up, seen):
                waiting[up.id] = "changed"
    # A rule still waiting for its review links nothing on another rule's behalf.
    known = {name: up for name, up in ups.items() if name not in waiting}
    for up in ups.values():
        if waiting.get(up.id) == "changed" and links_changed(up, reviewed[up.id]):
            # Links nobody reviewed don't make a rule that was running stand down for one of the business's own.
            up = replace(up, replaces=(), origin_id="", origin_fingerprint="")
        twin = next(((r, why) for r in running for why in [_same(up, r, known, locals_)] if why), None)
        if twin:
            duplicates.append(Duplicate(up.id, twin[0].id, twin[1]))
            continue
        if up.id in waiting:
            pending[up.id] = waiting[up.id]  # runs in shadow, below
        elif reviewed is not None:
            seen = reviewed[up.id]
            if (seen["weight"], seen["mode"]) != (up.weight, up.mode):
                held.append(up.id)
                up = replace(up, weight=seen["weight"], mode=seen["mode"])
        candidates.append(up)
    # A replacement that is still waiting for its review doesn't switch off the rule it replaces.
    gone = {name for r in candidates if r.id not in pending for name in r.replaces}
    running = [r for r in candidates if r.id not in gone] + running

    active, off = [], []
    for r in running:
        change = overrides.get(r.id, {})
        if change.get("enabled") is False:
            off.append(r.id)
            continue
        mode = "shadow" if r.id in pending else change.get("mode", r.mode)
        active.append(replace(r, weight=change.get("weight", r.weight), mode=mode))
    if len(active) > MAX_RULES:
        raise RuleError(f"a rule pack runs at most {MAX_RULES} rules, and this one has {len(active)}")
    if sum(r.steps for r in active) > MAX_TOTAL_STEPS:
        raise RuleError("the matches patterns in these rules can take too long together; start them with ^ or give "
                        "their repeats smaller bounds")
    return RuleSet(active=tuple(active), local=tuple(locals_.values()), upstream=tuple(ups.values()),
                   duplicates=tuple(duplicates), pending=pending, held=tuple(held), off=tuple(off),
                   overrides=overrides, reviewed=reviewed, upstream_pack=pack, upstream_version=version)
