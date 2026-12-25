"""Rule packs: versioned data that tells the checks what attacks look like.

A rule pack holds no code. Updating one changes what Oluso recognizes without a new release, and its digest
says exactly which data made a decision.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import time
from dataclasses import dataclass
from functools import lru_cache
from typing import FrozenSet, List, Mapping, Optional, Pattern, Tuple, Union

from .rules import Rule, RuleError, RuleSet, resolve

Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

_LIST_FIELDS = (
    "oob_domains", "scanner_paths", "bad_user_agents", "bad_user_agent_markers", "scanner_user_agent_markers",
    "automation_markers", "tool_user_agent_prefixes", "disposable_email_domains", "tor_exit_ips", "internal_hostnames",
    "internal_host_suffixes", "wildcard_dns_suffixes", "open_redirectors", "injection_markers", "header_markers",
    "tool_headers",
)
_KNOWN = set(_LIST_FIELDS) | {"name", "version", "description", "min_browser_versions", "datacenter_asns",
                              "blocked_networks", "extends", "remove", "verified_crawlers", "rules", "upstream",
                              "overrides"}
PACKS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rulepacks")
DEFAULT_PACK = os.path.join(PACKS_DIR, "default.json")
MAX_EXTENDS = 4
_SHIPPED = re.compile(r"oluso:([a-z0-9_-]+(?:/[a-z0-9_-]+)?)")  # oluso:default, oluso:incidents/2026-12
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_CRAWLER_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,39}")
_HEADER_NAME = re.compile(r"[a-z0-9!#$%&'*+.^_`|~-]+")
_CRAWLER_KEYS = {"name", "markers", "networks", "source", "published", "checked"}
STALE_CRAWLER_LIST_DAYS = 90
MAX_CRAWLERS = 50
MAX_CRAWLER_NETWORKS = 5000
_WIDEST_CRAWLER_NETWORK = {4: 16, 6: 32}  # a published crawler range is never wider than these


class RulepackError(ValueError):
    pass


@dataclass(frozen=True)
class BlockedNetwork:
    network: Network
    reason: str
    added: str = ""
    expires: str = ""  # YYYY-MM-DD in UTC; the block stops applying on that day


@dataclass(frozen=True)
class Crawler:
    """A search or AI crawler: the user agent markers that name it, and the networks its operator publishes."""
    name: str
    markers: Tuple[str, ...]
    networks: Tuple[Network, ...]
    checked: str = ""  # YYYY-MM-DD when update_crawlers.py last read the operator's list

    @property
    def pattern(self) -> Pattern:
        """The markers as whole words, so Googlebot-Image/1.0 names googlebot and MyGooglebotChecker doesn't."""
        return _marker_pattern(self.markers)

    def covers(self, addr) -> Optional[bool]:
        """True inside the published networks, False outside, None when the list has no address of addr's kind
        (Bing publishes IPv4 only, so it can't say anything about an IPv6 claim)."""
        same = [n for n in self.networks if n.version == addr.version]
        return any(addr in n for n in same) if same else None


@lru_cache(maxsize=16384)
def _crawler_network(value: str) -> Network:
    try:
        net = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError as exc:
        raise ValueError(f"{value!r} isn't a network") from exc
    if not net.is_global:
        raise ValueError(f"{net} isn't a public network")
    if net.prefixlen < _WIDEST_CRAWLER_NETWORK[net.version]:
        raise ValueError(f"{net} is wider than any crawler's published range")
    return net


@lru_cache(maxsize=256)
def _marker_pattern(markers: Tuple[str, ...]) -> Pattern:
    return re.compile(r"(?<![a-z0-9])(?:" + "|".join(re.escape(m) for m in markers) + r")(?![a-z0-9])")


def crawler_network(value, where: str = "verified_crawlers") -> Network:
    """One published crawler network: a public range no wider than /16 for IPv4 or /32 for IPv6. Parsed networks
    are cached, since a pack lists hundreds and reloads whenever its files change."""
    if not isinstance(value, str):
        raise RulepackError(f"{where}: {value!r} isn't a network")
    try:
        return _crawler_network(value)
    except ValueError as exc:
        raise RulepackError(f"{where}: {exc}") from exc


def _crawlers(raw) -> Tuple[Crawler, ...]:
    if not isinstance(raw, list) or len(raw) > MAX_CRAWLERS:
        raise RulepackError(f"verified_crawlers must be a list of at most {MAX_CRAWLERS} crawlers")
    out: List[Crawler] = []
    for entry in raw:
        if not isinstance(entry, dict):
            raise RulepackError("verified_crawlers: each crawler is an object")
        unknown = sorted(set(entry) - _CRAWLER_KEYS)
        if unknown:
            raise RulepackError(f"verified_crawlers: unknown field {', '.join(unknown)}")
        name = entry.get("name")
        if not isinstance(name, str) or not _CRAWLER_NAME.fullmatch(name):
            raise RulepackError(f"verified_crawlers: {name!r} isn't a name such as googlebot")
        where = f"verified_crawlers {name}"
        markers = entry.get("markers")
        if (not isinstance(markers, list) or not markers
                or not all(isinstance(m, str) and len(m.strip()) >= 4 for m in markers)):
            raise RulepackError(f"{where}: markers must list the user agent words, of 4 letters or more, that "
                                "name the crawler")
        networks = entry.get("networks")
        if not isinstance(networks, list) or not networks or len(networks) > MAX_CRAWLER_NETWORKS:
            raise RulepackError(f"{where}: networks must list from 1 to {MAX_CRAWLER_NETWORKS} networks")
        checked = entry.get("checked", "")
        if not isinstance(checked, str) or (checked and not _DATE.fullmatch(checked)):
            raise RulepackError(f"{where}: checked must be a date such as 2026-12-21")
        out.append(Crawler(name, tuple(m.strip().lower() for m in markers),
                           tuple(crawler_network(n, where) for n in networks), checked))
    names = [c.name for c in out]
    if len(set(names)) != len(names):
        raise RulepackError("verified_crawlers: a crawler is listed twice")
    return tuple(out)


@dataclass(frozen=True)
class Rulepack:
    name: str
    version: str
    digest: str
    oob_domains: Tuple[str, ...]
    oob_pattern: Pattern
    scanner_paths: Tuple[str, ...]
    bad_user_agents: FrozenSet[str]
    bad_user_agent_markers: Tuple[str, ...]
    automation_markers: Tuple[str, ...]
    tool_user_agent_prefixes: Tuple[str, ...]
    min_browser_versions: Mapping[str, int]
    disposable_email_domains: FrozenSet[str]
    datacenter_asns: Mapping[int, str]
    blocked_networks: Tuple[BlockedNetwork, ...]
    tor_exit_ips: FrozenSet[str]
    internal_hostnames: FrozenSet[str]
    internal_host_suffixes: Tuple[str, ...]
    wildcard_dns_suffixes: Tuple[str, ...]
    open_redirectors: Tuple[str, ...]
    injection_markers: Tuple[str, ...]
    header_markers: Tuple[str, ...] = ()
    scanner_user_agent_markers: Tuple[str, ...] = ()
    tool_headers: Tuple[Tuple[str, str], ...] = ()  # a header's name, and text its value holds, or "" for any value
    verified_crawlers: Tuple[Crawler, ...] = ()
    sources: Tuple[str, ...] = ()  # the files this pack was read from, its own and the ones it extends
    ruleset: RuleSet = RuleSet()
    unmatched_removals: Tuple[Tuple[str, str], ...] = ()  # (list, entry) a remove names and no base pack has

    @property
    def rules(self) -> Tuple[Rule, ...]:
        """The custom rules that run, shadow rules included."""
        return self.ruleset.active

    @property
    def label(self) -> str:
        return f"{self.name}@{self.version}"

    def crawler_claim(self, ip: str, user_agent: str) -> Tuple[Optional[Crawler], Optional[bool]]:
        """The listed crawler a user agent names, if any, and whether ip is inside its published networks: True,
        False, or None when the list can't say (no address, or none of its kind on the list)."""
        lower = (user_agent or "").lower()
        crawler = next((c for c in self.verified_crawlers if c.pattern.search(lower)), None)
        if crawler is None:
            return None, None
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return crawler, None
        if addr.version == 6 and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        return crawler, crawler.covers(addr)

    def warnings(self, now: Optional[float] = None) -> List[str]:
        """Things that load but need attention, for check to print."""
        cutoff = time.strftime("%Y-%m-%d", time.gmtime((time.time() if now is None else now)
                                                       - STALE_CRAWLER_LIST_DAYS * 86400))
        out = []
        for crawler in self.verified_crawlers:
            if not crawler.checked or crawler.checked < cutoff:
                when = f"last checked {crawler.checked}" if crawler.checked else "never checked"
                out.append(f"verified_crawlers {crawler.name}: the network list was {when}; a crawler on a newer "
                           "range meets the browser checks. Run scripts/update_crawlers.py")
        out += [f"remove: no pack this one extends lists {entry!r} in {key}, so nothing was removed"
                for key, entry in self.unmatched_removals]
        return out

    def blocked_network_for(self, ip: str, now: Optional[float] = None):
        """The blocked network that contains ip, skipping blocks that have expired by now (a Unix time)."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if addr.version == 6 and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        today = time.strftime("%Y-%m-%d", time.gmtime(time.time() if now is None else now))
        for entry in self.blocked_networks:
            if entry.expires and entry.expires <= today:
                continue
            if addr.version == entry.network.version and addr in entry.network:
                return entry
        return None


def _strings(data: dict, key: str, lower: bool = True, where: str = "") -> Tuple[str, ...]:
    value = data.get(key, [])
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise RulepackError(f"{where}{key} must be a list of strings")
    return tuple(_as_read(v, lower) for v in value if v.strip())


def _as_read(value, lower: bool = True):
    """A list's entry as the checks compare it. One that isn't text stays as it is, to be refused later."""
    if not isinstance(value, str):
        return value
    return value.strip().lower() if lower else value.strip()


def _tool_headers(entries: Tuple[str, ...]) -> Tuple[Tuple[str, str], ...]:
    """Each entry as a header's name and the text its value holds: x-example-scan-id, or trace-test: example."""
    out = []
    for entry in entries:
        name, _, value = entry.partition(":")
        if not _HEADER_NAME.fullmatch(name):
            raise RulepackError(f"tool_headers: {entry!r} isn't a header name, or a name, a colon, and a value")
        out.append((name, value.strip()))
    return tuple(out)


def _removals(data: dict) -> dict:
    """What a pack's remove leaves out of the packs it extends: entries by list, written as they load."""
    raw = data.get("remove", {})
    if not isinstance(raw, dict):
        raise RulepackError("remove must map a list, such as scanner_paths, to the entries to leave out")
    unknown = sorted(set(raw) - set(_LIST_FIELDS))
    if unknown:
        raise RulepackError(f"remove: unknown list: {', '.join(unknown)}")
    return {key: _strings(raw, key, key != "bad_user_agents", "remove: ") for key in raw}


def _oob_pattern(domains: Tuple[str, ...]) -> Pattern:
    if not domains:
        return re.compile(r"(?!x)x")  # matches nothing
    alternatives = "|".join(re.escape(d) for d in sorted(domains, key=len, reverse=True))
    # The domain itself or any subdomain of it, and not a longer name that only contains it.
    return re.compile(rf"(?<![a-z0-9-])(?:{alternatives})(?![a-z0-9-]|\.[a-z0-9])")


def _read(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        raise RulepackError(f"can't read rule pack {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise RulepackError("a rule pack is a JSON object")
    return data


def _merge(base: dict, overlay: dict, unmatched: List[Tuple[str, str]]) -> dict:
    """The overlay's entries added to its base's. Lists keep the base's order, without the entries the overlay
    removes, then the overlay's new entries; maps take the overlay's value for a key both name; name, version, and
    description come from the overlay. unmatched collects each entry the overlay removes that its base doesn't have."""
    base = dict(base)
    for key, gone in _removals(overlay).items():
        old = base.get(key)
        if isinstance(old, list):  # anything else is missing, or refused once the packs are merged
            as_read = [_as_read(v, key != "bad_user_agents") for v in old]
            base[key] = [v for v, read in zip(old, as_read) if read not in gone]
        unmatched.extend((key, entry) for entry in gone if not isinstance(old, list) or entry not in as_read)
    merged = dict(base)
    for key, value in overlay.items():
        if key in ("extends", "remove"):
            continue
        old = base.get(key)
        if isinstance(old, list) and isinstance(value, list):
            seen = [json.dumps(v, sort_keys=True) for v in old]
            merged[key] = old + [v for v in value if json.dumps(v, sort_keys=True) not in seen]
        elif isinstance(old, dict) and isinstance(value, dict):
            merged[key] = {**old, **value}
        else:
            merged[key] = value
    return merged


def ships(path: Optional[str]) -> bool:
    """True for a pack in the installed package, whose rules are upstream's and not the business's own."""
    return path is not None and os.path.realpath(path).startswith(os.path.realpath(PACKS_DIR) + os.sep)


def _resolve(data: dict, path: Optional[str], chain: List[str], layers: List[Tuple[bool, dict]],
             unmatched: List[Tuple[str, str]]) -> dict:
    """data with the packs it extends merged in. extends is a path relative to the file that names it, or
    oluso:<name> for a pack that ships with Oluso, which works from anywhere, including a pack given as a dict.
    layers collects each pack as written, outermost first, and whether it ships with Oluso. unmatched is _merge's."""
    layers.append((ships(path), data))
    extends = data.get("extends")
    if extends is None:
        if "remove" in data:
            raise RulepackError("remove leaves entries out of the pack this one extends, and this one extends none")
        return data
    if not isinstance(extends, str) or not extends.strip():
        raise RulepackError("extends must be the path of another rule pack, or oluso:default")
    shipped = _SHIPPED.fullmatch(extends.strip())
    if shipped:
        base_path = os.path.join(PACKS_DIR, shipped.group(1) + ".json")
        if not os.path.isfile(base_path):
            raise RulepackError(f"extends: Oluso ships no rule pack named {shipped.group(1)}")
    elif extends.strip().startswith("oluso:"):
        raise RulepackError("extends: oluso: names a pack that ships with Oluso, such as oluso:default")
    elif path is None:
        raise RulepackError("extends needs a rule pack read from a file, to resolve its path from")
    else:
        base_path = os.path.abspath(os.path.join(os.path.dirname(path), extends))
    if base_path in chain or len(chain) > MAX_EXTENDS:
        raise RulepackError(f"extends goes in a circle or more than {MAX_EXTENDS} packs deep: {base_path}")
    chain.append(base_path)
    return _merge(_resolve(_read(base_path), base_path, chain, layers, unmatched), data, unmatched)


def load_rulepack(source: Union[str, Mapping, None] = None) -> Rulepack:
    """Load and check a rule pack from a JSON file path or an already-parsed dict. With no source, the default
    pack that ships with Oluso. A pack that names another in extends adds to it, and leaves out what it lists in
    remove."""
    path = os.path.abspath(DEFAULT_PACK if source is None else source) if not isinstance(source, Mapping) else None
    return parse_rulepack(dict(source) if isinstance(source, Mapping) else _read(path), path)


def parse_rulepack(data: dict, path: Optional[str] = None) -> Rulepack:
    """Check a rule pack that's already parsed. path is the file it came from, or will be written to."""
    chain = [path] if path else []
    layers: List[Tuple[bool, dict]] = []
    unmatched: List[Tuple[str, str]] = []
    unknown = sorted(set(data) - _KNOWN)
    if unknown:
        raise RulepackError(f"unknown field: {', '.join(unknown)}")
    data = _resolve(data, path, chain, layers, unmatched)

    unknown = sorted(set(data) - _KNOWN)
    if unknown:
        raise RulepackError(f"unknown field: {', '.join(unknown)}")
    for key in ("name", "version"):
        if not isinstance(data.get(key), str) or not data[key].strip():
            raise RulepackError(f"{key} is required")

    lists = {key: _strings(data, key) for key in _LIST_FIELDS}

    versions = data.get("min_browser_versions", {})
    if not isinstance(versions, dict) or not all(isinstance(v, int) for v in versions.values()):
        raise RulepackError("min_browser_versions must map a browser name to a major version")

    asns_raw = data.get("datacenter_asns", {})
    try:
        asns = {int(k): str(v) for k, v in asns_raw.items()}
    except (AttributeError, ValueError) as exc:
        raise RulepackError("datacenter_asns must map an ASN number to a name") from exc

    networks = []
    raw_networks = data.get("blocked_networks", [])
    if not isinstance(raw_networks, list):
        raise RulepackError("blocked_networks must be a list")
    for entry in raw_networks:
        try:
            networks.append(BlockedNetwork(ipaddress.ip_network(entry["cidr"], strict=False),
                                           str(entry.get("reason", "")), str(entry.get("added", "")),
                                           str(entry.get("expires", ""))))
        except (KeyError, TypeError, ValueError) as exc:
            raise RulepackError(f"blocked_networks: bad entry {entry!r}") from exc
        if networks[-1].expires and not _DATE.fullmatch(networks[-1].expires):
            raise RulepackError(f"blocked_networks: expires must be a date such as 2027-06-30, not {entry['expires']!r}")

    ruleset = _ruleset(layers, data)
    if ruleset.local or ruleset.upstream:
        # Two packs with the same entries can run different rules, by which file each rule sits in.
        data = {**data, "running": [[r.id, r.fingerprint, r.weight, r.mode] for r in ruleset.active]}
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return Rulepack(
        name=data["name"].strip(),
        version=data["version"].strip(),
        digest=hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        oob_domains=lists["oob_domains"],
        oob_pattern=_oob_pattern(lists["oob_domains"]),
        scanner_paths=lists["scanner_paths"],
        bad_user_agents=frozenset(_strings(data, "bad_user_agents", lower=False)),
        bad_user_agent_markers=lists["bad_user_agent_markers"],
        automation_markers=lists["automation_markers"],
        tool_user_agent_prefixes=lists["tool_user_agent_prefixes"],
        min_browser_versions={k.lower(): v for k, v in versions.items()},
        disposable_email_domains=frozenset(lists["disposable_email_domains"]),
        datacenter_asns=asns,
        blocked_networks=tuple(networks),
        tor_exit_ips=frozenset(lists["tor_exit_ips"]),
        internal_hostnames=frozenset(lists["internal_hostnames"]),
        internal_host_suffixes=lists["internal_host_suffixes"],
        wildcard_dns_suffixes=lists["wildcard_dns_suffixes"],
        open_redirectors=lists["open_redirectors"],
        injection_markers=lists["injection_markers"],
        header_markers=lists["header_markers"],
        scanner_user_agent_markers=lists["scanner_user_agent_markers"],
        tool_headers=_tool_headers(lists["tool_headers"]),
        verified_crawlers=_crawlers(data.get("verified_crawlers", [])),
        sources=tuple(reversed(chain)),
        ruleset=ruleset,
        unmatched_removals=tuple(unmatched),
    )


def _ruleset(layers: List[Tuple[bool, dict]], data: dict) -> RuleSet:
    nearest = next((pack for shipped, pack in layers if shipped), {})
    try:
        return resolve([(shipped, pack.get("rules", [])) for shipped, pack in reversed(layers)], data.get("upstream"),
                       data.get("overrides"), str(nearest.get("name", "")), str(nearest.get("version", "")))
    except RuleError as exc:
        raise RulepackError(str(exc)) from exc
