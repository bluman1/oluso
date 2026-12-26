"""Replay access logs through the engine, and measure it against labeled traffic.

    python -m oluso.replay access.log [more logs] --policy policy.json --rulepack oluso/rulepacks/default.json \\
        --labels labels.json [--asn-table ip2asn-combined.tsv.gz] [--json] [--show-ips]

The replay always runs in shadow mode and takes each response's status from the log, so counters see what the
application really returned. The report holds counts only. Addresses appear only with --show-ips.
"""
from __future__ import annotations

import argparse
import bisect
import gzip
import ipaddress
import json
import random
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Union

from .engine import Engine
from .policy import Policy, load_policy
from .request import Request, split_target
from .rulepack import Rulepack, load_rulepack
from .store import MemoryStore


@dataclass(frozen=True)
class Entry:
    """One request and what came of it. keys and outcome are what an app would name for it, when the log says: an
    SSH sign-in log gives the username and whether the try failed (see oluso.sshd)."""
    ts: float
    req: Request
    status: int
    keys: Optional[Mapping[str, str]] = None
    outcome: Optional[str] = None


def _first(value) -> str:
    if isinstance(value, list):
        return str(value[0]) if value else ""
    return "" if value is None else str(value)


def parse_caddy(line: str, client_ip_header: str = "cf-connecting-ip",
                country_header: str = "cf-ipcountry", asn_header: str = "") -> Optional[Entry]:
    """One line of Caddy's JSON access log."""
    try:
        data = json.loads(line)
    except (json.JSONDecodeError, ValueError):
        return None
    request = data.get("request") if isinstance(data, dict) else None
    if not isinstance(request, dict) or "status" not in data:
        return None
    headers = {str(k).lower(): _first(v) for k, v in (request.get("headers") or {}).items()}
    path, query, fragment = split_target(str(request.get("uri", "/")))
    ip = headers.get(client_ip_header) or request.get("client_ip") or request.get("remote_ip", "")
    asn = None
    if asn_header and headers.get(asn_header, "").isdigit():
        asn = int(headers[asn_header])
    # The browser's scheme: a CDN in front says it in X-Forwarded-Proto. Without TLS on the logged connection, the
    # request was plain HTTP whatever a header claims.
    forwarded = headers.get("x-forwarded-proto", "").strip().lower()
    scheme = (forwarded if forwarded in ("http", "https") else "https") if request.get("tls") else "http"
    req = Request.build(request.get("method", "GET"), request.get("host", ""), path, headers, query=query,
                        ip=ip, country=headers.get(country_header, ""), asn=asn, ts=float(data.get("ts", 0)),
                        scheme=scheme, fragment=fragment)
    return Entry(float(data.get("ts", 0)), req, int(data.get("status", 0)))


_NGINX = re.compile(r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<uri>\S+)[^"]*" '
                    r'(?P<status>\d{3}) \S+ "(?P<referer>[^"]*)" "(?P<ua>[^"]*)"')


def parse_nginx(line: str, host: str = "") -> Optional[Entry]:
    """One line of the nginx or Apache combined log format. It keeps only the user agent and referer."""
    match = _NGINX.match(line)
    if not match:
        return None
    try:
        ts = datetime.strptime(match["time"], "%d/%b/%Y:%H:%M:%S %z").timestamp()
    except ValueError:
        return None
    headers = {}
    if match["ua"] not in ("", "-"):
        headers["user-agent"] = match["ua"]
    if match["referer"] not in ("", "-"):
        headers["referer"] = match["referer"]
    path, query, fragment = split_target(match["uri"])
    req = Request.build(match["method"], host, path, headers, query=query, ip=match["ip"], ts=ts,
                        headers_complete=False, fragment=fragment)
    return Entry(ts, req, int(match["status"]))


def read_logs(paths: Sequence[str], fmt: str = "auto", host: str = "", stats: Optional[dict] = None,
              **caddy_options) -> List[Entry]:
    """Every access entry in the logs, oldest first. Lines that aren't one (errors, TLS notes, a truncated line)
    are counted in stats["unreadable"] when stats is given."""
    entries: List[Entry] = []
    for path in paths:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                if fmt == "caddy" or (fmt == "auto" and line.startswith("{")):
                    entry = parse_caddy(line, **caddy_options)
                else:
                    entry = parse_nginx(line, host=host)
                if entry is not None:
                    entries.append(entry)
                elif stats is not None:
                    stats["unreadable"] = stats.get("unreadable", 0) + 1
    entries.sort(key=lambda e: e.ts)
    return entries


def load_asn_table(path: str, ips: Iterable[str]) -> Dict[str, int]:
    """The AS number of each address in ips that a table of address ranges covers. Each line of the table holds a
    range's first address, its last address, and its AS number, separated by tabs, as in iptoasn.com's
    ip2asn-combined.tsv.gz. The file can be gzipped. AS 0 (not routed) and addresses outside every range are left
    out, and so is anything in ips that isn't an address."""
    wanted: Dict[int, list] = {4: [], 6: []}
    for ip in set(ips):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        wanted[addr.version].append((int(addr), ip))
    numbers = {}
    for version, side in wanted.items():
        side.sort()
        numbers[version] = [n for n, _ in side]
    with open(path, "rb") as raw:
        zipped = raw.read(2) == b"\x1f\x8b"
    found: Dict[str, int] = {}
    ranges = 0
    with (gzip.open(path, "rt", encoding="utf-8", errors="replace") if zipped
          else open(path, encoding="utf-8", errors="replace")) as fh:
        for line in fh:
            fields = line.rstrip("\r\n").split("\t")
            if len(fields) < 3 or not (fields[2].isascii() and fields[2].isdigit()):
                continue
            try:
                first, last = ipaddress.ip_address(fields[0]), ipaddress.ip_address(fields[1])
            except ValueError:
                continue
            ranges += 1
            asn = int(fields[2])
            if asn == 0 or first.version != last.version:
                continue
            side, keys = wanted[first.version], numbers[first.version]
            for _, ip in side[bisect.bisect_left(keys, int(first)):bisect.bisect_right(keys, int(last))]:
                found.setdefault(ip, asn)
    if not ranges:
        raise ValueError(f"{path} holds no address ranges: each line needs a first address, a last address, and an "
                         "AS number, separated by tabs")
    return found


# Labels

def _when(value) -> Optional[float]:
    if value is None or isinstance(value, (int, float)):
        return value
    return datetime.fromisoformat(str(value).replace("Z", "+00:00")).astimezone(timezone.utc).timestamp()


@dataclass
class Label:
    name: str
    kind: str
    start: Optional[float] = None
    end: Optional[float] = None
    hosts: tuple = ()
    ips: frozenset = frozenset()
    networks: tuple = ()
    ua_contains: tuple = ()
    ua_equals: frozenset = frozenset()
    path_prefixes: tuple = ()
    headers: tuple = ()
    sessions_from: Optional[dict] = None
    sessions: frozenset = frozenset()

    def starts_session(self, entry: Entry) -> bool:
        """For a sessions_from label: a request that proves a real user, such as a successful sign-in."""
        rule = self.sessions_from or {}
        req = entry.req
        return (any(req.path.startswith(p) for p in rule.get("path_prefixes", [""]))
                and req.method in rule.get("methods", [req.method])
                and entry.status in rule.get("statuses", [200]))

    def matches(self, entry: Entry) -> bool:
        req = entry.req
        if self.sessions_from is not None and (req.ip, req.user_agent) not in self.sessions:
            return False
        if self.start is not None and entry.ts < self.start:
            return False
        if self.end is not None and entry.ts > self.end:
            return False
        if self.hosts and req.host not in self.hosts:
            return False
        if self.ips or self.networks:
            in_list = req.ip in self.ips
            if not in_list and self.networks:
                try:
                    addr = ipaddress.ip_address(req.ip)
                    in_list = any(addr.version == n.version and addr in n for n in self.networks)
                except ValueError:
                    in_list = False
            if not in_list:
                return False
        if self.ua_contains and not any(s in req.user_agent for s in self.ua_contains):
            return False
        if self.ua_equals and req.user_agent not in self.ua_equals:
            return False
        if self.path_prefixes and not any(req.path.startswith(p) for p in self.path_prefixes):
            return False
        return all(req.header(name) == value for name, value in self.headers)


def load_labels(source: Union[str, Mapping, Sequence]) -> List[Label]:
    if isinstance(source, str):
        with open(source, encoding="utf-8") as fh:
            source = json.load(fh)
    items = source.get("labels", []) if isinstance(source, Mapping) else source
    labels = []
    for item in items:
        if isinstance(item, Label):
            labels.append(item)
            continue
        if item.get("kind") not in ("attack", "good", "other"):
            raise ValueError(f"label {item.get('name')}: kind must be attack, good, or other")
        labels.append(Label(
            name=item["name"], kind=item["kind"], start=_when(item.get("start")), end=_when(item.get("end")),
            hosts=tuple(h.lower() for h in item.get("hosts", [])), ips=frozenset(item.get("ips", [])),
            networks=tuple(ipaddress.ip_network(c, strict=False) for c in item.get("cidrs", [])),
            ua_contains=tuple(item.get("ua_contains", [])), ua_equals=frozenset(item.get("ua_equals", [])),
            path_prefixes=tuple(item.get("path_prefixes", [])),
            headers=tuple((k.lower(), v) for k, v in item.get("headers", {}).items()),
            sessions_from=item.get("sessions_from"),
        ))
    return labels


# Disguise: the same attack from a careful attacker

DISGUISES = ("none", "one-config", "per-address")
_PLATFORMS = {"Windows": "Windows NT 10.0; Win64; x64", "macOS": "Macintosh; Intel Mac OS X 10_15_7",
              "Linux": "X11; Linux x86_64"}
_LANGUAGES = ("en-US,en;q=0.9", "en-GB,en;q=0.9", "en-CA,en;q=0.9", "en-US,en;q=0.9,es;q=0.8")


def browser_headers(major: int, platform: str = "Windows", language: str = "en-US,en;q=0.9") -> dict:
    """The headers a current desktop Chrome sends on a cross-site API call."""
    return {
        "user-agent": f"Mozilla/5.0 ({_PLATFORMS[platform]}) AppleWebKit/537.36 (KHTML, like Gecko) "
                      f"Chrome/{major}.0.0.0 Safari/537.36",
        "accept": "application/json, text/plain, */*", "accept-language": language,
        "accept-encoding": "gzip, deflate, br, zstd",
        "sec-ch-ua": f'"Chromium";v="{major}", "Not:A-Brand";v="24", "Google Chrome";v="{major}"',
        "sec-ch-ua-mobile": "?0", "sec-ch-ua-platform": f'"{platform}"', "sec-fetch-site": "same-site",
        "sec-fetch-mode": "cors", "sec-fetch-dest": "empty",
    }


def disguise_entries(entries: List[Entry], labels: List[Label], mode: str, rulepack: Rulepack,
                     seed: int = 7) -> List[Entry]:
    """Give every request in an attack label a current browser's full headers. one-config uses one setup for
    the whole attack, as a single automation tool would. per-address gives each address its own setup, as a
    farm of real browser profiles would. Network headers (cf-*) and everything else stay as logged."""
    if mode == "none":
        return entries
    if mode not in DISGUISES:
        raise ValueError(f"disguise must be one of {', '.join(DISGUISES)}")
    current = max(rulepack.min_browser_versions.get("chrome", 140), 140) + 15
    rng = random.Random(seed)
    pool = [browser_headers(m, p, lang) for m in range(current - 9, current + 1) for p in _PLATFORMS
            for lang in _LANGUAGES]
    attacks = [label for label in labels if label.kind == "attack"]
    per_address: dict = {}
    out = []
    for entry in entries:
        if not any(label.matches(entry) for label in attacks):
            out.append(entry)
            continue
        keep = {k: v for k, v in entry.req.headers.items() if k.startswith("cf-") or k in ("origin", "referer")}
        if mode == "one-config":
            headers = pool[-1]
        else:
            headers = per_address.setdefault(entry.req.ip, rng.choice(pool))
        out.append(replace(entry, req=replace(entry.req, headers={**headers, **keep})))
    return out


# Replay

def _reason_keys(decision) -> List[str]:
    return [s.key for s in decision.signals] + [f"limit:{name}" for name in decision.limits] + \
        (["trust"] if decision.notes else [])


# A policy turns these on by hand, so the report counts them however far down the list they come.
_OPT_IN_SIGNALS = ("caught_elsewhere", "unknown_path")


def _top(counts: Counter, n: int, always: Iterable[str]) -> list:
    top = counts.most_common(n)
    shown = {name for name, _ in top}
    return top + [(name, count) for name, count in counts.most_common()[n:] if name in always and name not in shown]


def replay(log_paths: Sequence[str], policy: Union[str, Mapping, Policy],
           rulepack: Union[str, Mapping, Rulepack, None] = None,
           labels: Union[str, Mapping, Sequence, None] = None, show_ips: bool = False, fmt: str = "auto",
           host: str = "", entries: Optional[Iterable[Entry]] = None, disguise: str = "none",
           asn_table: Optional[str] = None, **caddy_options) -> dict:
    """asn_table names a table of address ranges (see load_asn_table) that gives each request the log didn't record
    an ASN for the network its address is on."""
    policy = policy if isinstance(policy, Policy) else load_policy(policy)
    policy = replace(policy, mode="shadow", routes=tuple(replace(r, mode=None) for r in policy.routes))
    rulepack = rulepack if isinstance(rulepack, Rulepack) else load_rulepack(rulepack)
    label_list = load_labels(labels) if labels is not None else []
    read_stats: dict = {}
    if entries is None and fmt == "sshd":
        from . import sshd
        entries = sshd.entries(log_paths, policy, year=caddy_options.get("year"), tz=caddy_options.get("tz"),
                               stats=read_stats)
    elif entries is None:
        caddy_options = {k: v for k, v in caddy_options.items() if k not in ("year", "tz")}
        entries = read_logs(log_paths, fmt=fmt, host=host, stats=read_stats, **caddy_options)
    entries = list(entries)
    from_table = 0
    if asn_table:
        asns = load_asn_table(asn_table, (e.req.ip for e in entries if e.req.asn is None))
        for i, e in enumerate(entries):
            if e.req.asn is None and e.req.ip in asns:
                entries[i] = replace(e, req=replace(e.req, asn=asns[e.req.ip]))
                from_table += 1
    any_asn = any(e.req.asn is not None for e in entries)
    for i, label in enumerate(label_list):
        if label.sessions_from is not None:
            found = frozenset((e.req.ip, e.req.user_agent) for e in entries if label.starts_session(e))
            label_list[i] = replace(label, sessions=found)
    judged = disguise_entries(entries, label_list, disguise, rulepack)

    clock = {"now": 0.0}
    engine = Engine(policy, rulepack, store=MemoryStore(), clock=lambda: clock["now"])

    total = 0
    by_host = defaultdict(Counter)
    signals = Counter()
    limits = Counter()
    flagged_ips = Counter()
    unlabeled_flagged_by_status = Counter()
    stats = {label.name: {"kind": label.kind, "requests": 0, "caught": 0, "flagged": 0, "verdicts": Counter(),
                          "app_success": 0, "app_success_caught": 0, "hosting_network": 0,
                          "reasons": Counter(), "first_seen": None, "first_caught": None,
                          "first_caught_at_request": None} for label in label_list}
    unlabeled = Counter()
    # Custom rules are counted on every request they fire on, shadow rules included, whatever the verdict.
    kinds = ("attack", "good", "other", "unlabeled")
    rule_hits = {rule.id: dict.fromkeys(kinds, 0) for rule in rulepack.rules}
    by_kind = dict.fromkeys(kinds, 0)

    for entry, seen_as in zip(entries, judged):
        # Labels match the request as logged; the engine judges it as the (possibly disguised) attacker sent it.
        clock["now"] = entry.ts
        decision = engine.decide(seen_as.req, keys=entry.keys)
        engine.record_outcome(seen_as.req, decision, entry.status, outcome=entry.outcome, keys=entry.keys)
        total += 1
        by_host[entry.req.host][decision.verdict] += 1
        reasons = _reason_keys(decision)
        if decision.verdict != "allow":
            signals.update(s.key for s in decision.signals)
            limits.update(decision.limits)
            if show_ips:
                flagged_ips[entry.req.ip] += 1
        matched = [label for label in label_list if label.matches(entry)]
        entry_kinds = {label.kind for label in matched} or {"unlabeled"}
        fired = [s.key for s in decision.signals if s.key in rule_hits]
        for kind in entry_kinds:
            by_kind[kind] += 1
            for name in fired:
                rule_hits[name][kind] += 1
        if not matched:
            unlabeled[decision.verdict] += 1
            if decision.verdict != "allow":
                unlabeled_flagged_by_status[f"{entry.status // 100}xx"] += 1
        for label in matched:
            s = stats[label.name]
            s["requests"] += 1
            s["verdicts"][decision.verdict] += 1
            if s["first_seen"] is None:
                s["first_seen"] = entry.ts
            success = 200 <= entry.status < 300
            s["app_success"] += success
            s["app_success_caught"] += success and decision.verdict != "allow"
            s["hosting_network"] += entry.req.asn is not None and entry.req.asn in rulepack.datacenter_asns
            if decision.verdict != "allow":
                s["caught"] += 1
                s["flagged"] += 1
                s["reasons"].update(reasons)
                if s["first_caught"] is None:
                    s["first_caught"] = entry.ts
                    s["first_caught_at_request"] = s["requests"]

    label_report = {}
    for name, s in stats.items():
        item = {"kind": s["kind"], "requests": s["requests"], "verdicts": dict(s["verdicts"]),
                "top_reasons": s["reasons"].most_common(8), "app_success": s["app_success"],
                "app_success_caught": s["app_success_caught"], "hosting_network": s["hosting_network"]}
        if s["kind"] == "attack":
            item["caught"] = s["caught"]
            item["catch_rate"] = round(s["caught"] / s["requests"], 4) if s["requests"] else None
            item["first_caught_at_request"] = s["first_caught_at_request"]
            item["seconds_to_first_catch"] = (round(s["first_caught"] - s["first_seen"], 1)
                                              if s["first_caught"] is not None else None)
        elif s["kind"] == "other":
            item["flagged"] = s["flagged"]
        else:
            item["flagged"] = s["flagged"]
            item["false_positive_rate"] = round(s["flagged"] / s["requests"], 4) if s["requests"] else None
        label_report[name] = item

    report = {
        "requests": total,
        "unreadable_lines": read_stats.get("unreadable", 0),
        "disguise": disguise,
        "policy": policy.version,
        "rulepack": rulepack.label,
        "rulepack_digest": rulepack.digest[:12],
        "by_host": {h: dict(c) for h, c in sorted(by_host.items())},
        "top_signals": _top(signals, 15, _OPT_IN_SIGNALS),
        "top_limits": _top(limits, 10, {limit.name for limit in policy.every_limit()
                                          if limit.subject == "ip_network" or limit.spare}),
        "labels": label_report,
        "unlabeled": dict(unlabeled),
        "unlabeled_flagged_by_status": dict(unlabeled_flagged_by_status),
        "asn_known": any_asn,
    }
    if asn_table:
        report["asn_from_table"] = from_table
    if rule_hits:
        report["rules"] = rule_hits
        report["labeled_requests"] = by_kind
    if show_ips:
        report["top_flagged_ips"] = flagged_ips.most_common(25)
    return report


def _print_text(report: dict, out) -> None:
    w = out.write
    w(f"Replayed {report['requests']} requests with policy {report['policy']} and rule pack {report['rulepack']} "
      f"({report['rulepack_digest']}).\n")
    if report.get("unreadable_lines"):
        w(f"Skipped {report['unreadable_lines']} lines that weren't access-log entries.\n")
    if "asn_from_table" in report:
        w(f"Found the network of {report['asn_from_table']} of {report['requests']} requests in the ASN table.\n")
    if report["disguise"] != "none":
        w(f"Attack requests were disguised as current browsers ({report['disguise']}).\n")
    w("\n")
    w("Verdicts by host\n")
    for host, verdicts in report["by_host"].items():
        w(f"  {host}: " + ", ".join(f"{k} {v}" for k, v in sorted(verdicts.items())) + "\n")
    if report["labels"]:
        w("\nLabeled traffic\n")
        for name, item in report["labels"].items():
            if item["kind"] == "attack":
                rate = "n/a" if item["catch_rate"] is None else f"{item['catch_rate']:.1%}"
                w(f"  attack {name}: caught {item['caught']} of {item['requests']} ({rate}); first catch at "
                  f"request {item['first_caught_at_request']}, {item['seconds_to_first_catch']} s in; "
                  f"app answered {item['app_success']} with success, {item['app_success_caught']} of those caught\n")
            elif item["kind"] == "other":
                w(f"  other {name}: flagged {item['flagged']} of {item['requests']}\n")
            else:
                rate = "n/a" if item["false_positive_rate"] is None else f"{item['false_positive_rate']:.2%}"
                w(f"  good {name}: flagged {item['flagged']} of {item['requests']} ({rate})\n")
            if report.get("asn_known"):
                w(f"    from hosting networks: {item['hosting_network']} of {item['requests']}\n")
            if item["top_reasons"]:
                w("    reasons: " + ", ".join(f"{k} {v}" for k, v in item["top_reasons"]) + "\n")
    w("\nUnlabeled: " + ", ".join(f"{k} {v}" for k, v in sorted(report["unlabeled"].items())) + "\n")
    w("Unlabeled flagged, by the app's response: "
      + ", ".join(f"{k} {v}" for k, v in sorted(report["unlabeled_flagged_by_status"].items())) + "\n")
    w("Top signals on flagged requests: " + ", ".join(f"{k} {v}" for k, v in report["top_signals"]) + "\n")
    if report["top_limits"]:
        w("Top limits: " + ", ".join(f"{k} {v}" for k, v in report["top_limits"]) + "\n")
    if report.get("rules"):
        w("Custom rules, by the requests each fired on\n")
        for name, hits in report["rules"].items():
            w(f"  {name}: " + ", ".join(f"{kind} {hits[kind]} of {n}"
                                        for kind, n in report["labeled_requests"].items() if n) + "\n")
    if "top_flagged_ips" in report:
        w("Top flagged addresses: " + ", ".join(f"{k} {v}" for k, v in report["top_flagged_ips"]) + "\n")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m oluso.replay", description=__doc__.split("\n\n")[0])
    parser.add_argument("logs", nargs="+")
    parser.add_argument("--policy", required=True)
    parser.add_argument("--rulepack", help="rule pack file; the default pack that ships with Oluso when left out")
    parser.add_argument("--labels")
    parser.add_argument("--format", choices=("auto", "caddy", "nginx", "sshd"), default="auto",
                        help="sshd for SSH sign-in logs: auth.log, secure, or journalctl output")
    parser.add_argument("--year", type=int, help="for sshd: the year of the first line, for syslog lines without one")
    parser.add_argument("--host", default="", help="host name for nginx logs, which don't record it")
    parser.add_argument("--client-ip-header", default="cf-connecting-ip")
    parser.add_argument("--country-header", default="cf-ipcountry")
    parser.add_argument("--asn-header", default="", help="header that holds the ASN, for logs that record one")
    parser.add_argument("--asn-table", help="table of address ranges and their ASNs, such as iptoasn.com's "
                                            "ip2asn-combined.tsv.gz, for requests the log has no ASN for")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--show-ips", action="store_true")
    parser.add_argument("--disguise", choices=DISGUISES, default="none",
                        help="rerun the labeled attacks as a careful attacker with real browser headers")
    args = parser.parse_args(argv)
    report = replay(args.logs, args.policy, args.rulepack, args.labels, show_ips=args.show_ips, fmt=args.format,
                    host=args.host, disguise=args.disguise, client_ip_header=args.client_ip_header.lower(),
                    country_header=args.country_header.lower(), asn_header=args.asn_header.lower(),
                    asn_table=args.asn_table, year=args.year)
    if args.json:
        json.dump(report, sys.stdout, indent=2, default=str)
        sys.stdout.write("\n")
    else:
        _print_text(report, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
