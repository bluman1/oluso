"""Replay the logs of several sites, each with its own policy, through one store they share, and compare the result
with a store for each site.

    python scripts/replay_sites.py \\
        --site shop.example.com shop-policy.json shop-access.log \\
        --site pay.example.com pay-policy.json pay-access.log pay-access.log.1 \\
        --labels labels.json [--ttl 3600 --ttl 86400] [--keep-unlisted] [--json]

Use it before you point several services at one store, to see what caught_elsewhere adds and whom it would stop.

--site names a host, its policy file, and its logs, and is given once for each site. Logs are read as oluso.replay
reads them: Caddy's JSON access log, or the nginx or Apache combined format, told apart line by line. A Caddy line
names its host, and lines for another host are left out, so one log can serve every site: give it once with --log in
place of naming it in each --site. A combined line names no host, so its log has to be named in a --site. The logs
aren't changed, and each has to be a plain text file, not gzipped.

Every request is judged in time order, in shadow mode, by its own site's policy, with the status the log holds. Each
policy has to name its site in hosts, or two sites would count as one. Each --ttl adds a run with that ttl for
caught_elsewhere on every site, which also turns it on where a policy leaves it out.

A path missing from a site's known_paths is a catch, so an endpoint shipped before its list has it gets every customer
who uses it stopped on the other sites. --keep-unlisted adds a run that doesn't share a stop with no other cause.
Compare it with the shared run: the good requests that drop out are what those stops cost, and the attack requests are
what they're worth. No policy has this setting. The engine treats unknown_path here as it treats the signals about how
a client looks.

A replay shares a catch at once. A Worker that judges after the origin answers takes a moment longer, so requests sent
to several sites together can still get through there. Read the shared numbers as the most that sharing can add.

Labels are oluso.replay's. The report holds host names, policy versions, and counts, and no addresses or paths.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, replace
from typing import Dict, List, Optional, Sequence, Tuple

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oluso import engine as oluso_engine  # noqa: E402
from oluso.engine import Engine  # noqa: E402
from oluso.policy import CAUGHT_RETENTION, CaughtElsewhere, Policy, PolicyError, load_policy  # noqa: E402
from oluso.replay import DISGUISES, Entry, disguise_entries, load_asn_table, load_labels, read_logs  # noqa: E402
from oluso.request import Request, network_key  # noqa: E402
from oluso.rulepack import Rulepack, load_rulepack  # noqa: E402
from oluso.store import MemoryStore  # noqa: E402

KINDS = ("attack", "good", "other", "unlabeled")
SEPARATE, SHARED = "separate", "shared"
KEPT = f"{SHARED}, unlisted paths kept"
MAX_KEYS = 5_000_000  # so a full table can't make one run look worse than another; a Durable Object has no such limit


@dataclass(frozen=True)
class Site:
    host: str
    policy: Policy


class SiteError(ValueError):
    pass


def load_site(host: str, policy) -> Site:
    """The site, with its policy in shadow mode, as a replay runs it."""
    req = Request.build("GET", host, "/")
    policy = policy if isinstance(policy, Policy) else load_policy(policy)
    policy = replace(policy, mode="shadow", routes=tuple(replace(r, mode=None) for r in policy.routes))
    if policy.site(req) != req.host:
        raise SiteError(f"{host}: its policy doesn't name it in hosts, so on a shared store its counters would mix "
                        f"with those of any other site in the same place. Add \"hosts\": [\"{req.host}\"]")
    return Site(req.host, policy)


def read_entries(site_logs: Sequence[Tuple[str, Sequence[str]]], common_logs: Sequence[str] = (), fmt: str = "auto",
                 stats: Optional[Counter] = None, **caddy_options) -> List[Entry]:
    """Every request to one of the sites, oldest first. stats counts the lines left out: unreadable, and other_host."""
    stats = stats if stats is not None else Counter()
    hosts = {host for host, _ in site_logs}
    entries = []
    for host, logs in site_logs:
        found = read_logs(logs, fmt=fmt, host=host, stats=stats, **caddy_options)
        entries += [e for e in found if e.req.host == host]
        stats["other_host"] += sum(e.req.host != host for e in found)
    found = read_logs(common_logs, fmt=fmt, stats=stats, **caddy_options)
    entries += [e for e in found if e.req.host in hosts]
    stats["other_host"] += sum(e.req.host not in hosts for e in found)
    entries.sort(key=lambda e: e.ts)
    return entries


def judge(sites: Dict[str, Site], entries: Sequence[Entry], rulepack: Rulepack, shared: bool) -> List[bool]:
    """Whether each request gets a verdict other than allow, with one store for every site or one for each."""
    clock = {"now": 0.0}
    common = MemoryStore(MAX_KEYS) if shared else None
    engines = {host: Engine(site.policy, rulepack, store=common if shared else MemoryStore(MAX_KEYS),
                            clock=lambda: clock["now"]) for host, site in sites.items()}
    stopped = []
    for entry in entries:
        clock["now"] = entry.ts
        engine = engines[entry.req.host]
        decision = engine.decide(entry.req)
        engine.record_outcome(entry.req, decision, entry.status)
        stopped.append(decision.verdict != "allow")
    return stopped


def _tally(places: Sequence[int], entries: Sequence[Entry], kinds: Sequence[frozenset], stopped: Sequence[bool],
           alone: Sequence[bool]) -> dict:
    """What one run did to the requests in places. alone is the run with a store for each site."""
    out = {}
    for kind in KINDS:
        mine = [i for i in places if kind in kinds[i]]
        new = [i for i in mine if stopped[i] and not alone[i]]
        caught = sum(stopped[i] for i in mine)
        out[kind] = {
            "requests": len(mine), "stopped": caught, "rate": round(caught / len(mine), 4) if mine else None,
            "added": len(new), "added_addresses": len({network_key(entries[i].req.ip) for i in new}),
            "added_app_success": sum(200 <= entries[i].status < 400 for i in new),
            "dropped": sum(alone[i] and not stopped[i] for i in mine)}
    return out


def _before_first_catch(places: Sequence[int], entries: Sequence[Entry], kinds: Sequence[frozenset],
                        stopped: Sequence[bool]) -> int:
    """How many attack requests got through before the site first caught their address, whether or not it ever did."""
    caught, missed = set(), 0
    for i in places:
        if "attack" in kinds[i]:
            address = network_key(entries[i].req.ip)
            if stopped[i]:
                caught.add(address)
            elif address not in caught:
                missed += 1
    return missed


def judge_keeping_unlisted(sites: Dict[str, Site], entries: Sequence[Entry], rulepack: Rulepack) -> List[bool]:
    """judge with one store, where a stop for unknown_path alone isn't shared."""
    before = oluso_engine.CLIENT_SIGNALS  # the signals that aren't shared alone
    oluso_engine.CLIENT_SIGNALS = before | {"unknown_path"}
    try:
        return judge(sites, entries, rulepack, shared=True)
    finally:
        oluso_engine.CLIENT_SIGNALS = before


def compare(sites: Sequence[Site], entries: Sequence[Entry], rulepack=None, labels=None, ttls: Sequence[int] = (),
            disguise: str = "none", keep_unlisted: bool = False) -> dict:
    """The report: for each site and all of them, what each run stopped, by the kind of label a request carries."""
    by_host = {site.host: site for site in sites}
    if len(by_host) != len(sites):
        raise SiteError("each site is given once")
    rulepack = rulepack if isinstance(rulepack, Rulepack) else load_rulepack(rulepack)
    label_list = load_labels(labels) if labels is not None else []
    for i, label in enumerate(label_list):
        if label.sessions_from is not None:
            found = frozenset((e.req.ip, e.req.user_agent) for e in entries if label.starts_session(e))
            label_list[i] = replace(label, sessions=found)
    # Labels match the request as logged; the engine judges it as the (possibly disguised) attacker sent it.
    kinds = [frozenset(label.kind for label in label_list if label.matches(e)) or frozenset({"unlabeled"})
             for e in entries]
    judged = disguise_entries(list(entries), label_list, disguise, rulepack)

    runs = {SEPARATE: judge(by_host, judged, rulepack, shared=False),
            SHARED: judge(by_host, judged, rulepack, shared=True)}
    for ttl in ttls:
        changed = {host: Site(host, replace(site.policy, caught_elsewhere=replace(
            site.policy.caught_elsewhere or CaughtElsewhere(), ttl=ttl))) for host, site in by_host.items()}
        runs[f"{SHARED}, ttl {ttl}"] = judge(changed, judged, rulepack, shared=True)
    if keep_unlisted:
        runs[KEPT] = judge_keeping_unlisted(by_host, judged, rulepack)

    places = defaultdict(list)
    for i, entry in enumerate(entries):
        places[entry.req.host].append(i)

    def results(chosen: Sequence[int]) -> dict:
        return {name: {**_tally(chosen, entries, kinds, stopped, runs[SEPARATE]),
                       "attack_before_first_catch": _before_first_catch(chosen, entries, kinds, stopped)}
                for name, stopped in runs.items()}

    report = {"requests": len(entries), "disguise": disguise, "rulepack": rulepack.label,
              "rulepack_digest": rulepack.digest[:12], "sites": {}}
    for site in sites:
        option = site.policy.caught_elsewhere
        report["sites"][site.host] = {
            "policy": site.policy.version, "requests": len(places[site.host]),
            "caught_elsewhere": {"verdict": option.verdict, "ttl": option.ttl} if option else None,
            "runs": results(places[site.host])}
    # Each site's own count, added up, since an address new to one site can be known on another.
    everywhere = {}
    for name in runs:
        rows = [report["sites"][site.host]["runs"][name] for site in sites]
        everywhere[name] = {**_tally(range(len(entries)), entries, kinds, runs[name], runs[SEPARATE]),
                            "attack_before_first_catch": sum(row["attack_before_first_catch"] for row in rows)}
    report["all_sites"] = everywhere
    return report


def _print_runs(runs: dict, out) -> None:
    def share(row: dict) -> str:
        return "none" if row["rate"] is None else f"{row['stopped']} of {row['requests']} ({row['rate']:.2%})"

    for name, run in runs.items():
        title = {SEPARATE: "a store for each site", SHARED: "one shared store"}.get(name, name)
        out.write(f"  {title}\n")
        out.write(f"    attack caught {share(run['attack'])}; {run['attack_before_first_catch']} got through before "
                  "their address's first catch on the site\n")
        out.write(f"    good flagged {share(run['good'])}; other flagged {share(run['other'])}; unlabeled flagged "
                  f"{share(run['unlabeled'])}\n")
        if name == SEPARATE:
            continue
        for kind in KINDS:
            row = run[kind]
            if row["added"]:
                out.write(f"    added by sharing, {kind}: {row['added']} requests (addresses: "
                          f"{row['added_addresses']}; answered 2xx or 3xx: {row['added_app_success']})\n")
            if row["dropped"]:
                out.write(f"    no longer stopped, {kind}: {row['dropped']} requests\n")


def print_text(report: dict, out) -> None:
    out.write(f"Replayed {report['requests']} requests to {len(report['sites'])} sites with rule pack "
              f"{report['rulepack']} ({report['rulepack_digest']}).\n")
    if report.get("unreadable_lines"):
        out.write(f"Skipped {report['unreadable_lines']} lines that weren't access-log entries.\n")
    if report.get("other_host_lines"):
        out.write(f"Skipped {report['other_host_lines']} requests to other hosts.\n")
    if report["disguise"] != "none":
        out.write(f"Attack requests were disguised as current browsers ({report['disguise']}).\n")
    for host, site in report["sites"].items():
        option = site["caught_elsewhere"]
        out.write(f"\n{host}: {site['requests']} requests, policy {site['policy']}, " + (
            f"caught_elsewhere {option['verdict']} for {option['ttl']} s\n" if option
            else "no caught_elsewhere, so it shares nothing\n"))
        _print_runs(site["runs"], out)
    out.write("\nAll sites\n")
    _print_runs(report["all_sites"], out)


def _ttl(text: str) -> int:
    value = int(text)
    if not 1 <= value <= CAUGHT_RETENTION:
        raise argparse.ArgumentTypeError(f"a ttl is a number of seconds from 1 to {CAUGHT_RETENTION}")
    return value


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--site", nargs="+", action="append", required=True, metavar=("HOST POLICY", "LOG"),
                        help="a host, its policy file, and any logs of its own; once for each site")
    parser.add_argument("--log", nargs="+", action="extend", default=[], metavar="LOG",
                        help="Caddy logs that hold several sites; each request goes to the site its host names")
    parser.add_argument("--labels", help="labels for the traffic, as oluso.replay takes them")
    parser.add_argument("--rulepack", help="rule pack file; the default pack that ships with Oluso when left out")
    parser.add_argument("--ttl", type=_ttl, action="append", default=[],
                        help="also run with this ttl, in seconds, for caught_elsewhere on every site; can repeat")
    parser.add_argument("--keep-unlisted", action="store_true",
                        help="also run without sharing a stop whose only cause is a path missing from known_paths")
    parser.add_argument("--format", choices=("auto", "caddy", "nginx"), default="auto")
    parser.add_argument("--client-ip-header", default="cf-connecting-ip")
    parser.add_argument("--country-header", default="cf-ipcountry")
    parser.add_argument("--asn-header", default="", help="header that holds the ASN, for logs that record one")
    parser.add_argument("--asn-table", help="table of address ranges and their ASNs, as oluso.replay takes it")
    parser.add_argument("--disguise", choices=DISGUISES, default="none",
                        help="rerun the labeled attacks as a careful attacker with real browser headers")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if any(len(given) < 2 for given in args.site):
        parser.error("--site takes a host, its policy file, and then its logs")
    try:
        sites = [load_site(host, policy) for host, policy, *_ in args.site]
    except (SiteError, PolicyError) as error:
        parser.error(str(error))
    stats: Counter = Counter()
    entries = read_entries([(site.host, given[2:]) for site, given in zip(sites, args.site)], args.log,
                           fmt=args.format, stats=stats, client_ip_header=args.client_ip_header.lower(),
                           country_header=args.country_header.lower(), asn_header=args.asn_header.lower())
    seen = {e.req.host for e in entries}
    for site in sites:
        if site.host not in seen:
            print(f"no requests to {site.host} in the logs; a combined log has to be named in its --site",
                  file=sys.stderr)
    if args.asn_table:
        asns = load_asn_table(args.asn_table, (e.req.ip for e in entries if e.req.asn is None))
        entries = [replace(e, req=replace(e.req, asn=asns[e.req.ip])) if e.req.asn is None and e.req.ip in asns
                   else e for e in entries]
    try:
        report = compare(sites, entries, args.rulepack, args.labels, args.ttl, args.disguise, args.keep_unlisted)
    except SiteError as error:
        parser.error(str(error))
    report.update(unreadable_lines=stats["unreadable"], other_host_lines=stats["other_host"])
    if args.json:
        json.dump(report, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        print_text(report, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
