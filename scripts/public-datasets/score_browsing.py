"""Benign browsing from a capture, judged as if every site it visits ran Oluso with the basic template, untouched.

    PYTHONPATH=../..:. python3 score_browsing.py RULEPACK OUT.json data/*.jsonl.gz [--skip-hosts H,...] [--skip-ips A,...]

Each site gets its own engine and store, as each would in real life. Requests split by client: browsers (by
user agent) and everything else (update agents, certificate checks, libraries). Two destinations nobody would put
Oluso in front of are left out and counted apart: the cloud's instance metadata service and Windows Update.
"""
import argparse
import json
from collections import Counter, defaultdict
from dataclasses import replace

from oluso import templates
from oluso.engine import Engine
from oluso.policy import load_policy
from oluso.replay import _reason_keys
from oluso.rulepack import load_rulepack
from oluso.signals import is_browser_ua
from oluso.store import MemoryStore

import score_web

ap = argparse.ArgumentParser()
ap.add_argument("rulepack")
ap.add_argument("out")
ap.add_argument("data", nargs="+")
ap.add_argument("--skip-hosts", default="", help="comma list: also leave out these hosts and their subdomains")
ap.add_argument("--skip-ips", default="", help="comma list: leave out requests from these addresses")
args = ap.parse_args()
rp = load_rulepack(args.rulepack)
out_path, data = args.out, args.data
skip_ips = {a for a in args.skip_ips.split(",") if a}
policy = replace(load_policy(templates.template("basic")), mode="shadow")
site = {"sign_in": "/login", "session_keys": ["sessionid"], "failure_location": "-"}
LEFT_OUT = ("169.254.169.254", "windowsupdate.com") + tuple(h for h in args.skip_hosts.lower().split(",") if h)
left_out = Counter()
clock = {"now": 0.0}
engines = {}
total, verdicts = Counter(), Counter()
reasons = defaultdict(Counter)
hosts = defaultdict(Counter)
agents = defaultdict(Counter)
senders = defaultdict(Counter)
samples = defaultdict(list)
for e in sorted(score_web.entries(data, site, False), key=lambda e: e.ts):
    host = e.req.host.split(":")[0]
    skip = next((h for h in LEFT_OUT if host == h or host.endswith("." + h)), None)
    if skip is None and e.req.ip in skip_ips:
        skip = e.req.ip
    if skip:
        left_out[skip] += 1
        continue
    clock["now"] = e.ts
    eng = engines.get(e.req.host)
    if eng is None:
        eng = engines[e.req.host] = Engine(policy, rp, store=MemoryStore(), clock=lambda: clock["now"])
    d = eng.decide(e.req)
    eng.record_outcome(e.req, d, e.status)
    kind = "browser" if is_browser_ua(e.req.user_agent) else "other"
    total[kind] += 1
    verdicts[(kind, d.verdict)] += 1
    if d.verdict != "allow":
        reasons[kind].update(_reason_keys(d))
        hosts[kind][e.req.host[:60]] += 1
        agents[kind][e.req.user_agent[:90]] += 1
        senders[kind][e.req.ip] += 1
        if len(samples[kind]) < 12:
            samples[kind].append([e.req.method, e.req.host[:40], e.req.path[:60], e.status, d.verdict, _reason_keys(d)])
report = {"requests": dict(total), "left_out": dict(left_out), "sites": len(engines),
          "verdicts": {f"{k} {v}": n for (k, v), n in sorted(verdicts.items())},
          "flagged_rate": {k: round(sum(n for (kk, v), n in verdicts.items() if kk == k and v != "allow") / total[k], 5)
                           for k in total},
          "reasons": {k: c.most_common(12) for k, c in reasons.items()},
          "flagged_sites": {k: c.most_common(10) for k, c in hosts.items()},
          "flagged_agents": {k: c.most_common(8) for k, c in agents.items()},
          "flagged_senders": {k: len(c) for k, c in senders.items()},
          "samples": samples}
json.dump(report, open(out_path, "w"), indent=1)
print(json.dumps({k: report[k] for k in ("requests", "left_out", "sites", "verdicts", "flagged_rate",
                                         "flagged_senders")}))
for k in report["reasons"]:
    print(k, "reasons:", report["reasons"][k][:8])
    print(k, "agents:", [(a[:70], n) for a, n in report["flagged_agents"][k][:5]])
