"""Score a large capture through Oluso without holding it in memory: requests stream through a reorder buffer
(time order to within the buffer) into one engine, and only counts are kept.

    PYTHONPATH=../..:. python3 score_floods.py LABELS RULEPACK OUT.json [--asn-table T] data...
"""
import argparse, gzip, heapq, json
from collections import Counter, defaultdict
from dataclasses import replace
from oluso.engine import Engine
from oluso.policy import load_policy
from oluso.replay import _reason_keys, load_asn_table, load_labels
from oluso.rulepack import load_rulepack
from oluso.store import MemoryStore
import score_web

ap = argparse.ArgumentParser()
ap.add_argument("labels"); ap.add_argument("rulepack"); ap.add_argument("out"); ap.add_argument("data", nargs="+")
ap.add_argument("--asn-table"); ap.add_argument("--setup", default="untouched")
args = ap.parse_args()
site = {"sign_in": "/DVWA/login.php", "session_keys": ["PHPSESSID"], "failure_location": "login.php"}
labels = load_labels(args.labels)
rp = load_rulepack(args.rulepack)
policy = replace(load_policy(score_web.policy_for(args.setup, site)), mode="shadow")
asns = {}
if args.asn_table:
    ips = set()
    for p in args.data:
        for line in gzip.open(p, "rt"):
            ips.add(json.loads(line)["request"]["client_ip"])
    asns = load_asn_table(args.asn_table, ips)
clock = {"now": 0.0}
eng = Engine(policy, rp, store=MemoryStore(), clock=lambda: clock["now"])
stats = defaultdict(lambda: {"requests": 0, "verdicts": Counter(), "reasons": Counter(), "first_caught_at": None,
                             "first_ts": None, "first_caught_ts": None, "per_minute_caught": Counter(),
                             "per_minute": Counter()})
late = 0
last = 0.0
def judge(e):
    global late, last
    if e.ts < last:
        late += 1
    last = max(last, e.ts)
    if e.req.ip in asns:
        e = replace(e, req=replace(e.req, asn=asns[e.req.ip]))
    clock["now"] = e.ts
    d = eng.decide(e.req)
    eng.record_outcome(e.req, d, e.status)
    names = [l.name for l in labels if l.matches(e)] or ["(unlabeled)"]
    for name in names:
        s = stats[name]
        s["requests"] += 1
        s["verdicts"][d.verdict] += 1
        if s["first_ts"] is None:
            s["first_ts"] = e.ts
        minute = int((e.ts - s["first_ts"]) // 60)
        s["per_minute"][minute] += 1
        if d.verdict != "allow":
            s["reasons"].update(_reason_keys(d))
            s["per_minute_caught"][minute] += 1
            if s["first_caught_at"] is None:
                s["first_caught_at"], s["first_caught_ts"] = s["requests"], e.ts
heap, seq = [], 0
for e in score_web.entries(args.data, site, False):
    seq += 1
    heapq.heappush(heap, (e.ts, seq, e))
    if len(heap) > 20000:
        judge(heapq.heappop(heap)[2])
while heap:
    judge(heapq.heappop(heap)[2])
out = {"policy": policy.version, "rulepack": rp.label, "asn_table": bool(args.asn_table), "out_of_order": late,
       "labels": {}}
for name, s in stats.items():
    caught = s["requests"] - s["verdicts"]["allow"]
    out["labels"][name] = {"requests": s["requests"], "caught": caught,
                           "rate": round(caught / s["requests"], 5) if s["requests"] else None,
                           "verdicts": dict(s["verdicts"]), "first_caught_at_request": s["first_caught_at"],
                           "seconds_to_first_catch": round(s["first_caught_ts"] - s["first_ts"], 1)
                           if s["first_caught_ts"] else None,
                           "reasons": s["reasons"].most_common(8),
                           "first_minutes": [(m, s["per_minute"][m], s["per_minute_caught"][m]) for m in range(6)]}
json.dump(out, open(args.out, "w"), indent=1)
print(f"{policy.version} rule pack {rp.label} asn {bool(args.asn_table)}; out of order {late}")
for name, item in out["labels"].items():
    print(f"  {name}: caught {item['caught']:,} of {item['requests']:,} ({(item['rate'] or 0):.2%}), first at request "
          f"{item['first_caught_at_request']} ({item['seconds_to_first_catch']} s); {item['verdicts']}")
    print(f"      reasons {item['reasons'][:5]}; first minutes (minute, requests, caught) {item['first_minutes'][:4]}")
