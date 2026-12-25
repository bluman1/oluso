"""Replay HTTP requests pulled from a capture (pcap_http.py output) through Oluso, and score them against labels.

    PYTHONPATH=../..:. python3 score_web.py --labels labels-cse-cic-ids2018-web.json --setup adopter \
        --rulepack rulepack-2018.json data/*.jsonl.gz

Setups, each the basic template from `python -m oluso init --template basic`:
  untouched  the template as it ships: no app knowledge at all
  adopter    the two edits the template asks for: the sign-in path and the session cookie
  outcomes   adopter, plus failed sign-ins reported to Oluso, as the template asks when the form doesn't answer 401
"""
import argparse
import base64
import gzip
import json
import sys

from oluso import templates
from oluso.replay import Entry, replay
from oluso.request import Request, split_target


def policy_for(setup, site):
    p = templates.template("basic")
    p["version"] = f"basic-template-{setup}"
    if setup in ("adopter", "outcomes"):
        for route in p["routes"]:
            if route["name"] == "sign-in":
                route["path_prefix"] = site["sign_in"]
        p["session_keys"] = site["session_keys"]
    return p


def entries(paths, site, outcomes, only_hosts=()):
    for path_ in paths:
        for line in gzip.open(path_, "rt", encoding="utf-8"):
            r = json.loads(line)
            q = r["request"]
            if only_hosts and q["host"].lower().split(":")[0] not in only_hosts:
                continue
            headers = {k.lower(): v[0] for k, v in q["headers"].items() if v}
            path, query, fragment = split_target(q["uri"])
            body = base64.b64decode(r["body_b64"]) if "body_b64" in r else b""
            status = r["status"]
            if (outcomes and q["method"] == "POST" and path == site["sign_in"] and status in (200, 302)
                    and (r.get("resp_location") or "").split("?")[0].endswith(site["failure_location"])):
                status = 401  # the adopter reports the failure; a 401 is how replay hears it
            req = Request.build(q["method"], q["host"], path, headers, query=query, ip=q["client_ip"], ts=r["ts"],
                                scheme="http", fragment=fragment, body=body,
                                body_complete=r.get("body_len", len(body)) <= len(body))
            yield Entry(r["ts"], req, status)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("data", nargs="+")
    ap.add_argument("--labels", required=True)
    ap.add_argument("--setup", choices=("untouched", "adopter", "outcomes"), default="adopter")
    ap.add_argument("--site", default='{"sign_in": "/DVWA/login.php", "session_keys": ["PHPSESSID"], '
                                      '"failure_location": "login.php"}')
    ap.add_argument("--asn-table")
    ap.add_argument("--rulepack")
    ap.add_argument("--out")
    ap.add_argument("--only-hosts", default="", help="comma list: score requests to these hosts only")
    args = ap.parse_args()
    site = json.loads(args.site)
    only = tuple(h for h in args.only_hosts.lower().split(",") if h)
    report = replay([], policy_for(args.setup, site), labels=args.labels,
                    entries=sorted(entries(args.data, site, args.setup == "outcomes", only), key=lambda e: e.ts),
                    asn_table=args.asn_table, rulepack=args.rulepack)
    report["setup"] = args.setup
    report["asn_table"] = bool(args.asn_table)
    if args.out:
        json.dump(report, open(args.out, "w"), indent=1, default=list)
    print(f"setup {args.setup}, rule pack {report['rulepack']}: {report['requests']:,} requests, network owners known {report['asn_known']}")
    for name, item in report["labels"].items():
        if item["kind"] == "attack":
            print(f"  attack {name}: caught {item['caught']:,} of {item['requests']:,} ({(item['catch_rate'] or 0):.1%}),"
                  f" first at request {item['first_caught_at_request']}, verdicts {item['verdicts']}")
            print(f"      reasons {item['top_reasons'][:5]}")
        else:
            print(f"  {item['kind']} {name}: flagged {item['flagged']:,} of {item['requests']:,}, verdicts {item['verdicts']}")
    print(f"  unlabeled: {report['unlabeled']}")


if __name__ == "__main__":
    main()
