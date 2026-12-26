"""Builds vectors.json: hooks, a run of engine events, and the alerts each hook sends, from the Python code.

The JavaScript engine's alerts must match them (clients/js/test/alerts.test.js). Rebuild after a deliberate change:

    python -m tests.alerts.build
"""
from __future__ import annotations

import json
import os

from oluso.alerts import dumps, load_alerts, render, signature

HERE = os.path.dirname(os.path.abspath(__file__))
PATH = os.path.join(HERE, "vectors.json")

ENV = {"SIEM_TOKEN": "token-for-tests", "PD_KEY": "0123456789abcdef0123456789abcdef"}
SETTINGS = {"hooks": [
    {"name": "ops", "type": "webhook", "url": "https://hooks.example.com/services/T0/B0/X", "format": "slack"},
    {"name": "siem", "type": "webhook", "url": "https://siem.example.com/ingest", "format": "ocsf",
     "headers": {"Authorization": "Bearer ${SIEM_TOKEN}"}, "secret": "secret-for-tests",
     "hosts": ["app.example.com"]},
    {"name": "pager", "type": "webhook", "format": "pagerduty", "routing_key": "${PD_KEY}",
     "verdicts": ["block", "hold"], "shadow": False, "cooldown_sec": 600},
    {"name": "raw", "type": "jsonl", "path": "stdout", "routes": ["login"], "cooldown_sec": 0},
    # One alert a minute: shadow and challenge alerts get none of their own, and the rest wait to be named together.
    {"name": "capped", "type": "jsonl", "path": "stdout", "format": "slack", "max_per_minute": 1, "cooldown_sec": 0},
    {"name": "capped-raw", "type": "jsonl", "path": "stdout", "max_per_minute": 1, "cooldown_sec": 0},
    {"name": "capped-pager", "type": "webhook", "format": "pagerduty", "routing_key": "${PD_KEY}", "max_per_minute": 1,
     "cooldown_sec": 0},
]}


def event(ts, ip, verdict="block", enforced=True, host="app.example.com", route="login", limits=("login-ip-pace",),
          signals=(), reference=None, path="/login", method="POST"):
    return {"ts": ts, "reference": reference or f"ref-{int(ts * 1000)}", "host": host, "method": method,
            "path": path, "ip": ip, "country": "NL", "asn": 64500, "route": route, "action": route,
            "verdict": verdict, "enforced": enforced, "score": 60, "signals": list(signals), "limits": list(limits),
            "trust": "anonymous", "fingerprint": "fp-test", "policy": "test-policy 1", "rulepack": "default 1",
            "rulepack_digest": "0123456789ab", "passable": verdict == "challenge"}


EVENTS = [
    event(1798300000.25, "198.51.100.1"),
    event(1798300010.5, "198.51.100.2"),
    event(1798300020.75, "198.51.100.1"),
    event(1798300400.125, "198.51.100.3"),
    event(1798300401.0, "203.0.113.9", verdict="challenge", enforced=False, host="api.example.com", route=None,
          limits=(), signals=("headless_ua", "missing_client_hints"), path="/v1/catalog", method="GET"),
    event(1798300402.5, "203.0.113.10", verdict="hold", route="checkout", limits=(), signals=("card_testing",),
          path="/checkout"),
    event(1798300403.0, "203.0.113.11", verdict="allow", route="login", limits=(), signals=()),
    event(1798301030.0, "198.51.100.4"),
]
CLOCK = 1798301040


def build() -> dict:
    hooks = load_alerts(SETTINGS, ENV.get)
    sent = []
    for index, item in enumerate(EVENTS):
        for hook in hooks:  # as the Alerter does: the held-back alert first, then the event's own
            for alert in (hook.digest(float(item["ts"])), hook.take(item)):
                if alert is None:
                    continue
                body = render(hook, alert)
                out = {"event": index, "hook": hook.name, "body": body, "headers": dict(hook.headers)}
                if hook.secret:
                    out["signature"] = signature(hook.secret, CLOCK, dumps(body))
                sent.append(out)
    return {"settings": SETTINGS, "env": ENV, "clock": CLOCK, "events": EVENTS, "sent": sent,
            "signature": {"secret": "secret-for-tests", "t": CLOCK, "body": '{"a":1,"text":"caf\u00e9"}',
                          "header": signature("secret-for-tests", CLOCK, '{"a":1,"text":"caf\u00e9"}'.encode())}}


if __name__ == "__main__":
    with open(PATH, "w", encoding="utf-8") as fh:
        json.dump(build(), fh, indent=1, ensure_ascii=False)
        fh.write("\n")
    print(f"wrote {PATH}")
