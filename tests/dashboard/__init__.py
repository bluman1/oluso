"""The dashboard's sample logs and cases. Each case in cases.json names logs, policies, and options; expected/ holds
what the Python command builds from them, for the JavaScript one to be held to. python -m tests.discover.record
writes expected/."""
from __future__ import annotations

import hashlib
import io
import json
import os

from oluso import dashboard

HERE = os.path.dirname(os.path.abspath(__file__))
EXPECTED = os.path.join(HERE, "expected")


def cases() -> list:
    with open(os.path.join(HERE, "cases.json"), encoding="utf-8") as fh:
        return json.load(fh)


def _args(pairs: list) -> list:
    return [f"{name}={os.path.join(HERE, file)}" if name else os.path.join(HERE, file) for name, file in pairs]


def digest(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def run(case: dict, template: str = None, reasons: dict = None) -> dict:
    """What the command builds for a case: its data, with each policy's text as a digest, and the page's digest.
    The version is set to 0, so a release doesn't change the record."""
    apps = dashboard.gather(_args(case["logs"]), _args(case.get("policy", [])), _args(case.get("before", [])),
                            io.BytesIO())
    data = dashboard.build(apps, case.get("show_ips", False), case.get("max_events", dashboard.MAX_EVENTS))
    data["version"] = "0"
    if reasons is not None:
        data["reasons"] = reasons
    page = dashboard.page(data, template)
    out = {key: value for key, value in data.items() if key not in ("version", "reasons")}
    out["apps"] = [dict(app, policy=app["policy"] and digest(app["policy"]),
                        before=app["before"] and digest(app["before"])) for app in data["apps"]]
    out["page"] = digest(page)
    return out
