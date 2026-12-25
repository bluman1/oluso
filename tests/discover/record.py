"""Records what the Python commands produce, for the JavaScript ones to be held to, and writes the files that are
made from other files.

- tests/discover/expected/: what init finds in each app in tests/discover/apps/.
- clients/js/src/cli/data.js: the tables and policy parts the JavaScript init reads.
- oluso/reasons.json: what each check means, from the table in docs/how-it-works.md, for the dashboard.
- oluso/dashboard.html: the hash of its script, which its Content-Security-Policy names.
- clients/js/src/cli/page.js: the dashboard page and reasons.json, for the JavaScript dashboard.
- tests/dashboard/expected/: what the dashboard builds from each case in tests/dashboard/cases.json.

    python -m tests.discover.record            rewrite them all
    python -m tests.discover.record --check    say which files would change, and change nothing
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys

from oluso import customize, discover
from oluso.templates import TEMPLATES, template
from tests import dashboard as dashboard_cases

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..", "..")
APPS = os.path.join(HERE, "apps")
EXPECTED = os.path.join(HERE, "expected")
MODULE = os.path.join(ROOT, "clients", "js", "src", "cli", "data.js")
PAGE_MODULE = os.path.join(ROOT, "clients", "js", "src", "cli", "page.js")
DOCS = os.path.join(ROOT, "docs", "how-it-works.md")
REASONS = os.path.join(ROOT, "oluso", "reasons.json")
TEMPLATE = os.path.join(ROOT, "oluso", "dashboard.html")
# Limits the engine adds itself, which no policy describes.
ENGINE_LIMITS = {
    "probe-limit": "Several requests from one address or session in an hour each carried an attack signal.",
}


def module_text() -> str:
    """The JavaScript module with what the Python command reads: discover.json, the policy parts, the templates, and
    the rule pack init --rulepack writes."""
    parts = [
        ("DATA", discover.DATA),
        ("CATALOG", discover.catalog()),
        ("TEMPLATES", [[name, summary, template(name)] for name, (summary, _) in TEMPLATES.items()]),
        ("NEW_PACK", customize.new_pack()),
    ]
    return ("// Written by python -m tests.discover.record from oluso/discover.json, oluso/templates.py, and the rule "
            "packs:\n// change those, not this file.\n"
            + "".join(f"export const {name} = {json.dumps(value, indent=1, ensure_ascii=False)};\n"
                      for name, value in parts))


def reasons(docs: str) -> dict:
    """What each check means: the first sentence of its row in the signal table, up to any colon, without code
    marks."""
    out = {}
    for line in docs.splitlines():
        found = re.match(r"^\| `([a-z_]+)` \| [^|]+ \| (.*) \|$", line)
        if not found:
            continue
        text = found.group(2).replace("`", "").replace("\\|", "|")
        first = re.match(r"(.*?[.!?])(?:\s|$)", text)
        sentence = first.group(1) if first else text
        out[found.group(1)] = sentence.split(": ")[0] + "." if ": " in sentence else sentence
    out.update(ENGINE_LIMITS)
    return out


def script_hash(page: str) -> str:
    """The Content-Security-Policy hash of the page's one inline script."""
    scripts = re.findall(r"<script>(.*?)</script>", page, re.S)
    if len(scripts) != 1:
        raise ValueError("dashboard.html needs one inline script")
    return base64.b64encode(hashlib.sha256(scripts[0].encode("utf-8")).digest()).decode()


def with_hash(page: str) -> str:
    text, count = re.subn(r"'sha256-[^']*'", f"'sha256-{script_hash(page)}'", page)
    if count != 1:
        raise ValueError("dashboard.html needs one script hash in its Content-Security-Policy")
    return text


def page_module(page: str, table: dict) -> str:
    return ("// Written by python -m tests.discover.record from oluso/dashboard.html and oluso/reasons.json: change "
            "those, not this file.\n"
            f"export const TEMPLATE = {json.dumps(page, ensure_ascii=False)};\n"
            f"export const REASONS = {json.dumps(table, indent=1, ensure_ascii=False)};\n")


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _write(path: str, text: str, check: bool) -> bool:
    """Writes text to path unless it's there already or check is set; whether the file changes."""
    try:
        with open(path, encoding="utf-8") as fh:
            if fh.read() == text:
                return False
    except OSError:
        pass
    if not check:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
    return True


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m tests.discover.record")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    os.makedirs(EXPECTED, exist_ok=True)
    changed = []
    for name in sorted(os.listdir(APPS)):
        if not os.path.isdir(os.path.join(APPS, name)):
            continue
        text = json.dumps(discover.record(os.path.join(APPS, name)), indent=1, ensure_ascii=False) + "\n"
        if _write(os.path.join(EXPECTED, name + ".json"), text, args.check):
            changed.append(name)
    if _write(MODULE, module_text(), args.check):
        changed.append("data.js")
    table = reasons(_read(DOCS))
    if _write(REASONS, json.dumps(table, indent=1, ensure_ascii=False) + "\n", args.check):
        changed.append("reasons.json")
    page = with_hash(_read(TEMPLATE))
    if _write(TEMPLATE, page, args.check):
        changed.append("dashboard.html")
    if _write(PAGE_MODULE, page_module(page, table), args.check):
        changed.append("page.js")
    for case in dashboard_cases.cases():
        text = json.dumps(dashboard_cases.run(case, page, table), indent=1) + "\n"
        if _write(os.path.join(dashboard_cases.EXPECTED, case["name"] + ".json"), text, args.check):
            changed.append("dashboard " + case["name"])
    print(("would change: " if args.check else "changed: ") + (", ".join(changed) or "nothing"))
    return 1 if args.check and changed else 0


if __name__ == "__main__":
    sys.exit(main())
