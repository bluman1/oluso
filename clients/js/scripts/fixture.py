"""What the scripts that write test fixtures from Python share.

A fixture is committed, so nothing of the machine it was made on may reach it. Import this before oluso: it takes every
OLUSO_* variable out of the environment, where a real secret could sit, and write refuses output that holds one's
value.
"""
import gzip
import json
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
FIXTURES = os.path.join(ROOT, "clients", "js", "test", "fixtures")
sys.path.insert(0, ROOT)

INHERITED = {name: os.environ.pop(name) for name in list(os.environ) if name.upper().startswith("OLUSO_")}


def leaked(text: str) -> list:
    """The inherited variables whose value, as it is, as JSON writes it, or in hex, is in text."""
    return sorted(name for name, value in INHERITED.items() if value and any(
        form in text for form in (value, json.dumps(value)[1:-1], value.encode("utf-8", "surrogateescape").hex())))


def write(path: str, data: dict) -> None:
    text = json.dumps(data, separators=(",", ":"))
    names = leaked(text)
    if names:
        sys.exit(f"not written: the fixture holds the value of {', '.join(names)} from this machine's environment")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh, gzip.GzipFile("", "wb", fileobj=fh, mtime=0) as packed:
        packed.write(text.encode())
    print(f"{path}: {os.path.getsize(path) // 1024} KB")
