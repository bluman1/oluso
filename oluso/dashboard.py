"""oluso-shield dashboard: one HTML page that shows what Oluso decided, built from its event log lines.

    oluso-shield dashboard app.log [more.log ...] [--policy [NAME=]FILE] [--before [NAME=]FILE]
                           [--out oluso-dashboard.html] [--force] [--show-ips] [--max-events 50000]

read() finds Oluso's events in a log. An event is the rest of a line from its first "oluso {", or the rest of a message
field (message, msg, log, text, @message, textPayload) in a JSON log line, the kind a hosting platform exports. It has
to end where the line or the field ends, so a path or user agent that holds text shaped like an event can't add one
from the middle of a line. A log with no such line is read as JSON documents one after another, as an export or
wrangler tail --format json writes them, when it's MAX_DOCUMENT bytes or less. build() turns the events of each app, and its policies, into the page's data, and page()
puts that data into dashboard.html. The page is one file that makes no requests, so it opens offline and sends nothing
anywhere. Addresses and fingerprints stay out of it unless --show-ips is given.

clients/js/src/cli/dashboard.js mirrors this file. Both are held to the cases in tests/dashboard/.
"""
from __future__ import annotations

import json
import os
import re
import sys
from typing import IO, Dict, Iterator, List, Optional

from . import __version__

HERE = os.path.dirname(os.path.abspath(__file__))
MARK = "oluso {"
MAX_LINE = 1_000_000       # bytes in one log line; a longer one is counted and skipped
MAX_DOCUMENT = 64_000_000  # bytes of a log read as JSON documents, when no line of it holds an event
MAX_EVENTS = 50_000        # the newest events the page holds
MAX_TEXT = 200             # characters kept of each text field
MAX_ITEMS = 64             # names kept of each list
MAX_NESTING = 64           # how deep a line's JSON may nest
MAX_DEPTH = 8              # how far into a JSON log line message fields are looked for
SAFE = 2 ** 53             # integers from here on don't survive JavaScript's numbers
MESSAGE_KEYS = ("message", "msg", "log", "text", "@message", "textPayload")
VERDICTS = ("allow", "challenge", "hold", "block")
FIELDS = ["ts", "app", "host", "method", "path", "country", "asn", "route", "action", "verdict", "enforced", "score",
          "signals", "limits", "trust", "policy", "rulepack", "reference", "shadow_rules"]
ADDRESS_FIELDS = ["ip", "fingerprint"]
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
STRINGS = re.compile(r'"(?:[^"\\]|\\[\s\S])*"')
BRACKETS = re.compile(r"[\[\]{}]")
TOKENS = re.compile(r'"(?:[^"\\]|\\[\s\S])*"|[\[\]{}]')
SPACE = re.compile(r"[ \t\n\r]*")


def _file(name: str) -> str:
    with open(os.path.join(HERE, name), encoding="utf-8") as fh:
        return fh.read()


# Finding events

def _not_json(name: str) -> None:
    raise ValueError(name + " isn't JSON")


def _number(text: str):
    """A JSON integer. One too long to be exact in JavaScript is read as a float there, so it is here too: Python
    refuses to read one past 4,300 digits as an int, and JavaScript reads it as Infinity."""
    return int(text) if len(text) <= 18 else float(text)


def _too_deep(text: str) -> bool:
    """Whether text's brackets nest past MAX_NESTING, outside its strings."""
    if text.count("[") + text.count("{") <= MAX_NESTING:
        return False
    depth = 0
    for bracket in BRACKETS.findall(STRINGS.sub("", text)):
        depth += 1 if bracket in "[{" else -1
        if depth > MAX_NESTING:
            return True
    return False


def _json(text: str):
    """text read as JSON, or None. NaN and Infinity aren't JSON, and nesting past MAX_NESTING isn't read, so both
    commands give up on the same lines."""
    if _too_deep(text):
        return None
    try:
        return json.loads(text, parse_constant=_not_json, parse_int=_number)
    except (ValueError, RecursionError):
        return None


def _event_in(text: str) -> Optional[dict]:
    """The event that text ends with, from its first "oluso {", or None."""
    at = text.find(MARK)
    if at < 0:
        return None
    value = _json(text[at + len(MARK) - 1:])
    return value if isinstance(value, dict) else None


def _messages(value, depth: int = 0) -> Iterator[str]:
    """The strings in a JSON log line's message fields, in the order the line has them."""
    if depth > MAX_DEPTH:
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if key in MESSAGE_KEYS and isinstance(item, str):
                yield item
            elif key in MESSAGE_KEYS and isinstance(item, list):
                for part in item:
                    if isinstance(part, str):
                        yield part
                    else:
                        yield from _messages(part, depth + 1)
            else:
                yield from _messages(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            yield from _messages(item, depth + 1)


def events_in(line: str) -> List[dict]:
    """The events one log line holds."""
    found = _event_in(line)
    if found is not None:
        return [found]
    if MARK not in line or not line.lstrip(" \t").startswith(("{", "[")):
        return []
    record = _json(line)
    if not isinstance(record, (dict, list)):
        return []
    return [event for event in map(_event_in, _messages(record)) if event is not None]


def documents(text: str) -> Optional[list]:
    """The JSON values text holds one after another, objects and arrays with only whitespace between them, or None
    when it holds something else."""
    pieces, depth, start, end = [], 0, 0, 0
    for match in TOKENS.finditer(text):
        token = match.group()
        if token in ("[", "{"):
            if depth == 0:
                if not SPACE.fullmatch(text, end, match.start()):
                    return None
                start = match.start()
            depth += 1
        elif token in ("]", "}"):
            depth -= 1
            if depth < 0:
                return None
            if depth == 0:
                end = match.end()
                pieces.append(text[start:end])
        elif depth == 0:
            return None
    if depth or not SPACE.fullmatch(text, end):
        return None
    return [value for value in map(_json, pieces) if value is not None]


def lines(stream: IO[bytes], skipped: Dict[str, int]) -> Iterator[tuple]:
    """The lines of a binary stream, each read as UTF-8 on its own, with its size in bytes. A line past MAX_LINE
    bytes is counted in skipped["too_long"] and left out. A byte order mark at the start is dropped."""
    first = True
    while True:
        line = stream.readline(MAX_LINE + 1)
        if not line:
            return
        if len(line) > MAX_LINE and not line.endswith(b"\n"):
            skipped["too_long"] += 1
            while line and not line.endswith(b"\n"):
                line = stream.readline(MAX_LINE + 1)
            first = False
            continue
        text = line.rstrip(b"\n").decode("utf-8", "replace")
        if first and text.startswith("\ufeff"):
            text = text[1:]
        first = False
        yield text, len(line)


def read(stream: IO[bytes]) -> dict:
    """The events in a log, how many lines it has, and how many were too long to read."""
    skipped = {"too_long": 0}
    events, count, kept, size, whole = [], 0, [], 0, None
    for line, length in lines(stream, skipped):
        count += 1
        events += events_in(line)
        # Kept in case no line holds an event and the log is JSON documents, until it can't be.
        if whole is None and line.strip(" \t\r"):
            whole = line.lstrip(" \t\r").startswith(("{", "["))
        size += length
        if whole is not False and not events and not skipped["too_long"] and size <= MAX_DOCUMENT:
            kept.append(line)
        else:
            whole, kept = False, []
    if whole and not events:
        for value in documents("\n".join(kept)) or []:
            events += [event for event in map(_event_in, _messages(value)) if event is not None]
    return {"events": events, "lines": count, "too_long": skipped["too_long"]}


# Turning events into the page's rows

def _text(value) -> Optional[str]:
    return value[:MAX_TEXT] if isinstance(value, str) else None


def _whole(value) -> Optional[int]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float):
        if not value.is_integer():
            return None
        value = int(value)
    return value if -SAFE < value < SAFE else None


def _names(value) -> List[str]:
    return [item[:MAX_TEXT] for item in value if isinstance(item, str)][:MAX_ITEMS] if isinstance(value, list) else []


def _ms(value) -> Optional[int]:
    """A time in seconds, as whole milliseconds."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value < 1e11:
        return None
    return int(value * 1000 + 0.5)


def row(event: dict, app: int, show_ips: bool) -> Optional[list]:
    """An event as the page's row, or None when it isn't one of Oluso's: it needs a time and a verdict."""
    ts, verdict = _ms(event.get("ts")), event.get("verdict")
    if ts is None or verdict not in VERDICTS:
        return None
    out = [ts, app, _text(event.get("host")), _text(event.get("method")), _text(event.get("path")),
           _text(event.get("country")), _whole(event.get("asn")), _text(event.get("route")), _text(event.get("action")),
           verdict, event.get("enforced") is True, _whole(event.get("score")), _names(event.get("signals")),
           _names(event.get("limits")), _whole(event.get("trust")), _text(event.get("policy")),
           _text(event.get("rulepack")), _text(event.get("reference")), _names(event.get("shadow_rules"))]
    if show_ips:
        out += [_text(event.get("ip")), _text(event.get("fingerprint"))]
    return out


def _ascii(value) -> str:
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"))


def build(apps: List[dict], show_ips: bool = False, max_events: int = MAX_EVENTS) -> dict:
    """The page's data. Each app has a name, the read() of its log, and the text of its policy and of an earlier one
    (policy and before, or None), with policy_file and before_file naming them."""
    rows = []
    for index, app in enumerate(apps):
        for event in app["log"]["events"]:
            made = row(event, index, show_ips)
            if made is not None:
                rows.append(made)
    # By time, then by the row itself, so events at the same moment come out in one order in both commands.
    rows.sort(key=lambda item: (item[0], _ascii(item)))
    return {
        "version": __version__,
        "show_ips": show_ips,
        "fields": FIELDS + (ADDRESS_FIELDS if show_ips else []),
        "found": len(rows),
        "apps": [{"name": app["name"], "lines": app["log"]["lines"], "too_long": app["log"]["too_long"],
                  "policy": app.get("policy"), "policy_file": app.get("policy_file"),
                  "before": app.get("before"), "before_file": app.get("before_file")} for app in apps],
        "reasons": json.loads(_file("reasons.json")),
        "rows": rows[-max_events:] if max_events > 0 else [],
    }


def embed(data: dict) -> str:
    """data as JSON that can sit inside a script element: ASCII, with no <, >, or & a browser could read as markup."""
    return _ascii(data).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def page(data: dict, template: Optional[str] = None) -> str:
    """The dashboard: dashboard.html, or template, with data in it."""
    before, mark, after = (template if template is not None else _file("dashboard.html")).partition("__OLUSO_DATA__")
    if not mark or "__OLUSO_DATA__" in after:
        raise ValueError("dashboard.html needs one __OLUSO_DATA__")
    return before + embed(data) + after


# The command

def add_options(parser) -> None:
    parser.add_argument("logs", nargs="+", metavar="LOG",
                        help="a log file with Oluso's event lines, - for standard input, or NAME=FILE to name the app")
    parser.add_argument("--policy", action="append", default=[], metavar="[NAME=]FILE",
                        help="the app's policy, to show its routes and modes")
    parser.add_argument("--before", action="append", default=[], metavar="[NAME=]FILE",
                        help="an earlier policy, to show what changed since")
    parser.add_argument("--out", default="oluso-dashboard.html", help="file to write; oluso-dashboard.html by default")
    parser.add_argument("--force", action="store_true", help="replace the file if it exists")
    parser.add_argument("--show-ips", action="store_true", help="keep addresses and fingerprints in the page")
    parser.add_argument("--max-events", type=int, default=MAX_EVENTS, help="the newest events to keep")


def _named(value: str):
    """NAME and FILE from NAME=FILE, unless value is a file itself; otherwise no name, and value as the file."""
    name, eq, rest = value.partition("=")
    if eq and NAME.fullmatch(name) and not os.path.exists(value):
        return name, rest
    return None, value


def _policy_text(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    if not isinstance(_json(text), dict):
        raise ValueError(f"{path} isn't a JSON policy")
    return text


def _app_name(path: str) -> str:
    if path == "-":
        return "stdin"
    base = os.path.basename(path)
    for end in (".log", ".jsonl", ".json", ".txt"):
        if base.endswith(end) and len(base) > len(end):
            return base[:-len(end)]
    return base


def gather(logs: List[str], policies: List[str], befores: List[str], stdin: IO[bytes]) -> List[dict]:
    """The apps the command's arguments name, with their logs read and their policies loaded."""
    if [_named(given)[1] for given in logs].count("-") > 1:
        raise ValueError("standard input can be read once")
    apps = []
    for given in logs:
        name, path = _named(given)
        name = name or _app_name(path)
        if any(app["name"] == name for app in apps):
            raise ValueError(f"two logs are named {name}; name them with NAME=FILE")
        if path == "-":
            log = read(stdin)
        else:
            with open(path, "rb") as fh:
                log = read(fh)
        apps.append({"name": name, "log": log, "policy": None, "policy_file": None, "before": None,
                     "before_file": None})
    names = [app["name"] for app in apps]
    for option, key, values in (("--policy", "policy", policies), ("--before", "before", befores)):
        for given in values:
            name, path = _named(given)
            if name is not None and name not in names:
                raise ValueError(f"{option} {given}: no log is named {name}")
            if name is None and len(apps) > 1:
                raise ValueError(f"{option} {given}: name the app, as NAME=FILE, when there are several logs")
            app = apps[names.index(name)] if name else apps[0]
            if app[key] is not None:
                raise ValueError(f"{option} given twice for {app['name']}")
            app[key], app[key + "_file"] = _policy_text(path), os.path.basename(path)
    return apps


def command(args, stdin: Optional[IO[bytes]] = None) -> int:
    if os.path.exists(args.out) and not args.force:
        print(f"dashboard: {args.out} already exists; add --force to replace it", file=sys.stderr)
        return 1
    apps = gather(args.logs, args.policy, args.before, stdin if stdin is not None else sys.stdin.buffer)
    data = build(apps, args.show_ips, args.max_events)
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(page(data))
    kept, found = len(data["rows"]), data["found"]
    print(f"wrote {args.out}: {kept:,} decisions" + (f", the newest of {found:,}" if kept < found else ""))
    long = sum(app["log"]["too_long"] for app in apps)
    if long:
        print(f"skipped {long:,} lines longer than {MAX_LINE:,} bytes")
    if not found:
        print("found no Oluso events; Oluso logs a line for each request it flags")
    return 0
