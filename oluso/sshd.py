"""SSH sign-in logs: read what sshd wrote, and judge it with the same engine, policy, and limits as web traffic.

    python -m oluso init --template ssh --out ssh-policy.json
    python -m oluso ssh /var/log/auth.log --policy ssh-policy.json [--follow] [--hooks alerts.json] > ssh-events.log
    journalctl -u ssh -o json --since today | python -m oluso ssh - --policy ssh-policy.json
    python -m oluso blocklist ssh-events.log --min-blocks 1 --format ipset --set-name oluso-ssh
    python -m oluso.replay auth.log --format sshd --policy ssh-policy.json --labels labels.json

Each connection becomes events of four kinds: attempt (a try to sign in that failed), accepted, probe (something
that isn't an SSH client, or garbage at the protocol level), and left (a connection that closed before it tried to
sign in). Each becomes a request to a path under /ssh/, so a policy routes and limits it as it would any other
route. The username goes in the key user, so limits count it, and events hold only its salted hash.

Oluso reads the log; it doesn't hold a connection. Turn its blocks into a firewall list with the blocklist command.

sshd writes the address it connected to, and the username as the client sent it. A username can hold anything, such
as text that looks like " from 198.51.100.7 port 22", so the reader takes the address sshd itself put at the end of
the line, and keeps only addresses, never names a client could have chosen through reverse DNS. Some lines carry the
client's text on both sides of the address, such as a certificate's ID after it; a line that reads with two different
addresses is skipped.
"""
from __future__ import annotations

import gzip
import ipaddress
import json
import os
import re
import sys
import time
from collections import Counter, OrderedDict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone, tzinfo
from typing import IO, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple

from .request import Request, clean_ip

PROGRAMS = frozenset({"sshd", "sshd-session", "sshd-auth"})
KINDS = ("attempt", "accepted", "probe", "left")
PATHS = {"attempt": "/ssh/attempt", "accepted": "/ssh/accepted", "probe": "/ssh/probe", "left": "/ssh/left"}
STATUS = {"attempt": 401, "accepted": 200, "probe": 0, "left": 0}
UNKNOWN_USER = "unknown_user"  # the outcome for a user sshd doesn't have, when the policy declares it
DEFAULT_HOST = "ssh"
MAX_CONNECTIONS = 100_000
TRAILING = 5.0  # seconds: the lines sshd writes as a connection closes come together
GRACE = 600.0  # seconds: longer than sshd gives a client to sign in (LoginGraceTime, 120 by default)

MONTHS = {name: n for n, name in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct",
                                            "Nov", "Dec"), start=1)}
_HEAD = r"(?P<host>\S+) (?P<prog>[A-Za-z0-9_.-]+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)"
_CLASSIC = re.compile(r"(?P<mon>[A-Z][a-z]{2}) {1,2}(?P<day>\d{1,2}) (?P<h>\d\d):(?P<m>\d\d):(?P<s>\d\d)(?:\.\d+)? "
                      + _HEAD)
_ISO = re.compile(r"(?P<date>\d{4}-\d\d-\d\d)T(?P<time>\d\d:\d\d:\d\d)(?:\.(?P<frac>\d+))?"
                  r"(?P<zone>Z|[+-]\d\d:?\d\d)? " + _HEAD)
_HOST = re.compile(r"[a-z0-9][a-z0-9.-]{0,252}")
_REPEATED = re.compile(r"message repeated (?P<n>\d+) times: \[ ?(?P<msg>.*)\]")

# The address sshd puts last in the line. A username sits before it, so the patterns take the username greedily:
# whatever a client sends as its name, the address and port that follow it are the ones sshd wrote.
_ADDR = r"(?P<ip>[0-9A-Fa-f:.]+) port (?P<port>\d+)"
_ADDR_PORT_OPTIONAL = r"(?P<ip>[0-9A-Fa-f:.]+)(?: port (?P<port>\d+))?"
_WHO = r"(?P<who>authenticating|invalid) user (?P<user>.*)"

_TAIL = r"(?: ssh2(?:: .*)?)?"  # after the address: the protocol, then what sshd adds, such as the key's fingerprint
# (kind, whether the line closes the connection, pattern). A None kind closes it and adds nothing: sshd follows it with
# the line that says whether the client had tried to sign in.
_PATTERNS_TEXT = (
    ("invalid", False, r"Invalid user (?P<user>.*) from " + _ADDR_PORT_OPTIONAL),
    ("failed", False, r"Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>.*) from " + _ADDR_PORT_OPTIONAL
     + _TAIL),
    ("closed", True, r"Connection (?:closed|reset) by " + _WHO + " " + _ADDR + r" \[preauth\]"),
    ("closed", True, r"Disconnected from " + _WHO + " " + _ADDR + r" \[preauth\]"),
    ("closed", True, r"Disconnecting " + _WHO + " " + _ADDR + r": Too many authentication failures \[preauth\]"),
    ("closed", True, r"maximum authentication attempts exceeded for (?P<invalid>invalid user )?(?P<user>.*) from "
     + _ADDR + r" ssh2 \[preauth\]"),
    ("closed", False, r"User (?P<user>.*) from " + _ADDR_PORT_OPTIONAL + r" not allowed because .*"),
    ("accepted", False, r"Accepted (?P<method>\S+) for (?P<user>.*) from " + _ADDR_PORT_OPTIONAL + _TAIL),
    ("probe", True, r"banner exchange: Connection from " + _ADDR + r": .*"),
    ("probe", True, r"Bad protocol version identification '.*' from " + _ADDR_PORT_OPTIONAL),
    ("probe", True, r"Protocol major versions differ for " + _ADDR + r": .*"),
    ("probe", True, r"ssh_dispatch_run_fatal: Connection from " + _ADDR + r": (?:message authentication code "
     r"incorrect|incorrect signature|invalid format|error in libcrypto|Connection corrupted)(?: \[preauth\])?"),
    # A client that can't agree on algorithms, such as an old deploy tool's, is a client: it left before it tried.
    ("left", True, r"Unable to negotiate with " + _ADDR + r": no matching .*"),
    ("left", True, r"Connection (?:closed|reset) by " + _ADDR + r"(?: \[preauth\])?"),
    ("left", True, r"Disconnected from " + _ADDR + r"(?: \[preauth\])?"),
    (None, True, r"Received disconnect from " + _ADDR + r":\d+: .*"),
    ("left", True, r"Timeout before authentication for " + _ADDR),
    ("left", True, r"Did not receive identification string from " + _ADDR_PORT_OPTIONAL),
)
# Each pattern twice: taking the client's text greedily finds the last address that fits, and lazily the first. When
# the two disagree, the line reads two ways, and the reader can't tell which address sshd wrote.
_PATTERNS: Tuple[Tuple[Optional[str], bool, "re.Pattern[str]", "re.Pattern[str]"], ...] = tuple(
    (kind, closes, re.compile(text), re.compile(text.replace(".*", ".*?"))) for kind, closes, text in _PATTERNS_TEXT)


@dataclass(frozen=True)
class SshEvent:
    ts: float
    host: str
    ip: str
    port: Optional[int]
    kind: str  # one of KINDS
    user: str = ""
    known: Optional[bool] = None  # for an attempt: whether sshd has the user
    method: str = ""  # publickey, password, keyboard-interactive/pam, and so on


class _Connection:
    __slots__ = ("counted", "failed", "probe", "left", "accepted", "last", "closed_at", "seen", "pid")

    def __init__(self):
        self.counted = self.failed = self.seen = 0
        self.probe = self.left = self.accepted = False
        self.last = 0.0
        self.closed_at: Optional[float] = None
        self.pid = ""

    def starts_anew(self, ts: float, closes: int, pid: str, preauth: bool) -> bool:
        """Whether a line at ts, from the same address and port, belongs to a later connection. closes is the line's
        bit in seen when it closes the connection, and 0 when it doesn't; preauth is whether sshd marked it as written
        before sign-in.

        sshd runs a process for each connection, and writes every line before sign-in from it; the session after a
        sign-in writes from another, and only to close. A client can use a port again once its connection has closed:
        a connection's closing lines come within TRAILING seconds of the first, each once. One that hasn't signed in
        can't still be connected past GRACE."""
        if pid and self.pid and pid != self.pid and (not self.accepted or not closes or preauth):
            return True
        if self.closed_at is not None:
            return not closes or bool(self.seen & closes) or ts - self.closed_at > TRAILING
        return not self.accepted and ts - self.last > GRACE

    def note(self, ts: float, closes: int, pid: str) -> None:
        self.last = ts
        self.pid = self.pid or pid
        if closes:
            self.seen |= closes
            if self.closed_at is None:
                self.closed_at = ts


def _host(value) -> str:
    """The server's name as the log gives it, or ssh when it isn't a host name."""
    text = value.lower().rstrip(".") if isinstance(value, str) else ""
    return text if _HOST.fullmatch(text) else DEFAULT_HOST


def _zone(text: Optional[str]) -> Optional[tzinfo]:
    if not text:
        return None
    if text == "Z":
        return timezone.utc
    sign = -1 if text[0] == "-" else 1
    digits = text[1:].replace(":", "")
    return timezone(sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:])))


class Reader:
    """Turns log lines into events, one line at a time, so it can follow a log as sshd writes it.

    year is the year of the first classic syslog line, which has none; it moves on when the months go back past
    December. Without it, the reader takes the current year, or the one before for a date that would be in the future.
    tz is the zone classic syslog times are in: the reading machine's own when it's None, as on the server itself."""

    def __init__(self, year: Optional[int] = None, tz: Optional[tzinfo] = None,
                 max_connections: int = MAX_CONNECTIONS):
        self.year, self.tz = year, tz
        self.last_month = 0
        self.max_connections = max_connections
        self.connections: "OrderedDict[tuple, _Connection]" = OrderedDict()
        self.lines = self.sshd_lines = 0

    def read(self, line: str) -> List[SshEvent]:
        self.lines += 1
        found = self._split(line.strip())
        if found is None:
            return []
        ts, host, msg, pid, trusted = found
        self.sshd_lines += 1
        repeated = _REPEATED.fullmatch(msg)
        times = 1
        if repeated:
            msg, times = repeated["msg"], min(int(repeated["n"]), 1000)
        out: List[SshEvent] = []
        for _ in range(times):
            out += self._message(ts, host, msg, pid, trusted)
        return out

    def _split(self, line: str) -> Optional[Tuple[float, str, str, str, bool]]:
        """The time, host, message, and process id (or an empty string) of an sshd line, and whether root wrote it, or
        None for any other line. A syslog file doesn't say who wrote a line."""
        if line.startswith("{"):
            return self._journal(line)
        match = _CLASSIC.fullmatch(line)
        if match:
            if match["prog"] not in PROGRAMS or match["mon"] not in MONTHS:
                return None
            ts = self._classic_time(MONTHS[match["mon"]], int(match["day"]), int(match["h"]), int(match["m"]),
                                    int(match["s"]))
            return None if ts is None else (ts, _host(match["host"]), match["msg"], match["pid"] or "", True)
        match = _ISO.fullmatch(line)
        if match is None or match["prog"] not in PROGRAMS:
            return None
        try:
            stamp = datetime.fromisoformat(f"{match['date']}T{match['time']}")
        except ValueError:
            return None
        frac = match["frac"] or ""
        stamp = stamp.replace(microsecond=int((frac + "000000")[:6]))
        zone = _zone(match["zone"])
        stamp = stamp.replace(tzinfo=zone) if zone is not None else (
            stamp.replace(tzinfo=self.tz) if self.tz is not None else stamp)
        return stamp.timestamp(), _host(match["host"]), match["msg"], match["pid"] or "", True

    def _journal(self, line: str) -> Optional[Tuple[float, str, str, str, bool]]:
        """One record of journalctl -o json. Fields that start with _ are journald's own, from the kernel: any user can
        name a program sshd, but only root's processes write as user 0. sshd writes as root, except a session's
        closing lines, which it writes as the user who signed in."""
        try:
            record = json.loads(line)
        except ValueError:
            return None
        if not isinstance(record, dict):
            return None
        if (record.get("_COMM") or record.get("SYSLOG_IDENTIFIER")) not in PROGRAMS:
            return None
        message = record.get("MESSAGE")
        if isinstance(message, list) and all(isinstance(b, int) and 0 <= b < 256 for b in message):
            message = bytes(message).decode("utf-8", "replace")
        stamp = record.get("__REALTIME_TIMESTAMP")
        if not isinstance(message, str) or not isinstance(stamp, str) or not stamp.isdigit():
            return None
        pid = record.get("_PID")
        return (int(stamp) / 1_000_000, _host(record.get("_HOSTNAME")), message, pid if isinstance(pid, str) else "",
                record.get("_UID", "0") == "0")

    def _classic_time(self, month: int, day: int, hour: int, minute: int, second: int) -> Optional[float]:
        if self.year is None:
            now = datetime.now(self.tz)
            self.year = now.year - 1 if (month, day) > (now.month, now.day + 1) else now.year
        elif self.last_month and month < self.last_month - 6:  # December, then January
            self.year += 1
        self.last_month = month
        try:
            stamp = datetime(self.year, month, day, hour, minute, second)
        except ValueError:
            return None
        return (stamp.replace(tzinfo=self.tz) if self.tz is not None else stamp).timestamp()

    def _connection(self, key: Optional[tuple], ts: float, closes: int, pid: str, preauth: bool) -> _Connection:
        if key is None:  # no port: each line stands alone
            return _Connection()
        conn = self.connections.get(key)
        if conn is None or conn.starts_anew(ts, closes, pid, preauth):
            conn = self.connections[key] = _Connection()
        self.connections.move_to_end(key)
        while len(self.connections) > self.max_connections:
            self.connections.popitem(last=False)
        conn.note(ts, closes, pid)
        return conn

    def _message(self, ts: float, host: str, msg: str, pid: str = "", trusted: bool = True) -> List[SshEvent]:
        """The events of one sshd message. One that root didn't write can only close a session; it adds nothing."""
        for prefix in ("error: ", "fatal: "):
            if msg.startswith(prefix):
                msg = msg[len(prefix):]
                break
        for n, (kind, closes, pattern, lazily) in enumerate(_PATTERNS):
            match = pattern.fullmatch(msg)
            if match is None:
                continue
            twin = lazily.fullmatch(msg)
            if twin is None or (twin["ip"], twin["port"]) != (match["ip"], match["port"]):
                return []  # the line reads two ways
            ip = clean_ip(match["ip"])
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                return []  # a name, which reverse DNS lets a client choose
            port = int(match["port"]) if match["port"] else None
            key, bit = (host, ip, port) if port is not None else None, 1 << n if closes else 0
            if not trusted:
                conn = self.connections.get(key) if key is not None else None
                if bit and conn is not None and conn.accepted and not conn.starts_anew(ts, bit, "", False):
                    conn.note(ts, bit, "")
                return []
            conn = self._connection(key, ts, bit, pid, msg.endswith("[preauth]"))
            if kind is None:
                return []
            groups = match.groupdict()
            event = dict(ts=ts, host=host, ip=ip, port=port)
            if kind == "accepted":
                if conn.accepted:
                    return []
                conn.accepted = True
                return [SshEvent(kind="accepted", user=match["user"], method=match["method"], **event)]
            if kind in ("invalid", "failed", "closed"):
                if kind == "failed" and match["method"] == "none":
                    return []  # a client asking which methods the server takes, before it tries one
                known = not (kind == "invalid" or groups.get("invalid") or groups.get("who") == "invalid")
                if kind == "failed":
                    conn.failed += 1
                    if conn.failed <= conn.counted:
                        return []  # the try the Invalid user line already counted
                elif conn.counted:
                    return []
                conn.counted += 1
                return [SshEvent(kind="attempt", user=match["user"], known=known,
                                 method=groups.get("method") or "", **event)]
            if kind == "probe":
                if conn.probe:
                    return []
                conn.probe = True
                return [SshEvent(kind="probe", **event)]
            if conn.counted or conn.probe or conn.accepted or conn.left:
                return []
            conn.left = True
            return [SshEvent(kind="left", **event)]
        return []


def read_events(lines: Iterable[str], year: Optional[int] = None, tz: Optional[tzinfo] = None) -> Iterator[SshEvent]:
    reader = Reader(year=year, tz=tz)
    for line in lines:
        yield from reader.read(line)


def _rotation(path: str) -> int:
    """How many times a log was rotated, from its name: auth.log is 0, auth.log.1 is 1, auth.log.2.gz is 2."""
    name = os.path.basename(path)
    if name.endswith(".gz"):
        name = name[:-3]
    head, _, tail = name.rpartition(".")
    return int(tail) if head and tail.isdigit() else 0


def oldest_first(paths: Sequence[str]) -> List[str]:
    """The logs in the order sshd wrote them: the most rotated first. Standard input stays where it is."""
    return sorted(paths, key=lambda p: -_rotation(p) if p != "-" else 0)


def open_lines(path: str) -> Iterator[str]:
    """A log's lines, split only where it has a newline: a carriage return or a Unicode line break is part of a line."""
    if path == "-":
        for raw in sys.stdin.buffer:
            yield raw.decode("utf-8", "replace")
        return
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace", newline="\n") as fh:
        yield from fh


def file_events(paths: Sequence[str], year: Optional[int] = None, tz: Optional[tzinfo] = None,
                reader: Optional[Reader] = None) -> List[SshEvent]:
    """Every event in the logs, oldest first."""
    reader = reader or Reader(year=year, tz=tz)
    events = [event for path in oldest_first(paths) for line in open_lines(path) for event in reader.read(line)]
    events.sort(key=lambda e: e.ts)
    return events


# Judging

def request(event: SshEvent) -> Request:
    return Request.build("POST", event.host, PATHS[event.kind], {}, ip=event.ip, ts=event.ts,
                         headers_complete=False)


def keys(event: SshEvent) -> Optional[dict]:
    return {"user": event.user} if event.kind in ("attempt", "accepted") else None


def outcome(event: SshEvent, outcomes: Mapping[str, str]) -> Optional[str]:
    if event.kind == "accepted":
        return "success"
    if event.kind == "attempt":
        return UNKNOWN_USER if event.known is False and UNKNOWN_USER in outcomes else "failure"
    return None


def judge(engine, event: SshEvent):
    """Decide on one event and record what came of it, as an app would for a request and its response."""
    req, named = request(event), keys(event)
    decision = engine.decide(req, keys=named)
    engine.record_outcome(req, decision, STATUS[event.kind], outcome=outcome(event, engine.policy.outcomes),
                          keys=named)
    return decision


def entries(paths: Sequence[str], policy, year: Optional[int] = None, tz: Optional[tzinfo] = None,
            stats: Optional[dict] = None) -> list:
    """The events in the logs as replay entries."""
    from .replay import Entry
    reader = Reader(year=year, tz=tz)
    events = file_events(paths, reader=reader)
    if stats is not None:
        stats["unreadable"] = stats.get("unreadable", 0) + reader.lines - reader.sshd_lines
    return [Entry(e.ts, request(e), STATUS[e.kind], keys=keys(e), outcome=outcome(e, policy.outcomes))
            for e in events]


# The ssh command

def add_options(parser) -> None:
    parser.add_argument("logs", nargs="+", metavar="LOG",
                        help="auth.log, secure, or journalctl output (plain, -o short-iso, or -o json); .gz is fine; "
                             "- for standard input")
    parser.add_argument("--policy", required=True, help="a policy such as the one init --template ssh writes")
    parser.add_argument("--rulepack", help="rule pack file; the default pack that ships with Oluso when left out")
    parser.add_argument("--year", type=int, help="the year of the first line, for syslog lines that have none")
    parser.add_argument("--follow", action="store_true",
                        help="after reading the log, keep reading what sshd adds to it, across rotations")
    parser.add_argument("--hooks", metavar="FILE", help="send alerts through these hooks: a JSON file in the "
                                                        "ALERTS format")
    parser.add_argument("--all", action="store_true", help="write an event line for every sign-in event, not only "
                                                           "the flagged ones")


def command(args, out: Optional[IO[str]] = None) -> int:
    from .alerts import Alerter, load_alerts
    from .engine import Engine
    from .policy import load_policy
    from .rulepack import load_rulepack
    from .store import MemoryStore
    out = out or sys.stdout
    if args.follow and (len(args.logs) != 1 or args.logs[0] == "-"):
        raise ValueError("--follow reads one log file")
    policy = load_policy(args.policy)
    alerter = Alerter(load_alerts(args.hooks), site=lambda host: policy.site(Request.build("GET", host, "/"))) \
        if args.hooks else None
    counts: Counter = Counter()
    flagged: Counter = Counter()
    addresses: set = set()

    def write(event: dict) -> None:
        out.write("oluso " + json.dumps(event, separators=(",", ":"), default=str) + "\n")
        if alerter is not None:
            alerter(event)

    clock = {"now": 0.0}
    engine = Engine(policy, load_rulepack(args.rulepack), store=MemoryStore(), sink=None if args.all else write,
                    clock=lambda: clock["now"])

    def handle(event: SshEvent) -> None:
        clock["now"] = event.ts
        decision = judge(engine, event)
        counts[event.kind] += 1
        if args.all:
            write(decision.event(request(event)))
        if decision.verdict != "allow":
            flagged[decision.verdict] += 1
            addresses.add(event.ip)

    reader = Reader(year=args.year)
    try:
        if args.follow:
            follow(args.logs[0], reader, handle, flush=out.flush)
        else:
            for event in file_events(args.logs, reader=reader):
                handle(event)
    except KeyboardInterrupt:
        pass
    out.flush()
    print(f"Read {sum(counts.values()):,} sign-in events from {reader.lines:,} lines: {counts['attempt']:,} failed "
          f"tries, {counts['accepted']:,} accepted, {counts['probe']:,} probes, {counts['left']:,} that left before "
          f"trying. Oluso flagged {sum(flagged.values()):,} ({flagged['block']:,} blocks) from {len(addresses):,} "
          "addresses.", file=sys.stderr)
    if alerter is not None:
        alerter.digests()
        alerter.flush()
    return 0


def follow(path: str, reader: Reader, handle, poll: float = 1.0, sleep=time.sleep, flush=lambda: None) -> None:
    """Read the log, then what's added to it, until interrupted. When the log is rotated (a new file at the path),
    the old file's last lines are read before the new one. When it's truncated in place, as copytruncate does, it's
    read from the top: it's shorter than what was read, or its first line changed."""
    fh = open(path, encoding="utf-8", errors="replace", newline="\n")
    partial = ""

    def drain() -> None:
        nonlocal partial
        while True:
            chunk = fh.readline()
            if not chunk:
                return
            partial += chunk
            if partial.endswith("\n"):
                for event in reader.read(partial):
                    handle(event)
                partial = ""

    def head() -> str:
        where = fh.tell()
        fh.seek(0)
        text = fh.readline()
        fh.seek(where)
        return text

    first = head()
    try:
        while True:
            drain()
            flush()
            sleep(poll)
            try:
                now = os.stat(path)
            except OSError:  # between the move and the new file
                continue
            if now.st_ino != os.fstat(fh.fileno()).st_ino:
                drain()
                fh.close()
                fh = open(path, encoding="utf-8", errors="replace", newline="\n")
                partial, first = "", head()
            elif now.st_size < fh.tell() or (first and head() != first):
                fh.seek(0)
                partial, first = "", head()
            elif not first:
                first = head()
    finally:
        fh.close()
