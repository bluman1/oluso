"""Alerts sent from inside the app when Oluso flags requests, without slowing a request.

The ALERTS setting lists hooks. A hook gets one alert per attack, not one per request: the first flagged request for
a site, route, reason, and verdict sends an alert at once, and the matching requests after it are counted until the
hook's cooldown_sec has passed. The next one after that sends an alert that carries the count and how many addresses
the requests came from. A site is what the policy scopes counters to, so a sender that changes the Host header on each
request is still one attack. A hook sends at most max_per_minute alerts a minute, and alerts that aren't an enforced
block or hold get at most half of that, so a flood of cheap ones can't crowd out a real block. Once the minute has room,
one alert names the attacks it held back, most serious first. A background thread sends them, so a slow or failing
receiver never holds a request.

    ALERTS = {"hooks": [
        {"name": "ops", "type": "webhook", "url": "${SLACK_WEBHOOK_URL}", "format": "slack"},
        {"name": "siem", "type": "webhook", "url": "https://siem.example.com/ingest", "format": "ocsf",
         "headers": {"Authorization": "Bearer ${SIEM_TOKEN}"}, "secret": "${OLUSO_ALERT_SECRET}"},
        {"name": "pager", "type": "webhook", "format": "pagerduty", "routing_key": "${PAGERDUTY_ROUTING_KEY}",
         "verdicts": ["block"], "shadow": False},
        {"name": "file", "type": "jsonl", "path": "/var/log/oluso/alerts.jsonl"},
    ]}

${NAME} is read from the environment when the app starts, and a missing one stops it, as a misspelled setting does.
The JavaScript engine in clients/js builds the same alerts from the same events.
"""
from __future__ import annotations

import atexit
import hashlib
import hmac
import json
import logging
import os
import queue
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import OrderedDict, deque
from typing import Callable, Dict, List, Mapping, Optional, Tuple

log = logging.getLogger("oluso")

VERSION = 1
FORMATS = ("event", "ocsf", "slack", "pagerduty")
VERDICTS = ("block", "hold", "challenge")
PAGERDUTY_URL = "https://events.pagerduty.com/v2/enqueue"
OCSF_VERSION = "1.10.0"
SIGNATURE_HEADER = "X-Oluso-Signature"
MAX_KEYS = 10_000  # attacks a hook keeps a count for; the oldest is dropped past this
MAX_ADDRESSES = 1_000  # distinct addresses counted per alert
MAX_HELD = 1_000  # held-back attacks a hook remembers by name; past this it counts them
MAX_NAMED = 10  # held-back attacks one alert names besides its own
DIGEST_EVERY = 10.0  # seconds between the sender thread's checks for held-back attacks
SERIOUS = ("block", "hold")
HOOK_FIELDS = {
    "name", "type", "url", "path", "format", "routing_key", "verdicts", "shadow", "hosts", "routes", "headers",
    "secret", "timeout_ms", "max_retries", "cooldown_sec", "max_per_minute",
}
_PLACEHOLDER = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_HOST = re.compile(r"[a-z0-9.:\[\]-]{1,253}")
_VERBS = {"block": "blocked", "hold": "held", "challenge": "challenged"}


class Hook:
    """One place alerts go, checked when the app starts."""

    def __init__(self, spec: Mapping, lookup: Callable[[str], Optional[str]]):
        if not isinstance(spec, Mapping):
            raise ValueError("each ALERTS hook is an object, as in {\"name\": \"ops\", \"type\": \"webhook\", ...}")
        name = spec.get("name")
        if not isinstance(name, str) or not name:
            raise ValueError("each ALERTS hook needs a name")
        self.name = name
        unknown = sorted(set(spec) - HOOK_FIELDS)
        if unknown:
            raise ValueError(f"ALERTS hook {name}: unknown fields {', '.join(unknown)}")
        self.type = spec.get("type", "webhook")
        if self.type not in ("webhook", "jsonl"):
            raise ValueError(f"ALERTS hook {name}: type is webhook or jsonl")
        self.format = spec.get("format", "event")
        if self.format not in FORMATS:
            raise ValueError(f"ALERTS hook {name}: format is one of {', '.join(FORMATS)}")

        def text(field: str, required: bool = False) -> Optional[str]:
            value = spec.get(field)
            if value is None:
                if required:
                    raise ValueError(f"ALERTS hook {name}: {field} is required")
                return None
            if not isinstance(value, str) or not value:
                raise ValueError(f"ALERTS hook {name}: {field} is text")
            return _fill(value, lookup, f"ALERTS hook {name}: {field}")

        self.routing_key = text("routing_key", required=self.format == "pagerduty")
        if self.type == "webhook":
            default = PAGERDUTY_URL if self.format == "pagerduty" else None
            self.url = text("url") or default
            if not self.url:
                raise ValueError(f"ALERTS hook {name}: url is required")
            if not self.url.startswith(("https://", "http://")):
                raise ValueError(f"ALERTS hook {name}: url starts with https://")
            self.path = None
        else:
            self.path = text("path", required=True)
            self.url = None
            for field in ("url", "headers", "secret"):
                if field in spec:
                    raise ValueError(f"ALERTS hook {name}: a jsonl hook has no {field}")
        self.secret = text("secret")
        headers = spec.get("headers", {})
        if not isinstance(headers, Mapping) or not all(isinstance(k, str) and k and isinstance(v, str)
                                                       for k, v in headers.items()):
            raise ValueError(f"ALERTS hook {name}: headers maps a header to its value")
        self.headers = {k: _fill(v, lookup, f"ALERTS hook {name}: headers") for k, v in headers.items()}
        if any(_CONTROL.search(k) for k in self.headers):
            raise ValueError(f"ALERTS hook {name}: headers has a control character in a header name")
        verdicts = spec.get("verdicts", list(VERDICTS))
        if not isinstance(verdicts, list) or not verdicts or not all(v in VERDICTS for v in verdicts):
            raise ValueError(f"ALERTS hook {name}: verdicts lists some of {', '.join(VERDICTS)}")
        self.verdicts = tuple(verdicts)
        self.shadow = spec.get("shadow", True)
        if not isinstance(self.shadow, bool):
            raise ValueError(f"ALERTS hook {name}: shadow is true or false")
        self.hosts = _names(spec, "hosts", name)
        self.routes = _names(spec, "routes", name)
        self.timeout = _number(spec, "timeout_ms", 3000, name, minimum=1) / 1000
        self.max_retries = int(_number(spec, "max_retries", 2, name, integer=True))
        self.cooldown = _number(spec, "cooldown_sec", 300, name)
        self.per_minute = int(_number(spec, "max_per_minute", 30, name, minimum=1, integer=True))
        self.attacks: "OrderedDict[tuple, list]" = OrderedDict()
        self.recent: "deque[float]" = deque()  # when this hook's last alerts went, for max_per_minute
        self.held: "OrderedDict[tuple, dict]" = OrderedDict()  # held-back attacks, and the last event of each
        self.held_over = 0  # held-back attacks past MAX_HELD

    def wants(self, event: Mapping) -> bool:
        if event.get("verdict") not in self.verdicts:
            return False
        if event.get("enforced") is not True and not self.shadow:
            return False
        if self.hosts is not None and event.get("host") not in self.hosts:
            return False
        return self.routes is None or event.get("route") in self.routes

    def take(self, event: Mapping, site: Optional[str] = None) -> Optional[dict]:
        """The alert this event sends, or None while its attack is within the cooldown and only counted. site is the
        policy's site for the event's host; without it, the host stands in."""
        if not self.wants(event):
            return None
        key = attack_key(event, site)
        ts = float(event.get("ts") or 0)
        ip = event.get("ip")
        state = self.attacks.get(key)
        if state is None:
            state = [None, 0, None, set()]  # last alert, requests counted, first counted, addresses
            self.attacks[key] = state
            if len(self.attacks) > MAX_KEYS:
                self.attacks.popitem(last=False)
        else:
            self.attacks.move_to_end(key)
        state[1] += 1
        if state[2] is None:
            state[2] = ts
        if isinstance(ip, str) and len(state[3]) < MAX_ADDRESSES:
            state[3].add(ip)
        if state[0] is not None and ts - state[0] < self.cooldown:
            return None
        if not self._room(ts, _serious(key)):
            if key not in self.held and len(self.held) >= MAX_HELD:
                self.held.popitem(last=False)
                self.held_over += 1
            self.held[key] = dict(event)  # the attack keeps counting, and a later alert names it
            return None
        self.recent.append(ts)
        self.held.pop(key, None)
        alert = self._alert(key, state, event)
        state[:] = [ts, 0, None, set()]
        return alert

    def digest(self, now: float) -> Optional[dict]:
        """Once the minute has room, one alert for the most serious attack held back, naming up to MAX_NAMED of the
        others. held_back counts every other one; those it doesn't name stay held for the next. None when nothing is
        held or the minute is full. Attacks that aren't an enforced block or hold get only their half of the minute
        here too, and at least one alert a minute."""
        if not self.held or not self._room(now, any(_serious(key) for key in self.held), at_least_one=True):
            return None
        self.recent.append(now)
        ranked = sorted(self.held, key=lambda k: (not _serious(k), -self._state(k)[1]))
        named = ranked[:1 + MAX_NAMED]
        alert = self._alert(named[0], self._state(named[0]), self.held[named[0]])
        alert["held_back"] = len(ranked) - 1 + self.held_over
        alert["also"] = [self._brief(key) for key in named[1:]]
        for key in named:
            if key in self.attacks:
                self.attacks[key][:] = [now, 0, None, set()]
            del self.held[key]
        self.held_over = 0
        return alert

    def _room(self, ts: float, serious: bool, at_least_one: bool = False) -> bool:
        while self.recent and ts - self.recent[0] >= 60:
            self.recent.popleft()
        limit = self.per_minute if serious else self.per_minute // 2
        return len(self.recent) < (max(1, limit) if at_least_one else limit)

    def _state(self, key: tuple) -> list:
        return self.attacks.get(key) or [None, 0, None, set()]

    def _alert(self, key: tuple, state: list, event: Mapping) -> dict:
        ts = float(event.get("ts") or 0)
        return {
            "type": "oluso.alert", "version": VERSION, "hook": self.name, "site": key[0],
            "host": clean_host(event.get("host")), "route": key[1], "reason": key[2], "verdict": key[3],
            "enforced": key[4], "requests": state[1], "addresses": len(state[3]),
            "first_seen": ts if state[2] is None else state[2], "last_seen": ts, "held_back": 0, "also": [],
            "event": dict(event),
        }

    def _brief(self, key: tuple) -> dict:
        alert = self._alert(key, self._state(key), self.held[key])
        return {field: alert[field] for field in ("site", "host", "route", "reason", "verdict", "enforced",
                                                   "requests", "addresses", "first_seen", "last_seen")}


def _serious(key: tuple) -> bool:
    return key[4] is True and key[3] in SERIOUS


def _fill(value: str, lookup: Callable[[str], Optional[str]], where: str) -> str:
    def one(match: "re.Match[str]") -> str:
        found = lookup(match.group(1))
        if not found:
            raise ValueError(f"{where} names ${{{match.group(1)}}}, which isn't set in the environment")
        return found
    filled = _PLACEHOLDER.sub(one, value)
    if _CONTROL.search(filled):  # a header or URL can't carry one, and the error would print the value
        raise ValueError(f"{where} has a control character")
    return filled


def clean_host(host) -> str:
    """The host as a hostname or address, or ? when the client sent something else in the Host header."""
    return host if isinstance(host, str) and _HOST.fullmatch(host) else "?"


def _names(spec: Mapping, field: str, name: str) -> Optional[Tuple[str, ...]]:
    value = spec.get(field)
    if value is None:
        return None
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise ValueError(f"ALERTS hook {name}: {field} is a list of names")
    return tuple(value)


def _number(spec: Mapping, field: str, default: float, name: str, minimum: float = 0, integer: bool = False) -> float:
    value = spec.get(field, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < minimum \
            or (integer and value != int(value)):
        kind = "a whole number" if integer else "a number"
        raise ValueError(f"ALERTS hook {name}: {field} is {kind} of {minimum:g} or more")
    return value


def attack_key(event: Mapping, site: Optional[str] = None) -> tuple:
    """What makes requests one attack for an alert: the site, route, first reason, verdict, and whether enforced."""
    limits = [x for x in event.get("limits") or [] if isinstance(x, str)]
    signals = [x for x in event.get("signals") or [] if isinstance(x, str)]
    verdict = event.get("verdict")
    reason = limits[0] if limits else signals[0] if signals else verdict
    route = event.get("route") if isinstance(event.get("route"), str) else None
    scope = site if isinstance(site, str) else clean_host(event.get("host"))
    return scope, route, reason, verdict, event.get("enforced") is True


def load_alerts(value, lookup: Callable[[str], Optional[str]] = os.environ.get) -> List[Hook]:
    """The hooks an ALERTS setting names: an object with hooks, JSON text of one, or a path to a JSON file."""
    if value is None or value == "":
        return []
    if isinstance(value, str):
        text = value
        if not value.lstrip().startswith("{"):
            try:
                with open(value, encoding="utf-8") as handle:
                    text = handle.read()
            except OSError as exc:
                raise ValueError(f"ALERTS: can't read {value}: {exc.strerror}") from exc
        try:
            value = json.loads(text)
        except ValueError as exc:
            raise ValueError(f"ALERTS isn't valid JSON: {exc}") from exc
    if not isinstance(value, Mapping) or set(value) - {"hooks"} or not isinstance(value.get("hooks"), list):
        raise ValueError('ALERTS is an object with a list of hooks, as in {"hooks": [{"name": "ops", ...}]}')
    hooks = [Hook(spec, lookup) for spec in value["hooks"]]
    names = [hook.name for hook in hooks]
    twice = sorted({n for n in names if names.count(n) > 1})
    if twice:
        raise ValueError(f"ALERTS names the hook {', '.join(twice)} more than once")
    return hooks


def _clock_text(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(int(ts))) + " UTC"


def _iso(ts: float) -> str:
    seconds, ms = divmod(int(round(ts * 1000)), 1000)
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(seconds)) + f".{ms:03d}Z"


def _what(attack: Mapping) -> str:
    verb = _VERBS.get(attack["verdict"], "flagged")
    verb = verb if attack["enforced"] else f"would have {verb}"
    n, addresses = attack["requests"], attack["addresses"]
    where = attack["host"] + (f" on {attack['route']}" if attack["route"] else "")
    return (f"{verb} {n:,} request{'' if n == 1 else 's'} to {where} ({attack['reason']}) from {addresses:,} "
            f"address{'' if addresses == 1 else 'es'}")


def summary(alert: Mapping) -> str:
    """What a person reads in a chat or a pager: one sentence, and the attacks held back with it."""
    text = f"Oluso {_what(alert)} since {_clock_text(alert['first_seen'])}."
    held = alert.get("held_back") or 0
    if held:
        named = [_what(attack) for attack in alert.get("also") or []]
        if held > len(named):
            named.append(f"and {held - len(named):,} more" if named else f"{held:,} other attacks")
        text += f" Also held back by max_per_minute: {'; '.join(named)}."
    return text


def _slack_text(text: str) -> str:
    """Slack reads <...> as a link or a mention, so the three characters it names are escaped."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _dedup_key(alert: Mapping) -> str:
    """One PagerDuty incident per attack. An alert that names attacks held back opens its own, so they aren't folded
    into an incident already open for the first one."""
    key = f"oluso:{alert['site']}:{alert['route'] or '-'}:{alert['reason']}:{alert['verdict']}"
    if alert.get("held_back"):
        key = f"oluso:held:{int(float(alert['last_seen']) * 1000)}:{key[6:]}"
    return key[:255]


def render(hook: Hook, alert: Mapping) -> dict:
    """The body the hook sends, as an object."""
    if hook.format == "event":
        return dict(alert)
    text = summary(alert)
    if hook.format == "slack":
        return {"text": _slack_text(text)}
    serious = alert["enforced"] and alert["verdict"] in ("block", "hold")
    if hook.format == "pagerduty":
        return {
            "routing_key": hook.routing_key, "event_action": "trigger",
            "dedup_key": _dedup_key(alert),
            "payload": {
                "summary": text[:1024], "source": alert["host"], "severity": "error" if serious else "warning",
                "timestamp": _iso(alert["last_seen"]), "component": alert["route"] or "",
                "group": str(alert["reason"]), "class": alert["verdict"], "custom_details": dict(alert),
            },
        }
    event = alert.get("event") or {}
    observables = [{"name": "unmapped.oluso.host", "type_id": 1, "value": alert["host"]}]
    if isinstance(event.get("ip"), str):
        observables.append({"name": "unmapped.oluso.event.ip", "type_id": 2, "value": event["ip"]})
    first, last = int(round(alert["first_seen"] * 1000)), int(round(alert["last_seen"] * 1000))
    return {
        "class_uid": 2004, "category_uid": 2, "activity_id": 1, "type_uid": 200401,
        "severity_id": 4 if serious else 3 if alert["enforced"] else 2,
        "status_id": 1, "is_alert": True, "time": last, "start_time": first, "end_time": last,
        "count": alert["requests"], "message": text,
        "finding_info": {
            "uid": str(event.get("reference") or f"{alert['hook']}:{last}"),
            "title": f"Oluso {alert['verdict']} on {alert['host']}", "types": [str(alert["reason"])],
            "first_seen_time": first, "last_seen_time": last,
            "analytic": {"type_id": 1, "type": "Rule", "name": str(alert["reason"])},
        },
        "observables": observables,
        "metadata": {"version": OCSF_VERSION, "product": {"name": "Oluso", "vendor_name": "Oluso"}},
        "unmapped": {"oluso": dict(alert)},
    }


def dumps(body: Mapping) -> bytes:
    return json.dumps(body, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")


def signature(secret: str, ts: int, body: bytes) -> str:
    """t=<unix seconds>,v1=<hex HMAC-SHA256 of "<t>." followed by the body>. A receiver recomputes it to check that
    the alert came from this app, and refuses an old t so a recorded alert can't be sent again."""
    mac = hmac.new(secret.encode("utf-8"), f"{ts}.".encode("ascii") + body, hashlib.sha256).hexdigest()
    return f"t={ts},v1={mac}"


def test_alert(hook: Hook, now: float) -> dict:
    """An alert that says it's a test, for checking that a hook reaches its receiver."""
    return {
        "type": "oluso.alert", "version": VERSION, "hook": hook.name, "site": "test.oluso.invalid",
        "host": "test.oluso.invalid", "route": None, "reason": "test", "verdict": "block", "enforced": False,
        "requests": 1, "addresses": 1, "first_seen": now, "last_seen": now, "held_back": 0, "also": [],
        "event": {"ts": now, "reference": "test", "host": "test.oluso.invalid", "verdict": "block", "enforced": False,
                  "ip": "192.0.2.1", "signals": ["test"], "limits": []},
    }


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry the hook's headers to another address, so it fails the delivery instead."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect())


class Alerter:
    """The engine's sink for alerts. Counting happens in the request; sending happens on a background thread. site, when
    given, maps an event's host to the policy's site."""

    def __init__(self, hooks: List[Hook], queue_size: int = 1024, clock: Callable[[], float] = time.time,
                 opener: Optional[Callable] = None, sleep: Callable[[float], None] = time.sleep,
                 site: Optional[Callable[[str], str]] = None):
        self.hooks = hooks
        self.clock = clock
        self.sleep = sleep
        self.site = site
        self.opener = opener or _OPENER.open
        self.lock = threading.Lock()
        self.files_lock = threading.Lock()
        self.queue: "queue.Queue[Optional[Tuple[Hook, dict]]]" = queue.Queue(maxsize=queue_size)
        self.dropped = 0
        self.sent: Dict[str, int] = {hook.name: 0 for hook in hooks}
        self.failed: Dict[str, int] = {hook.name: 0 for hook in hooks}
        self._warned_drop = 0.0
        self._thread: Optional[threading.Thread] = None

    def __call__(self, event: Mapping) -> None:
        try:
            site = self.site(event.get("host") or "") if self.site is not None else None
            ts = float(event.get("ts") or self.clock())
            with self.lock:
                alerts = [(hook, alert) for hook in self.hooks for alert in (hook.digest(ts), hook.take(event, site))
                          if alert is not None]
            for item in alerts:
                self._enqueue(item)
        except Exception:  # an alert must never break a decision
            log.exception("oluso: couldn't build an alert")

    def digests(self, now: Optional[float] = None) -> int:
        """Send each hook's alert for the attacks it held back, if the minute has room. How many went."""
        now = self.clock() if now is None else now
        with self.lock:
            alerts = [(hook, alert) for hook in self.hooks for alert in [hook.digest(now)] if alert is not None]
        for item in alerts:
            self._enqueue(item)
        return len(alerts)

    def _enqueue(self, item: Tuple[Hook, dict]) -> None:
        self._start()
        try:
            self.queue.put_nowait(item)
        except queue.Full:
            self.dropped += 1
            now = self.clock()
            if now - self._warned_drop >= 60:
                self._warned_drop = now
                log.warning("oluso: dropped alerts because the queue is full (%d so far); a receiver is slow or down",
                            self.dropped)

    def _start(self) -> None:
        if self._thread is None:
            with self.lock:
                if self._thread is None:
                    self._thread = threading.Thread(target=self._run, name="oluso-alerts", daemon=True)
                    self._thread.start()
                    atexit.register(self.flush, 2.0)

    def _run(self) -> None:
        while True:
            try:
                item = self.queue.get(timeout=DIGEST_EVERY)
            except queue.Empty:  # quiet, so check for held-back attacks that no request will bring out
                try:
                    self.digests()
                except Exception:
                    log.exception("oluso: couldn't build an alert")
                continue
            try:
                if item is not None:
                    self.deliver(*item)
            finally:
                self.queue.task_done()

    def flush(self, timeout: float = 5.0) -> bool:
        """Wait up to timeout seconds for queued alerts to go. True when none are left."""
        if self._thread is None:
            return True
        deadline = time.monotonic() + timeout
        while self.queue.unfinished_tasks and time.monotonic() < deadline:
            time.sleep(0.01)
        return not self.queue.unfinished_tasks

    def test(self, name: Optional[str] = None) -> Dict[str, bool]:
        """Send a test alert through each hook, or the one named, and wait for it. Whether each one arrived."""
        hooks = [hook for hook in self.hooks if name is None or hook.name == name]
        if not hooks:
            raise ValueError(f"ALERTS has no hook named {name}")
        return {hook.name: self.deliver(hook, test_alert(hook, self.clock())) for hook in hooks}

    def deliver(self, hook: Hook, alert: Mapping) -> bool:
        """Send one alert now, with retries. True when the receiver took it."""
        body = dumps(render(hook, alert))
        try:
            ok = self._jsonl(hook, body) if hook.type == "jsonl" else self._post(hook, body)
        except Exception as exc:  # the thread must keep running; the text could quote the URL or a header
            log.warning("oluso: alert hook %s failed: %s", hook.name, type(exc).__name__)
            ok = False
        (self.sent if ok else self.failed)[hook.name] += 1
        return ok

    def _jsonl(self, hook: Hook, body: bytes) -> bool:
        line = body + b"\n"
        with self.files_lock:
            if hook.path in ("stdout", "stderr"):
                stream = sys.stdout if hook.path == "stdout" else sys.stderr
                stream.buffer.write(line) if hasattr(stream, "buffer") else stream.write(line.decode("utf-8"))
                stream.flush()
            else:
                with open(hook.path, "ab") as handle:
                    handle.write(line)
        return True

    def _post(self, hook: Hook, body: bytes) -> bool:
        for attempt in range(hook.max_retries + 1):
            if attempt:
                self.sleep(min(8.0, 0.5 * 2 ** (attempt - 1)))
            headers = {"Content-Type": "application/json", "User-Agent": "oluso-alerts/1", **hook.headers}
            if hook.secret:
                headers[SIGNATURE_HEADER] = signature(hook.secret, int(self.clock()), body)
            request = urllib.request.Request(hook.url, data=body, headers=headers, method="POST")
            try:
                with self.opener(request, timeout=hook.timeout) as response:
                    response.read(1024)
                return True
            except urllib.error.HTTPError as exc:
                if 300 <= exc.code < 400:
                    log.warning("oluso: alert hook %s answered %d, a redirect, which alerts don't follow", hook.name,
                                exc.code)
                    return False
                if exc.code != 429 and exc.code < 500:
                    log.warning("oluso: alert hook %s was refused with %d; not retrying", hook.name, exc.code)
                    return False
                reason = f"HTTP {exc.code}"
            except (urllib.error.URLError, OSError) as exc:
                reason = type(getattr(exc, "reason", exc)).__name__
            log.warning("oluso: alert hook %s failed (%s), attempt %d of %d", hook.name, reason, attempt + 1,
                        hook.max_retries + 1)
        return False


def chain(*sinks: Optional[Callable[[dict], None]]) -> Optional[Callable[[dict], None]]:
    """One sink that calls each given one in turn, or None when none is given."""
    present = [sink for sink in sinks if sink is not None]
    if not present:
        return None
    if len(present) == 1:
        return present[0]

    def both(event: dict) -> None:
        for sink in present:
            sink(event)
    return both
