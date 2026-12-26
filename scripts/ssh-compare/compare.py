"""Compare Oluso's ssh template with Fail2ban and CrowdSec on one server's SSH sign-in log. Prints totals only.

    PYTHONPATH=../.. python3 compare.py auth-all.log --year 2026 --fail2ban f2b-normal.txt \
        --fail2ban-aggressive f2b-aggressive.txt --crowdsec crowdsec.db

The log is the server's auth.log files joined oldest first, so every tool reads the same lines in the same order. The
README in this folder says how to make the other files.

Labels come from what each address did. One that signed in is good. One that never did is unwanted, and clearly so
when it sent something that isn't SSH, tried a username the server doesn't have, or tried 3 times or more.

Every tool is judged the same way: the event that starts a ban reaches sshd, and a later event from that address is
stopped while the ban lasts. Fail2ban's bans come from the failures its filter found (fail2ban-regex -o row) and the
sshd jail's defaults, counted as its FailManager counts them. CrowdSec's come from the alerts its replay wrote that
carry a ban, each 4 hours from the time its bucket overflowed, as its default profile sets. Oluso's come from its own
verdicts: its first block of an address reaches sshd, and the blocks after it are stopped.

Nothing here prints an address or a username.
"""
import argparse
import json
import re
import sqlite3
from collections import Counter, defaultdict
from datetime import datetime, timezone

from oluso import sshd
from oluso.engine import Engine
from oluso.policy import load_policy
from oluso.request import clean_ip
from oluso.rulepack import DEFAULT_PACK, load_rulepack
from oluso.store import MemoryStore
from oluso.templates import template

ROW = re.compile(r"\['([^']+)',\s*([0-9.]+),")


class Log:
    """The events of one log, by address, with each address's label."""

    def __init__(self, path, year):
        self.events = sshd.file_events([path], year=year, tz=timezone.utc)
        self.by_ip = defaultdict(list)
        for i, e in enumerate(self.events):
            self.by_ip[e.ip].append(i)
        self.good = {ip for ip, idx in self.by_ip.items() if any(self.events[i].kind == "accepted" for i in idx)}
        self.bad = {ip: self._strength(ip) for ip in self.by_ip if ip not in self.good}
        # Clear without counting an unknown username, which one of Oluso's own limits looks for.
        self.plain = {ip for ip in self.bad if self._probed(ip) or self._tries(ip) >= 3}

    def _probed(self, ip):
        return any(self.events[i].kind == "probe" for i in self.by_ip[ip])

    def _tries(self, ip):
        return sum(self.events[i].kind == "attempt" for i in self.by_ip[ip])

    def _strength(self, ip):
        unknown = any(self.events[i].kind == "attempt" and self.events[i].known is False for i in self.by_ip[ip])
        return "clear" if self._probed(ip) or unknown or self._tries(ip) >= 3 else "weak"

    def summary(self):
        events = self.events
        return {"events": len(events), "addresses": len(self.by_ip), "good_addresses": len(self.good),
                "unwanted_addresses": Counter(self.bad.values()),
                "unwanted_events": sum(len(self.by_ip[ip]) for ip in self.bad),
                "span_days": round((events[-1].ts - events[0].ts) / 86400, 1) if events else 0}

    def report(self, name, starts, stopped):
        """starts: address -> sorted times a ban began. stopped[i]: whether event i was stopped."""
        events, by_ip = self.events, self.by_ip
        caught, first = Counter(), []
        for ip, kind in self.bad.items():
            if starts.get(ip):
                caught[kind] += 1
                first.append(sum(1 for i in by_ip[ip] if events[i].ts <= starts[ip][0]))
        unwanted = sum(len(by_ip[ip]) for ip in self.bad)
        unwanted_stopped = sum(1 for ip in self.bad for i in by_ip[ip] if stopped[i])
        clear = sum(1 for kind in self.bad.values() if kind == "clear")
        first.sort()
        return {
            "tool": name,
            "clear_caught": f"{caught['clear']}/{clear}",
            "clear_by_probe_or_tries_caught": f"{sum(1 for ip in self.plain if starts.get(ip))}/{len(self.plain)}",
            "weak_caught": f"{caught['weak']}/{len(self.bad) - clear}",
            "unwanted_events_stopped": unwanted_stopped,
            "unwanted_events_reaching_sshd": unwanted - unwanted_stopped,
            "median_event_of_first_ban": first[len(first) // 2] if first else None,
            "good_addresses_banned": f"{sum(1 for ip in self.good if starts.get(ip))}/{len(self.good)}",
            "good_sign_ins_stopped": sum(1 for ip in self.good for i in by_ip[ip]
                                         if stopped[i] and events[i].kind == "accepted")}

    def stopped_by(self, bans):
        """bans: address -> (start, end) spans. An event is stopped when it comes after a ban began and before it
        ends."""
        stopped = [False] * len(self.events)
        for ip, spans in bans.items():
            for i in self.by_ip.get(ip, ()):
                ts = self.events[i].ts
                stopped[i] = any(start < ts <= end for start, end in spans)
        return stopped


def oluso(log, pack, without=()):
    policy = template("ssh")
    action = policy["actions"]["ssh_sign_in"]
    action["limits"] = [limit for limit in action["limits"] if limit["name"] not in without]
    clock = {"now": 0.0}
    engine = Engine(load_policy(policy), pack, store=MemoryStore(), clock=lambda: clock["now"])
    blocked = []
    for e in log.events:
        clock["now"] = e.ts
        blocked.append(sshd.judge(engine, e).verdict == "block")
    starts, stopped = defaultdict(list), [False] * len(log.events)
    for ip, idx in log.by_ip.items():
        before = False
        for i in idx:
            if blocked[i] and not before:
                starts[ip].append(log.events[i].ts)
            elif blocked[i]:
                stopped[i] = True
            before = blocked[i]
    return starts, stopped


def fail2ban(path, maxretry=5, findtime=600, bantime=600):
    """The sshd jail's defaults in Fail2ban 1.1.1 (config/jail.conf), counted as FailManager.addFailure,
    FailTicket.adjustTime, and FailManager.cleanup count them: a failure count that thins out when its failures
    spread past findtime, a ban when it reaches maxretry, and nothing from an address while it is banned."""
    rows = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            match = ROW.match(line)
            if match:
                rows.append((float(match[2]), clean_ip(match[1])))
    rows.sort()
    tickets, banned_until, bans = {}, {}, defaultdict(list)
    for t, ip in rows:
        if banned_until.get(ip, float("-inf")) >= t:
            continue  # the firewall drops it, so sshd never writes it
        ticket = tickets.get(ip)
        if ticket is None or ticket["last"] <= t - findtime:  # cleanup forgets an address quiet for findtime
            ticket = tickets[ip] = {"first": t, "last": t, "retry": 1}
        else:
            if t > ticket["last"]:
                if ticket["first"] < t - findtime:
                    ticket["retry"] = int(round(ticket["retry"] / float(t - ticket["first"]) * findtime))
                    ticket["first"] = t - findtime
                ticket["last"] = t
            ticket["retry"] += 1
        if ticket["retry"] >= maxretry:
            bans[ip].append((t, t + bantime))
            banned_until[ip] = t + bantime
            del tickets[ip]
    return bans, len(rows)


def _stamp(text):
    text = text.replace("Z", "+00:00")
    if "." in text:  # the database can keep nanoseconds, and datetime takes microseconds
        head, _, tail = text.partition(".")
        digits = re.match(r"\d*", tail)[0]
        text = f"{head}.{(digits + '000000')[:6]}{tail[len(digits):]}"
    return datetime.fromisoformat(text).timestamp()


def crowdsec(path, bantime=4 * 3600):
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    banned = {row[0] for row in db.execute("SELECT DISTINCT alert_decisions FROM decisions WHERE type = 'ban'")}
    bans, scenarios, alerts_only = defaultdict(list), Counter(), Counter()
    for alert, scenario, ip, stopped_at in db.execute("SELECT id, scenario, source_ip, stopped_at FROM alerts"):
        if not ip:
            continue
        if alert in banned:
            t = _stamp(stopped_at)
            bans[clean_ip(ip)].append((t, t + bantime))
            scenarios[scenario] += 1
        else:
            alerts_only[scenario] += 1
    for spans in bans.values():
        spans.sort()
    return bans, scenarios, alerts_only


def _starts(bans):
    return {ip: [start for start, _ in spans] for ip, spans in bans.items()}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("log", help="the server's auth.log files joined oldest first")
    parser.add_argument("--year", type=int, required=True, help="the year of the log's first line")
    parser.add_argument("--rulepack", help="rule pack file; the one that ships with Oluso when left out")
    parser.add_argument("--fail2ban", help="fail2ban-regex -o row output for the sshd filter")
    parser.add_argument("--fail2ban-aggressive", help="the same, for sshd[mode=aggressive]")
    parser.add_argument("--crowdsec", help="the database CrowdSec's replay wrote")
    args = parser.parse_args(argv)
    pack = load_rulepack(args.rulepack or DEFAULT_PACK)
    log = Log(args.log, args.year)
    print(json.dumps(log.summary()))
    print(json.dumps(log.report("oluso ssh template", *oluso(log, pack))))
    print(json.dumps(log.report("oluso ssh template without ssh-unknown-user",
                                *oluso(log, pack, without=("ssh-unknown-user",)))))
    for name, path in (("fail2ban 1.1.1 sshd jail, default mode", args.fail2ban),
                       ("fail2ban 1.1.1 sshd jail, aggressive mode", args.fail2ban_aggressive)):
        if path:
            bans, rows = fail2ban(path)
            print(json.dumps({**log.report(name, _starts(bans), log.stopped_by(bans)), "failures_matched": rows}))
    if args.crowdsec:
        bans, scenarios, alerts_only = crowdsec(args.crowdsec)
        print(json.dumps({**log.report("crowdsec 1.8.3 linux collection, default profile", _starts(bans),
                                       log.stopped_by(bans)),
                          "bans_by_scenario": dict(scenarios), "alerts_without_a_ban": dict(alerts_only)}))


if __name__ == "__main__":
    main()
