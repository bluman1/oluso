"""Server sign-in logs: the sshd reader, the ssh template, replay, and the ssh command."""
import gzip
import io
import json
import os
import tempfile
import unittest
from unittest import mock
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone

from oluso import sshd
from oluso.__main__ import main
from oluso.dashboard import events_in
from oluso.engine import Engine
from oluso.policy import load_policy
from oluso.replay import replay
from oluso.rulepack import load_rulepack
from oluso.store import MemoryStore
from oluso.templates import template
from tests.helpers import DEFAULT_RULEPACK

UTC = timezone.utc


def at(text):
    return datetime.fromisoformat(text).replace(tzinfo=UTC).timestamp()


def read(*lines, year=2026):
    return list(sshd.read_events(lines, year=year, tz=UTC))


def line(when, message, host="web1", program="sshd", pid=4242):
    """A classic syslog line, as Ubuntu and Debian write auth.log."""
    d = datetime.fromisoformat(when)
    return f"{d:%b} {d.day:>2} {d:%H:%M:%S} {host} {program}[{pid}]: {message}"


class ReaderTests(unittest.TestCase):
    def test_reads_an_unknown_user_from_a_classic_syslog_line(self):
        (event,) = read(line("2026-12-06 10:00:01", "Invalid user admin from 203.0.113.5 port 40000"))
        self.assertEqual((event.kind, event.user, event.known, event.ip, event.port, event.host),
                         ("attempt", "admin", False, "203.0.113.5", 40000, "web1"))
        self.assertEqual(event.ts, at("2026-12-06 10:00:01"))

    def test_reads_iso_times_from_rsyslog_and_journalctl(self):
        rsyslog = "2026-12-26T10:00:01.250000+00:00 web1 sshd[7]: Invalid user oracle from 203.0.113.5 port 1"
        journal = "2026-12-26T11:00:01+0100 web1 sshd[8]: Invalid user oracle from 203.0.113.6 port 2"
        first, second = read(rsyslog, journal)
        self.assertEqual(first.ts, at("2026-12-26 10:00:01.250000"))
        self.assertEqual(second.ts, at("2026-12-26 10:00:01"))

    def test_reads_journal_json_and_the_newer_program_names(self):
        record = {"__REALTIME_TIMESTAMP": str(int(at("2026-12-26 10:00:00") * 1_000_000)), "_HOSTNAME": "web2",
                  "SYSLOG_IDENTIFIER": "sshd-session", "_PID": "99",
                  "MESSAGE": "Accepted publickey for deploy from 198.51.100.4 port 5022 ssh2: ED25519 SHA256:abc"}
        (event,) = read(json.dumps(record))
        self.assertEqual((event.kind, event.user, event.method, event.host, event.ts),
                         ("accepted", "deploy", "publickey", "web2", at("2026-12-26 10:00:00")))
        (newer,) = read(line("2026-12-26 10:00:02", "Invalid user a from 203.0.113.5 port 3", program="sshd-session"))
        self.assertEqual(newer.kind, "attempt")

    def test_a_journal_message_sent_as_bytes_is_read(self):
        text = "Invalid user b from 203.0.113.5 port 4"
        record = {"__REALTIME_TIMESTAMP": "1798279200000000", "_HOSTNAME": "web2", "SYSLOG_IDENTIFIER": "sshd",
                  "MESSAGE": list(text.encode())}
        (event,) = read(json.dumps(record))
        self.assertEqual(event.user, "b")

    def test_one_connection_is_one_attempt_however_many_lines_it_writes(self):
        events = read(
            line("2026-12-26 10:00:01", "Invalid user test from 203.0.113.5 port 40000"),
            line("2026-12-26 10:00:02", "Connection closed by invalid user test 203.0.113.5 port 40000 [preauth]"),
            line("2026-12-26 10:00:03", "Connection closed by authenticating user root 203.0.113.5 port 40001 "
                                        "[preauth]"),
            line("2026-12-26 10:00:04", "Disconnected from authenticating user root 203.0.113.5 port 40001 "
                                        "[preauth]"))
        self.assertEqual([(e.kind, e.user, e.known, e.port) for e in events],
                         [("attempt", "test", False, 40000), ("attempt", "root", True, 40001)])

    def test_each_password_tried_counts_once(self):
        events = read(
            line("2026-12-26 10:00:01", "Invalid user test from 203.0.113.5 port 40000"),
            *[line("2026-12-26 10:00:0" + str(n), "Failed password for invalid user test from 203.0.113.5 port "
                                                  "40000 ssh2") for n in (2, 3, 4)],
            line("2026-12-26 10:00:05", "Failed password for root from 203.0.113.5 port 40001 ssh2"),
            line("2026-12-26 10:00:06", "Failed none for root from 203.0.113.5 port 40001 ssh2"))
        self.assertEqual([(e.user, e.known) for e in events],
                         [("test", False), ("test", False), ("test", False), ("root", True)])

    def test_a_username_cant_put_another_address_in_the_line(self):
        events = read(
            line("2026-12-26 10:00:01", "Invalid user x from 198.51.100.7 port 1 from 203.0.113.5 port 40000"),
            line("2026-12-26 10:00:02", "Failed password for invalid user y from 198.51.100.7 port 1 ssh2 from "
                                        "203.0.113.6 port 40001 ssh2"),
            line("2026-12-26 10:00:03", "Connection closed by invalid user z 198.51.100.7 port 1 [preauth] "
                                        "203.0.113.7 port 40002 [preauth]"))
        self.assertEqual([e.ip for e in events], ["203.0.113.5", "203.0.113.6", "203.0.113.7"])
        self.assertEqual(events[0].user, "x from 198.51.100.7 port 1")

    def test_a_name_in_place_of_an_address_is_skipped(self):
        self.assertEqual(read(line("2026-12-26 10:00:01", "Invalid user a from host.example.com port 1")), [])

    def test_an_ipv4_client_on_a_dual_stack_server_is_read_as_ipv4(self):
        (event,) = read(line("2026-12-26 10:00:01", "Invalid user a from ::ffff:203.0.113.5 port 1"))
        self.assertEqual(event.ip, "203.0.113.5")

    def test_protocol_garbage_is_a_probe_once_per_connection(self):
        events = read(
            line("2026-12-26 10:00:01", 'error: kex_exchange_identification: client sent invalid protocol '
                                        'identifier "GET / HTTP/1.1"'),
            line("2026-12-26 10:00:01", "banner exchange: Connection from 203.0.113.8 port 50000: invalid format"),
            line("2026-12-26 10:00:02", "Bad protocol version identification 'x from 198.51.100.7 port 2' from "
                                        "203.0.113.9 port 50001"),
            line("2026-12-26 10:00:04", "ssh_dispatch_run_fatal: Connection from 203.0.113.11 port 50003: message "
                                        "authentication code incorrect [preauth]"),
            line("2026-12-26 10:00:05", "Connection closed by 203.0.113.11 port 50003 [preauth]"))
        self.assertEqual([(e.kind, e.ip) for e in events],
                         [("probe", "203.0.113.8"), ("probe", "203.0.113.9"), ("probe", "203.0.113.11")])

    def test_a_connection_that_leaves_before_signing_in(self):
        events = read(
            line("2026-12-26 10:00:01", "error: kex_exchange_identification: Connection closed by remote host"),
            line("2026-12-26 10:00:01", "Connection closed by 203.0.113.12 port 50004"),
            line("2026-12-26 10:00:02", "Connection reset by 203.0.113.12 port 50005 [preauth]"),
            line("2026-12-26 10:00:03", "Received disconnect from 203.0.113.12 port 50006:11: Bye Bye [preauth]"),
            line("2026-12-26 10:00:03", "Disconnected from 203.0.113.12 port 50006 [preauth]"),
            line("2026-12-26 10:00:04", "Timeout before authentication for 203.0.113.12 port 50007"),
            line("2026-12-26 10:00:05", "Did not receive identification string from 203.0.113.12 port 50008"),
            line("2026-12-26 10:00:06", "Unable to negotiate with 203.0.113.12 port 50009: no matching host key "
                                        "type found. Their offer: ssh-rsa,ssh-dss [preauth]"))
        self.assertEqual([(e.kind, e.port) for e in events],
                         [("left", 50004), ("left", 50005), ("left", 50006), ("left", 50007), ("left", 50008),
                          ("left", 50009)])

    def test_lines_after_a_session_add_nothing(self):
        events = read(
            line("2026-12-26 10:00:01", "Accepted publickey for ops from 198.51.100.4 port 5022 ssh2: ED25519 "
                                        "SHA256:abc"),
            line("2026-12-26 10:00:01", "pam_unix(sshd:session): session opened for user ops(uid=1000) by (uid=0)"),
            line("2026-12-26 10:09:01", "Received disconnect from 198.51.100.4 port 5022:11: disconnected by user"),
            line("2026-12-26 10:09:01", "Disconnected from user ops 198.51.100.4 port 5022"),
            line("2026-12-26 10:09:01", "pam_unix(sshd:session): session closed for user ops"))
        self.assertEqual([(e.kind, e.user, e.method) for e in events], [("accepted", "ops", "publickey")])

    def test_other_programs_and_odd_lines_are_ignored(self):
        self.assertEqual(read(
            line("2026-12-26 10:00:01", "Invalid user a from 203.0.113.5 port 1", program="sudo"),
            line("2026-12-26 10:00:01", "pam_unix(cron:session): session opened for user root", program="CRON"),
            "not a log line", "", "{\"MESSAGE\": 5}"), [])

    def test_the_year_moves_on_at_new_year(self):
        events = read(line("2026-12-31 23:59:59", "Invalid user a from 203.0.113.5 port 1"),
                      line("2027-01-01 00:00:01", "Invalid user a from 203.0.113.5 port 2"))
        self.assertEqual([e.ts for e in events], [at("2026-12-31 23:59:59"), at("2027-01-01 00:00:01")])

    def test_the_host_name_is_kept_only_when_it_is_a_host_name(self):
        (event,) = read(line("2026-12-26 10:00:01", "Invalid user a from 203.0.113.5 port 1", host="WEB1.example"))
        self.assertEqual(event.host, "web1.example")
        record = {"__REALTIME_TIMESTAMP": "1798279200000000", "_HOSTNAME": "<b>@channel</b>",
                  "SYSLOG_IDENTIFIER": "sshd", "MESSAGE": "Invalid user a from 203.0.113.5 port 1"}
        (odd,) = read(json.dumps(record))
        self.assertEqual(odd.host, "ssh")

    def test_a_port_used_again_after_its_connection_ended_is_a_new_connection(self):
        ip = "203.0.113.5"
        events = read(
            line("2026-12-26 10:00:01", f"Invalid user a from {ip} port 40000"),
            line("2026-12-26 10:00:01", f"Connection closed by invalid user a {ip} port 40000 [preauth]"),
            line("2026-12-26 10:05:00", f"Invalid user b from {ip} port 40000"),
            line("2026-12-26 10:05:00", f"Received disconnect from {ip} port 40000:11: Bye Bye [preauth]"),
            line("2026-12-26 10:05:01", f"Disconnected from invalid user b {ip} port 40000 [preauth]"),
            line("2026-12-26 10:10:00", f"Connection closed by {ip} port 40000 [preauth]"),
            line("2026-12-26 10:20:00", f"Accepted publickey for ops from {ip} port 40000 ssh2: ED25519 SHA256:abc"),
            line("2026-12-26 10:30:00", f"Received disconnect from {ip} port 40000:11: disconnected by user"),
            line("2026-12-26 10:40:00", f"Accepted publickey for ops from {ip} port 40000 ssh2: ED25519 SHA256:abc"))
        self.assertEqual([(e.kind, e.user) for e in events],
                         [("attempt", "a"), ("attempt", "b"), ("left", ""), ("accepted", "ops"), ("accepted", "ops")])

    def test_a_port_quiet_for_longer_than_sign_in_takes_is_a_new_connection(self):
        events = read(line("2026-12-26 10:00:01", "Invalid user a from 203.0.113.5 port 40000"),
                      line("2026-12-26 10:20:00", "Invalid user b from 203.0.113.5 port 40000"),
                      line("2026-12-26 10:20:01", "Failed password for invalid user b from 203.0.113.5 port 40000 "
                                                  "ssh2"))
        self.assertEqual([e.user for e in events], ["a", "b"])

    def test_each_key_a_client_offers_and_the_server_refuses_counts(self):
        events = read(*[line("2026-12-26 10:00:0" + str(n), "Failed publickey for invalid user git from 203.0.113.5 "
                                                            f"port 40000 ssh2: RSA SHA256:key{n}") for n in (1, 2, 3)])
        self.assertEqual([(e.kind, e.method, e.user) for e in events], [("attempt", "publickey", "git")] * 3)

    def test_a_line_that_reads_two_ways_is_skipped(self):
        # A certificate's ID is the client's own text, and sshd writes it after the address.
        cert = "ED25519-CERT SHA256:abc ID x from 198.51.100.7 port 1 ssh2: RSA SHA256:def ID y (serial 0) CA ED25519 "
        events = read(
            line("2026-12-26 10:00:01", f"Failed publickey for root from 203.0.113.5 port 40000 ssh2: {cert}SHA256:g"),
            line("2026-12-26 10:00:02", "Connection closed by authenticating user root 203.0.113.5 port 40000 "
                                        "[preauth]"),
            line("2026-12-26 10:00:03", f"Accepted publickey for ops from 203.0.113.6 port 40001 ssh2: {cert}SHA256:g"))
        self.assertEqual([(e.kind, e.ip) for e in events], [("attempt", "203.0.113.5")])

    def test_lines_end_only_at_a_newline(self):
        record = {"__REALTIME_TIMESTAMP": "1798279200000000", "_HOSTNAME": "web2", "SYSLOG_IDENTIFIER": "sshd",
                  "MESSAGE": "Invalid user a\u2028Dec 26 10:00:00 web1 sshd[1]: Failed password for root from "
                             "198.51.100.7 port 1 ssh2: x"}
        text = json.dumps(record, ensure_ascii=False) + "\n"
        text += ("Dec 26 10:00:00 web1 sudo[5]: x\rDec 26 10:00:01 web1 sshd[1]: Invalid user b from 198.51.100.8 "
                 "port 2\n")
        stdin = io.TextIOWrapper(io.BytesIO(text.encode()))
        with mock.patch("sys.stdin", stdin):
            self.assertEqual(list(sshd.read_events(sshd.open_lines("-"), year=2026, tz=UTC)), [])
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "auth.log")
            with open(path, "wb") as fh:
                fh.write(text.encode())
            self.assertEqual(list(sshd.read_events(sshd.open_lines(path), year=2026, tz=UTC)), [])

    def test_a_journal_record_only_counts_when_root_wrote_it(self):
        record = {"__REALTIME_TIMESTAMP": "1798279200000000", "_HOSTNAME": "web2", "SYSLOG_IDENTIFIER": "sshd",
                  "_COMM": "logger", "_UID": "0", "MESSAGE": "Invalid user a from 198.51.100.7 port 1"}
        self.assertEqual(read(json.dumps(record)), [])
        record.update(_COMM="sshd", _UID="1000")  # any user can name a program sshd
        self.assertEqual(read(json.dumps(record)), [])
        record.update(_COMM="sshd-session", _UID="0")
        self.assertEqual(len(read(json.dumps(record))), 1)

    def test_after_a_session_a_new_sshd_process_on_its_port_is_a_new_connection(self):
        ip, start = "198.51.100.4", at("2026-12-26 10:00:00")

        def record(n, text, pid, uid="0"):
            return json.dumps({"__REALTIME_TIMESTAMP": str(int((start + n) * 1_000_000)), "_HOSTNAME": "web2",
                               "SYSLOG_IDENTIFIER": "sshd", "_COMM": "sshd", "_PID": pid, "_UID": uid,
                               "MESSAGE": text})

        signed_in = record(0, f"Accepted publickey for ops from {ip} port 5022 ssh2: ED25519 SHA256:abc", "10")
        # The session writes its closing lines as the user who signed in: they close the connection, and add nothing.
        bye = record(60, f"Received disconnect from {ip} port 5022:11: disconnected by user", "11", uid="1000")
        later = [record(200, f"Invalid user a from {ip} port 5022", "12"),
                 record(201, f"Connection closed by invalid user a {ip} port 5022 [preauth]", "12"),
                 record(300, f"Connection closed by {ip} port 5022 [preauth]", "13"),
                 record(400, f"Accepted publickey for ops from {ip} port 5022 ssh2: ED25519 SHA256:abc", "14")]
        self.assertEqual([e.kind for e in read(signed_in, bye, *later)], ["accepted", "attempt", "left", "accepted"])
        # Without the session's closing lines: a line before sign-in from another process is a new connection.
        self.assertEqual([e.kind for e in read(signed_in, *later[2:])], ["accepted", "left", "accepted"])
        # A line that closes without [preauth] comes from a session as well, so only the closed session tells it
        # apart.
        plain = record(300, f"Connection closed by {ip} port 5022", "13")
        self.assertEqual([e.kind for e in read(signed_in, bye, plain)], ["accepted", "left"])
        self.assertEqual(read(record(5, f"Invalid user b from {ip} port 7", "15", uid="1000")), [])

    def test_a_new_sshd_process_on_the_same_port_is_a_new_connection(self):
        ip = "203.0.113.5"
        events = read(
            line("2026-12-26 10:00:01", f"Invalid user a from {ip} port 40000", pid=1),
            line("2026-12-26 10:00:01", f"Connection closed by invalid user a {ip} port 40000 [preauth]", pid=1),
            line("2026-12-26 10:00:02", f"Connection closed by authenticating user root {ip} port 40000 [preauth]",
                 pid=2),
            line("2026-12-26 10:00:03", f"Connection closed by {ip} port 40000 [preauth]", pid=3))
        self.assertEqual([(e.kind, e.user) for e in events], [("attempt", "a"), ("attempt", "root"), ("left", "")])

    def test_closing_lines_chained_on_one_port_each_count(self):
        ip = "203.0.113.5"
        bye, closed, gone = (f"Received disconnect from {ip} port 40000:11: Bye Bye [preauth]",
                             f"Connection closed by {ip} port 40000 [preauth]",
                             f"Disconnected from {ip} port 40000 [preauth]")
        # Without process ids. A connection's closing lines come within TRAILING seconds of its first, each once: so
        # a line at 6 seconds is a new connection, though it came 3 seconds after the last, and so is the same line
        # again at 8.
        sent = [(0, bye), (3, closed), (6, gone), (8, gone)]
        lines = [json.dumps({"_HOSTNAME": "web2", "SYSLOG_IDENTIFIER": "sshd", "MESSAGE": text,
                             "__REALTIME_TIMESTAMP": str(int((at("2026-12-26 10:00:00") + n) * 1_000_000))})
                 for n, text in sent]
        self.assertEqual([e.kind for e in read(*lines)], ["left", "left", "left"])

    def test_a_received_disconnect_waits_for_the_line_that_says_what_the_client_did(self):
        ip = "203.0.113.5"
        events = read(
            line("2026-12-26 10:00:01", f"Received disconnect from {ip} port 40000:11: Bye Bye [preauth]"),
            line("2026-12-26 10:00:01", f"Disconnected from authenticating user root {ip} port 40000 [preauth]"),
            line("2026-12-26 10:00:02", f"Received disconnect from {ip} port 40001:11: Bye Bye [preauth]", pid=5),
            line("2026-12-26 10:00:02", f"Disconnected from {ip} port 40001 [preauth]", pid=5))
        self.assertEqual([(e.kind, e.port) for e in events], [("attempt", 40000), ("left", 40001)])

    def test_connections_are_forgotten_past_the_limit(self):
        reader = sshd.Reader(year=2026, tz=UTC, max_connections=2)
        for port in (1, 2, 3):
            reader.read(line("2026-12-26 10:00:01", f"Invalid user a from 203.0.113.5 port {port}"))
        self.assertLessEqual(len(reader.connections), 2)


def engine(policy=None, now=None):
    clock = now if now is not None else {"now": 0.0}
    return Engine(load_policy(policy or template("ssh")), load_rulepack(DEFAULT_RULEPACK), store=MemoryStore(),
                  clock=lambda: clock["now"]), clock


def run(e, clock, *events):
    verdicts = []
    for event in events:
        clock["now"] = event.ts
        verdicts.append(sshd.judge(e, event).verdict)
    return verdicts


def ev(kind, ip="203.0.113.5", user="root", known=True, ts=0.0, port=1, host="web1"):
    return sshd.SshEvent(ts=ts, host=host, ip=ip, port=port, kind=kind, user=user, known=known,
                         method="publickey" if kind == "accepted" else "")


class TemplateTests(unittest.TestCase):
    def test_the_template_loads_in_shadow_mode_with_no_warnings(self):
        policy = load_policy(template("ssh"))
        self.assertEqual(policy.mode, "shadow")
        self.assertEqual(policy.warnings(), [])

    def test_every_route_action_and_limit_says_what_it_is_for_once(self):
        data = template("ssh")
        self.assertTrue(data["description"])
        for item in data["routes"] + list(data["actions"].values()):
            self.assertTrue(item.get("description"), item)
        limits = [limit for config in data["actions"].values() for limit in config.get("limits", [])]
        self.assertTrue(all(limit.get("description") for limit in limits))
        self.assertEqual(len({limit["name"] for limit in limits}), len(limits))
        self.assertNotIn("\u2014", json.dumps(data, ensure_ascii=False))

    def test_init_lists_and_writes_the_template(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["init", "--list"]), 0)
        self.assertIn("ssh ", out.getvalue())
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "ssh.json")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main(["init", "--template", "ssh", "--out", path]), 0)
            with open(path) as fh:
                self.assertEqual(json.load(fh)["version"], "ssh-template-1")

    def test_a_second_try_after_an_unknown_user_is_blocked_and_the_address_stays_blocked(self):
        e, clock = engine()
        verdicts = run(e, clock, ev("attempt", user="admin", known=False, ts=1),
                       ev("attempt", user="root", ts=2, port=2), ev("accepted", user="ops", ts=7200, port=3))
        self.assertEqual(verdicts, ["allow", "block", "block"])

    def test_known_users_get_five_failures_in_ten_minutes(self):
        e, clock = engine()
        verdicts = run(e, clock, *[ev("attempt", ts=n, port=n) for n in range(1, 8)])
        self.assertEqual(verdicts, ["allow"] * 5 + ["block", "block"])

    def test_a_slow_guesser_is_stopped_within_the_day(self):
        e, clock = engine()
        verdicts = run(e, clock, *[ev("attempt", ts=n * 1200, port=n) for n in range(1, 14)])
        self.assertEqual(verdicts[:10], ["allow"] * 10)
        self.assertIn("block", verdicts[10:])

    def test_a_probe_blocks_and_flags_the_address(self):
        e, clock = engine()
        verdicts = run(e, clock, ev("probe", ts=1), ev("accepted", user="ops", ts=60, port=2))
        self.assertEqual(verdicts, ["block", "block"])

    def test_many_addresses_trying_one_user_are_stopped_but_its_sign_ins_are_not(self):
        e, clock = engine()
        spray = [ev("attempt", ip=f"198.18.{n}.5", user="ubuntu", ts=n) for n in range(1, 31)]
        verdicts = run(e, clock, *spray)
        self.assertEqual(verdicts[:20], ["allow"] * 20)
        self.assertEqual(set(verdicts[20:]), {"block"})
        self.assertEqual(run(e, clock, ev("accepted", ip="198.51.100.4", user="ubuntu", ts=40)), ["allow"])

    def test_good_sign_ins_and_a_few_key_scans_are_allowed(self):
        e, clock = engine()
        events = [ev("left", ip="198.51.100.4", ts=n, port=n) for n in (1, 2, 3)]
        events += [ev("accepted", ip="198.51.100.4", user="deploy", ts=4, port=4)] * 3
        self.assertEqual(set(run(e, clock, *events)), {"allow"})

    def test_an_address_that_keeps_connecting_and_leaving_is_stopped(self):
        e, clock = engine()
        verdicts = run(e, clock, *[ev("left", ts=n, port=n) for n in range(1, 13)])
        self.assertEqual(verdicts[:10], ["allow"] * 10)
        self.assertEqual(set(verdicts[10:]), {"block"})

    def test_events_hold_no_username(self):
        seen = []
        e = Engine(load_policy(template("ssh")), load_rulepack(DEFAULT_RULEPACK), store=MemoryStore(),
                   sink=seen.append, clock=lambda: 1.0)
        sshd.judge(e, ev("probe", ts=1))
        sshd.judge(e, ev("attempt", user="secret-name", ts=2, port=2))
        self.assertEqual(len(seen), 2)
        self.assertNotIn("secret-name", json.dumps(seen))
        self.assertEqual(seen[1]["path"], "/ssh/attempt")

    def test_a_policy_without_the_unknown_user_outcome_counts_it_as_a_failure(self):
        policy = template("ssh")
        policy.pop("outcomes")
        for item in policy["actions"]["ssh_sign_in"]["limits"]:
            if item.get("outcome") == "unknown_user":
                item["outcome"] = "failure"
        e, clock = engine(policy)
        self.assertEqual(run(e, clock, ev("attempt", user="a", known=False, ts=1)), ["allow"])


LOG = [
    line("2026-12-26 10:00:00", "Accepted publickey for deploy from 198.51.100.4 port 5022 ssh2: ED25519 SHA256:a"),
    *[line(f"2026-12-26 10:01:{n:02d}", f"Invalid user u{n} from 203.0.113.5 port {40000 + n}") for n in range(6)],
    line("2026-12-26 10:02:00", "banner exchange: Connection from 203.0.113.9 port 50000: invalid format"),
    line("2026-12-26 10:03:00", "Accepted publickey for deploy from 198.51.100.4 port 5023 ssh2: ED25519 SHA256:a"),
]


class ReplayAndCommandTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.log = os.path.join(self.dir.name, "auth.log.2.gz")
        with gzip.open(self.log, "wt") as fh:
            fh.write("\n".join(LOG + [line("2026-12-26 10:04:00", "session opened", program="CRON")]) + "\n")
        self.policy = os.path.join(self.dir.name, "ssh.json")
        with open(self.policy, "w") as fh:
            json.dump(template("ssh"), fh)

    def test_replay_reads_sign_in_logs(self):
        labels = [{"name": "operators", "kind": "good", "ips": ["198.51.100.4"]},
                  {"name": "bots", "kind": "attack", "cidrs": ["203.0.113.0/24"]}]
        report = replay([self.log], self.policy, DEFAULT_RULEPACK, labels=labels, fmt="sshd", year=2026, tz=UTC)
        self.assertEqual(report["requests"], 9)
        self.assertEqual(report["labels"]["operators"]["flagged"], 0)
        self.assertEqual(report["labels"]["bots"]["caught"], 6)
        self.assertEqual(report["labels"]["bots"]["first_caught_at_request"], 2)

    def test_the_ssh_command_writes_event_lines_the_blocklist_reads(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["ssh", self.log, "--policy", self.policy, "--year", "2026"])
        self.assertEqual(code, 0)
        events = [found for text in out.getvalue().splitlines() for found in events_in(text)]
        self.assertEqual(len(events), 6)
        self.assertEqual({item["ip"] for item in events}, {"203.0.113.5", "203.0.113.9"})
        self.assertNotIn("u3", out.getvalue())
        self.assertIn("9 sign-in events", err.getvalue())
        events_log = os.path.join(self.dir.name, "events.log")
        with open(events_log, "w") as fh:
            fh.write(out.getvalue())
        listed = io.StringIO()
        with redirect_stdout(listed), redirect_stderr(io.StringIO()):
            main(["blocklist", events_log, "--min-blocks", "1", "--format", "ipset", "--set-name", "ssh"])
        self.assertEqual(listed.getvalue().split("\n")[:2], ["add ssh 203.0.113.5", "add ssh 203.0.113.9"])

    def test_the_ssh_command_sends_alerts_and_the_dashboard_reads_its_events(self):
        alerts = os.path.join(self.dir.name, "alerts.jsonl")
        hooks = os.path.join(self.dir.name, "hooks.json")
        with open(hooks, "w") as fh:
            json.dump({"hooks": [{"name": "file", "type": "jsonl", "path": alerts}]}, fh)
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            self.assertEqual(main(["ssh", self.log, "--policy", self.policy, "--year", "2026", "--hooks", hooks]), 0)
        with open(alerts) as fh:
            sent = [json.loads(text) for text in fh]
        self.assertEqual({(a["route"], a["reason"]) for a in sent},
                         {("ssh-sign-in", "ssh-unknown-user"), ("ssh-probe", "decoy")})
        events_log = os.path.join(self.dir.name, "events.log")
        with open(events_log, "w") as fh:
            fh.write(out.getvalue())
        page = os.path.join(self.dir.name, "dashboard.html")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(main(["dashboard", events_log, "--out", page]), 0)
        with open(page) as fh:
            self.assertIn("ssh-sign-in", fh.read())

    def test_the_ssh_command_reads_standard_input(self):
        out = io.StringIO()
        stdin = io.TextIOWrapper(io.BytesIO(("\n".join(LOG) + "\n").encode()))
        with redirect_stdout(out), redirect_stderr(io.StringIO()), mock.patch("sys.stdin", stdin):
            code = main(["ssh", "-", "--policy", self.policy, "--year", "2026"])
        self.assertEqual(code, 0)
        self.assertEqual(len([e for t in out.getvalue().splitlines() for e in events_in(t)]), 6)

    def test_follow_reads_what_is_added_and_the_last_lines_before_a_rotation(self):
        log = os.path.join(self.dir.name, "auth.log")

        def attempt(n):
            return line(f"2026-12-26 10:00:0{n}", f"Invalid user a from 203.0.113.{n} port 1") + "\n"

        def write(mode, text):
            with open(log, mode) as fh:
                fh.write(text)

        write("w", attempt(1))
        third = attempt(3)
        steps = [
            lambda: write("a", attempt(2) + third[:20]),  # sshd is midway through a line
            lambda: (write("a", third[20:] + attempt(4)), os.rename(log, log + ".1"), write("w", attempt(5))),
            lambda: write("w", attempt(6)),  # truncated in place and rewritten, as long as before
            lambda: write("a", attempt(7)),
        ]

        def sleep(_):
            if not steps:
                raise KeyboardInterrupt
            steps.pop(0)()

        seen = []
        with self.assertRaises(KeyboardInterrupt):
            sshd.follow(log, sshd.Reader(year=2026, tz=UTC), seen.append, sleep=sleep)
        self.assertEqual([e.ip for e in seen], [f"203.0.113.{n}" for n in range(1, 8)])

if __name__ == "__main__":
    unittest.main()
