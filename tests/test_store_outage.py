"""A store that fails while requests are being decided: a real Redis, killed, and one that fails every call.
docs/adapters.md ("Choosing a store") says what should happen: a failed check judges its request on what it carries
alone, so one that earns a block on that is blocked and the rest go through, three failures within ten seconds start a
five-second rest, and then Oluso tries the store again. The numbers are written out here, so a change to the code
without the docs fails."""
from __future__ import annotations

import importlib.util
import json
import os
import random
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import unittest

from oluso.contrib.common import GuardedStore, Runtime, StoreUnavailable
from oluso.contrib.wsgi import OlusoWSGI
from oluso.engine import ALONE_NOTE, Engine
from oluso.policy import load_policy
from tests.helpers import chrome_headers, req, rulepack

FAILURES, WITHIN, REST = 3, 10, 5  # from the docs: failures, the seconds they fall within, and the seconds of rest
POLICY = {"version": "outage", "mode": "enforce",
          "global_limits": [{"name": "two-a-minute", "by": "ip", "max": 2, "window": 60, "verdict": "challenge"},
                            {"name": "missing", "by": "ip", "outcome": "not_found", "max": 20, "window": 60,
                             "verdict": "challenge"}]}


class Clock:
    """Time that moves only when a test says so."""

    def __init__(self):
        self.now = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now


class RedisServer:
    """A throwaway redis-server that a test can kill and start again on the same port."""

    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="oluso-outage-")
        self.process = None
        for _ in range(20):
            # Below the range systems pick outgoing ports from. In that range, a client that retries a closed port can
            # end up connected to itself, or another process can take the port while Redis is down.
            self.port = random.randint(20_000, 32_000)
            if self._port_is_free() and self.start():
                return
        self.close()
        raise RuntimeError("redis-server didn't start")

    def _port_is_free(self) -> bool:
        with socket.socket() as probe:
            try:
                probe.bind(("127.0.0.1", self.port))
            except OSError:
                return False
        return True

    def start(self) -> bool:
        """Starts Redis and waits until it answers. False when it exits instead, as it does when the port is taken."""
        self.process = subprocess.Popen(
            ["redis-server", "--port", str(self.port), "--bind", "127.0.0.1", "--save", "", "--appendonly", "no",
             "--dir", self.dir], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 5
        while self.process.poll() is None and time.monotonic() < deadline:
            try:
                if self.command("PING") == b"+PONG\r\n":
                    return True
            except OSError:
                time.sleep(0.01)
        self.kill()
        return False

    def command(self, text: str) -> bytes:
        """The first line of the answer, over a connection of its own."""
        with socket.create_connection(("127.0.0.1", self.port), timeout=2) as sock, sock.makefile("rb") as reader:
            sock.sendall(text.encode() + b"\r\n")
            return reader.readline()

    def kill(self) -> None:
        """SIGKILL, so Redis gets no chance to say goodbye. Returns once the process is gone."""
        if self.process is not None:
            self.process.send_signal(signal.SIGKILL)
            self.process.wait(timeout=5)
            self.process = None

    def close(self) -> None:
        self.kill()
        shutil.rmtree(self.dir, ignore_errors=True)


@unittest.skipUnless(shutil.which("redis-server"), "redis-server isn't installed")
@unittest.skipUnless(importlib.util.find_spec("redis"), "the redis package isn't installed")
class StoreOutageTests(unittest.TestCase):
    def setUp(self):
        self.redis = RedisServer()
        self.addCleanup(self.redis.close)
        self.policy = os.path.join(self.redis.dir, "policy.json")
        with open(self.policy, "w", encoding="utf-8") as f:
            json.dump(POLICY, f)
        self.clock = Clock()

    def runtime(self, **settings) -> Runtime:
        """A Runtime on the test's Redis and clock. Its timeout is long, so a slow machine isn't taken for an outage:
        a killed Redis refuses connections at once."""
        rt = Runtime({"POLICY": self.policy, "STORE": f"redis://127.0.0.1:{self.redis.port}/0", "REDIS_TIMEOUT": 5,
                      "TARGET_SALT": "outage", "LOG_EVENTS": False, **settings}, clock=self.clock)
        self.addCleanup(rt.engine.store.inner.r.close)
        return rt

    def request(self, rt: Runtime):
        return rt.request("GET", "app.example.com", "/", "", chrome_headers().items(), "192.0.2.10")

    def verdict(self, rt: Runtime):
        """The verdict on one more request from the same address, or None when it passed unchecked."""
        decision = rt.check(self.request(rt))
        return decision and decision.verdict

    def fail(self, rt: Runtime, times: int) -> None:
        """Checks that reach the dead store. Each one logs the failure, and a browser's request goes through."""
        with self.assertLogs("oluso", "ERROR") as logs:
            self.assertEqual([self.verdict(rt) for _ in range(times)], [None] * times)
        self.assertEqual(len(logs.records), times)

    def assert_counts_from_zero(self, rt: Runtime) -> None:
        """Redis came back empty, so the limit of two lets two through and stops the third."""
        self.assertEqual([self.verdict(rt) for _ in range(3)], ["allow", "allow", "challenge"])

    def test_requests_pass_then_oluso_rests_then_it_counts_again(self):
        rt = self.runtime()
        self.assert_counts_from_zero(rt)
        self.redis.kill()
        self.fail(rt, FAILURES)
        self.assertTrue(self.redis.start())
        # Redis is back, but the rest isn't over, so no check goes near it.
        for passed in (0, REST - 0.001):
            self.clock.now = 1_800_000_000.0 + passed
            with self.assertNoLogs("oluso", "ERROR"):
                self.assertIsNone(self.verdict(rt))
            self.assertEqual(self.redis.command("DBSIZE"), b":0\r\n")
        self.clock.now = 1_800_000_000.0 + REST
        self.assert_counts_from_zero(rt)

    def test_an_outage_that_outlasts_the_rest_starts_another(self):
        rt = self.runtime()
        self.redis.kill()
        self.fail(rt, FAILURES)
        self.clock.now += REST
        self.fail(rt, FAILURES)
        with self.assertNoLogs("oluso", "ERROR"):
            self.assertIsNone(self.verdict(rt))
        self.assertTrue(self.redis.start())
        self.clock.now += REST
        self.assert_counts_from_zero(rt)

    def test_failures_spread_over_more_than_ten_seconds_start_no_rest(self):
        rt = self.runtime()
        self.redis.kill()
        self.fail(rt, FAILURES - 1)
        self.clock.now += WITHIN
        self.fail(rt, 1)
        self.assertTrue(self.redis.start())
        self.assert_counts_from_zero(rt)

    def test_with_fail_open_off_every_check_raises_until_redis_is_back(self):
        rt = self.runtime(FAIL_OPEN=False)
        self.assertEqual(self.verdict(rt), "allow")
        self.redis.kill()
        for _ in range(FAILURES + 2):
            with self.assertRaises(StoreUnavailable):
                self.verdict(rt)
        self.assertTrue(self.redis.start())
        self.assert_counts_from_zero(rt)

    def test_an_outage_between_a_decision_and_its_outcome_never_reaches_the_app(self):
        rt = self.runtime()
        req = self.request(rt)
        decision = rt.check(req)
        self.redis.kill()
        with self.assertLogs("oluso", "ERROR") as logs:
            rt.record(req, decision, 404)
        self.assertIn("couldn't record the outcome", logs.output[0])

    def test_an_adapter_serves_the_app_or_raises(self):
        def get(app):
            return b"".join(app({"REQUEST_METHOD": "GET", "PATH_INFO": "/", "HTTP_HOST": "app.example.com",
                                 "REMOTE_ADDR": "192.0.2.10", "wsgi.url_scheme": "https"}, lambda *args: None))

        def app(environ, start_response):
            start_response("200 OK", [])
            return [b"the app"]

        is_open = OlusoWSGI(app, {}, runtime=self.runtime())
        closed = OlusoWSGI(app, {}, runtime=self.runtime(FAIL_OPEN=False))
        self.redis.kill()
        with self.assertLogs("oluso", "ERROR"):
            self.assertEqual(get(is_open), b"the app")
        with self.assertRaises(StoreUnavailable):
            get(closed)


class BrokenStore:
    """A store whose every call fails, as a dead Redis's would. calls counts them."""

    def __init__(self):
        self.calls = 0

    def __getattr__(self, name):
        def call(*args, **kwargs):
            self.calls += 1
            raise ConnectionError("the store is down")

        return call


ALONE = ALONE_NOTE


class JudgedAloneTests(unittest.TestCase):
    """While the store can't answer, Oluso still judges what a request carries. Nothing a store holds can lift a block,
    so a request that earns one on its own is blocked, and every other request goes through unchecked."""

    def setUp(self):
        folder = tempfile.mkdtemp(prefix="oluso-alone-")
        self.addCleanup(shutil.rmtree, folder, True)
        self.policy = os.path.join(folder, "policy.json")
        with open(self.policy, "w", encoding="utf-8") as f:
            json.dump(POLICY, f)
        self.clock = Clock()
        self.broken = BrokenStore()

    def runtime(self, **settings) -> Runtime:
        rt = Runtime({"POLICY": self.policy, "TARGET_SALT": "outage", "LOG_EVENTS": False, **settings},
                     clock=self.clock)
        rt.engine.store = GuardedStore(self.broken)
        return rt

    def scanner(self, rt: Runtime, path: str = "/.env"):
        """What a scanner sends: a known attack tool, after a file that leaks secrets."""
        return rt.request("GET", "app.example.com", path, "", [("User-Agent", "sqlmap/1.8")], "203.0.113.66")

    def browser(self, rt: Runtime, path: str = "/"):
        return rt.request("GET", "app.example.com", path, "", chrome_headers().items(), "192.0.2.10")

    def test_a_request_that_earns_a_block_on_its_own_is_blocked(self):
        rt = self.runtime()
        req = self.scanner(rt)
        with self.assertLogs("oluso", "ERROR") as logs:
            decision = rt.check(req)
        self.assertEqual((decision.verdict, decision.enforced, decision.limits), ("block", True, []))
        self.assertIn("ua_attack_tool", [s.key for s in decision.signals])
        self.assertIn(ALONE, decision.notes)
        self.assertIn("the store failed; judging this request on what it carries alone", logs.output[0])
        self.assertEqual(rt.answer(decision, req).status, 403)

    def test_a_browser_goes_through_unchecked(self):
        rt = self.runtime()
        with self.assertLogs("oluso", "ERROR"):
            self.assertIsNone(rt.check(self.browser(rt)))

    def test_a_request_that_would_only_be_challenged_goes_through(self):
        # A pass from a solved challenge lifts a challenge, and only the store knows how often a pass was used.
        rt = self.runtime()
        with self.assertLogs("oluso", "ERROR"):
            self.assertIsNone(rt.check(self.browser(rt, "/.env")))

    def test_during_the_rest_oluso_judges_without_the_store(self):
        rt = self.runtime()
        with self.assertLogs("oluso", "ERROR") as logs:
            for _ in range(FAILURES):
                self.assertIsNone(rt.check(self.browser(rt)))
        self.assertIn(f"judging requests on what they carry alone for {REST} seconds", logs.output[-1])
        calls = self.broken.calls
        with self.assertNoLogs("oluso", "ERROR"):
            decision = rt.check(self.scanner(rt))
            self.assertIsNone(rt.check(self.browser(rt)))
        self.assertEqual((decision.verdict, decision.limits), ("block", []))
        self.assertIn(ALONE, decision.notes)
        self.assertEqual(self.broken.calls, calls)

    def test_shadow_mode_judges_alone_and_enforces_nothing(self):
        with open(self.policy, "w", encoding="utf-8") as f:
            json.dump(dict(POLICY, mode="shadow"), f)
        rt = self.runtime()
        with self.assertLogs("oluso", "ERROR"):
            decision = rt.check(self.scanner(rt))
        self.assertEqual((decision.verdict, decision.enforced), ("block", False))

    def test_with_fail_open_off_the_check_still_raises(self):
        rt = self.runtime(FAIL_OPEN=False)
        with self.assertRaises(StoreUnavailable):
            rt.check(self.scanner(rt))


class DecideAloneTests(unittest.TestCase):
    """Engine.decide_alone on its own: it never touches the store, and it logs only the block it returns."""

    def setUp(self):
        self.events, self.broken = [], BrokenStore()
        self.engine = Engine(load_policy(POLICY), rulepack(), store=self.broken, sink=self.events.append,
                             clock=Clock())

    def test_a_block_is_logged_and_the_store_is_untouched(self):
        decision = self.engine.decide_alone(req("/.env", headers={"User-Agent": "sqlmap/1.8"}, ip="203.0.113.66"))
        self.assertEqual((decision.verdict, decision.limits, decision.notes), ("block", [], [ALONE_NOTE]))
        self.assertEqual([event["reference"] for event in self.events], [decision.reference])
        self.assertEqual(self.broken.calls, 0)

    def test_anything_short_of_a_block_is_none_and_logs_nothing(self):
        for path in ("/", "/.env"):  # an allow, then a challenge
            self.assertIsNone(self.engine.decide_alone(req(path, headers=chrome_headers(), ip="192.0.2.10")))
        self.assertEqual((self.events, self.broken.calls), ([], 0))

    def test_a_trusted_network_is_never_blocked(self):
        engine = Engine(load_policy(dict(POLICY, trusted_networks=["203.0.113.0/24"])), rulepack(), store=self.broken)
        self.assertIsNone(engine.decide_alone(req("/.env", headers={"User-Agent": "sqlmap/1.8"}, ip="203.0.113.66")))

    def test_a_block_on_content_stands_when_a_limit_trips_too(self):
        # With probe_limit 1, the scanner's first try also trips the probe limit.
        engine = Engine(load_policy(dict(POLICY, probe_limit=1)), rulepack(), store=self.broken)
        decision = engine.decide_alone(req("/.env", headers={"User-Agent": "sqlmap/1.8"}, ip="203.0.113.66"))
        self.assertEqual((decision.verdict, decision.limits), ("block", ["probe-limit"]))


if __name__ == "__main__":
    unittest.main()
