"""A real Redis, killed while requests are being decided. docs/adapters.md ("Choosing a store") says what should
happen: a failed check lets its request through, three failures within ten seconds start a five-second rest, and then
Oluso tries the store again. The numbers are written out here, so a change to the code without the docs fails."""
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

from oluso.contrib.common import Runtime, StoreUnavailable
from oluso.contrib.wsgi import OlusoWSGI
from tests.helpers import chrome_headers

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
        """Checks that reach the dead store. Each one logs the failure and lets its request through."""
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


if __name__ == "__main__":
    unittest.main()
