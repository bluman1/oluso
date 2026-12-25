"""The alert and blocklist commands, which read Oluso's event lines off the request path."""
import contextlib
import io
import json
import os
import tempfile
import unittest
from unittest import mock

from oluso.__main__ import main

NOW = 1766600000.0


def event(ip, verdict="block", ago=60, host="api.example.com", signals=("scanner_path",), enforced=False):
    return "WARNING oluso " + json.dumps({"ts": NOW - ago, "verdict": verdict, "ip": ip, "host": host,
                                          "signals": list(signals), "enforced": enforced})


def run(*argv, lines=()):
    out, err = io.StringIO(), io.StringIO()
    stdin = io.TextIOWrapper(io.BytesIO(("\n".join(lines) + "\n").encode()))
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch("sys.stdin", stdin), \
            mock.patch("oluso.watch.time.time", return_value=NOW):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


ATTACK = [event("203.0.113.9") for _ in range(30)] + [event("203.0.113.9", signals=("unknown_path",))] * 5


class Alert(unittest.TestCase):
    def test_it_stays_quiet_below_the_level(self):
        code, out, _ = run("alert", "-", "--min", "50", lines=ATTACK)
        self.assertEqual(code, 0)
        self.assertIn("35 requests", out)
        self.assertIn("below the alert level of 50", out)

    def test_it_raises_the_alert_at_the_level(self):
        lines = ATTACK + [event("2001:db8:7:7::1", verdict="challenge"), event("198.51.100.4", enforced=True)]
        code, out, _ = run("alert", "-", "--min", "36", lines=lines)
        self.assertEqual(code, 3)
        self.assertIn("37 requests", out)
        self.assertIn("36 would be blocked or were blocked (1 enforced)", out)
        self.assertIn("1 challenged", out)
        self.assertIn("203.0.113.9: 35", out)
        self.assertIn("scanner_path 32", out)
        self.assertIn("api.example.com: 37", out)

    def test_the_window_leaves_older_events_out(self):
        lines = ATTACK + [event("198.51.100.4", ago=7200) for _ in range(100)]
        code, out, _ = run("alert", "-", "--since", "15m", "--min", "50", lines=lines)
        self.assertEqual(code, 0)
        self.assertIn("35 requests in the last 15m", out)

    def test_a_bad_window_is_an_error(self):
        code, _, err = run("alert", "-", "--since", "soon", lines=ATTACK)
        self.assertEqual(code, 1)
        self.assertIn("--since", err)

    def test_reading_files(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(lambda: [os.remove(os.path.join(folder, n)) for n in os.listdir(folder)] and os.rmdir(folder))
        path = os.path.join(folder, "app.log")
        with open(path, "w") as fh:
            fh.write("\n".join(ATTACK) + "\n")
        code, out, _ = run("alert", path, "--min", "10")
        self.assertEqual(code, 3)


class Blocklist(unittest.TestCase):
    LINES = ([event("203.0.113.9") for _ in range(60)] + [event(f"2001:db8:7:7::{n}") for n in range(1, 61)]
             + [event("198.51.100.4") for _ in range(10)] + [event("198.51.100.5", verdict="challenge")] * 80
             + [event("172.18.0.1") for _ in range(90)] + [event("::1") for _ in range(90)])

    def test_it_lists_the_addresses_blocked_most(self):
        code, out, err = run("blocklist", "-", "--min-blocks", "50", lines=self.LINES)
        self.assertEqual(code, 0)
        self.assertEqual(out.split(), ["2001:db8:7:7::/64", "203.0.113.9"])
        self.assertIn("2 networks blocked at least 50 times", err)

    def test_it_never_lists_a_private_address(self):
        _, out, err = run("blocklist", "-", "--min-blocks", "1", lines=self.LINES)
        self.assertNotIn("172.18.0.1", out)
        self.assertNotIn("::1", out.split())
        self.assertIn("skipped 2 addresses that aren't public", err)
        self.assertIn("client address", err)

    def test_the_formats(self):
        expected = {"plain": "2001:db8:7:7::/64\n203.0.113.9\n",
                    "cloudflare": "(ip.src in {2001:db8:7:7::/64 203.0.113.9})\n",
                    "nginx": "deny 2001:db8:7:7::/64;\ndeny 203.0.113.9;\n",
                    "ipset": "add oluso-block-v6 2001:db8:7:7::/64\nadd oluso-block 203.0.113.9\n"}
        for fmt, text in expected.items():
            with self.subTest(fmt):
                code, out, _ = run("blocklist", "-", "--min-blocks", "50", "--format", fmt, lines=self.LINES)
                self.assertEqual((code, out), (0, text))

    def test_the_limit_keeps_the_busiest(self):
        lines = self.LINES + [event("203.0.113.9") for _ in range(10)]
        _, out, err = run("blocklist", "-", "--min-blocks", "5", "--limit", "1", lines=lines)
        self.assertEqual(out.split(), ["203.0.113.9"])
        self.assertIn("left out 2", err)

    def test_nothing_to_list(self):
        code, out, err = run("blocklist", "-", "--min-blocks", "500", lines=self.LINES)
        self.assertEqual((code, out), (0, ""))
        self.assertIn("no network was blocked 500 times", err)


if __name__ == "__main__":
    unittest.main()
