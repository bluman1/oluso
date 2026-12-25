"""The dashboard command: what it finds in logs, the page it writes, and its options. The cases in tests/dashboard/
are also held to the JavaScript command, in clients/js/test/cli-dashboard.test.js."""
import base64
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import tempfile
import unittest
from unittest import mock

from oluso import dashboard
from oluso.__main__ import main
from tests import dashboard as cases
from tests.discover import record

LOGS = os.path.join(cases.HERE, "logs")
EVENT = json.dumps({"ts": 1766361600, "verdict": "block"})


def run(*argv, stdin=b""):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
            mock.patch("sys.stdin", io.TextIOWrapper(io.BytesIO(stdin))):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class Recorded(unittest.TestCase):
    def test_each_case_builds_what_was_recorded(self):
        for case in cases.cases():
            with self.subTest(case["name"]):
                with open(os.path.join(cases.EXPECTED, case["name"] + ".json"), encoding="utf-8") as fh:
                    self.assertEqual(cases.run(case), json.load(fh))

    def test_the_page_names_its_script_hash(self):
        with open(os.path.join(dashboard.HERE, "dashboard.html"), encoding="utf-8") as fh:
            page = fh.read()
        scripts = re.findall(r"<script>(.*?)</script>", page, re.S)
        self.assertEqual(len(scripts), 1)
        digest = base64.b64encode(hashlib.sha256(scripts[0].encode("utf-8")).digest()).decode()
        self.assertIn(f"script-src 'sha256-{digest}'", page)
        self.assertIn("default-src 'none'", page)

    def test_the_reasons_match_the_docs(self):
        with open(record.DOCS, encoding="utf-8") as fh:
            table = record.reasons(fh.read())
        with open(os.path.join(dashboard.HERE, "reasons.json"), encoding="utf-8") as fh:
            self.assertEqual(json.load(fh), table)
        from oluso.signals import DEFAULT_WEIGHTS
        missing = sorted(set(DEFAULT_WEIGHTS) - set(table) - {"key_not_listed"})
        self.assertEqual(missing, [])


class Finding(unittest.TestCase):
    def test_an_event_has_to_end_the_line_or_the_message(self):
        self.assertEqual(len(dashboard.events_in("2025-12-22 WARNING oluso oluso " + EVENT)), 1)
        self.assertEqual(dashboard.events_in("login failed for oluso " + EVENT + " from the form"), [])
        self.assertEqual(dashboard.events_in(json.dumps({"path": "oluso " + EVENT})), [])
        self.assertEqual(len(dashboard.events_in(json.dumps({"message": "oluso " + EVENT}))), 1)
        self.assertEqual(len(dashboard.events_in(json.dumps({"log": "oluso " + EVENT + "\n"}))), 1)
        self.assertEqual(len(dashboard.events_in(json.dumps({"logs": [{"message": ["oluso " + EVENT, 1]}]}))), 1)

    def test_nan_deep_nesting_and_huge_numbers_are_refused_alike(self):
        self.assertIsNone(dashboard._json('{"a": NaN}'))
        self.assertIsNone(dashboard._json("[" * 65 + "]" * 65))
        self.assertIsNotNone(dashboard._json("[" * 64 + "]" * 64))
        self.assertEqual(dashboard._json('{"a": "' + "[" * 100 + '"}'), {"a": "[" * 100})
        self.assertEqual(dashboard._json("9" * 5000), float("inf"))

    def test_a_log_with_no_event_lines_is_read_as_json_documents(self):
        pretty = json.dumps({"logs": [{"message": ["oluso " + EVENT]}]}, indent=4)
        self.assertEqual(len(dashboard.read(io.BytesIO((pretty + "\n" + pretty).encode()))["events"]), 2)
        self.assertEqual(len(dashboard.read(io.BytesIO(b"\xef\xbb\xbf[" + pretty.encode() + b"]"))["events"]), 1)
        self.assertEqual(dashboard.documents('{"a": 1} [2]\n'), [{"a": 1}, [2]])
        self.assertIsNone(dashboard.documents("[2025-12-22 10:00] INFO started\n[2025-12-22 10:01] INFO ready"))
        self.assertIsNone(dashboard.documents('{"a": 1} "b"'))
        self.assertIsNone(dashboard.documents('{"a": 1}}'))
        # A log whose lines hold events isn't read again as documents.
        mixed = "oluso " + EVENT + "\n" + pretty
        self.assertEqual(len(dashboard.read(io.BytesIO(mixed.encode()))["events"]), 1)

    def test_a_line_past_the_cap_is_counted_and_skipped(self):
        long = b"x" * (dashboard.MAX_LINE + 1)
        exact = b"y" * dashboard.MAX_LINE
        event = b"oluso " + EVENT.encode()
        log = dashboard.read(io.BytesIO(event + b"\n" + long + b"\n" + exact + b"\n" + event))
        self.assertEqual((log["lines"], log["too_long"], len(log["events"])), (3, 1, 2))
        self.assertEqual(dashboard.read(io.BytesIO(event + b"\n" + long))["too_long"], 1)

    def test_rows_keep_only_what_the_page_shows(self):
        event = dict(json.loads(EVENT), ip="198.51.100.23", fingerprint="fp", score=True, asn=4.0,
                     signals=["a"] * 70, path="p" * 300)
        row = dict(zip(dashboard.FIELDS, dashboard.row(event, 0, False)))
        self.assertNotIn("ip", row)
        self.assertEqual((row["score"], row["asn"], len(row["signals"]), len(row["path"])), (None, 4, 64, 200))
        self.assertEqual(dashboard.row(event, 0, True)[-2:], ["198.51.100.23", "fp"])
        self.assertIsNone(dashboard.row(dict(event, verdict="maybe"), 0, False))
        self.assertIsNone(dashboard.row(dict(event, ts="1766361600"), 0, False))


class Page(unittest.TestCase):
    def test_text_from_the_log_cant_close_its_script(self):
        text = dashboard.embed({"path": "</script><script>alert(1)</script><!--&"})
        self.assertIsNone(re.search(r"[<>&]", text))
        self.assertEqual(json.loads(text), {"path": "</script><script>alert(1)</script><!--&"})


class Command(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.out = os.path.join(self.dir, "page.html")
        self.addCleanup(shutil.rmtree, self.dir)

    def test_it_writes_the_page_and_wont_replace_it_without_force(self):
        log = os.path.join(LOGS, "python.log")
        policy = os.path.join(cases.HERE, "policies", "store.json")
        code, out, err = run("dashboard", log, "--policy", policy, "--out", self.out)
        self.assertEqual(code, 0, err)
        self.assertRegex(out, r"wrote .*page\.html: 29 decisions")
        with open(self.out, encoding="utf-8") as fh:
            page = fh.read()
        self.assertTrue(page.startswith("<!DOCTYPE html>"))
        self.assertNotIn("198.51.100.23", page)
        self.assertEqual(run("dashboard", log, "--out", self.out)[0], 1)
        self.assertEqual(run("dashboard", log, "--out", self.out, "--force", "--show-ips")[0], 0)
        with open(self.out, encoding="utf-8") as fh:
            self.assertIn("198.51.100.23", fh.read())

    def test_it_reads_a_platform_log(self):
        log = os.path.join(LOGS, "tail.json")
        code, out, err = run("dashboard", log, "--out", self.out)
        self.assertEqual(code, 0, err)
        self.assertIn("8 decisions", out)

    def test_it_reads_standard_input_and_keeps_the_newest(self):
        with open(os.path.join(LOGS, "python.log"), "rb") as fh:
            code, out, err = run("dashboard", "-", "--out", self.out, "--max-events", "3", stdin=fh.read())
        self.assertEqual(code, 0, err)
        self.assertIn("3 decisions, the newest of 29", out)

    def test_it_refuses_what_it_cant_use(self):
        log = os.path.join(LOGS, "python.log")
        other = os.path.join(LOGS, "docker.log")
        self.assertIn("two logs are named python", run("dashboard", log, log, "--out", self.out)[2])
        self.assertIn("standard input can be read once", run("dashboard", "-", "x=-", "--out", self.out)[2])
        self.assertIn("name the app", run("dashboard", log, other, "--policy", log, "--out", self.out)[2])
        self.assertIn("no log is named shop", run("dashboard", log, "--policy", f"shop={log}", "--out", self.out)[2])
        self.assertIn("isn't a JSON policy", run("dashboard", log, "--policy", log, "--out", self.out)[2])
        self.assertIn("dashboard failed", run("dashboard", os.path.join(self.dir, "missing.log"), "--out", self.out)[2])
        self.assertFalse(os.path.exists(self.out))

    def test_it_says_when_a_log_has_no_events(self):
        log = os.path.join(self.dir, "app.log")
        with open(log, "w") as fh:
            fh.write("INFO started\n")
        code, out, _ = run("dashboard", log, "--out", self.out)
        self.assertEqual(code, 0)
        self.assertIn("found no Oluso events", out)


if __name__ == "__main__":
    unittest.main()
