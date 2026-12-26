import io
import json
import os
import shutil
import tempfile
import threading
import unittest
import urllib.error
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

from oluso import __main__ as cli
from oluso.alerts import Alerter, dumps, load_alerts, render, signature, summary
from oluso.contrib.wsgi import OlusoWSGI
from tests.alerts import build
from tests.helpers import DEFAULT_RULEPACK

from tests.test_adapters import POLICY, call_wsgi, echo_app, wsgi_environ


def hooks(*specs, env=None):
    return load_alerts({"hooks": list(specs)}, (env or {}).get)


class Response:
    def __init__(self, status=202):
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, n=-1):
        return b"ok"


class Opener:
    """Answers each request with the next status in turn and keeps what was sent."""

    def __init__(self, *statuses):
        self.statuses = list(statuses) or [202]
        self.sent = []

    def __call__(self, request, timeout):
        self.sent.append(request)
        status = self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]
        if status >= 400:
            raise urllib.error.HTTPError(request.full_url, status, "no", {}, None)
        return Response(status)


class VectorTests(unittest.TestCase):
    def test_the_code_still_builds_the_shared_vectors(self):
        with open(build.PATH, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh), json.loads(json.dumps(build.build())),
                             "the alerts changed; if that's meant, run python -m tests.alerts.build")

    def test_signature(self):
        vector = build.build()["signature"]
        self.assertEqual(signature(vector["secret"], vector["t"], vector["body"].encode()), vector["header"])


class GroupingTests(unittest.TestCase):
    def test_one_alert_per_attack_then_a_count_after_the_cooldown(self):
        (hook,) = hooks({"name": "ops", "url": "https://hooks.example.com/x", "cooldown_sec": 60})
        first = hook.take(build.event(1000.0, "198.51.100.1"))
        self.assertEqual((first["requests"], first["addresses"]), (1, 1))
        for n in range(1, 20):
            self.assertIsNone(hook.take(build.event(1000.0 + n, f"198.51.100.{n % 5}")))
        later = hook.take(build.event(1061.0, "198.51.100.200"))
        self.assertEqual((later["requests"], later["addresses"], later["first_seen"]), (20, 6, 1001.0))

    def test_separate_attacks_alert_separately(self):
        (hook,) = hooks({"name": "ops", "url": "https://hooks.example.com/x"})
        self.assertIsNotNone(hook.take(build.event(1000.0, "198.51.100.1")))
        self.assertIsNotNone(hook.take(build.event(1001.0, "198.51.100.1", route="reset")))
        self.assertIsNotNone(hook.take(build.event(1002.0, "198.51.100.1", verdict="challenge")))
        self.assertIsNotNone(hook.take(build.event(1003.0, "198.51.100.1", enforced=False)))
        self.assertIsNone(hook.take(build.event(1004.0, "198.51.100.9")))

    def test_filters(self):
        (hook,) = hooks({"name": "ops", "url": "https://hooks.example.com/x", "verdicts": ["block"], "shadow": False,
                         "hosts": ["app.example.com"], "routes": ["login"], "cooldown_sec": 0})
        self.assertIsNone(hook.take(build.event(1.0, "198.51.100.1", verdict="challenge")))
        self.assertIsNone(hook.take(build.event(2.0, "198.51.100.1", enforced=False)))
        self.assertIsNone(hook.take(build.event(3.0, "198.51.100.1", host="other.example.com")))
        self.assertIsNone(hook.take(build.event(4.0, "198.51.100.1", route="checkout")))
        self.assertIsNone(hook.take(build.event(5.0, "198.51.100.1", verdict="allow")))
        self.assertIsNotNone(hook.take(build.event(6.0, "198.51.100.1")))


class ConfigTests(unittest.TestCase):
    def check(self, message, *specs, env=None):
        with self.assertRaises(ValueError) as caught:
            hooks(*specs, env=env)
        self.assertIn(message, str(caught.exception))

    def test_mistakes_stop_the_app(self):
        url = "https://hooks.example.com/x"
        self.check("unknown fields cooldown", {"name": "a", "url": url, "cooldown": 5})
        self.check("isn't set in the environment", {"name": "a", "url": "${MISSING_URL}"})
        self.check("format is one of", {"name": "a", "url": url, "format": "teams"})
        self.check("routing_key is required", {"name": "a", "format": "pagerduty"})
        self.check("a jsonl hook has no url", {"name": "a", "type": "jsonl", "path": "x.jsonl", "url": url})
        self.check("url starts with https://", {"name": "a", "url": "ftp://example.com"})
        self.check("verdicts lists some of", {"name": "a", "url": url, "verdicts": ["allow"]})
        self.check("more than once", {"name": "a", "url": url}, {"name": "a", "url": url})
        self.check("cooldown_sec is a number", {"name": "a", "url": url, "cooldown_sec": "5"})
        with self.assertRaises(ValueError):
            load_alerts({"hook": []})

    def test_text_and_files(self):
        spec = {"hooks": [{"name": "a", "url": "https://hooks.example.com/x"}]}
        self.assertEqual(load_alerts(json.dumps(spec))[0].name, "a")
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder)
        path = os.path.join(folder, "alerts.json")
        with open(path, "w") as fh:
            json.dump(spec, fh)
        self.assertEqual(load_alerts(path)[0].url, "https://hooks.example.com/x")
        self.assertEqual(load_alerts(None), [])

    def test_pagerduty_defaults_to_its_queue(self):
        (hook,) = hooks({"name": "p", "format": "pagerduty", "routing_key": "${K}"}, env={"K": "k" * 32})
        self.assertEqual((hook.url, hook.routing_key), ("https://events.pagerduty.com/v2/enqueue", "k" * 32))


class FormatTests(unittest.TestCase):
    def alert(self, fmt, **extra):
        (hook,) = hooks(dict({"name": "h", "url": "https://hooks.example.com/x", "format": fmt}, **extra))
        return hook, hook.take(build.event(1798300000.25, "198.51.100.1"))

    def test_ocsf_has_the_detection_finding_requirements(self):
        hook, alert = self.alert("ocsf")
        body = render(hook, alert)
        for field in ("class_uid", "category_uid", "activity_id", "type_uid", "severity_id", "time", "finding_info",
                      "metadata"):
            self.assertIn(field, body)
        self.assertEqual((body["class_uid"], body["type_uid"], body["time"]), (2004, 200401, 1798300000250))
        self.assertEqual(body["finding_info"]["uid"], alert["event"]["reference"])
        self.assertEqual(body["observables"][1], {"name": "unmapped.oluso.event.ip", "type_id": 2,
                                                  "value": "198.51.100.1"})

    def test_pagerduty(self):
        hook, alert = self.alert("pagerduty", routing_key="k" * 32)
        body = render(hook, alert)
        self.assertEqual((body["event_action"], body["payload"]["severity"], body["payload"]["timestamp"]),
                         ("trigger", "error", "2026-12-26T15:46:40.250Z"))
        self.assertLessEqual(len(body["payload"]["summary"]), 1024)


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        (self.hook,) = hooks({"name": "siem", "url": "https://siem.example.com/in", "secret": "s" * 16,
                              "headers": {"Authorization": "Bearer t"}, "max_retries": 2})
        self.alert = self.hook.take(build.event(1000.0, "198.51.100.1"))

    def alerter(self, opener):
        return Alerter([self.hook], clock=lambda: 1700000000.0, opener=opener, sleep=lambda s: None)

    def test_signed_with_the_headers(self):
        opener = Opener(202)
        self.assertTrue(self.alerter(opener).deliver(self.hook, self.alert))
        (request,) = opener.sent
        body = request.data
        self.assertEqual(request.get_header("Authorization"), "Bearer t")
        self.assertEqual(request.get_header("X-oluso-signature"), signature("s" * 16, 1700000000, body))
        self.assertEqual(json.loads(body), json.loads(dumps(render(self.hook, self.alert))))

    def test_retries_a_server_error_but_not_a_refusal(self):
        opener = Opener(503, 429, 202)
        with self.assertLogs("oluso", "WARNING") as seen:
            self.assertTrue(self.alerter(opener).deliver(self.hook, self.alert))
        self.assertIn("HTTP 503", seen.output[0])
        self.assertEqual(len(opener.sent), 3)
        refused = Opener(400)
        with self.assertLogs("oluso", "WARNING"):
            self.assertFalse(self.alerter(refused).deliver(self.hook, self.alert))
        self.assertEqual(len(refused.sent), 1)

    def test_a_dead_receiver_never_reaches_the_request(self):
        def down(request, timeout):
            raise OSError("connection refused")
        alerter = self.alerter(down)
        with self.assertLogs("oluso", "WARNING"):
            alerter(build.event(2000.0, "198.51.100.2", route="reset"))
            self.assertTrue(alerter.flush(5))
        self.assertEqual(alerter.failed["siem"], 1)

    def test_a_full_queue_drops_and_counts(self):
        (hook,) = hooks({"name": "a", "url": "https://hooks.example.com/x", "cooldown_sec": 0})
        alerter = Alerter([hook], queue_size=1)
        alerter._start = lambda: None  # no thread, so the queue stays full
        with self.assertLogs("oluso", "WARNING"):
            for n in range(3):
                alerter(build.event(1000.0 + n, "198.51.100.1"))
        self.assertEqual(alerter.dropped, 2)


def serve(answer):
    """A local server that calls answer(handler) for each request, and a list of what it was sent."""
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append((self.command, self.path, self.headers.get("Authorization")))
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            answer(self)

        do_GET = do_POST

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, seen


class AbuseTests(unittest.TestCase):
    """A sender who knows alerts are on tries to flood them, inject into them, or steal what they carry."""

    def test_changing_the_host_header_is_still_one_attack(self):
        (hook,) = hooks({"name": "ops", "url": "https://hooks.example.com/x"})
        sent = [hook.take(build.event(1000.0 + n, "198.51.100.1", host=f"x{n}.example.com"), site="*")
                for n in range(50)]
        self.assertEqual(sum(alert is not None for alert in sent), 1)
        self.assertEqual((sent[0]["site"], sent[0]["host"]), ("*", "x0.example.com"))

    def test_the_app_groups_by_the_policys_site(self):
        out = os.path.join(tempfile.mkdtemp(), "alerts.jsonl")
        self.addCleanup(shutil.rmtree, os.path.dirname(out))
        policy = os.path.join(os.path.dirname(out), "policy.json")
        with open(policy, "w") as fh:
            json.dump(POLICY, fh)
        app = OlusoWSGI(echo_app, {"POLICY": policy, "RULEPACK": DEFAULT_RULEPACK, "LOG_EVENTS": False,
                                   "ALERTS": {"hooks": [{"name": "file", "type": "jsonl", "path": out}]}})
        for n in range(5):
            environ = wsgi_environ("/.env", headers={"User-Agent": "sqlmap/1.8"}, HTTP_HOST=f"h{n}.example.com")
            self.assertEqual(call_wsgi(app, environ)[0], 403)
        self.assertTrue(app.runtime.alerter.flush(5))
        with open(out) as fh:
            sent = [json.loads(line) for line in fh.read().splitlines()]
        # One alert for each reason (the tool, then the probe limit it trips), not one for each host.
        self.assertEqual([(a["site"], a["reason"]) for a in sent], [("*", "ua_attack_tool"), ("*", "probe-limit")])

    def test_a_host_that_isnt_a_hostname_shows_as_a_question_mark(self):
        (hook,) = hooks({"name": "ops", "url": "https://hooks.example.com/x", "format": "slack"})
        alert = hook.take(build.event(1000.0, "198.51.100.1", host="<!channel> click <https://evil.example|here>"))
        self.assertEqual((alert["site"], alert["host"]), ("?", "?"))
        self.assertNotIn("<", render(hook, alert)["text"])

    def test_slack_text_is_escaped(self):
        (hook,) = hooks({"name": "ops", "url": "https://hooks.example.com/x", "format": "slack"})
        alert = hook.take(build.event(1000.0, "198.51.100.1", route="a<b>&c"))
        self.assertIn("on a&lt;b&gt;&amp;c (", render(hook, alert)["text"])

    def test_at_most_max_per_minute_alerts_then_one_that_names_the_rest(self):
        (hook,) = hooks({"name": "ops", "url": "https://hooks.example.com/x", "max_per_minute": 2,
                         "cooldown_sec": 0})
        sent = [hook.take(build.event(1000.0 + n, "198.51.100.1", route=f"r{n}")) for n in range(10)]
        self.assertEqual(sum(alert is not None for alert in sent), 2)
        for n in range(3):  # r5 keeps going while it's held, so it leads the alert that names them
            self.assertIsNone(hook.take(build.event(1020.0 + n, f"198.51.100.{n + 2}", route="r5")))
        self.assertIsNone(hook.digest(1030.0), "the minute is still full")
        digest = hook.digest(1061.0)
        self.assertEqual((digest["route"], digest["requests"], digest["addresses"], digest["held_back"]),
                         ("r5", 4, 4, 7))
        self.assertEqual([attack["route"] for attack in digest["also"]], ["r2", "r3", "r4", "r6", "r7", "r8", "r9"])
        self.assertIn(" Also held back by max_per_minute: blocked 1 request to app.example.com on r2 (login-ip-pace) "
                      "from 1 address; blocked 1 request", summary(digest))
        self.assertIsNone(hook.digest(1062.0), "each held attack is named once")
        again = hook.take(build.event(1062.0, "198.51.100.1", route="r5"))
        self.assertEqual((again["requests"], again["held_back"]), (1, 0))

    def test_a_flood_of_shadow_and_challenge_alerts_cant_crowd_out_a_block(self):
        (hook,) = hooks({"name": "ops", "url": "https://hooks.example.com/x", "max_per_minute": 4,
                         "cooldown_sec": 0})
        cheap = [hook.take(build.event(1000.0 + n, "198.51.100.1", route=f"r{n}", verdict="challenge",
                                       enforced=n % 2 == 0)) for n in range(20)]
        self.assertEqual(sum(alert is not None for alert in cheap), 2, "half the minute, for alerts that aren't blocks")
        self.assertIsNotNone(hook.take(build.event(1021.0, "198.51.100.9", route="login")))
        self.assertIsNotNone(hook.take(build.event(1022.0, "198.51.100.9", route="reset", verdict="hold")))

    def test_through_the_alerter_a_cheap_flood_still_leaves_room_for_a_block(self):
        (hook,) = hooks({"name": "ops", "url": "https://hooks.example.com/x", "max_per_minute": 4,
                         "cooldown_sec": 0})
        opener = Opener(202)
        alerter = Alerter([hook], clock=lambda: 1030.0, opener=opener, sleep=lambda s: None)
        for n in range(30):  # each one also asks for an alert naming the ones held back
            alerter(build.event(1000.0 + n * 0.5, "198.51.100.1", route=f"r{n}", verdict="challenge",
                                enforced=n % 2 == 0))
        alerter(build.event(1020.0, "198.51.100.9", route="login"))
        self.assertTrue(alerter.flush(5))
        sent = [json.loads(request.data) for request in opener.sent]
        self.assertEqual([alert["verdict"] for alert in sent], ["challenge", "challenge", "block"])

    def test_an_alert_names_eleven_held_attacks_and_keeps_the_rest_for_the_next(self):
        (hook,) = hooks({"name": "ops", "url": "https://hooks.example.com/x", "max_per_minute": 2,
                         "cooldown_sec": 0})
        for n in range(22):
            hook.take(build.event(1000.0 + n, "198.51.100.1", route=f"r{n}"))
        first = hook.digest(1061.0)
        self.assertEqual((first["held_back"], len(first["also"])), (19, 10))
        second = hook.digest(1061.5)
        self.assertEqual((second["held_back"], len(second["also"])), (8, 8))
        named = [a["route"] for a in (first, second)] + [b["route"] for a in (first, second) for b in a["also"]]
        self.assertEqual(sorted(named), sorted(f"r{n}" for n in range(2, 22)))
        self.assertIsNone(hook.digest(1062.0))

    def test_a_held_attack_counts_once_whatever_its_cooldown(self):
        (hook,) = hooks({"name": "ops", "url": "https://hooks.example.com/x", "max_per_minute": 1})
        self.assertIsNotNone(hook.take(build.event(1000.0, "198.51.100.1", route="r0")))
        for n in range(6):
            self.assertIsNone(hook.take(build.event(1001.0 + n, "198.51.100.1", route="r1")))
        self.assertIsNone(hook.take(build.event(1010.0, "198.51.100.1", route="r2")))
        digest = hook.digest(1061.0)
        self.assertEqual((digest["route"], digest["requests"], digest["held_back"]), ("r1", 6, 1))

    def test_the_sender_names_held_attacks_without_another_request(self):
        (hook,) = hooks({"name": "ops", "url": "https://hooks.example.com/x", "format": "slack", "max_per_minute": 1})
        now = [1000.0]
        opener = Opener(202)
        with mock.patch("oluso.alerts.DIGEST_EVERY", 0.02):
            alerter = Alerter([hook], clock=lambda: now[0], opener=opener, sleep=lambda s: None)
            alerter(build.event(1000.0, "198.51.100.1", route="login"))
            alerter(build.event(1001.0, "198.51.100.1", route="reset"))
            self.assertTrue(alerter.flush(5))
            now[0] = 1061.0
            for _ in range(250):
                if len(opener.sent) == 2:
                    break
                threading.Event().wait(0.02)
        texts = [json.loads(request.data)["text"] for request in opener.sent]
        self.assertEqual(len(texts), 2)
        self.assertIn("app.example.com on reset (login-ip-pace)", texts[1])

    def test_a_control_character_in_a_header_stops_the_app(self):
        for spec, env in (({"headers": {"Authorization": "${TOKEN}"}}, {"TOKEN": "t\r\nX-Injected: 1"}),
                          ({"headers": {"X-A\nB": "v"}}, None),
                          ({"url": "https://hooks.example.com/${P}"}, {"P": "x\ny"})):
            with self.assertRaises(ValueError) as caught:
                hooks({"name": "a", "url": "https://hooks.example.com/x", **spec}, env=env)
            self.assertIn("control character", str(caught.exception))
            self.assertNotIn("X-Injected", str(caught.exception))

    def test_a_redirect_fails_the_delivery_and_is_not_followed(self):
        target, reached = serve(lambda h: (h.send_response(202), h.end_headers()))
        self.addCleanup(target.server_close)
        self.addCleanup(target.shutdown)
        elsewhere = f"http://127.0.0.1:{target.server_port}/stolen"

        def redirect(handler):
            handler.send_response(302)
            handler.send_header("Location", elsewhere)
            handler.end_headers()
        source, seen = serve(redirect)
        self.addCleanup(source.server_close)
        self.addCleanup(source.shutdown)
        (hook,) = hooks({"name": "siem", "url": f"http://127.0.0.1:{source.server_port}/in",
                         "headers": {"Authorization": "Bearer secret-token"}, "max_retries": 2})
        alert = hook.take(build.event(1000.0, "198.51.100.1"))
        with self.assertLogs("oluso", "WARNING") as logged:
            self.assertFalse(Alerter([hook], sleep=lambda s: None).deliver(hook, alert))
        self.assertEqual((seen, reached), ([("POST", "/in", "Bearer secret-token")], []))
        self.assertIn("answered 302, a redirect", logged.output[0])
        self.assertNotIn("127.0.0.1", " ".join(logged.output))

    def test_logs_name_the_error_but_not_the_url_or_its_message(self):
        (hook,) = hooks({"name": "siem", "url": "https://user:pw@siem.example.com/in?key=k", "max_retries": 0})

        def down(request, timeout):
            raise urllib.error.URLError(OSError("could not reach https://user:pw@siem.example.com/in?key=k"))
        with self.assertLogs("oluso", "WARNING") as logged:
            self.assertFalse(Alerter([hook], opener=down).deliver(hook, hook.take(build.event(1.0, "198.51.100.1"))))
        text = " ".join(logged.output)
        self.assertIn("(OSError)", text)
        self.assertNotIn("siem.example.com", text)


class AppTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        self.policy = os.path.join(self.dir, "policy.json")
        with open(self.policy, "w") as fh:
            json.dump(POLICY, fh)
        self.out = os.path.join(self.dir, "alerts.jsonl")

    def test_the_app_writes_an_alert_when_it_blocks_a_scanner(self):
        settings = {"POLICY": self.policy, "RULEPACK": DEFAULT_RULEPACK, "LOG_EVENTS": False,
                    "ALERTS": {"hooks": [{"name": "file", "type": "jsonl", "path": self.out, "format": "ocsf"}]}}
        app = OlusoWSGI(echo_app, settings)
        status, _, _ = call_wsgi(app, wsgi_environ("/.env", headers={"User-Agent": "sqlmap/1.8"}))
        self.assertEqual(status, 403)
        self.assertTrue(app.runtime.alerter.flush(5))
        with open(self.out) as fh:
            (line,) = fh.read().splitlines()
        body = json.loads(line)
        self.assertEqual((body["class_uid"], body["count"]), (2004, 1))
        self.assertEqual(body["unmapped"]["oluso"]["host"], "app.example.com")

    def run_cli(self, *args):
        out = io.StringIO()
        with redirect_stdout(out):
            code = cli.main(list(args))
        return code, out.getvalue()

    def test_the_command_tests_hooks_and_sends_its_alert(self):
        hooks_file = os.path.join(self.dir, "hooks.json")
        with open(hooks_file, "w") as fh:
            json.dump({"hooks": [{"name": "file", "type": "jsonl", "path": self.out, "format": "slack"}]}, fh)
        self.assertEqual(self.run_cli("alert", "--test", "--hooks", hooks_file), (0, "file: sent\n"))
        log = os.path.join(self.dir, "app.log")
        with open(log, "w") as fh:
            for n in range(3):
                fh.write("oluso " + json.dumps(build.event(1798300000.0 + n, f"198.51.100.{n}")) + "\n")
        code, printed = self.run_cli("alert", log, "--min", "2", "--hooks", hooks_file)
        self.assertEqual(code, 3)
        self.assertIn("Sent the alert to file.", printed)
        with open(self.out) as fh:
            test, real = [json.loads(line)["text"] for line in fh.read().splitlines()]
        self.assertIn("test.oluso.invalid", test)
        self.assertEqual(real, "Oluso blocked 3 requests to app.example.com on login (login-ip-pace) from 3 "
                               "addresses since 2026-12-26 15:46:40 UTC.")

    def test_the_command_needs_hooks_for_a_test(self):
        with mock.patch("sys.stderr", io.StringIO()) as err:
            self.assertEqual(self.run_cli("alert", "--test")[0], 1)
        self.assertIn("--test needs --hooks FILE", err.getvalue())


if __name__ == "__main__":
    unittest.main()
