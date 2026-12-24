"""A # in the request target. No browser sends one, and servers disagree on what follows it: most end the path
there, so /api/login#/../../x is /api/login, while some keep it in the path and then resolve the dot segments. Oluso
can't know which reading the app uses, so the request is blocked wherever the raw target shows the #."""
import json
import unittest

from oluso.contrib.asgi import OlusoASGI
from oluso.contrib.forward_auth import Sidecar
from oluso.contrib.wsgi import OlusoWSGI
from oluso.replay import parse_caddy, parse_nginx
from oluso.request import Request, split_target

from oluso.signals import request_signals
from tests.helpers import chrome_headers, rulepack
from tests.test_adapters import Base, asgi_echo, asgi_scope, call_asgi, call_wsgi, echo_app, wsgi_environ

TARGETS = ("/dashboard#/../../x", "/dashboard#?x=1", "/dashboard?a=1#&a=2", "/x#/../.oluso/challenge")


class SplitTargetTests(unittest.TestCase):
    def test_the_path_and_query_end_at_a_hash_and_say_so(self):
        for target, expected in (("/a?b=1", ("/a", "b=1", False)),
                                 ("//api/login?a=1", ("//api/login", "a=1", False)),
                                 ("/a#/../b?c=1", ("/a", "", True)),
                                 ("/a?b=1#c", ("/a", "b=1", True)),
                                 ("http://app.example.com/a?b=1#c", ("/a", "b=1", True)),
                                 ("http://app.example.com/a?b=http://x/", ("/a", "b=http://x/", False)),
                                 ("/tags/c%23", ("/tags/c%23", "", False)),
                                 # Only a target that starts with a scheme is a full URL. A path that holds :// stays
                                 # whole, or /admin/x://y/z would be judged as /z while the app serves /admin.
                                 ("/admin/x://y/z", ("/admin/x://y/z", "", False)),
                                 ("/r/http://evil.example/a?b=1", ("/r/http://evil.example/a", "b=1", False)),
                                 ("HTTPS://app.example.com/a", ("/a", "", False)),
                                 ("1http://h/a", ("1http://h/a", "", False))):
            with self.subTest(target=target):
                self.assertEqual(split_target(target), expected)


class SignalTests(unittest.TestCase):
    def test_a_hash_in_the_target_is_a_hard_signal(self):
        rp = rulepack()
        req = Request.build("GET", "app.example.com", "/dashboard", chrome_headers(), fragment=True)
        found = {s.key: s for s in request_signals(req, rp)}
        self.assertIn("target_fragment", found)
        self.assertTrue(found["target_fragment"].hard)
        plain = Request.build("GET", "app.example.com", "/dashboard", chrome_headers())
        self.assertNotIn("target_fragment", {s.key for s in request_signals(plain, rp)})


class AdapterTests(Base):
    def test_wsgi_blocks_a_raw_target_with_a_hash(self):
        app = OlusoWSGI(echo_app, self.settings)
        self.assertEqual(call_wsgi(app, wsgi_environ("/dashboard", RAW_URI="/dashboard"))[0], 200)
        for target in TARGETS:
            with self.subTest(target=target):
                status, _, body = call_wsgi(app, wsgi_environ("/dashboard", RAW_URI=target))
                self.assertEqual((status, json.loads(body)["error"]), (403, "Blocked"))

    def test_wsgi_allows_an_encoded_hash_and_a_decoded_path(self):
        app = OlusoWSGI(echo_app, self.settings)
        # An encoded # is part of the path, and a server without a raw target hands over the decoded path.
        self.assertEqual(call_wsgi(app, wsgi_environ("/tags/c#", RAW_URI="/tags/c%23"))[0], 200)
        self.assertEqual(call_wsgi(app, wsgi_environ("/tags/c#"))[0], 200)

    def test_asgi_blocks_a_raw_path_with_a_hash(self):
        app = OlusoASGI(asgi_echo, self.settings)
        status, _, body = call_asgi(app, asgi_scope("/dashboard", raw_path=b"/dashboard#/../../x"))
        self.assertEqual((status, json.loads(body)["error"]), (403, "Blocked"))
        self.assertEqual(call_asgi(app, asgi_scope("/tags/c#", raw_path=b"/tags/c%23"))[0], 200)
        self.assertEqual(call_asgi(app, asgi_scope("/tags/c#", raw_path=None))[0], 200)


class SidecarTests(Base):
    def ask(self, proxy, uri, headers=None):
        sidecar = Sidecar(dict(self.settings, PROXY=proxy))
        if proxy == "nginx":
            named = [("X-Original-URI", uri), ("X-Original-Method", "GET"), ("Host", "app.example.com")]
        else:
            named = [("X-Forwarded-Uri", uri), ("X-Forwarded-Method", "GET"), ("X-Forwarded-Host", "app.example.com")]
        sent = list((chrome_headers() if headers is None else headers).items())
        return sidecar.answer("GET", "/auth", sent + named, "127.0.0.1")

    def test_a_check_on_a_target_with_a_hash_is_blocked(self):
        for proxy in ("nginx", "caddy", "traefik"):
            self.assertEqual(self.ask(proxy, "/dashboard").status, 200)
            for target in TARGETS + ("https://app.example.com/dashboard#/x",):
                with self.subTest(proxy=proxy, target=target):
                    self.assertEqual(self.ask(proxy, target).status, 403)

    def test_in_a_check_only_the_challenge_path_as_written_skips_the_checks(self):
        # The proxy forwards whatever a check lets through, so another spelling would reach the app unchecked.
        scanner = {"User-Agent": "sqlmap/1.8"}
        for proxy in ("nginx", "caddy", "traefik"):
            answer = self.ask(proxy, "/.oluso/challenge", scanner)
            self.assertEqual(answer.status, 200)
            self.assertIn("challenge", json.loads(answer.body))
            for target in ("/.oluso/Challenge", "/x/../.oluso/challenge", "/.oluso//challenge", "/.oluso/challenge/",
                           "/.oluso/challenge;x", "/.oluso/%63hallenge", "http://app.example.com/.oluso/challenge",
                           "/x/http://h/.oluso/challenge"):
                with self.subTest(proxy=proxy, target=target):
                    self.assertIn(self.ask(proxy, target, scanner).status, (401, 403, 429))

    def test_an_api_check_on_a_url_with_a_hash_is_blocked(self):
        sidecar = Sidecar(dict(self.settings, PROXY="caddy"))
        pairs = [list(p) for p in chrome_headers().items()]
        for url in TARGETS:
            with self.subTest(url=url):
                answer = json.loads(sidecar.api_check({"method": "GET", "url": url, "host": "app.example.com",
                                                       "client_ip": "198.51.100.7", "headers": pairs}).body)
                self.assertEqual((answer["verdict"], answer["stop"]), ("block", True))


class ReplayTests(unittest.TestCase):
    def test_a_logged_target_with_a_hash_is_marked(self):
        line = json.dumps({"ts": 1, "status": 200, "request": {"method": "GET", "host": "app.example.com",
                                                                "uri": "/a#/../b?c=1", "headers": {}}})
        entry = parse_caddy(line)
        self.assertEqual((entry.req.path, entry.req.query, entry.req.fragment), ("/a", "", True))
        entry = parse_nginx('203.0.113.9 - - [21/Dec/2026:10:00:00 +0000] "GET /a?b=1#c HTTP/1.1" 200 5 "-" "x"')
        self.assertEqual((entry.req.path, entry.req.query, entry.req.fragment), ("/a", "b=1", True))
        entry = parse_nginx('203.0.113.9 - - [21/Dec/2026:10:00:00 +0000] "GET /tags/c%23 HTTP/1.1" 200 5 "-" "x"')
        self.assertFalse(entry.req.fragment)


if __name__ == "__main__":
    unittest.main()
