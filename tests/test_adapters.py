"""The shared adapter runtime, and the WSGI, ASGI, and reverse proxy adapters, each driven as its server drives it."""
import asyncio
import http.client
import io
import json
import os
import shutil
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

from oluso.challenge import PASS_COOKIE, solve
from oluso.contrib import common
from oluso.contrib.asgi import OlusoASGI
from oluso.contrib.forward_auth import Sidecar, make_server
from oluso.contrib.wsgi import OlusoWSGI
from oluso.store import SQLiteStore
from tests.helpers import DEFAULT_RULEPACK, chrome_headers

POLICY = {
    "version": "adapter-test", "mode": "enforce", "challenge": {"difficulty": 8},
    "routes": [
        {"name": "login", "path_prefix": "/login", "methods": ["POST"], "action": "login"},
        {"name": "busy", "path_prefix": "/busy", "action": "busy"},
        {"name": "shop-busy", "path_prefix": "/shop/busy", "action": "busy"},
        {"name": "slow", "path_prefix": "/slow", "action": "slow"},
        {"name": "pay", "path_prefix": "/orders/{id}/pay", "action": "pay"},
        {"name": "webhooks", "path_prefix": "/webhooks", "methods": ["POST"], "action": "webhooks"},
    ],
    "actions": {
        "default": {"challenge_at": 60, "block_at": 100},
        "login": {"limits": [{"name": "login-failures", "by": "ip", "outcome": "failure", "max": 2,
                              "window": 900, "verdict": "block"}]},
        "busy": {"limits": [{"name": "busy-ip", "by": "ip", "max": 1, "window": 60, "verdict": "challenge",
                             "passable": True}]},
        "pay": {},
        "slow": {"limits": [{"name": "slow-ip", "by": "ip", "max": 1, "window": 60, "verdict": "challenge"}]},
        "webhooks": {"limits": []},
    },
}
SECRET = "a challenge secret that is long enough"


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.policy_path = os.path.join(self.dir, "policy.json")
        with open(self.policy_path, "w") as fh:
            json.dump(POLICY, fh)
        self.settings = {"POLICY": self.policy_path, "RULEPACK": DEFAULT_RULEPACK, "CHALLENGE_SECRET": SECRET,
                         "TRUSTED_PROXIES": ["10.0.0.0/8"], "LOG_EVENTS": False}

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)


# WSGI


def wsgi_environ(path="/", method="GET", headers=None, body=b"", remote="198.51.100.7", **extra):
    environ = {"REQUEST_METHOD": method, "PATH_INFO": path.split("?")[0], "QUERY_STRING": path.partition("?")[2],
               "SERVER_NAME": "app.example.com", "SERVER_PORT": "443", "REMOTE_ADDR": remote,
               "wsgi.url_scheme": "https", "wsgi.input": io.BytesIO(body), "HTTP_HOST": "app.example.com"}
    for name, value in (chrome_headers() if headers is None else headers).items():
        key = name.upper().replace("-", "_")
        environ[key if key in ("CONTENT_TYPE", "CONTENT_LENGTH") else "HTTP_" + key] = value
    if body:
        environ["CONTENT_LENGTH"] = str(len(body))
    environ.update(extra)
    return environ


def call_wsgi(app, environ):
    seen = {}

    def start_response(status, headers, exc_info=None):
        seen.update(status=int(status.split()[0]), headers=headers)

    chunks = app(environ, start_response)
    try:
        body = b"".join(chunks)
    finally:
        if hasattr(chunks, "close"):
            chunks.close()
    return seen["status"], dict(seen["headers"]), body


def echo_app(environ, start_response):
    """Reads the whole body, as a framework does, and says what it got."""
    body = environ["wsgi.input"].read()
    headers = [("Content-Type", "application/json")]
    if environ["PATH_INFO"] == "/login":
        headers.append(("X-Oluso-Outcome", "failure"))  # a sign-in form that re-renders with 200
    start_response("200 OK", headers)
    decision = environ.get("oluso.decision")
    return [json.dumps({"body": body.decode(), "verdict": decision.verdict if decision else None,
                        "signals": [s.key for s in decision.signals] if decision else []}).encode()]


class WSGITests(Base):
    def setUp(self):
        super().setUp()
        self.app = OlusoWSGI(echo_app, self.settings)

    def test_a_scanner_is_blocked_with_a_reference(self):
        status, headers, body = call_wsgi(self.app, wsgi_environ("/.env", headers={"User-Agent": "sqlmap/1.8"}))
        self.assertEqual((status, json.loads(body)["error"]), (403, "Blocked"))
        self.assertEqual(headers["Content-Type"], "application/json")

    def test_the_app_reads_the_body_oluso_read(self):
        payload = json.dumps({"url": "https://hooks.example.org/in"}).encode()
        status, _, body = call_wsgi(self.app, wsgi_environ(
            "/webhooks", "POST", dict(chrome_headers(), **{"Content-Type": "application/json"}), payload))
        self.assertEqual((status, json.loads(body)["body"]), (200, payload.decode()))
        blocked, _, _ = call_wsgi(self.app, wsgi_environ(
            "/webhooks", "POST", dict(chrome_headers(), **{"Content-Type": "application/json"}),
            json.dumps({"url": "http://169.254.169.254/latest/"}).encode()))
        self.assertEqual(blocked, 403)

    def test_a_chunked_body_and_one_over_the_limit_reach_the_app_whole(self):
        app = OlusoWSGI(echo_app, dict(self.settings, MAX_BODY=10))
        environ = wsgi_environ("/webhooks", "POST", body=b"x" * 50)
        _, _, body = call_wsgi(app, environ)
        self.assertEqual(json.loads(body)["body"], "x" * 50)
        self.assertIn("unread_input", json.loads(body)["signals"])
        environ = wsgi_environ("/webhooks", "POST", body=b"y" * 50, **{"wsgi.input_terminated": True})
        del environ["CONTENT_LENGTH"]
        _, _, body = call_wsgi(app, environ)
        self.assertEqual(json.loads(body)["body"], "y" * 50)
        self.assertIn("unread_input", json.loads(body)["signals"])

    def test_the_outcome_header_counts_and_never_leaves(self):
        for _ in range(2):
            status, headers, _ = call_wsgi(self.app, wsgi_environ("/login", "POST", body=b"{}"))
            self.assertEqual(status, 200)
            self.assertNotIn("X-Oluso-Outcome", headers)
        status, _, _ = call_wsgi(self.app, wsgi_environ("/login", "POST", body=b"{}"))
        self.assertEqual(status, 403)

    def test_the_raw_path_keeps_an_encoded_slash(self):
        environ = wsgi_environ("/orders/a/b/pay", RAW_URI="/orders/a%2fb/pay?x=1")
        _, _, body = call_wsgi(self.app, environ)
        self.assertIn("path_variant", json.loads(body)["signals"])

    def test_a_person_solves_the_puzzle_and_gets_through(self):
        call_wsgi(self.app, wsgi_environ("/busy"))
        status, headers, body = call_wsgi(self.app, wsgi_environ(
            "/busy", headers=dict(chrome_headers(), **{"Sec-Fetch-Mode": "navigate", "Accept": "text/html"})))
        self.assertEqual(status, 429)
        self.assertIn("script-src 'nonce-", headers["Content-Security-Policy"])
        self.assertIn(b"Checking your browser", body)
        status, _, body = call_wsgi(self.app, wsgi_environ("/busy"))
        puzzle = json.loads(body)["challenge"]
        answer = json.dumps({"token": puzzle["token"], "answer": solve(puzzle["token"], puzzle["difficulty"])})
        status, headers, _ = call_wsgi(self.app, wsgi_environ(puzzle["submit"], "POST", body=answer.encode()))
        self.assertEqual(status, 200)
        cookie = headers["Set-Cookie"].split(";")[0]
        self.assertIn("Secure", headers["Set-Cookie"])
        status, _, body = call_wsgi(self.app, wsgi_environ("/busy", headers=dict(chrome_headers(), Cookie=cookie)))
        self.assertEqual((status, json.loads(body)["verdict"]), (200, "allow"))

    def test_a_mounted_app_points_the_page_at_its_own_prefix(self):
        # Routes match the path the client sent, mount point included.
        call_wsgi(self.app, wsgi_environ("/busy", SCRIPT_NAME="/shop"))
        _, _, body = call_wsgi(self.app, wsgi_environ("/busy", SCRIPT_NAME="/shop"))
        self.assertEqual(json.loads(body)["challenge"]["submit"], "/shop/.oluso/challenge")


# ASGI


def asgi_scope(path="/", method="GET", headers=None, client=("198.51.100.7", 5000), **extra):
    pairs = [(k.lower().encode(), v.encode()) for k, v in (chrome_headers() if headers is None else headers).items()]
    pairs.append((b"host", b"app.example.com"))
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "scheme": "https",
             "path": path.split("?")[0], "raw_path": path.split("?")[0].encode(),
             "query_string": path.partition("?")[2].encode(), "root_path": "", "headers": pairs, "client": client,
             "server": ("app.example.com", 443)}
    scope.update(extra)
    return scope


async def asgi_echo(scope, receive, send):
    if scope["type"] != "http":
        await send({"type": "websocket.accept"})
        return
    body = b""
    while True:
        message = await receive()
        body += message.get("body", b"")
        if not message.get("more_body"):
            break
    decision = scope.get("state", {}).get("oluso")
    headers = [(b"content-type", b"application/json")]
    if scope["path"] == "/login":
        headers.append((b"x-oluso-outcome", b"failure"))
    await send({"type": "http.response.start", "status": 200, "headers": headers})
    await send({"type": "http.response.body", "body": json.dumps({
        "body": body.decode(), "verdict": decision.verdict if decision else None,
        "signals": [s.key for s in decision.signals] if decision else []}).encode()})


def call_asgi(app, scope, chunks=(b"",)):
    sent, queue = [], [{"type": "http.request", "body": c, "more_body": i < len(chunks) - 1}
                       for i, c in enumerate(chunks)]

    async def receive():
        return queue.pop(0) if queue else {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    asyncio.run(app(scope, receive, send))
    if scope["type"] != "http":
        return sent
    start = next(m for m in sent if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return start["status"], {k.decode(): v.decode() for k, v in start["headers"]}, body


class ASGITests(Base):
    def setUp(self):
        super().setUp()
        self.app = OlusoASGI(asgi_echo, self.settings)

    def test_a_scanner_is_blocked(self):
        status, _, body = call_asgi(self.app, asgi_scope("/.env", headers={"User-Agent": "sqlmap/1.8"}))
        self.assertEqual((status, json.loads(body)["error"]), (403, "Blocked"))

    def test_the_app_reads_the_body_oluso_read_even_in_pieces_or_over_the_limit(self):
        status, _, body = call_asgi(self.app, asgi_scope("/webhooks", "POST"), [b'{"a":', b' "b"}'])
        self.assertEqual((status, json.loads(body)["body"]), (200, '{"a": "b"}'))
        app = OlusoASGI(asgi_echo, dict(self.settings, MAX_BODY=10))
        _, _, body = call_asgi(app, asgi_scope("/webhooks", "POST"), [b"x" * 8, b"x" * 8, b"x" * 8])
        self.assertEqual(json.loads(body)["body"], "x" * 24)
        self.assertIn("unread_input", json.loads(body)["signals"])

    def test_the_outcome_header_counts_and_never_leaves(self):
        for _ in range(2):
            status, headers, _ = call_asgi(self.app, asgi_scope("/login", "POST"), [b"{}"])
            self.assertEqual(status, 200)
            self.assertNotIn("x-oluso-outcome", headers)
        self.assertEqual(call_asgi(self.app, asgi_scope("/login", "POST"), [b"{}"])[0], 403)

    def test_a_person_solves_the_puzzle_and_gets_through(self):
        call_asgi(self.app, asgi_scope("/busy"))
        status, _, body = call_asgi(self.app, asgi_scope("/busy"))
        puzzle = json.loads(body)["challenge"]
        answer = json.dumps({"token": puzzle["token"], "answer": solve(puzzle["token"], puzzle["difficulty"])})
        status, headers, _ = call_asgi(self.app, asgi_scope(puzzle["submit"], "POST"), [answer.encode()])
        self.assertEqual(status, 200)
        cookie = headers["set-cookie"].split(";")[0]
        status, _, body = call_asgi(self.app, asgi_scope("/busy", headers=dict(chrome_headers(), Cookie=cookie)))
        self.assertEqual((status, json.loads(body)["verdict"]), (200, "allow"))

    def test_websockets_pass_straight_through(self):
        sent = call_asgi(self.app, {"type": "websocket", "path": "/.env", "headers": []})
        self.assertEqual(sent, [{"type": "websocket.accept"}])

    def test_a_shared_store_runs_off_the_event_loop(self):
        app = OlusoASGI(asgi_echo, dict(self.settings, STORE=f"sqlite://{self.dir}/state.db"))
        self.assertTrue(app.in_thread)
        self.assertIsInstance(app.runtime.engine.store.inner, SQLiteStore)
        self.assertEqual(call_asgi(app, asgi_scope("/"))[0], 200)
        self.assertEqual(call_asgi(app, asgi_scope("/.env", headers={"User-Agent": "sqlmap/1.8"}))[0], 403)


# The reverse proxy's auth check


class SidecarTests(Base):
    def setUp(self):
        super().setUp()
        self.settings = dict(self.settings, TRUSTED_PROXIES=["127.0.0.0/8"], PROXY="caddy")
        self.server = make_server(self.settings, "127.0.0.1", 0)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02},
                                       daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        super().tearDown()

    def ask(self, uri, method="GET", headers=None, client="198.51.100.7", style="caddy", path="/auth", body=None):
        names = {"caddy": ("X-Forwarded-Method", "X-Forwarded-Uri"), "nginx": ("X-Original-Method", "X-Original-URI")}
        sent = dict(chrome_headers() if headers is None else headers, **{"X-Forwarded-For": client,
                                                                         "X-Forwarded-Proto": "https",
                                                                         "X-Forwarded-Host": "app.example.com"})
        if uri is not None:
            sent.update({names[style][0]: method, names[style][1]: uri})
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("POST" if body is not None else "GET", path, body=body, headers=sent)
        response = conn.getresponse()
        result = response.status, {k.lower(): v for k, v in response.getheaders()}, response.read()
        conn.close()
        return result

    def test_allow_block_and_challenge(self):
        status, headers, _ = self.ask("/dashboard")
        self.assertEqual(status, 200)
        self.assertTrue(headers["x-oluso-reference"].startswith("ol_"))
        status, _, body = self.ask("/.env", headers={"User-Agent": "sqlmap/1.8"})
        self.assertEqual((status, json.loads(body)["error"]), (403, "Blocked"))
        self.ask("/busy")
        status, _, body = self.ask("/busy")
        self.assertEqual((status, json.loads(body)["error"]), (429, "Challenge"))

    def test_a_person_solves_the_puzzle_through_the_proxy(self):
        self.ask("/busy")
        _, _, body = self.ask("/busy")
        puzzle = json.loads(body)["challenge"]
        answer = json.dumps({"token": puzzle["token"], "answer": solve(puzzle["token"], puzzle["difficulty"])})
        # The proxy forwards the browser's call to the challenge path as it is.
        status, headers, _ = self.ask(None, path=puzzle["submit"], body=answer,
                                      headers=dict(chrome_headers(), **{"Content-Type": "application/json"}))
        self.assertEqual(status, 200)
        self.assertIn(f"{PASS_COOKIE}=", headers["set-cookie"])
        cookie = headers["set-cookie"].split(";")[0]
        self.assertEqual(self.ask("/busy", headers=dict(chrome_headers(), Cookie=cookie))[0], 200)

    def test_a_call_that_names_no_request_and_a_body_too_large(self):
        self.assertEqual(self.ask(None)[0], 400)
        self.assertEqual(self.ask("/x", body="x" * 5000)[0], 413)

    def test_nginx_gets_the_status_it_accepts_and_its_error_page_gets_the_puzzle(self):
        sidecar = Sidecar(dict(self.settings, PROXY="nginx"))

        def ask(uri, path="/auth", **extra):
            headers = dict(chrome_headers(), **{"X-Original-URI": uri, "X-Original-Method": "GET",
                                                "X-Forwarded-For": "198.51.100.7"}, **extra)
            return sidecar.answer("GET", path, headers.items(), "127.0.0.1")

        ask("/busy")
        passable = ask("/busy")
        self.assertEqual(passable.status, 401)
        reference = dict(passable.headers)["X-Oluso-Reference"]
        ask("/slow")
        self.assertEqual(ask("/slow").status, 403)  # solving wouldn't lift it, so no puzzle
        page = ask("/busy", path="/.oluso/challenge/page", **{"Sec-Fetch-Mode": "navigate", "Accept": "text/html",
                                                               "X-Oluso-Reference": reference})
        self.assertEqual(page.status, 429)
        self.assertIn(reference.encode(), page.body)
        self.assertIn(b"Checking your browser", page.body)
        # The reference comes from a header on this path, so it's written into the page as text.
        forged = ask("/busy", path="/.oluso/challenge/page", **{"Sec-Fetch-Mode": "navigate",
                                                                 "X-Oluso-Reference": "<b>x</b>"})
        self.assertNotIn(b"<b>x", forged.body)
        with self.assertRaises(ValueError):
            Sidecar(dict(self.settings, CHALLENGE_STATUS=500))

    def test_the_sidecar_reads_only_the_headers_its_proxy_sets(self):
        # Caddy and Traefik pass the client's own headers along, so a client could name a harmless request in the
        # other proxy's headers while the real one goes to the app.
        with self.assertRaisesRegex(ValueError, "PROXY"):
            Sidecar({k: v for k, v in self.settings.items() if k != "PROXY"})
        cases = (("caddy", {"X-Forwarded-Uri": "/slow", "X-Forwarded-Method": "POST", "X-Forwarded-Host": "app.example.com",
                            "X-Original-URI": "/harmless", "X-Original-Method": "GET", "Host": "127.0.0.1:9180"}),
                 ("traefik", {"X-Forwarded-Uri": "/slow", "X-Forwarded-Method": "POST",
                              "X-Forwarded-Host": "app.example.com", "X-Original-URI": "/harmless",
                              "Host": "127.0.0.1:9180"}),
                 ("nginx", {"X-Original-URI": "/slow", "X-Original-Method": "POST", "Host": "app.example.com",
                            "X-Forwarded-Uri": "/harmless", "X-Forwarded-Host": "evil.example"}))
        for proxy, named in cases:
            with self.subTest(proxy=proxy):
                sidecar = Sidecar(dict(self.settings, PROXY=proxy))
                seen = []
                real = sidecar.runtime.check
                sidecar.runtime.check = lambda req, **kw: (seen.append(req), real(req, **kw))[1]
                headers = dict(chrome_headers(), **{"X-Forwarded-For": "198.51.100.7"}, **named)
                sidecar.answer("GET", "/auth", headers.items(), "127.0.0.1")
                self.assertEqual((seen[0].method, seen[0].path, seen[0].host), ("POST", "/slow", "app.example.com"))
                self.assertFalse(any(k.startswith(("x-original-", "x-forwarded-uri", "x-forwarded-method"))
                                     for k in seen[0].headers))

    def test_a_doubled_slash_isnt_read_as_a_host_and_the_target_ends_at_a_hash(self):
        for uri, path, query in (("//api/login?a=1", "//api/login", "a=1"), ("//[/x", "//[/x", ""),
                                 ("/a#/../b?c=1", "/a", ""), ("/a?b=1#c", "/a", "b=1"),
                                 ("http://app.example.com/a?b=1#c", "/a", "b=1"),
                                 ("http://app.example.com/a?b=http://x/", "/a", "b=http://x/")):
            with self.subTest(uri=uri):
                sidecar = Sidecar(self.settings)
                seen = []
                sidecar.runtime.check = lambda req, **kw: seen.append(req)
                sidecar.answer("GET", "/auth", [("X-Forwarded-Uri", uri)], "127.0.0.1")
                self.assertEqual((seen[0].path, seen[0].query), (path, query))

    def test_a_hash_in_the_target_cant_hide_a_route(self):
        # Servers end the path at a #, so the app serves /api/login for /api/login#?x=1, which nginx passes on raw.
        policy = json.loads(json.dumps(POLICY))
        policy["routes"].append({"name": "api-login", "path_prefix": "/api/login", "action": "login"})
        with open(self.policy_path, "w") as fh:
            json.dump(policy, fh)
        sidecar = Sidecar(dict(self.settings, PROXY="nginx"))
        real = sidecar.runtime.check
        for uri, path, query, action in (("/api/login#?x=1", "/api/login", "", "login"),
                                         ("/api/login#frag", "/api/login", "", "login"),
                                         ("/api/login#/../../x", "/api/login", "", "login"),
                                         ("/orders/5/pay#?x=1", "/orders/5/pay", "", "pay"),
                                         ("https://app.example.com/orders/5/pay#/x", "/orders/5/pay", "", "pay"),
                                         ("/a?b=1#c", "/a", "b=1", "default")):
            with self.subTest(uri=uri):
                seen = []
                sidecar.runtime.check = lambda req, **kw: (seen.append((req, real(req, **kw))), seen[0][1])[1]
                sidecar.answer("GET", "/auth", [("X-Original-URI", uri), ("Host", "app.example.com")], "127.0.0.1")
                req, decision = seen[0]
                self.assertEqual((req.path, req.query, decision.action), (path, query, action))

    def test_the_proxys_own_headers_dont_change_the_fingerprint(self):
        sidecar = Sidecar(dict(self.settings, PROXY="traefik"))
        seen = []
        real = sidecar.runtime.check
        sidecar.runtime.check = lambda req, **kw: (seen.append(req), real(req, **kw))[1]
        headers = dict(chrome_headers(), **{"X-Forwarded-Uri": "/a?b=1", "X-Forwarded-Method": "POST",
                                            "X-Forwarded-For": "198.51.100.7", "X-Forwarded-Host": "App.Example.com"})
        sidecar.answer("GET", "/auth", headers.items(), "127.0.0.1")
        req = seen[0]
        self.assertEqual((req.method, req.host, req.path, req.query, req.ip), ("POST", "app.example.com", "/a",
                                                                               "b=1", "198.51.100.7"))
        self.assertFalse(any(k in req.headers for k in ("x-forwarded-uri", "x-forwarded-method")))


# The shared runtime


class RuntimeTests(Base):
    def test_settings_refuse_a_typo_and_need_a_policy(self):
        with self.assertRaisesRegex(ValueError, "unknown Oluso settings: TRUSTED_PROXY"):
            common.settings_from({"POLICY": "p.json", "TRUSTED_PROXY": []})
        with self.assertRaisesRegex(ValueError, "POLICY"):
            common.settings_from({})

    def test_header_names_in_either_spelling(self):
        self.assertEqual(common.header_name("HTTP_CF_CONNECTING_IP"), "cf-connecting-ip")
        self.assertEqual(common.header_name("CF-Connecting-IP"), "cf-connecting-ip")

    def test_country_asn_and_scheme_come_only_from_a_trusted_peer(self):
        rt = common.Runtime(dict(self.settings, COUNTRY_HEADER="CF-IPCountry", ASN_HEADER="X-ASN"))
        headers = [("cf-ipcountry", "BR"), ("x-asn", "64511"), ("x-forwarded-proto", "https"),
                   ("x-forwarded-for", "62.58.1.1")]
        trusted = rt.request("GET", "a.example.com", "/", "", headers, "10.1.1.1")
        self.assertEqual((trusted.ip, trusted.country, trusted.asn, trusted.scheme), ("62.58.1.1", "BR", 64511,
                                                                                      "https"))
        direct = rt.request("GET", "a.example.com", "/", "", headers, "203.0.113.9", scheme="http")
        self.assertEqual((direct.ip, direct.country, direct.asn, direct.scheme), ("203.0.113.9", "", None, "http"))

    def test_a_peer_without_an_address_names_the_client_only_when_trusted_to(self):
        headers = [("x-forwarded-for", "62.58.1.1")]
        rt = common.Runtime(self.settings)
        with self.assertLogs("oluso", "WARNING") as logged:
            self.assertEqual(rt.request("GET", "a.example.com", "/", "", headers, "").ip, "")
            rt.request("GET", "a.example.com", "/", "", headers, "")
        self.assertEqual(sum("TRUST_SOCKET_PEER" in line for line in logged.output), 1)
        trusting = common.Runtime(dict(self.settings, TRUST_SOCKET_PEER=True))
        self.assertEqual(trusting.request("GET", "a.example.com", "/", "", headers, "").ip, "62.58.1.1")
        self.assertEqual(trusting.request("GET", "a.example.com", "/", "", headers, "unix:/run/a.sock").ip,
                         "62.58.1.1")

    def test_stores_by_url(self):
        self.assertIsInstance(common.open_store(None), common.MemoryStore)
        self.assertIsInstance(common.open_store(f"sqlite://{self.dir}/s.db"), SQLiteStore)
        for bad in ("sqlite://", "postgres://db/x"):
            with self.assertRaises(ValueError):
                common.open_store(bad)
        calls = []
        fake = types.SimpleNamespace(Redis=types.SimpleNamespace(from_url=lambda url, **kw: calls.append((url, kw))))
        with mock.patch.dict(sys.modules, {"redis": fake}):
            common.open_store("redis://r:6379/3", timeout=0.25)
        self.assertEqual(calls, [("redis://r:6379/3", {"socket_timeout": 0.25, "socket_connect_timeout": 0.25})])

    def test_a_failing_store_lets_requests_through_and_isnt_asked_again_for_a_while(self):
        rt = common.Runtime(self.settings)
        calls = []

        def broken(*args, **kwargs):
            calls.append(1)
            raise OSError("store down")

        rt.engine.store.inner.flag_reasons = broken
        req = rt.request("GET", "a.example.com", "/", "", chrome_headers().items(), "198.51.100.7")
        with self.assertLogs("oluso", "ERROR"):
            for _ in range(5):
                self.assertIsNone(rt.check(req))
        self.assertEqual(len(calls), 3)  # three failures in ten seconds, then a rest
        strict = common.Runtime(dict(self.settings, FAIL_OPEN=False))
        strict.engine.store.inner.flag_reasons = broken
        with self.assertRaises(common.StoreUnavailable):
            strict.check(req)

    def test_a_request_that_breaks_the_engine_passes_alone_and_never_switches_oluso_off(self):
        rt = common.Runtime(self.settings)
        real = rt.engine.decide

        def crash_on_one(req, **kwargs):
            if req.path == "/crash":
                raise ValueError("a bug a crafted request found")
            return real(req, **kwargs)

        rt.engine.decide = crash_on_one
        crash = rt.request("GET", "a.example.com", "/crash", "", chrome_headers().items(), "198.51.100.7")
        scanner = rt.request("GET", "a.example.com", "/.env", "", [("user-agent", "sqlmap/1.8")], "198.51.100.8")
        with self.assertLogs("oluso", "ERROR"):
            for _ in range(10):
                self.assertIsNone(rt.check(crash))
        self.assertEqual(rt.check(scanner).verdict, "block")

    def test_half_a_surrogate_pair_in_a_name_or_key_cant_switch_the_checks_off(self):
        # JSON can carry \\ud800 on its own, which no encoding can write, so hashing it would fail and let the
        # request through.
        policy = json.loads(json.dumps(POLICY))
        policy["keys"] = {"code": {}}
        with open(self.policy_path, "w") as fh:
            json.dump(policy, fh)
        rt = common.Runtime(dict(self.settings, KEY_FIELDS={"code": ["code"]}))
        for body in ('{"username": "\\ud800"}', '{"code": "\\ud800"}'):
            with self.subTest(body=body):
                req = rt.request("POST", "a.example.com", "/login", "", [("user-agent", "sqlmap/1.8"),
                                 ("content-type", "application/json")], "198.51.100.7", body=body)
                self.assertEqual(rt.check(req, target=rt.target(req), keys=rt.keys(req)).verdict, "challenge")

    def test_a_caller_naming_the_client_vouches_for_the_address_and_not_the_headers(self):
        rt = common.Runtime(dict(self.settings, COUNTRY_HEADER="CF-IPCountry", ASN_HEADER="X-ASN"))
        headers = [("x-forwarded-for", "192.0.2.1"), ("cf-ipcountry", "BR"), ("x-asn", "64500"),
                   ("x-forwarded-proto", "https")]
        for edge, read in ((False, ("", None, "")), (True, ("BR", 64500, "https"))):
            with self.subTest(edge=edge):  # 10.1.1.1 is a trusted proxy, which changes nothing here
                req = rt.request("GET", "a.example.com", "/", "", headers, "10.1.1.1", named_client=True,
                                 edge_headers=edge)
                self.assertEqual((req.ip, req.country, req.asn, req.scheme), ("10.1.1.1", *read))

    def test_the_challenge_secret_comes_from_the_environment_or_a_framework_secret(self):
        settings = dict(self.settings, CHALLENGE_SECRET=None)
        self.assertIsNone(common.Runtime(settings).engine.challenges)
        with mock.patch.dict(os.environ, {"OLUSO_CHALLENGE_SECRET": SECRET}):
            self.assertIsNotNone(common.Runtime(settings).engine.challenges)
        self.assertIsNotNone(common.Runtime(settings, secret_fallback=b"django-key").engine.challenges)


if __name__ == "__main__":
    unittest.main()
