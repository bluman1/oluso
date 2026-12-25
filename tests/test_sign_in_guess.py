"""Routes that go by how a path ends (path_ends), and the templates' guess at where an app's sign-in form posts."""
import os
import unittest

from oluso import discover
from oluso.engine import Engine
from oluso.policy import PolicyError, load_policy
from oluso.templates import (PASSWORD_FIELDS, REST_SESSION_ENDS, SESSION_ENDS, SHARED_ENDS, SIGN_IN_ENDS, STEP_ENDS,
                             TEMPLATES, template)
from tests.helpers import CHROME_159, ROOT, chrome_headers, req, rulepack

SIGN_INS = (
    "/shop/login.php", "/account/signin", "/account/sign-in", "/users/sign_in", "/users/sign_in.json", "/log-in",
    "/portal/logon.aspx", "/Account/Login", "/blog/wp-login.php", "/wp-login.php", "/accounts/login/", "/app/login.do",
    "/shop/login.php/x", "/index.php/login", "/shop//login", "/shop/%6cogin.php", "/shop/login;v=1",
    "/users/sign_in.xyz", "/account/login.foo", "/login_check")
API_SIGN_INS = ("/api/v1/auth/login", "/api/login", "/api/auth/callback/credentials", "/API/Users/Sign_In.json",
                "/api/login_check")
# Sign-ins only with a password in the request, because the word at the end names other things too.
SESSIONS = (
    "/auth", "/auth.php", "/authenticate", "/session", "/sessions", "/token", "/v1/token", "/oauth/token",
    "/shop/oauth2/token", "/auth/token", "/auth/v1/token", "/users/authenticate", "/session.xyz",
    "/connect/token", "/realms/shop/protocol/openid-connect/token", "/administrator/index.php", "/account/login/1",
    "/auth/login/index", "/index.php/auth/login/7", "/Account/Login/1/", "/users/sign_in/x", "/shop/login/help")
API_SESSIONS = (
    "/api/auth", "/api/authenticate", "/api/session", "/api/v2/sessions", "/api/token", "/api/v1.1/token",
    "/api/user/authenticate", "/api/auth/local", "/api/auth/sign-in/email")
# Ordinary posts whose paths look a little like a sign-in, with a password in them or not.
ORDINARY = (
    "/api/session/refresh", "/session/refresh", "/auth/callback", "/api/auth/callback/google", "/token/refresh",
    "/api/token/refresh", "/api/v1/token/verify", "/oauth/token/revoke", "/oauth/tokens", "/logout", "/auth/logout",
    "/api/auth/session", "/api/auth/sign-up/email", "/broadcasting/auth", "/pusher/auth", "/push/token",
    "/push/v1/token", "/devices/5/token", "/api/push/token", "/chat/sessions", "/api/chat/sessions",
    "/api/workouts/7/sessions", "/checkout/session", "/payments/9/authenticate", "/post-login", "/blog/how-to-login",
    "/logins", "/loginhelp", "/shop/login-settings", "/settings/authentication", "/author", "/tokens",
    "/api/v1/tokenize", "/wp-login", "/v1", "/", "/shop/login.php.bak", "/shop/login.", "/api/sessions/5")
PASSWORD = "email=ada%40example.com&password=x"
REFRESH = "grant_type=refresh_token&refresh_token=abc"
FORM = "application/x-www-form-urlencoded"
JSON = "application/json"
PASSWORD_JSON = '{"email": "ada@example.com", "password": "x"}'
APP = {"User-Agent": "okhttp/4.12.0"}  # what an Android app sends


def sent(body, content_type=None, headers=None, **kwargs):
    """A body and its Content-Type, from a browser unless headers says otherwise."""
    kind = content_type or (JSON if body[:1] in ("{", "[") else FORM)
    return dict(kwargs, body=body, headers={**(headers or chrome_headers()), "Content-Type": kind})


def app_form(*lines, name='"{}"', length=False):
    """A sign-in as a multipart form, with the part headers that an app's HTTP library adds."""
    body = ""
    for field, value in (("email", "ada@example.com"), ("password", "caf\u00e9")):
        head = [f"Content-Disposition: form-data; name={name.format(field)}", *lines]
        if length:
            head.append(f"Content-Length: {len(value.encode())}")
        body += "--b1\r\n" + "\r\n".join(head) + f"\r\n\r\n{value}\r\n"
    return sent(body + "--b1--\r\n", "multipart/form-data; boundary=b1", APP)


# What a sender can add to the end of a path. $ in a regular expression also matches before a final newline, so a
# Django route or WordPress's REST API answers /login%0a as it answers /login.
TRAILING = ("%0a", "%0A", "%0d%0a", "%09", "%20", "%00", "%0b", "%1f", "%7f", "%250a", "\n", " ", "%20%0a%09", "%0a/",
            "/%0a", "/%0a/%20//", "%0a;x", ";x%0a", "%2f%0a", "%0a%2f")


class Clock:
    def __init__(self):
        self.now = 1_800_000_000.0

    def __call__(self):
        return self.now


def engine(data):
    clock = Clock()
    return Engine(load_policy(data), rulepack(), clock=clock), clock


def with_routes(*routes, **extra):
    return load_policy({"version": "v", "routes": list(routes), "actions": {"login": {"challenge_at": 50}}, **extra})


def route_of(policy, path, method="POST", **kwargs):
    return policy.route_for(req(path, method, **kwargs)).name


def visit(eng, path, status, method="POST", ip="203.0.113.9", **kwargs):
    r = req(path, method, ip=ip, **kwargs)
    d = eng.decide(r)
    eng.record_outcome(r, d, status)
    return d


def signal_keys(decision):
    return {s.key for s in decision.signals}


GUESS = {"name": "guess", "path_ends": ["login", "wp-login.php", "oauth/token", "/session"], "methods": ["POST"],
         "action": "login"}


class TemplateGuessTests(unittest.TestCase):
    def test_every_template_finds_a_sign_in_form_nobody_named(self):
        for name in TEMPLATES:
            pol = load_policy(template(name))
            named = {r["name"] for r in template(name)["routes"]
                     if "path_ends" not in r and r.get("action") == "login"}
            for paths, guess, body in ((SIGN_INS, "sign-in-guess", ""), (API_SIGN_INS, "sign-in-guess", ""),
                                       (SESSIONS, "session-guess", PASSWORD),
                                       (API_SESSIONS, "session-guess", PASSWORD)):
                # The saas template has a machine route for /api/, so the guess there is one for programs too.
                programs = name == "saas" and paths in (API_SIGN_INS, API_SESSIONS)
                for path in paths:
                    with self.subTest(name=name, path=path):
                        route = pol.route_for(req(path, "POST", body=body))
                        if route.name in named:  # the template names this path itself, as WordPress does
                            self.assertEqual((route.action, route.kind), ("login", "human"))
                            continue
                        self.assertEqual((route.name, route.action, route.kind), (
                            ("api-" if programs else "") + guess, "login", "machine" if programs else "human"))

    def test_an_ordinary_post_is_not_a_sign_in(self):
        for name in TEMPLATES:
            pol = load_policy(template(name))
            for path in ORDINARY:
                for body in ("", PASSWORD, REFRESH):
                    with self.subTest(name=name, path=path, body=body):
                        self.assertNotIn("guess", route_of(pol, path, body=body))

    def test_a_session_or_token_post_with_no_password_is_not_a_sign_in(self):
        for name in TEMPLATES:
            pol = load_policy(template(name))
            for path in SESSIONS + API_SESSIONS:
                for body in ("", "{}", REFRESH, '{"refresh_token": "abc"}', '{"note": "my password"}',
                             "grant_type=client_credentials&client_id=a&client_secret=b", "password_hint=x"):
                    with self.subTest(name=name, path=path, body=body):
                        self.assertNotIn("guess", route_of(pol, path, **sent(body)))
                self.assertNotIn("guess", route_of(pol, path, query="grant_type=refresh_token"))

    def test_the_password_can_be_nested_or_in_the_query(self):
        pol = load_policy(template("basic"))
        for body in ('{"user": {"email": "a", "password": "b"}}', "session[password]=x", "Password=x", "pwd=x",
                     "log=a&pass=b", "grant_type=password&username=a&password=b"):
            self.assertEqual(route_of(pol, "/session", body=body), "session-guess", body)
        self.assertEqual(route_of(pol, "/oauth/token", query="password=x"), "session-guess")

    def test_a_body_the_adapter_did_not_pass_on_has_a_route_of_its_own(self):
        # The PHP client marks a body that it can only read once this way, so it counts as a sign-in only where the path
        # says it is one.
        pol = load_policy(template("basic"))
        self.assertEqual(route_of(pol, "/session", body="", body_complete=False), "unread-guess")
        self.assertEqual(route_of(pol, "/shop/login/1", body="", body_complete=False), "unread-sign-in-guess")
        self.assertEqual(route_of(pol, "/shop/login.php", body="", body_complete=False), "sign-in-guess")
        self.assertEqual(route_of(pol, "/push/token", body="", body_complete=False), "default")
        # Under /api/ the saas template counts every refusal already.
        self.assertEqual(route_of(load_policy(template("saas")), "/api/session", body_complete=False), "api")

    def test_padding_does_not_hide_the_password(self):
        pol = load_policy(template("basic"))
        flood, zeros, deep = "&".join(["a="] * 2100), "0," * 2100 + "0", "[" * 600 + "]" * 600
        parts = "".join(f'--b1\r\nContent-Disposition: form-data; name="{name}"\r\n\r\nx\r\n'
                        for name in ["a"] * 300 + ["password"]) + "--b1--\r\n"
        wide = PASSWORD_JSON.encode("utf-16-le").decode()  # as an adapter reads it
        marked = PASSWORD_JSON.encode("utf-16").decode("utf-8", "replace")
        cases = {
            "the query": sent(PASSWORD_JSON, query=flood),
            "a form": sent(f"{flood}&p%61ssword=x"),
            "JSON": sent(f'{{"a": [{zeros}], "b": {{"password": "x"}}}}'),
            "JSON with an escape": sent(f'{{"a": [{zeros}], "b": {{"p\\u0061ssword": "x"}}}}'),
            "nesting": sent(f'{{"a": {deep}, "password": "x"}}'),
            "nesting around it": sent('{"a":' * 40 + PASSWORD_JSON + "}" * 40),
            "parts": sent(parts, "multipart/form-data; boundary=b1"),
            "UTF-16": sent(wide, JSON),
            "UTF-16 with a mark": sent(marked, JSON),
            "UTF-16 that says so": sent(wide, "application/json; charset=utf-16"),
            "UTF-16 that says text": sent(wide, "text/plain"),
            "a form in UTF-16": sent(PASSWORD.encode("utf-16-le").decode(), FORM),
        }
        for label, kwargs in cases.items():
            with self.subTest(label=label):
                self.assertEqual(route_of(pol, "/api/session", "POST", **kwargs), "session-guess")

    def test_a_null_does_not_hide_the_password(self):
        # An app that reads the body as it was sent sees the password. Without the nulls it's behind the last boundary,
        # in another part's value, or in another name.
        pol = load_policy(template("basic"))
        part = '--b1\r\nContent-Disposition: form-data; name="{}"\r\n\r\n{}\r\n'
        for body, kind in (
                (part.format("note", "x\r\n--b1\0--") + part.format("password", "x") + "--b1--\r\n", "multipart"),
                (part.format("note", "--b\0" + "1--") + part.format("password", "x") + "--b1--\r\n", "multipart"),
                (part.format("a", "\0") + part.format("password", "x") + "--b1--\r\n", "multipart"),
                ("a=\0&password=x", FORM), ('\0&password=x', JSON), ("\0[&password=x&a=]", FORM)):
            content_type = "multipart/form-data; boundary=b1" if kind == "multipart" else kind
            with self.subTest(body=body):
                self.assertEqual(route_of(pol, "/api/session", "POST", **sent(body, content_type)), "session-guess")

    def test_a_json_label_does_not_hide_the_password(self):
        pol = load_policy(template("basic"))
        for content_type in (JSON, "application/vnd.api+json", "application/x-www-form-urlencoded; a=json"):
            self.assertEqual(route_of(pol, "/api/session", "POST", **sent("password=", content_type)), "session-guess")

    def test_padding_alone_is_not_a_password(self):
        # A big session that an app saves: more names and values than Oluso reads for its checks, and none a password.
        pol = load_policy(template("basic"))
        big = '{"carts": [' + ",".join(f'{{"id": {n}, "note": "password"}}' for n in range(3000)) + "]}"
        for kwargs in (sent(big), sent(REFRESH, query="&".join(["a="] * 2100)), sent("[" * 600 + "]" * 600)):
            self.assertEqual(route_of(pol, "/api/session", **kwargs), "default")

    def test_guessing_behind_padding_or_an_unread_body_is_stopped(self):
        flood = "&".join(["a="] * 2100)
        for label, kwargs, allowed, verdict in (
                ("plain", sent(PASSWORD_JSON), 10, "challenge"),
                ("query", sent(PASSWORD_JSON, query=flood), 0, "block"),
                ("UTF-16", sent(PASSWORD_JSON.encode("utf-16-le").decode(), JSON), 0, "block"),
                ("not passed on", sent("", JSON, body_complete=False), 10, "challenge"),
                ("EBCDIC", sent(PASSWORD_JSON.encode("cp037").decode("utf-8", "replace"),
                                "application/json; charset=ibm037"), 10, "challenge"),
                ("doesn't parse", sent(PASSWORD_JSON + ",", JSON), 10, "challenge")):
            eng, clock = engine(dict(template("basic"), mode="enforce"))
            decisions = []
            for _ in range(20):  # one every 3 seconds, under the pace limit
                decisions.append(visit(eng, "/api/session", 401, **kwargs))
                clock.now += 3
            with self.subTest(label=label):
                self.assertEqual([d.verdict for d in decisions], ["allow"] * allowed + [verdict] * (20 - allowed))
                self.assertFalse(decisions[-1].passable)
            if label == "not passed on":  # it leaves no flag, so nothing else at the address is stopped
                self.assertEqual(visit(eng, "/", 200, "GET").verdict, "allow")
                self.assertEqual(visit(eng, "/api/session", 200, **sent("{}")).verdict, "allow")

    def test_an_unread_body_past_a_sign_in_path_counts_as_a_sign_in(self):
        # Blocked at once, as at /login. The WordPress templates give a puzzle instead.
        for name in TEMPLATES:
            verdict = "challenge" if name in ("wordpress", "woocommerce") else "block"
            for path in ("/account/login/1", "/sign-in/email", "/api/auth/sign-in/email", "/users/authenticate",
                         "/api/auth/local", "/authenticate"):
                eng, _ = engine(dict(template(name), mode="enforce"))
                d = visit(eng, path, 302, **sent("", JSON, body_complete=False))
                prefix = "api-" if name == "saas" and path.startswith("/api/") else ""
                with self.subTest(name=name, path=path):
                    self.assertEqual((d.route, d.action, d.verdict),
                                     (f"{prefix}unread-sign-in-guess", "login", verdict))
                    self.assertEqual(visit(eng, path, 200, **sent('{"step": 1}')).verdict, "allow")

    def test_guessing_in_unread_bodies_is_slowed_when_the_app_never_refuses(self):
        for status in (200, 302, 400):
            for path in ("/api/session", "/oauth/token", "/administrator/index.php"):
                eng, clock = engine(dict(template("basic"), mode="enforce"))
                decisions = []
                for _ in range(700):  # one a second, half of what ip-rate allows
                    decisions.append(visit(eng, path, status, **sent("", JSON, body_complete=False)))
                    clock.now += 1
                with self.subTest(path=path, status=status):
                    self.assertEqual([d.verdict for d in decisions], ["allow"] * 600 + ["challenge"] * 100)
                    self.assertEqual(decisions[-1].limits, ["unread-session-ip-rate"])
                    self.assertFalse(decisions[-1].passable)
                    self.assertEqual(visit(eng, "/", 200, "GET").verdict, "allow")

    def test_a_spray_of_unread_bodies_is_stopped_across_addresses(self):
        for label, agents, limit, first in (("one client", 1, "unread-session-client-spread", 11),
                                            ("many clients", 40, "unread-session-surge", 31)):
            eng, clock = engine(dict(template("basic"), mode="enforce"))
            decisions = []
            for n in range(40):  # one guess from each address
                headers = chrome_headers(CHROME_159.replace("Chrome/159", f"Chrome/{120 + n % agents}"))
                decisions.append(visit(eng, "/api/session", 401, ip=f"198.51.{n}.7",
                                       **sent("", JSON, headers, body_complete=False)))
                clock.now += 5
            with self.subTest(label=label):
                self.assertEqual([d.verdict for d in decisions],
                                 ["allow"] * (first - 1) + ["challenge"] * (41 - first))
                self.assertEqual(decisions[first - 1].limits, [limit])

    def test_a_crowd_that_saves_big_sessions_is_let_through(self):
        # Three people at one address whose pages save every 5 seconds, 15 whose pages save every 30, and 60 at home
        # whose tokens run out between saves, so each save is refused once and sent again with a new token.
        for people, gap, addresses, statuses in ((3, 5, 1, [200]), (15, 30, 1, [200]), (60, 300, 60, [401, 200])):
            eng, clock = engine(dict(template("basic"), mode="enforce"))
            verdicts = set()
            for n in range(1800 // gap * people):
                for status in statuses:
                    verdicts.add(visit(eng, "/api/session", status, ip=f"198.51.{n % people % addresses}.7",
                                       **sent("", JSON, body_complete=False)).verdict)
                clock.now += gap / people
            with self.subTest(people=people):
                self.assertEqual(verdicts, {"allow"})

    def test_an_upload_in_the_joomla_admin_is_let_through(self):
        # The PHP client sends a form without its files, so an extension's zip makes the whole form unread.
        eng, _ = engine(dict(template("basic"), mode="enforce"))
        form = sent("--b1--\r\n", "multipart/form-data; boundary=b1", body_complete=False)
        self.assertEqual(visit(eng, "/administrator/index.php", 303, **form).verdict, "allow")

    def test_apps_that_save_big_sessions_are_let_through(self):
        # Two a second from one address, with bodies over MAX_BODY, over the caps, or in a form Oluso can't read.
        big = '{"state": [' + "0," * 5000 + "0]}"
        for kwargs in (sent("", JSON, APP, body_complete=False), sent(big[:200], JSON, body_complete=False),
                       sent(big, JSON, APP), sent("\0\1\2binary", "application/octet-stream", APP),
                       sent(REFRESH, JSON, APP)):
            for path in ("/session", "/api/sessions", "/oauth/token", "/token"):
                eng, clock = engine(dict(template("basic"), mode="enforce"))
                verdicts = set()
                for _ in range(50):
                    verdicts.add(visit(eng, path, 200, **kwargs).verdict)
                    clock.now += 0.6
                with self.subTest(path=path, body=kwargs["body"][:20]):
                    self.assertEqual(verdicts, {"allow"})

    def test_apps_that_sign_in_with_a_multipart_form_are_let_through(self):
        # The part headers that OkHttp, Retrofit, .NET, and Apache HttpClient add to a browser's.
        text = "Content-Type: text/plain; charset={}"
        binary = "Content-Transfer-Encoding: binary"
        for label, kwargs in (
                ("browser", app_form()), ("OkHttp", app_form(length=True)),
                ("Retrofit", app_form(binary, length=True)),
                (".NET", app_form(text.format("utf-8"), name="{}")),
                ("Flutter", app_form(text.format("utf-8"), binary)),
                ("Apache", app_form(text.format("ISO-8859-1"), "Content-Transfer-Encoding: 8bit"))):
            for name, path, route in (("basic", "/api/v1/login", "sign-in-guess"), ("basic", "/login", "sign-in"),
                                      ("basic", "/api/v1/token", "session-guess"),
                                      ("saas", "/api/v1/login", "api-sign-in-guess")):
                eng, _ = engine(dict(template(name), mode="enforce"))
                d = visit(eng, path, 200, **kwargs)
                with self.subTest(label=label, name=name, path=path):
                    self.assertEqual((d.route, d.verdict, signal_keys(d)), (route, "allow", set()))

    def test_a_multipart_sign_in_that_parsers_read_differently_is_still_blocked(self):
        for lines in (["Content-Transfer-Encoding: base64"], ["Content-Length: 4000"], ["X-Other: 1"]):
            eng, _ = engine(dict(template("basic"), mode="enforce"))
            with self.subTest(lines=lines):
                self.assertEqual(visit(eng, "/shop/login", 200, **app_form(*lines)).verdict, "block")

    def test_an_app_that_encrypts_its_sign_in_is_let_through(self):
        for body, verdict in (("U2FsdGVkX1+abc/def0123456789==", "allow"), ("3f9a" * 40, "allow"),
                              ("password=x", "block"), ("{password: 'x'}", "block"), ('{"password": "x",}', "block")):
            eng, _ = engine(dict(template("basic"), mode="enforce"))
            with self.subTest(body=body):
                self.assertEqual(visit(eng, "/api/v1/login", 200, **sent(body, JSON, APP)).verdict, verdict)

    def test_only_a_post_is_a_sign_in(self):
        pol = load_policy(template("basic"))
        for method in ("GET", "HEAD", "PUT", "DELETE", "OPTIONS"):
            self.assertEqual(route_of(pol, "/shop/login.php", method), "default")
        self.assertEqual(route_of(pol, "/shop/login.php", "GET", headers={"X-HTTP-Method-Override": "POST"}),
                         "sign-in-guess")

    def test_password_guessing_at_an_unnamed_path_is_challenged(self):
        eng, clock = engine(dict(template("basic"), mode="enforce"))
        verdicts = []
        limits = []
        for _ in range(40):  # one every second, each answered with a redirect back to the form
            d = eng.decide(req("/shop/login.php", "POST", ip="203.0.113.9"))
            eng.record_outcome(req("/shop/login.php", "POST", ip="203.0.113.9"), d, 302)
            verdicts.append(d.verdict)
            limits.append(d.limits)
            clock.now += 1
        # More than 5 in 10 seconds trips the pace limit, and the 31st in 5 minutes the burst limit as well.
        self.assertEqual(verdicts, ["allow"] * 5 + ["challenge"] * 35)
        self.assertEqual((limits[5], limits[30]), (["login-ip-pace"], ["login-ip-burst", "login-ip-pace"]))
        self.assertEqual((d.route, d.action), ("sign-in-guess", "login"))

    def test_password_guessing_at_a_session_or_token_path_is_challenged(self):
        for path in ("/session", "/oauth/token", "/api/token"):
            eng, clock = engine(dict(template("basic"), mode="enforce"))
            verdicts = []
            for _ in range(12):  # one every 3 seconds, under the pace limit, so the failures limit is what trips
                verdicts.append(visit(eng, path, 401, body=PASSWORD).verdict)
                clock.now += 3
            with self.subTest(path=path):
                self.assertEqual(verdicts, ["allow"] * 10 + ["challenge"] * 2)

    def test_password_guessing_under_the_saas_api_route_is_challenged(self):
        for path in ("/api/v1/auth/login", "/api/login"):
            for status, first in ((200, 30), (302, 30), (400, 30), (401, 10)):
                eng, clock = engine(dict(template("saas"), mode="enforce"))
                verdicts = []
                for _ in range(40):  # one every 3 seconds, under the pace limit
                    verdicts.append(visit(eng, path, status, body=PASSWORD).verdict)
                    clock.now += 3
                with self.subTest(path=path, status=status):
                    self.assertEqual(verdicts, ["allow"] * first + ["challenge"] * (40 - first))

    def test_a_program_that_signs_in_under_the_saas_api_route_is_let_through(self):
        for agent in ("python-requests/2.32.3", "curl/8.6.0", "Go-http-client/2.0", "okhttp/4.12.0"):
            eng, _ = engine(dict(template("saas"), mode="enforce"))
            d = visit(eng, "/api/v1/auth/login", 200, body=PASSWORD, headers={"User-Agent": agent, "Accept": "*/*"})
            with self.subTest(agent=agent):
                self.assertEqual((d.verdict, d.signals), ("allow", []))

    def test_programs_that_sign_in_at_the_same_moment_are_let_through(self):
        # A customer's workers that each fetch a token on the hour, and a server that signs its users in. Thirty in
        # five minutes is still the most, whatever the pace.
        agent = {"User-Agent": "acme-sync/2.0", "Accept": "*/*", "Cookie": "sessionid=one"}
        for path, gap in (("/api/oauth/token", 0.2), ("/api/v1/login", 1.4), ("/api/v1/login/1", 0.2)):
            eng, clock = engine(dict(template("saas"), mode="enforce"))
            decisions = []
            for _ in range(32):
                decisions.append(visit(eng, path, 200, **sent(PASSWORD, headers=agent)))
                clock.now += gap
            with self.subTest(path=path):
                self.assertEqual([d.verdict for d in decisions], ["allow"] * 30 + ["challenge"] * 2)
                self.assertEqual((decisions[0].kind, decisions[30].limits), ("machine", ["login-ip-burst"]))

    def test_the_pace_limits_still_count_people_beside_programs(self):
        # The same address signs in as a program and as a person. Only the person's requests count for the pace.
        eng, clock = engine(dict(template("saas"), mode="enforce"))
        limits = []
        for n in range(12):
            limits.append(visit(eng, "/shop/login" if n % 2 else "/api/v1/login", 200, **sent(PASSWORD)).limits)
            clock.now += 0.5
        self.assertEqual(limits, [[]] * 11 + [["login-ip-pace"]])

    def test_a_segment_after_the_sign_in_path_does_not_dodge_the_limits(self):
        for path in ("/account/login/1", "/index.php/auth/login/7", "/api/auth/sign-in/email", "/api/auth/local",
                     "/connect/token", "/api/login_check"):
            for status in (200, 401):
                eng, clock = engine(dict(template("basic"), mode="enforce"))
                verdicts = []
                for _ in range(40):
                    verdicts.append(visit(eng, path, status, **sent(PASSWORD)).verdict)
                    clock.now += 0.55
                with self.subTest(path=path, status=status):
                    self.assertEqual(verdicts, ["allow"] * 5 + ["challenge"] * 35)

    def test_a_character_at_the_end_of_the_path_does_not_dodge_the_limits(self):
        for name, path in (("basic", "/api/login"), ("wordpress", "/wp-json/example/v1/login")):
            eng, clock = engine(dict(template(name), mode="enforce"))
            decisions = []
            for n in range(40):
                end = ("", *TRAILING)[n % (len(TRAILING) + 1)]
                decisions.append(visit(eng, path + end, 302, **sent(PASSWORD)))
                clock.now += 1
            with self.subTest(name=name):
                self.assertEqual({d.action for d in decisions}, {"login"})
                self.assertEqual([d.verdict for d in decisions], ["allow"] * 5 + ["challenge"] * 35)

    def test_what_the_guesses_still_miss(self):
        # docs/templates.md says to name these. The path gives nothing away, or the sign-in is in the query.
        pol = load_policy(template("basic"))
        for path, query in (("/graphql", ""), ("/index.php", "route=account/login"), ("/api/session/1", "")):
            self.assertEqual(route_of(pol, path, query=query, **sent(PASSWORD)), "default", path)

    def test_signed_out_visitors_whose_page_asks_for_a_session_are_let_through(self):
        # One browser build at 60 addresses. The page posts to restore a session, and 1 in 6 has one.
        for path in ("/api/session", "/token", "/auth/token", "/oauth/token", "/auth"):
            eng, clock = engine(dict(template("basic"), mode="enforce"))
            verdicts = set()
            for n in range(60):
                ip = f"198.51.{n}.7"
                verdicts.add(visit(eng, "/", 200, "GET", ip).verdict)
                verdicts.add(visit(eng, path, 401 if n % 6 else 200, ip=ip).verdict)
                verdicts.add(eng.decide(req("/login", "POST", ip=ip, body=PASSWORD)).verdict)
                clock.now += 60
            with self.subTest(path=path):
                self.assertEqual(verdicts, {"allow"})

    def test_an_office_that_refreshes_its_tokens_is_let_through(self):
        for path in ("/oauth/token", "/api/token", "/auth/token", "/auth/v1/token"):
            eng, clock = engine(dict(template("basic"), mode="enforce"))
            verdicts = set()
            for n in range(45):  # 45 people behind one address in under five minutes
                verdicts.add(visit(eng, path, 200, body=f"{REFRESH}{n}").verdict)
                clock.now += 6
            verdicts.add(visit(eng, "/", 200, "GET").verdict)
            with self.subTest(path=path):
                self.assertEqual(verdicts, {"allow"})

    def test_a_signed_out_visitor_who_loads_a_page_a_minute_is_let_through(self):
        eng, clock = engine(dict(template("basic"), mode="enforce"))
        for _ in range(12):
            self.assertEqual(visit(eng, "/api/session", 401).verdict, "allow")
            clock.now += 60
        self.assertEqual(eng.decide(req("/login", "POST", ip="203.0.113.9", body=PASSWORD)).verdict, "allow")

    def test_without_fields_every_session_and_token_post_counts(self):
        # What docs/templates.md and docs/shared-addresses.md say happens when an owner takes fields out.
        data = dict(template("basic"), mode="enforce")
        for route in data["routes"]:
            route.pop("fields", None)
        eng, clock = engine(data)
        verdicts = []
        for n in range(31):
            verdicts.append(visit(eng, "/oauth/token", 200, body=f"{REFRESH}{n}").verdict)
            clock.now += 6
        self.assertEqual(verdicts, ["allow"] * 30 + ["challenge"])
        clock.now += 3000
        self.assertEqual(visit(eng, "/", 200, "GET").verdict, "challenge")
        eng, clock = engine(data)
        verdicts = []
        for n in range(12):
            visit(eng, "/api/session", 401, ip=f"198.51.{n}.7")
            verdicts.append(eng.decide(req("/login", "POST", ip=f"198.51.{n}.7", body=PASSWORD)).verdict)
            clock.now += 60
        self.assertEqual(verdicts, ["allow"] * 9 + ["block"] * 3)

    def test_bots_that_post_to_wp_login_on_another_site(self):
        # The numbers in docs/templates.md. With the ending, a bot that posts more than 5 times in 10 seconds meets the
        # pace limit, and a slower one gets 20 answers of 404. Without it the first POST is stopped as scanning.
        for ending, gap, allowed in ((True, 0, 5), (True, 3, 20), (False, 0, 0), (False, 3, 0)):
            data = dict(template("basic"), mode="enforce")
            for route in data["routes"]:
                if not ending and "wp-login.php" in route.get("path_ends", ()):
                    route["path_ends"].remove("wp-login.php")
            eng, clock = engine(data)
            verdicts = []
            for _ in range(40):
                verdicts.append(visit(eng, "/wp-login.php", 404).verdict)
                clock.now += gap
            with self.subTest(ending=ending, gap=gap):
                self.assertEqual(verdicts[:allowed], ["allow"] * allowed)
                self.assertNotIn("allow", verdicts[allowed:])
        self.assertEqual(verdicts[:4], ["challenge"] * 3 + ["block"])

    def test_the_guess_and_the_named_route_share_their_counts(self):
        eng, clock = engine(dict(template("basic"), mode="enforce"))
        for path in ("/login", "/shop/login.php"):
            for _ in range(5):  # one every 3 seconds, under the pace limit
                r = req(path, "POST", ip="203.0.113.9")
                eng.record_outcome(r, eng.decide(r), 401)
                clock.now += 3
        self.assertIn("login-ip-failures", eng.decide(req("/login", "POST", ip="203.0.113.9")).limits)

    def test_a_page_that_posts_to_its_own_auth_endpoint_all_day_trips_nothing(self):
        # A signed-in page authorizes each live channel it opens. As a sign-in this would trip the burst limit.
        eng, clock = engine(dict(template("basic"), mode="enforce"))
        for _ in range(200):
            d = eng.decide(req("/broadcasting/auth", "POST", ip="203.0.113.9"))
            self.assertEqual((d.verdict, d.route), ("allow", "default"))
            clock.now += 3

    def test_a_person_signing_in_at_a_guessed_path_is_let_through(self):
        for path in ("/shop/login.php", "/wp-login.php", "/api/v1/auth/login", "/oauth/token"):
            eng, _ = engine(dict(template("basic"), mode="enforce"))
            for status in (401, 401, 200):  # two typos, then in
                d = visit(eng, path, status, body=PASSWORD)
                with self.subTest(path=path):
                    self.assertEqual((d.verdict, d.signals), ("allow", []))

    def test_the_guesses_come_last_with_no_repeated_endings(self):
        for name in TEMPLATES:
            names = [r["name"] for r in template(name)["routes"]]
            guesses = [r for r in template(name)["routes"] if "path_ends" in r]
            expected = ["sign-in-guess", "session-guess", "unread-sign-in-guess", "unread-guess"]
            if name == "saas":
                expected = ["api-sign-in-guess", "api-session-guess", "api-unread-sign-in-guess"] + expected
            if name in ("wordpress", "woocommerce"):
                rest = ["rest-sign-in-guess", "rest-session-guess"]
                expected = rest + [f"{guess}-index" for guess in rest] + expected
            with self.subTest(name=name):
                self.assertEqual([r["name"] for r in guesses], expected)
                self.assertEqual(names[-len(expected):], expected)
                for route in guesses:
                    self.assertEqual(route["methods"], ["POST"])
                    self.assertEqual(route.get("fields"), PASSWORD_FIELDS if "session" in route["name"] else None)
                    self.assertEqual(route.get("unread", False), "unread" in route["name"])
                    # Under /wp-json/, a session word in any folder is one (/wp-json/jwt-auth/v1/token).
                    kind = route["name"].removeprefix("api-").removesuffix("-index")
                    if kind.startswith("rest-"):
                        want = REST_SESSION_ENDS if "session" in kind else SIGN_IN_ENDS
                    else:
                        want = {"sign-in-guess": SIGN_IN_ENDS, "session-guess": SESSION_ENDS,
                                "unread-sign-in-guess": STEP_ENDS, "unread-guess": SHARED_ENDS}[kind]
                    self.assertEqual(route["path_ends"], want)
        ends = SIGN_IN_ENDS + SESSION_ENDS
        self.assertEqual(len(ends), len(set(ends)))


class PrecedenceTests(unittest.TestCase):
    def test_a_route_that_names_its_path_wins_wherever_it_is_in_the_list(self):
        widget = {"name": "widget", "path_prefix": "/kiosk/login", "action": "default"}
        for routes in ((GUESS, widget), (widget, GUESS)):
            pol = with_routes(*routes)
            self.assertEqual(route_of(pol, "/kiosk/login"), "widget")
            self.assertEqual(route_of(pol, "/other/login"), "guess")

    def test_an_added_route_at_the_end_of_a_template_wins(self):
        data = template("basic")
        data["routes"].append({"name": "analytics", "path_prefix": "/api/session", "action": "default"})
        self.assertEqual(route_of(load_policy(data), "/api/session", body=PASSWORD), "analytics")

    def test_a_route_init_found_wins(self):
        found = discover.policy(discover.scan(os.path.join(ROOT, "tests", "discover", "apps", self.app())))
        named = {r["path_prefix"]: r["name"] for r in found["routes"]
                 if r.get("action") == "login" and "{" not in r["path_prefix"]}
        self.assertTrue(named)
        found["routes"].insert(0, dict(GUESS, path_ends=list(SIGN_IN_ENDS)))
        pol = load_policy(found)
        for path, name in named.items():
            with self.subTest(path=path):
                self.assertEqual(route_of(pol, path), name)
        self.assertEqual(route_of(pol, "/somewhere/else/login"), "guess")

    @staticmethod
    def app():
        """An app in tests/discover/apps/ with a sign-in route that init finds."""
        apps = os.path.join(ROOT, "tests", "discover", "apps")
        return next(name for name in sorted(os.listdir(apps)) if any(
            r["use"] == "sign-in" for r in discover.scan(os.path.join(apps, name))["routes"]))

    def test_init_adds_no_guess_of_its_own(self):
        found = discover.policy(discover.scan(os.path.join(ROOT, "tests", "discover", "apps", self.app())))
        self.assertFalse([r for r in found["routes"] if "path_ends" in r])

    def test_a_catch_all_route_wins(self):
        self.assertEqual(route_of(with_routes(GUESS, {"name": "all", "path_prefix": "/"}), "/shop/login"), "all")

    def test_a_named_route_on_another_host_wins(self):
        # The sender picks the Host header, so a route's path holds on every host (see _first).
        named = {"name": "named", "hosts": ["app.example.com"], "path_prefix": "/shop/login", "mode": "enforce"}
        pol = with_routes(GUESS, named, hosts=["www.example.com"])
        for host in ("app.example.com", "www.example.com", "junk.example.net"):
            self.assertEqual(route_of(pol, "/shop/login", host=host), "named")

    def test_a_guess_with_hosts_holds_on_every_host_too(self):
        pol = with_routes(dict(GUESS, hosts=["app.example.com"]))
        for host in ("app.example.com", "junk.example.net"):
            self.assertEqual(route_of(pol, "/shop/login", host=host), "guess")

    def test_either_reading_of_an_encoded_slash_that_reaches_a_named_route_wins(self):
        pol = with_routes(GUESS, {"name": "order", "path_prefix": "/orders/{id}/login"})
        self.assertEqual(route_of(pol, "/orders/a%2fb/login"), "order")
        self.assertEqual(route_of(pol, "/shop%2flogin.php"), "guess")

    def test_a_dot_segment_does_not_let_a_laxer_route_take_a_sign_in(self):
        # /checkout%2f..%2fshop/login.php is /shop/login.php to an app that decodes first. In the second path the
        # reading that splits first is the sign-in, and the other is /checkout/shop/login.php.
        for name, prefix in (("bookings", "/checkout"), ("saas", "/api"), ("wallet", "/transfers")):
            data = dict(template(name), mode="enforce")
            pol = load_policy(data)
            named = dict(data, routes=[dict(r, path_prefix="/shop/login.php") if r["name"] == "sign-in" else r
                                       for r in data["routes"]])
            for path in (f"{prefix}%2f..%2fshop/login.php", f"/x%2f..%2f{prefix[1:]}%2fa/../shop/login.php"):
                with self.subTest(name=name, path=path):
                    self.assertEqual(route_of(pol, path), "sign-in-guess")
                    self.assertEqual(route_of(load_policy(named), path), "sign-in")  # the same as by hand
            eng, _ = engine(data)
            verdicts = [visit(eng, f"{prefix}%2f..%2fshop/login.php", 302).verdict for _ in range(40)]
            self.assertNotIn("allow", verdicts[30:])

    def test_a_stricter_named_route_keeps_a_path_with_a_dot_segment(self):
        pol = with_routes(GUESS, {"name": "hook", "path_prefix": "/hook", "allow_networks": ["192.0.2.0/24"]})
        self.assertEqual(route_of(pol, "/hook%2f..%2fshop/login"), "hook")

    def test_a_guess_with_a_prefix_comes_before_a_route_that_names_no_more_of_the_path(self):
        guess = dict(GUESS, path_prefix="/api/")
        for routes in (("/api/", "guess"), ("/", "guess"), ("/api", "guess"), ("", "guess"),
                       ("/api/kiosk/login", "named"), ("/api/{x}/login", "named"), ("/api/kiosk", "named")):
            for order in (1, -1):
                pol = with_routes(*[guess, {"name": "named", "path_prefix": routes[0]}][::order])
                with self.subTest(prefix=routes[0], order=order):
                    self.assertEqual(route_of(pol, "/api/kiosk/login"), routes[1])
                    self.assertEqual(route_of(pol, "/api/orders"), "default" if routes[1] == "named" else "named")

    def test_an_encoded_slash_does_not_hide_a_sign_in_from_a_guess_with_a_prefix(self):
        pol = load_policy(template("saas"))
        for path in ("/api/v1/auth%2flogin", "/api%2fv1/auth/login", "/api/v1%5cauth/login"):
            self.assertEqual(route_of(pol, path), "api-sign-in-guess", path)

    def test_a_decoy_wins(self):
        for name in TEMPLATES:
            pol = load_policy(template(name))
            for path in ("/admin-backup/login.php", "/admin-backup%2f..%2fshop/login.php",
                         "/x%2f..%2fadmin-backup/login"):
                self.assertEqual(route_of(pol, path), "decoy", path)
        guess = dict(GUESS, path_prefix="/old/")
        pol = with_routes(guess, {"name": "trap", "path_prefix": "/old/", "decoy": True})
        self.assertEqual(route_of(pol, "/old/login"), "trap")


class EndingTests(unittest.TestCase):
    def finds(self, ending, path, **extra):
        return route_of(with_routes({"name": "x", "path_ends": [ending], **extra}), path) == "x"

    def test_an_ending_is_whole_segments_at_the_end_of_the_path(self):
        for ending, yes, no in (
                ("login", ("/login", "/a/login", "/a/b/login/", "/LOGIN"), ("/xlogin", "/login/x", "/loginx", "/")),
                ("oauth/token", ("/oauth/token", "/a/oauth/token"), ("/token", "/xoauth/token", "/oauth/x/token")),
                ("/session", ("/session", "/session/", "/v1/session"), ("/a/session", "/session/a")),
                ("Members/Enter", ("/members/enter",), ("/enter",))):
            for path in yes:
                with self.subTest(ending=ending, path=path):
                    self.assertTrue(self.finds(ending, path))
            for path in no:
                with self.subTest(ending=ending, path=path):
                    self.assertFalse(self.finds(ending, path))

    def test_an_extension_may_be_left_out_but_not_added(self):
        # Any extension: some frameworks take whatever follows the dot as a format, so /login.xyz is /login there.
        for path in ("/a/login.php", "/login.PHP5", "/login.aspx", "/login.html", "/login.php/x/y", "/login.txt",
                     "/login.xyz", "/login.a-very-long-one", "/login.php%0a", "/login.x%2fy"):
            self.assertTrue(self.finds("login", path), path)
        for path in ("/login.php.bak", "/login.", "/login..php", "/.login", "/login.xyz/more", "/a.login"):
            self.assertFalse(self.finds("login", path), path)
        self.assertTrue(self.finds("login.php", "/a/login.php"))
        for path in ("/a/login", "/a/login.php.bak", "/a/login.xyz"):
            self.assertFalse(self.finds("login.php", path), path)

    def test_a_version_folder_may_be_left_out(self):
        for path in ("/api/token", "/api/v1/token", "/v2/api/v1.1/token"):
            self.assertTrue(self.finds("api/token", path), path)
        for path in ("/api/version/token", "/api/v1beta/token", "/api/v1x/token", "/api/v1"):
            self.assertFalse(self.finds("api/token", path), path)
        self.assertTrue(self.finds("api/v1/token", "/api/v1/token"))
        self.assertFalse(self.finds("api/v1/token", "/api/v2/token"))
        self.assertTrue(self.finds("v1", "/api/v1"))

    def test_an_ending_can_take_what_follows_it(self):
        for path in ("/login", "/a/login", "/a/login/1", "/login/x/y", "/a/login.php/x", "/a/login.aspx",
                     "/a%2flogin/1", "/index.php/a/login/7"):
            self.assertTrue(self.finds("login/*", path), path)
        for path in ("/logins/1", "/xlogin/1", "/login-help/1", "/a/x"):
            self.assertFalse(self.finds("login/*", path), path)
        for path in ("/session", "/session/1", "/v1/session/1"):
            self.assertTrue(self.finds("/session/*", path), path)
        for path in ("/a/session/1", "/sessions/1"):
            self.assertFalse(self.finds("/session/*", path), path)

    def test_whitespace_and_control_characters_at_the_end_do_not_count(self):
        for ending, path in (("login", "/api/login"), ("/api/login", "/api/login"), ("api/login", "/api/v1/login"),
                             ("login", "/a/login.php"), ("login.php", "/a/login.php"), ("login/*", "/a/login"),
                             ("login/*", "/a/login/1"), ("/a/login/*", "/a/login")):
            for end in TRAILING:
                with self.subTest(ending=ending, path=path + end):
                    self.assertTrue(self.finds(ending, path + end))
        for path in ("/api/%0alogin", "/api/log%0ain", "/api/login%0ax", "/api/login%0a/x", "/api/x%0a", "/%0a", "/%00",
                     "/api/login%21", "/api/login/.%0a"):
            with self.subTest(path=path):
                self.assertFalse(self.finds("login", path))
        self.assertTrue(self.finds("login", "/api/login.%0a"))  # the newline can be a format, as xyz is in /login.xyz

    def test_a_character_at_the_end_does_not_pick_a_stricter_default(self):
        # Of two readings that reach different routes the stricter wins, so both have to reach the ending.
        pol = with_routes(GUESS, actions={"login": {"challenge_at": 50}, "default": {"challenge_at": 20}})
        for end in ("",) + TRAILING:
            with self.subTest(end=end):
                self.assertEqual(route_of(pol, "/api/login" + end), "guess")

    def test_a_character_at_the_end_leaves_the_other_routes_as_they_were(self):
        pol = with_routes(GUESS, {"name": "order", "path_prefix": "/orders/{id}"},
                          {"name": "shop", "path_prefix": "/shop"})
        for path, name in (("/orders/%20", "order"), ("/orders/5%0a", "order"), ("/shop%0a", "shop"),
                           ("/shop/login%0a", "shop"), ("/other%0a", "default")):
            with self.subTest(path=path):
                self.assertEqual(route_of(pol, path), name)

    def test_a_scanner_path_after_the_ending_still_counts(self):
        pol = with_routes({"name": "x", "path_ends": ["login/*"], "action": "login"})
        eng = Engine(pol, rulepack())
        for path, listed in (("/a/login/1", False), ("/a/login/.env", True), ("/.git/login/1", True)):
            d = eng.decide(req(path, "POST"))
            self.assertEqual((d.route, "scanner_path" in signal_keys(d)), ("x", listed), path)

    def test_with_a_path_prefix_the_path_has_to_fit_both(self):
        self.assertTrue(self.finds("login", "/shop/a/login", path_prefix="/shop/"))
        self.assertFalse(self.finds("login", "/blog/login", path_prefix="/shop/"))
        self.assertTrue(self.finds("login", "/shops/5/login", path_prefix="/shops/{id}/"))

    def test_a_long_path_is_read_quickly(self):
        import time
        started = time.perf_counter()
        for path in ("/v1" * 20_000, "/a.php" * 20_000, "/login" * 20_000, "." * 100_000,
                     "/" + " " * 100_000 + "x", "/login" + "\n" * 100_000):
            self.finds("nothing", path)
        self.assertLess(time.perf_counter() - started, 5)

    def test_a_padded_body_is_read_quickly(self):
        import time
        pol = with_routes({"name": "x", "path_ends": ["token"], "fields": ["password"]})
        part = '--b1\r\nContent-Disposition: form-data; name="a"\r\n\r\nx\r\n'
        numbered = "&".join(f"k{n}=1" for n in range(110_000))
        for body, kind in (("a=1&" * 250_000, FORM), (numbered, FORM), (numbered + "\0", FORM), ("&" * 1_000_000, FORM),
                           ('a={"b":1}&' * 100_000, FORM), ("%6b=1&" * 160_000, FORM),
                           ('{"a": [' + "0," * 500_000 + "0]}", JSON), ("[" + '"{\\"a\\":1}",' * 70_000 + "0]", JSON),
                           (part * 17_000 + "--b1--\r\n", "multipart/form-data; boundary=b1"),
                           ("--b1\r\n" * 160_000, "multipart/form-data; boundary=b1")):
            request = req("/token", "POST", **sent(body, kind))
            started = time.perf_counter()
            pol.route_for(request)
            self.assertLess(time.perf_counter() - started, 3, body[:40])

    def test_fields_are_compared_as_frameworks_match_them(self):
        pol = with_routes({"name": "x", "path_ends": ["token"], "fields": ["pass_word"]})
        for body in ("password=a", "Pass-Word=a", '{"a": [{"passWord": 1}]}'):
            self.assertEqual(route_of(pol, "/token", body=body), "x", body)
        for body in ("", "passwords=a", "a=password", '{"a": "password"}'):
            self.assertEqual(route_of(pol, "/token", body=body), "default", body)

    def test_a_route_for_requests_with_a_cookie(self):
        pol = with_routes({"name": "x", "path_prefix": "/save", "cookies": ["Signed_In_*", "sid"]})
        for cookie in ("signed_in_0a1b=ada", "a=1; SIGNED_IN_0a1b=ada", "signed_in_=1", "SID=1; signed_in_0a1b="):
            self.assertEqual(route_of(pol, "/save", headers={"Cookie": cookie}), "x", cookie)
        for cookie in ("", "signed_in_0a1b=", "signed_in_0a1b", "a=signed_in_0a1b", "my_signed_in_0a1b=1", "sid2=1",
                       "sid*=1"):
            self.assertEqual(route_of(pol, "/save", headers={"Cookie": cookie}), "default", cookie)
        self.assertEqual(route_of(pol, "/other", headers={"Cookie": "sid=1"}), "default")

    def test_a_request_without_the_cookie_gets_the_next_route(self):
        routes = [{"name": "save", "path_prefix": "/api/posts", "cookies": ["sid"]},
                  {"name": "guess", "path_prefix": "/api/", "path_ends": ["login"], "cookies": ["sid"]},
                  {"name": "api", "path_prefix": "/api/"}]
        pol = with_routes(*routes)
        for path, name in (("/api/posts", "save"), ("/api/login", "guess")):
            self.assertEqual(route_of(pol, path, headers={"Cookie": "sid=1"}), name)
            self.assertEqual(route_of(pol, path, headers={}), "api")

    def test_which_cookies_the_loader_refuses(self):
        for value, message in (("sid", "a list of cookie names"), ([], "a list"), (None, "a list"), ({}, "a list"),
                               ([""], "a list"), ([5], "a list"), (["sid", None], "a list"),
                               (["*"], "only at the end"), (["a*b"], "only at the end"), (["a**"], "only at the end"),
                               (["sid", "*_id"], "only at the end")):
            with self.subTest(value=value):
                with self.assertRaisesRegex(PolicyError, rf"routes\[0\]: cookies .*{message}"):
                    with_routes({"name": "x", "path_prefix": "/save", "cookies": value})

    def test_which_fields_the_loader_refuses(self):
        for value in ("password", [], None, {}, [""], ["_"], [5], [None], ["password", " "]):
            with self.subTest(value=value):
                with self.assertRaisesRegex(PolicyError, r"routes\[0\]: fields must be a list"):
                    with_routes({"name": "x", "path_ends": ["token"], "fields": value})
        with self.assertRaisesRegex(PolicyError, r"routes\[0\]: fields goes with path_ends"):
            with_routes({"name": "x", "path_prefix": "/token", "fields": ["password"]})

    def test_which_unread_the_loader_refuses(self):
        for value in ("yes", 1, None, []):
            with self.assertRaisesRegex(PolicyError, r"routes\[0\]: unread must be true or false"):
                with_routes({"name": "x", "path_ends": ["token"], "unread": value})
        with self.assertRaisesRegex(PolicyError, r"routes\[0\]: unread goes with path_ends"):
            with_routes({"name": "x", "path_prefix": "/token", "unread": True})
        self.assertFalse(with_routes({"name": "x", "path_prefix": "/token", "unread": False}).routes[0].unread)

    def test_what_the_loader_refuses(self):
        for value in ("login", [], None, {}, [""], ["/"], ["."], [5], [None], ["log*"], ["{id}/login"], ["login?a=1"],
                      ["login", "a#b"], ["/*"], ["*"], ["login/*/x"], ["login*/*"]):
            with self.subTest(value=value):
                with self.assertRaisesRegex(PolicyError, r"routes\[0\]: path_ends"):
                    with_routes({"name": "x", "path_ends": value})


class ScannerPathTests(unittest.TestCase):
    def setUp(self):
        self.engine, _ = engine(template("basic"))

    def keys(self, path, method="POST"):
        return signal_keys(self.engine.decide(req(path, method, ip="")))

    def test_a_sign_in_at_a_path_on_the_scanner_list_is_not_scanning(self):
        for path in ("/wp-login.php", "/blog/wp-login.php", "/WP-Login.php", "/wp-login.php/x"):
            with self.subTest(path=path):
                self.assertNotIn("scanner_path", self.keys(path))

    def test_the_rest_of_the_path_still_counts(self):
        for path in ("/wp-admin/login", "/.git/login", "/wp-content/wp-login.php", "/cgi-bin/login.cgi", "/.env/login"):
            with self.subTest(path=path):
                self.assertEqual(self.engine.policy.route_for(req(path, "POST")).name, "sign-in-guess")
                # A script in /cgi-bin/ that the word list doesn't name is cgi_path, the folder's own signal.
                self.assertIn("cgi_path" if "/cgi-bin/" in path else "scanner_path", self.keys(path))

    def test_without_the_ending_it_counts(self):
        self.assertIn("scanner_path", self.keys("/wp-login.php", "GET"))
        data = template("basic")
        for route in data["routes"]:
            if "wp-login.php" in route.get("path_ends", ()):
                route["path_ends"].remove("wp-login.php")
        self.engine, _ = engine(data)
        self.assertIn("scanner_path", self.keys("/wp-login.php"))


class KnownPathsTests(unittest.TestCase):
    def test_the_list_still_says_which_paths_exist(self):
        data = dict(template("basic"), known_paths=[{"paths": ["/", "/login", "/signup", "/password-reset", "/contact",
                                                               "/shop/login.php"]}])
        eng, _ = engine(data)
        self.assertEqual(eng.policy.warnings(), [])
        self.assertEqual(signal_keys(eng.decide(req("/shop/login.php", "POST"))), set())
        d = eng.decide(req("/other/login.php", "POST"))
        self.assertEqual((d.route, signal_keys(d)), ("sign-in-guess", {"unknown_path"}))


if __name__ == "__main__":
    unittest.main()
