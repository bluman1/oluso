"""The sidecar's check-and-record API and its Envoy mode, through a real server on a free port."""
import base64
import http.client
import json
import os
import threading
import unittest
from unittest import mock

from oluso.challenge import PASS_COOKIE, solve
from oluso.contrib.common import DEFAULTS, MAX_SUBMIT
from oluso.contrib.forward_auth import ENVOY_PREFIX, Sidecar, make_server
from oluso.engine import object_ids
from oluso.request import Request
from oluso.templates import template
from tests.helpers import ROOT, chrome_headers
from tests.test_adapters import POLICY, Base

CLIENT = "198.51.100.7"
API = "/.oluso/api"


class ServerBase(Base):
    settings_extra = {"PROXY": "caddy"}

    def setUp(self):
        super().setUp()
        self.settings = dict(self.settings, TRUSTED_PROXIES=["127.0.0.0/8"], **self.settings_extra)
        self.servers = []
        self.serve()

    def serve(self, policy=None, **extra):
        """A fresh sidecar with these settings, which the calls below go to."""
        if policy is not None:
            with open(self.policy_path, "w") as fh:
                json.dump(policy, fh)
        server = make_server(dict(self.settings, **extra), "127.0.0.1", 0)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        self.servers.append((server, thread))
        self.port, self.sidecar = server.server_address[1], server.sidecar

    def tearDown(self):
        for server, thread in self.servers:
            server.shutdown()
            server.server_close()
            thread.join(5)
        super().tearDown()

    def send(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            response = conn.getresponse()
            return response.status, {k.lower(): v for k, v in response.getheaders()}, response.read()
        finally:
            conn.close()


def policy_with(**changes):
    return dict(json.loads(json.dumps(POLICY)), **changes)


class APITests(ServerBase):
    def api(self, name, data, method="POST", **headers):
        body = data if isinstance(data, (bytes, str)) else json.dumps(data)
        status, sent, answer = self.send(method, f"{API}/{name}", body,
                                         dict({"Content-Type": "application/json"}, **headers))
        return status, json.loads(answer) if answer else None

    def call(self, url="/", method="GET", headers=None, **extra):
        pairs = list((chrome_headers() if headers is None else headers).items())
        return dict({"method": method, "url": url, "host": "app.example.com", "client_ip": CLIENT,
                     "headers": [list(p) for p in pairs]}, **extra)

    def check(self, url="/", method="GET", headers=None, **extra):
        status, answer = self.api("check", self.call(url, method, headers, **extra))
        self.assertEqual(status, 200, answer)
        return answer

    def seen(self, *args, **kwargs):
        """The Request Oluso judged for this check."""
        seen, real = [], self.sidecar.runtime.check
        with mock.patch.object(self.sidecar.runtime, "check",
                               lambda req, **kw: (seen.append((req, kw)), real(req, **kw))[1]):
            self.check(*args, **kwargs)
        return seen[0]

    def decided(self, *args, **kwargs):
        """The Request Oluso judged for this check, and its decision."""
        made, real = [], self.sidecar.runtime.check

        def check(req, **kw):
            made.append((req, real(req, **kw)))
            return made[-1][1]
        with mock.patch.object(self.sidecar.runtime, "check", check):
            self.check(*args, **kwargs)
        return made[0]

    # Check

    def test_an_ordinary_request_is_allowed_and_named(self):
        answer = self.check("/dashboard?tab=1")
        self.assertRegex(answer.pop("reference"), r"^ol_[0-9a-f]{12}$")
        self.assertEqual(answer, {"verdict": "allow", "enforced": True, "stop": False, "record": True})

    def test_a_block_carries_the_answer_to_send(self):
        answer = self.check("/.env", headers={"User-Agent": "sqlmap/1.8"})
        self.assertEqual((answer["verdict"], answer["stop"], answer["record"]), ("block", True, False))
        sent = answer["answer"]
        self.assertEqual(sent["status"], 403)
        self.assertIn(["Content-Type", "application/json"], sent["headers"])
        self.assertEqual(json.loads(sent["body"]), {"error": "Blocked", "reference": answer["reference"]})

    def test_a_policy_that_only_watches_never_stops_a_request(self):
        self.serve(policy_with(mode="shadow"))
        answer = self.check("/.env", headers={"User-Agent": "sqlmap/1.8"})
        self.assertEqual((answer["verdict"], answer["enforced"], answer["stop"], answer["record"]),
                         ("block", False, False, True))
        self.assertNotIn("answer", answer)

    def test_a_person_solves_the_puzzle_through_check_alone(self):
        self.check("/busy")
        stopped = self.check("/busy")
        self.assertEqual((stopped["verdict"], stopped["stop"], stopped["answer"]["status"]), ("challenge", True, 429))
        self.assertEqual(json.loads(stopped["answer"]["body"])["error"], "Challenge")
        page = self.check("/busy", headers=chrome_headers(**{"Sec-Fetch-Mode": "navigate", "Accept": "text/html"}))
        self.assertIn("Checking your browser", page["answer"]["body"])

        fetched = self.check("/.oluso/challenge")
        self.assertEqual((fetched["stop"], fetched["record"], fetched["answer"]["status"]), (True, False, 200))
        puzzle = json.loads(fetched["answer"]["body"])["challenge"]
        solved = json.dumps({"token": puzzle["token"], "answer": solve(puzzle["token"], puzzle["difficulty"])})
        headers = chrome_headers(**{"Content-Type": "application/json"})
        wrong = self.check(puzzle["submit"], "POST", headers, body='{"token": "x", "answer": "1"}')
        self.assertEqual(wrong["answer"]["status"], 403)
        right = self.check(puzzle["submit"], "POST", headers, body=solved, scheme="https")
        self.assertEqual((right["stop"], right["record"], right["answer"]["status"]), (True, False, 200))
        cookie = dict(map(tuple, right["answer"]["headers"]))["Set-Cookie"]
        self.assertIn(f"{PASS_COOKIE}=", cookie)
        self.assertIn("Secure", cookie)
        passed = self.check("/busy", headers=chrome_headers(Cookie=cookie.split(";")[0]))
        self.assertEqual((passed["verdict"], passed["stop"]), ("allow", False))

    def test_the_body_is_checked_as_text_or_as_base64(self):
        body = json.dumps({"q": "1' UNION SELECT username, password FROM users-- "})
        headers = chrome_headers(**{"Content-Type": "application/json"})
        self.assertEqual(self.check("/search", "POST", headers, body='{"q": "shoes"}')["verdict"], "allow")
        self.assertEqual(self.check("/search", "POST", headers, body=body)["verdict"], "block")
        encoded = base64.b64encode(body.encode()).decode()
        self.assertEqual(self.check("/search", "POST", headers, body_base64=encoded, client_ip="198.51.100.9")
                         ["verdict"], "block")

    def test_a_body_over_the_limit_or_cut_short_counts_as_unread(self):
        self.serve(MAX_BODY=1000)
        headers = chrome_headers(**{"Content-Type": "text/plain"})
        whole, _ = self.seen("/n", "POST", headers, body="a" * 1000)
        self.assertEqual((len(whole.body), whole.body_complete), (1000, True))
        over, _ = self.seen("/n", "POST", headers, body="a" * 1001)
        self.assertEqual((over.body, over.body_complete), ("", False))
        accents, _ = self.seen("/n", "POST", headers, body="é" * 501)  # the limit is in bytes
        self.assertFalse(accents.body_complete)
        # A client that cut the body itself still sends the request's own Content-Length.
        # The part that was sent is still checked, and the request counts as unread.
        cut, _ = self.seen("/n", "POST", dict(headers, **{"Content-Length": "5000"}), body="a" * 10)
        self.assertEqual((cut.body, cut.body_complete), ("a" * 10, False))
        unsent, _ = self.seen("/n", "POST", dict(headers, **{"Content-Length": "5000"}))
        self.assertTrue(unsent.body_complete)
        # A chunked request has no Content-Length, so a client that cut its body says so.
        chunked, _ = self.seen("/n", "POST", headers, body="a" * 10, body_complete=False)
        self.assertEqual((chunked.body, chunked.body_complete), ("a" * 10, False))
        nothing, _ = self.seen("/n", "POST", headers, body_complete=False)
        self.assertFalse(nothing.body_complete)
        empty, _ = self.seen("/n", "POST", headers, body="", body_complete=False)
        self.assertFalse(empty.body_complete)
        said_whole, _ = self.seen("/n", "POST", headers, body="a" * 10, body_complete=True)
        self.assertEqual((said_whole.body, said_whole.body_complete), ("a" * 10, True))
        self.assertEqual(self.api("check", self.call("/n", "POST", body="a", body_complete="no"))[0], 400)

    def test_the_part_of_a_cut_body_that_was_sent_is_still_checked(self):
        # PHP rebuilds a form without its files: the text fields are whole, and an attack in them still counts.
        headers = chrome_headers(**{"Content-Type": "application/x-www-form-urlencoded"})
        attack = "q=1%27%20UNION%20SELECT%20username%2C%20password%20FROM%20users--%20"
        self.assertEqual(self.check("/search", "POST", headers, body=attack, body_complete=False)["verdict"], "block")

    def test_a_call_too_large_for_any_allowed_body_gets_a_413(self):
        self.serve(MAX_BODY=1000)
        worst = self.call("/n", "POST", body="\x01" * 1000)  # six bytes each in JSON
        self.assertEqual(self.api("check", worst)[0], 200)
        status, answer = self.api("check", self.call("/n", "POST", body="a" * 400_000))
        self.assertEqual(status, 413)
        self.assertIn("error", answer)

    def test_a_client_still_sending_a_call_too_large_still_gets_the_413(self):
        # The sidecar reads and drops what's still coming before it closes, so the client isn't reset mid-send.
        self.serve(MAX_BODY=1000)
        status, answer = self.api("check", self.call("/n", "POST", body="a" * 8_000_000))
        self.assertEqual(status, 413)
        self.assertIn("error", answer)

    def test_the_caller_names_the_client_whatever_the_headers_say(self):
        headers = chrome_headers(**{"X-Forwarded-For": "192.0.2.50"})
        for ip, read in ((CLIENT, CLIENT), ("127.0.0.1", "127.0.0.1"), ("::ffff:198.51.100.7", CLIENT)):
            with self.subTest(ip=ip):
                req, _ = self.seen("/a%2Fb?next=%2Fhome", "POST", headers, client_ip=ip)
                self.assertEqual((req.ip, req.method, req.path, req.query, req.host),
                                 (read, "POST", "/a%2Fb", "next=%2Fhome", "app.example.com"))

    def test_country_asn_and_scheme_come_from_the_caller_and_not_the_clients_headers(self):
        edge = {"COUNTRY_HEADER": "CF-IPCountry", "ASN_HEADER": "X-ASN"}
        headers = chrome_headers(**{"CF-IPCountry": "BR", "X-ASN": "64500", "X-Forwarded-Proto": "http"})
        named = {"country": "a country name", "asn": 64501, "scheme": "https"}

        def read(ip=CLIENT, **extra):
            req, _ = self.seen("/", headers=headers, client_ip=ip, **extra)
            return req.country, req.asn, req.scheme

        self.serve(**edge)
        self.assertEqual(read(), ("", None, ""))
        self.assertEqual(read("127.0.0.1"), ("", None, ""))  # a trusted proxy's address vouches for nothing either
        self.assertEqual(read(**named), ("a countr", 64501, "https"))
        self.serve(API_TRUST_EDGE_HEADERS=True, **edge)
        self.assertEqual(read(), ("BR", 64500, "http"))
        self.assertEqual(read(**named), ("a countr", 64501, "https"))
        self.assertEqual(read(country="", asn=0), ("", 0, "http"))
        for bad in ("false", 1):
            with self.assertRaisesRegex(ValueError, "API_TRUST_EDGE_HEADERS"):
                Sidecar(dict(self.settings, API_TRUST_EDGE_HEADERS=bad))

    def test_an_auth_check_reads_edge_headers_only_from_a_trusted_proxy(self):
        headers = [("X-Forwarded-Uri", "/"), ("X-Forwarded-For", CLIENT), ("X-Forwarded-Proto", "https"),
                   ("CF-IPCountry", "BR"), ("X-ASN", "64500")]
        for setting in (False, True):
            for peer, read in (("127.0.0.1", (CLIENT, "BR", 64500, "https")),
                               ("192.0.2.9", ("192.0.2.9", "", None, ""))):
                with self.subTest(setting=setting, peer=peer):
                    sidecar = Sidecar(dict(self.settings, COUNTRY_HEADER="CF-IPCountry", ASN_HEADER="X-ASN",
                                           API_TRUST_EDGE_HEADERS=setting))
                    seen = []
                    sidecar.runtime.check = lambda req, **kw: seen.append(req)
                    sidecar.answer("GET", "/auth", headers, peer)
                    self.assertEqual((seen[0].ip, seen[0].country, seen[0].asn, seen[0].scheme), read)

    def test_the_request_is_built_the_way_the_app_received_it(self):
        data = self.call("//admin/x?a=1")
        data["headers"] += [["Cookie", "a=1"], ["X-Twice", "1"], ["X-Twice", "2"]]
        with mock.patch.object(self, "call", lambda *a, **k: data):
            req, _ = self.seen()
        self.assertEqual((req.path, req.query), ("//admin/x", "a=1"))
        self.assertEqual((req.header("x-twice"), req.header("cookie"), req.header("host")),
                         ("1, 2", "a=1", "app.example.com"))

    def test_action_target_keys_and_account_reach_the_decision(self):
        policy = policy_with(keys={"card": {}})
        policy["actions"]["payout"] = {"min_trust": 2, "below_trust": "hold"}
        self.serve(policy, KEY_FIELDS={"card": ["card"]})
        account = {"email": "ada@shop.example", "email_verified": True, "age_days": 3.5}
        _, given = self.seen("/pay", "POST", action="payout", target="ada", keys={"card": "c1"}, account=account)
        self.assertEqual((given["action"], given["target"], given["keys"]), ("payout", "ada", {"card": "c1"}))
        self.assertEqual((given["account"].email_verified, given["account"].age_days), (True, 3.5))
        self.assertEqual(self.check("/pay", "POST", action="payout", account=account)["verdict"], "allow")
        self.assertEqual(self.check("/pay", "POST", action="payout")["verdict"], "hold")
        headers = chrome_headers(**{"Content-Type": "application/json"})
        _, read = self.seen("/pay", "POST", headers, body='{"email": "bo@example.com", "card": "c2"}')
        self.assertEqual((read["target"], read["keys"]), ("bo@example.com", {"card": "c2"}))

    def older(self, name="woocommerce"):
        """A template's policy as it was before the WordPress plugin named these."""
        data = dict(template(name), mode="enforce")
        for action in ("mixed_form", "page_password", "edit_verified"):
            del data["actions"][action]
        del data["outcomes"]["sign_in_failed"]
        data["global_limits"] = [lim for lim in data["global_limits"] if lim.get("outcome") != "sign_in_failed"]
        return data

    def test_a_caller_newer_than_the_policy_names_an_action_to_fall_back_on(self):
        for policy, action in ((self.older(), "login"), (dict(template("woocommerce"), mode="enforce"), "mixed_form")):
            self.serve(policy)
            _, given = self.seen("/", "POST", action="login", prefer_action="mixed_form")
            self.assertEqual(given["action"], action)
        self.assertEqual(self.check("/", "POST", action="login", prefer_action="mixed_form")["verdict"], "block")

    def test_a_form_with_two_uses_meets_the_sign_in_limits_of_an_older_policy(self):
        self.serve(self.older())
        verdicts = [self.check("/", "POST", action="login", prefer_action="mixed_form", target="ada",
                               client_ip=f"198.51.100.{i + 1}")["verdict"] for i in range(20)]
        self.assertIn("challenge", verdicts)
        self.assertLessEqual(verdicts.count("allow"), 15)

    def test_a_sender_kept_from_an_action_gets_the_next_route_and_never_a_looser_one(self):
        """What the WordPress plugin sends for someone who isn't an editor. It can't see which route a request gets."""
        cookie = dict(chrome_headers(**{"Content-Type": "application/json"}),
                      Cookie="wordpress_logged_in_0a1b=ada; wp_woocommerce_session_0a1b=t_1")
        barred = {"not_actions": ["edit", "edit_verified"]}
        enforced = dict(template("woocommerce"), mode="enforce")
        by_path = dict(enforced, routes=[{k: v for k, v in route.items() if k != "cookies"}
                                         for route in enforced["routes"]])  # as the first WordPress template had them
        own = dict(enforced, routes=[{"name": "save-book", "path_prefix": "/wp-json/wp/v2/book", "action": "edit",
                                      "methods": ["POST"], "cookies": ["wordpress_logged_in_*"]},
                                     {"name": "shoppers-book", "path_prefix": "/wp-json/wp/v2/book/9",
                                      "action": "save_card", "cookies": ["wp_woocommerce_session_*"]},
                                     {"name": "coupon", "path_prefix": "/wp-json/wp/v2/coupon", "action": "checkout"}]
                   + enforced["routes"])
        climbs = "/%252e%252e/%252e%252e/%252e%252e/jwt-auth/v1/token"
        for name, policy, path, action in (
                ("a post", enforced, "/wp-json/wp/v2/posts/12", "default"),
                ("another spelling", enforced, "/wp-json/WP/v2//%70osts/12", "default"),
                ("the classic editor", enforced, "/wp-admin/post.php", "default"),
                ("a policy that goes by the path", by_path, "/wp-json/wp/v2/posts/12", "default"),
                ("a custom post type", own, "/wp-json/wp/v2/book/7", "default"),
                ("a stricter route behind it", own, "/wp-json/wp/v2/book/9", "save_card"),
                ("an action of the site's own", own, "/wp-json/wp/v2/coupon", None),
                ("a sign-in", enforced, "/wp-json/wp/v2/login", None),
                ("a sign-in past an editor's address", enforced, "/wp-json/wp/v2/posts" + climbs, None),
                ("a sign-in in the shop", enforced, "/my-account/wp/v2/posts", None),
                ("a checkout", enforced, "/checkout/wp/v2/x", None),
                ("a call from a page", enforced, "/wp-admin/admin-ajax.php", None)):
            with self.subTest(name=name):
                self.serve(policy)
                body = json.dumps({"username": "ada", "password": "x"})
                sent, decision = self.decided(path, "POST", cookie, body=body, **barred)
                self.assertEqual(decision.action, action or self.sidecar.runtime.engine.policy.route_for(sent).action)
                self.assertNotIn(decision.action, barred["not_actions"])
                self.assertEqual(sent.cookie("wordpress_logged_in_0a1b"), "ada")  # session limits still count by it
        self.serve(enforced)
        sql = json.dumps({"content": "id = 1 UNION SELECT password FROM users"})
        for more, verdict in (({}, "allow"), (barred, "block"), ({"not_actions": []}, "allow"),
                              ({"not_actions": None}, "allow"), (dict(barred, action="edit"), "allow")):
            with self.subTest(more=more):  # the last is an app that names the action itself
                self.assertEqual(self.check("/wp-json/wp/v2/posts/12", "POST", cookie, body=sql, client_ip="192.0.2.9",
                                            **more)["verdict"], verdict)

    def test_a_sender_kept_from_an_action_gets_the_next_routes_mode_as_well(self):
        """An editors' route left in shadow mode doesn't leave everyone else unchecked."""
        cookie = dict(chrome_headers(**{"Content-Type": "application/json"}), Cookie="wordpress_logged_in_0a1b=ada")
        enforced = dict(template("woocommerce"), mode="enforce")
        self.serve(dict(enforced, routes=[{"name": "watched-edit", "path_prefix": "/wp-json/wp/v2/posts",
                                           "action": "edit", "mode": "shadow"}] + enforced["routes"]))
        sql = json.dumps({"content": "id = 1 UNION SELECT password FROM users"})
        for more, seen in (({"not_actions": ["edit", "edit_verified"]}, ("block", True, True)),
                           ({}, ("allow", False, False))):
            with self.subTest(more=more):
                answer = self.check("/wp-json/wp/v2/posts/12", "POST", cookie, body=sql, client_ip="192.0.2.9", **more)
                self.assertEqual((answer["verdict"], answer["enforced"], answer["stop"]), seen)

    def test_a_sender_kept_from_an_action_still_meets_the_sign_in_limits(self):
        self.serve(dict(template("woocommerce"), mode="enforce"))
        for path in ("/wp-json/wp/v2/login", "/wp-json/wp/v2/x/%252e%252e/%252e%252e/%252e%252e/jwt-auth/v1/token"):
            with self.subTest(path=path):
                body = json.dumps({"username": "ada", "password": "x"})
                headers = chrome_headers(**{"Content-Type": "application/json"})
                verdicts = [self.check(path, "POST", headers, body=body, client_ip=f"198.51.100.{i + 1}", target="ada",
                                       not_actions=["edit", "edit_verified"])["verdict"] for i in range(20)]
                self.assertIn("challenge", verdicts)

    def test_malformed_calls_get_a_400(self):
        good = self.call()
        bad = [b"{", b"[]", b"\xff", b"[" * 100_000]
        for name in ("method", "url", "client_ip"):
            bad += [{k: v for k, v in good.items() if k != name}, dict(good, **{name: 5}), dict(good, **{name: ""})]
        bad += [dict(good, **change) for change in (
            {"client_ip": "someone"}, {"url": "login"}, {"headers": {"A": "b"}}, {"headers": [["A"]]}, {"headers": [["A", 1]]},
            {"headers": [["A", "b", "c"]]}, {"headers": ["AB"]}, {"body": "a", "body_base64": "YQ=="}, {"body": 5},
            {"body_base64": "not base64!"}, {"action": 5}, {"prefer_action": 5}, {"target": []},
            {"not_actions": "edit"}, {"not_actions": {"edit": 1}}, {"not_actions": ["edit", 5]}, {"host": 5}, {"keys": ["card"]},
            {"country": 5}, {"asn": -1}, {"asn": "64500"}, {"asn": True}, {"asn": 1.5}, {"scheme": "ftp"},
            {"scheme": ""}, {"scheme": 5}, {"account": "ada"}, {"account": {"emial": "a"}}, {"account": {"email_verified": "yes"}},
            {"account": {"age_days": True}}, {"account": {"age_days": "3"}}, {"account": {"email": 5}})]
        for data in bad:
            with self.subTest(data=str(data)[:80]):
                status, answer = self.api("check", data)
                self.assertEqual((status, list(answer)), (400, ["error"]))
        empty = dict(good, body=None, body_base64=None, action=None, target=None, keys=None, account=None, country=None,
                     asn=None, scheme=None)
        self.assertEqual(self.api("check", empty)[0], 200)

    def test_other_methods_and_paths(self):
        for name in ("check", "record"):
            self.assertEqual(self.api(name, "", method="GET")[0], 405)
            self.assertEqual(self.api(name, "{}", method="PUT")[0], 405)
        self.assertEqual(self.api("other", {})[0], 404)

    def test_forward_auth_answers_on_the_same_port(self):
        headers = chrome_headers(**{"X-Forwarded-Uri": "/x", "X-Forwarded-Method": "GET", "X-Forwarded-For": CLIENT})
        self.assertEqual(self.send("GET", "/auth", headers=headers)[0], 200)
        # A path that only normalizes to the API is a forwarded request, never an API call.
        for path in ("/auth/..%2f.oluso/api/check", "/.oluso/api#/check", "/.oluso/api/check#"):
            with self.subTest(path=path):
                self.assertIn(self.send("POST", path, json.dumps(self.call()))[0], (400, 404))

    def test_a_failure_inside_oluso_lets_the_request_through_or_answers_503(self):
        open_answer = {"reference": None, "verdict": "allow", "enforced": False, "stop": False, "record": False}
        for name in ("decide", "issue_challenge"):
            url = "/.oluso/challenge" if name == "issue_challenge" else "/"
            self.serve()
            with mock.patch.object(self.sidecar.runtime.engine, name, side_effect=RuntimeError("bug")):
                with self.assertLogs("oluso", "ERROR"):
                    self.assertEqual(self.check(url), open_answer)
            self.serve(FAIL_OPEN=False)
            with mock.patch.object(self.sidecar.runtime.engine, name, side_effect=RuntimeError("bug")):
                with self.assertLogs("oluso", "ERROR"):
                    status, answer = self.api("check", self.call(url))
            self.assertEqual((status, list(answer)), (503, ["error"]))

    # Record

    def record(self, reference, status=200, **extra):
        return self.api("record", dict({"reference": reference, "status": status}, **extra))

    def test_recorded_failures_trip_a_limit(self):
        for _ in range(2):
            answer = self.check("/login", "POST")
            self.assertEqual(answer["verdict"], "allow")
            self.assertEqual(self.record(answer["reference"], 401), (204, None))
        self.assertEqual(self.check("/login", "POST")["verdict"], "block")

    def test_an_outcome_counts_when_the_status_cant_tell(self):
        for _ in range(2):
            self.record(self.check("/login", "POST")["reference"], 200, outcome="failure")
        self.assertEqual(self.check("/login", "POST")["verdict"], "block")

    def test_a_caller_newer_than_the_policy_names_an_outcome_to_fall_back_on(self):
        for policy, path, limit in ((self.older(), "/members/login", "login-ip-failures"),
                                    (dict(template("woocommerce"), mode="enforce"), "/wp-admin/admin-ajax.php",
                                     "sign-in-failures-ip")):
            with self.subTest(path=path):
                self.serve(policy)
                now, limits = self.sidecar.runtime.clock(), []
                real = self.sidecar.runtime.check
                for i in range(11):  # one every four seconds, under the pace limit, each answered 200
                    clock = lambda at=now + 4 * i: at  # noqa: E731
                    self.sidecar.runtime.clock = self.sidecar.runtime.engine.clock = clock
                    with mock.patch.object(self.sidecar.runtime, "check",
                                           lambda req, **kw: limits.append(real(req, **kw)) or limits[-1]):
                        answer = self.check(path, "POST")
                    if answer["record"]:
                        self.assertEqual(self.record(answer["reference"], outcome="failure",
                                                     prefer_outcome="sign_in_failed"), (204, None))
                self.assertEqual((limits[-2].limits, limits[-1].limits), ([], [limit]))

    def test_an_unknown_outcome_is_logged_and_ignored(self):
        reference = self.check("/login", "POST")["reference"]
        with self.assertLogs("oluso", "WARNING") as logged:
            self.assertEqual(self.record(reference, outcome="nonsense")[0], 204)
        self.assertIn("nonsense", logged.output[0])

    def test_keys_learned_while_answering_count(self):
        policy = policy_with(keys={"card": {}}, outcomes={"declined": "failure"})
        policy["actions"]["pay"] = {"limits": [{"name": "card-declines", "by": "card", "outcome": "declined",
                                                "max": 1, "window": 600, "verdict": "block"}]}
        self.serve(policy)
        self.record(self.check("/orders/5/pay", "POST")["reference"], 402, outcome="declined", keys={"card": "c1"})
        self.assertEqual(self.check("/orders/5/pay", "POST", keys={"card": "c2"})["verdict"], "allow")
        self.assertEqual(self.check("/orders/5/pay", "POST", keys={"card": "c1"})["verdict"], "block")

    def test_a_reference_is_recorded_once_and_only_when_check_asked(self):
        reference = self.check()["reference"]
        self.assertEqual(self.record(reference)[0], 204)
        blocked = self.check("/.env", headers={"User-Agent": "sqlmap/1.8"})["reference"]
        for unknown in (reference, blocked, "ol_000000000000"):
            self.assertEqual(self.record(unknown), (404, {"error": "unknown reference"}))

    def test_a_malformed_record_gets_a_400_and_keeps_the_reference(self):
        reference = self.check()["reference"]
        for data in (b"{", {"status": 200}, {"reference": reference}, {"reference": 5, "status": 200},
                     {"reference": reference, "status": "200"}, {"reference": reference, "status": True},
                     {"reference": reference, "status": 99}, {"reference": reference, "status": 200, "outcome": 5},
                     {"reference": reference, "status": 200, "keys": []}):
            with self.subTest(data=data):
                self.assertEqual(self.api("record", data)[0], 400)
        self.assertEqual(self.record(reference)[0], 204)

    def test_a_checked_request_expires(self):
        now = [1000.0]
        self.serve(RECORD_TTL=60)
        with mock.patch.object(self.sidecar.runtime, "clock", lambda: now[0]):
            first, second = self.check()["reference"], self.check()["reference"]
            now[0] += 59
            self.assertEqual(self.record(first)[0], 204)
            now[0] += 2
            self.assertEqual(self.record(second)[0], 404)
            self.check()
            self.assertEqual(len(self.sidecar.checked), 1)

    def test_the_oldest_checked_request_goes_first_when_memory_is_full(self):
        self.serve(RECORD_MAX=2)
        references = [self.check()["reference"] for _ in range(3)]
        self.assertEqual([self.record(r)[0] for r in references], [404, 204, 204])

    def test_a_remembered_request_drops_its_body_and_keeps_the_records_it_named(self):
        headers = chrome_headers(**{"Content-Type": "application/json"})
        body = json.dumps({"order_id": 7, "note": "x" * 50_000, "variables": {"userId": "42", "b": 1}})
        reference = self.check("/n/3", "POST", headers, body=body)["reference"]
        kept, _ = self.sidecar.checked.take(reference, 0)
        self.assertLess(len(kept.body), 100)
        self.assertEqual(object_ids(kept), object_ids(Request.build("POST", "h", "/n/3", headers, body=body)))
        self.assertEqual(object_ids(kept), ["3/7/42"])

    def test_record_settings_are_checked(self):
        for bad in ({"RECORD_TTL": 0}, {"RECORD_MAX": 0}, {"RECORD_MAX": "many"}, {"API_TOKEN": 5}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                Sidecar(dict(self.settings, **bad))

    # Auth

    def test_a_token_is_required_once_set(self):
        self.serve(API_TOKEN="tökén")
        good = "Bearer " + "tökén".encode().decode("latin-1")
        for name, data in (("check", self.call()), ("record", {"reference": "ol_0", "status": 200})):
            for headers in ({}, {"Authorization": "Bearer wrong"}, {"Authorization": "tok"},
                            {"Authorization": good.replace("Bearer", "Basic")}):
                status, answer = self.api(name, data, **headers)
                self.assertEqual((status, list(answer)), (401, ["error"]))
        self.assertEqual(self.api("check", self.call(), Authorization=good)[0], 200)
        with mock.patch.dict(os.environ, {"OLUSO_API_TOKEN": "from the environment"}):
            self.serve()
        self.assertEqual(self.api("check", self.call())[0], 401)
        self.assertEqual(self.api("check", self.call(), Authorization="Bearer from the environment")[0], 200)

    def test_a_large_call_without_the_token_still_hears_401(self):
        self.serve(API_TOKEN="token")
        self.assertEqual(self.api("check", self.call(body="a" * 900_000))[0], 401)

    def test_an_address_others_can_reach_needs_a_token(self):
        for host in ("0.0.0.0", ""):
            with self.assertRaisesRegex(ValueError, "API_TOKEN"):
                make_server(self.settings, host, 0)
        make_server(dict(self.settings, API_TOKEN="token"), "0.0.0.0", 0).server_close()
        make_server(self.settings, "localhost", 0).server_close()


class EnvoyTests(ServerBase):
    settings_extra = {"PROXY": "envoy"}

    def ask(self, uri, method="GET", body=None, headers=None, partial="false", prefix="/.oluso/envoy", **extra):
        """What Envoy's ext_authz filter sends: the request's own method and headers, the path behind path_prefix,
        and the body it buffered."""
        sent = dict(chrome_headers() if headers is None else headers, Host="app.example.com", **{
            "X-Forwarded-For": CLIENT, "X-Forwarded-Proto": "https", "X-Request-Id": "8f3c",
            "X-Envoy-Auth-Partial-Body": partial, "X-Envoy-External-Address": CLIENT})
        return self.send(method, prefix + uri, body, dict(sent, **extra))

    def seen(self, *args, **kwargs):
        seen, real = [], self.sidecar.runtime.check
        with mock.patch.object(self.sidecar.runtime, "check",
                               lambda req, **kw: (seen.append((req, kw)), real(req, **kw))[1]):
            answer = self.ask(*args, **kwargs)
        self.assertEqual(len(seen), 1, answer)
        return seen[0]

    def test_the_request_comes_from_the_request_line(self):
        req, _ = self.seen("/a%2Fb?x=%2F", "DELETE", **{"X-Forwarded-Uri": "/harmless", "X-Original-URI": "/harmless",
                                                        "X-Forwarded-Host": "evil.example"})
        self.assertEqual((req.method, req.host, req.path, req.query, req.ip, req.scheme),
                         ("DELETE", "app.example.com", "/a%2Fb", "x=%2F", CLIENT, "https"))
        self.assertFalse(any(name.startswith("x-envoy-") for name in req.headers))
        self.assertEqual(self.seen("//admin")[0].path, "//admin")

    def test_allow_block_and_challenge(self):
        status, headers, _ = self.ask("/dashboard")
        self.assertEqual(status, 200)
        self.assertTrue(headers["x-oluso-reference"].startswith("ol_"))
        status, _, body = self.ask("/.env", headers={"User-Agent": "sqlmap/1.8"})
        self.assertEqual((status, json.loads(body)["error"]), (403, "Blocked"))
        self.ask("/busy")
        status, _, body = self.ask("/busy")
        self.assertEqual((status, json.loads(body)["error"]), (429, "Challenge"))

    def test_the_body_is_checked(self):
        headers = chrome_headers(**{"Content-Type": "application/json"})
        self.assertEqual(self.ask("/search", "POST", '{"q": "shoes"}', headers)[0], 200)
        attack = json.dumps({"q": "1' UNION SELECT username, password FROM users-- ", "pad": "x" * MAX_SUBMIT})
        self.assertEqual(self.ask("/search", "POST", attack, headers)[0], 403)
        _, given = self.seen("/login", "POST", '{"email": "ada@example.com"}', headers)
        self.assertEqual(given["target"], "ada@example.com")

    def test_a_partial_or_oversized_body_counts_as_unread(self):
        self.serve(MAX_BODY=1000)
        for body, partial in (("a" * 1000, "true"), ("a" * 200_000, "false")):
            req, _ = self.seen("/n", "POST", body, partial=partial)
            self.assertEqual((req.body, req.body_complete), ("", False))
        req, _ = self.seen("/n", "POST", "a" * 1000)
        self.assertEqual((len(req.body), req.body_complete), (1000, True))

    def test_a_person_solves_the_puzzle_on_the_routed_challenge_path(self):
        self.ask("/busy")
        puzzle = json.loads(self.ask("/busy")[2])["challenge"]
        answer = json.dumps({"token": puzzle["token"], "answer": solve(puzzle["token"], puzzle["difficulty"])})
        headers = chrome_headers(**{"Content-Type": "application/json"})
        # A client can name any host in X-Forwarded-Host; Envoy doesn't set it, so it isn't read.
        status, sent, _ = self.ask(puzzle["submit"], "POST", answer, headers, prefix="",
                                   **{"X-Forwarded-Host": "evil.example"})
        self.assertEqual(status, 200)
        cookie = sent["set-cookie"].split(";")[0]
        self.assertEqual(self.ask("/busy", headers=chrome_headers(Cookie=cookie))[0], 200)

    def test_no_spelling_of_a_path_gets_past_the_checks(self):
        # Envoy lets a request on when the sidecar answers 200, so in a check the challenge path is a request like
        # any other, and a path that climbs out of the prefix never reaches the page or the API.
        scanner = {"User-Agent": "sqlmap/1.8"}
        for uri in ("/.oluso/Challenge", "/x/../.oluso/challenge", "/../challenge/page", "/../api/check"):
            with self.subTest(uri=uri):
                self.assertIn(self.ask(uri, headers=scanner)[0], (403, 429))

    def test_any_method_gets_a_verdict(self):
        self.assertEqual(self.ask("/.env", "PROPFIND", headers={"User-Agent": "sqlmap/1.8"})[0], 403)
        self.assertEqual(self.ask("/dashboard", "REPORT")[0], 200)

    def test_a_call_without_the_prefix_names_no_request(self):
        status, _, body = self.ask("/dashboard", prefix="")
        self.assertEqual(status, 400)
        self.assertIn("path_prefix", json.loads(body)["error"])

    def test_the_documented_config_matches_the_code(self):
        for name in ("docs/adapters.md", "scripts/proxy-check/cfg/envoy.yaml"):
            with open(os.path.join(ROOT, name), encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn(f"path_prefix: {ENVOY_PREFIX}\n", text)
            self.assertIn(f"max_request_bytes: {DEFAULTS['MAX_BODY']}\n", text)


if __name__ == "__main__":
    unittest.main()
