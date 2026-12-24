"""Decisions on whole attack sequences, modeled on a December 2026 attack."""
import copy
import unittest

from oluso.engine import Engine
from oluso.policy import PolicyError, load_policy
from oluso.request import Request
from oluso.trust import Account
from tests.helpers import CHROME_121, chrome_headers, req, rulepack

POLICY = {
    "version": "test-1",
    "mode": "enforce",
    "routes": [
        {"name": "login", "hosts": ["pay.example.com"], "path_prefix": "/api/auth/login", "methods": ["POST"],
         "action": "login"},
        {"name": "sms", "hosts": ["core.example.com"], "path_prefix": "/sms-callback", "action": "sms",
         "kind": "machine", "allow_asns": [16509], "allow_networks": ["192.0.2.10/32"]},
        {"name": "webhooks", "path_prefix": "/api/webhooks", "methods": ["POST"], "action": "create_webhook"},
        {"name": "decoy", "path_prefix": "/admin-old/", "decoy": True},
    ],
    "actions": {
        "default": {"challenge_at": 60, "block_at": 100},
        "login": {
            "challenge_at": 50, "block_at": 90,
            "limits": [
                {"name": "ip-failures", "by": "ip", "outcome": "failure", "max": 5, "window": 900,
                 "verdict": "challenge"},
                {"name": "client-spread", "by": "fingerprint_ips", "outcome": "failure", "max": 8, "window": 3600,
                 "verdict": "block", "flag_ttl": 3600, "min_failure_ratio": 0.6},
                {"name": "account-spread", "by": "target_ips", "outcome": "failure", "max": 5, "window": 3600,
                 "verdict": "challenge"},
            ],
        },
        "create_webhook": {"min_trust": 2, "below_trust": "hold"},
    },
    "global_limits": [
        {"name": "404-spray", "by": "ip", "outcome": "not_found", "max": 20, "window": 600, "verdict": "block",
         "flag_ttl": 3600},
    ],
}


class Clock:
    def __init__(self, now=1_800_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


def engine(policy=None, events=None):
    clock = Clock()
    eng = Engine(load_policy(policy or POLICY), rulepack(), sink=(events.append if events is not None else None),
                 clock=clock)
    return eng, clock


def login(ip, ua_headers, user="ada"):
    return req("/api/auth/login", method="POST", host="pay.example.com", headers=ua_headers, ip=ip,
               body=f'{{"username": "{user}", "password": "guess"}}'), user


class PolicyTests(unittest.TestCase):
    def test_routes_match_host_path_and_method(self):
        policy = load_policy(POLICY)
        self.assertEqual(policy.route_for(req("/api/auth/login", "POST", "pay.example.com")).name, "login")
        self.assertEqual(policy.route_for(req("/api/auth/login", "GET", "pay.example.com")).name, "default")
        # A host no route covers falls back to the path, named in the policy or not, so a sender who chooses the
        # Host header can't step around the sign-in route on an app that answers several names.
        self.assertEqual(policy.route_for(req("/api/auth/login", "POST", "core.example.com")).name, "login")
        self.assertEqual(policy.route_for(req("/api/auth/login", "POST", "other.example.com")).name, "login")
        self.assertEqual(policy.route_for(req("/api/webhooks/1", "POST", "any.example.com")).action, "create_webhook")

    def test_an_unknown_host_gets_the_strictest_route_its_path_matches(self):
        # The sender picks the Host header, so list order must not let them pick the weakest of several routes.
        def routes(*extra, mode="enforce"):
            return load_policy({"version": "v", "mode": mode, "routes": list(extra), "actions": {
                "default": {"challenge_at": 60, "block_at": 100}, "login": {"challenge_at": 40, "block_at": 70}}})

        def fallback(policy):
            return policy.route_for(req("/login", "POST", "made-up.example.net"))

        staging = {"name": "staging", "hosts": ["staging.example.com"], "path_prefix": "/login", "mode": "shadow"}
        live = {"name": "live", "hosts": ["app.example.com"], "path_prefix": "/login"}
        self.assertEqual(fallback(routes(staging, live)).name, "live")
        # A route's own shadow mode stays on the hosts it names.
        eng = Engine(routes(staging), rulepack(), clock=Clock())
        self.assertTrue(eng.decide(req("/login", "POST", "made-up.example.net")).enforced)
        self.assertFalse(eng.decide(req("/login", "POST", "staging.example.com")).enforced)
        # An enforcing route wins in a shadow policy, then a network allow list over none, a person's route over a
        # machine one without a list, and a lower block score.
        self.assertEqual(fallback(routes(dict(live, name="a"), dict(live, name="b", mode="enforce"),
                                         mode="shadow")).name, "b")
        self.assertEqual(fallback(routes(live, dict(live, name="hook", kind="machine",
                                                    allow_networks=["192.0.2.10/32"]))).name, "hook")
        self.assertEqual(fallback(routes(dict(live, name="api", kind="machine"), live)).name, "live")
        self.assertEqual(fallback(routes(live, dict(live, name="sign-in", action="login"))).name, "sign-in")
        self.assertEqual(fallback(routes(live, dict(live, name="twin"))).name, "live")  # a tie keeps list order

    def test_counters_are_scoped_to_the_sites_the_policy_names(self):
        policy = load_policy(dict(POLICY, hosts=["Pay.Example.com."]))
        self.assertEqual(policy.site(req("/", host="pay.example.com")), "pay.example.com")
        self.assertEqual(policy.site(req("/", host="core.example.com")), "core.example.com")
        self.assertEqual(policy.site(req("/", host="a.example.net")), policy.site(req("/", host="b.example.net")))
        self.assertEqual(load_policy({"version": "v"}).site(req("/", host="a.example.net")), "*")
        with self.assertRaises(PolicyError):
            load_policy(dict(POLICY, hosts="pay.example.com"))

    def test_actions_inherit_from_default(self):
        policy = load_policy(POLICY)
        self.assertEqual(policy.action("create_webhook").challenge_at, 60)
        self.assertEqual(policy.action("login").challenge_at, 50)
        self.assertEqual(policy.action("no-such-action").block_at, 100)

    def test_bad_policies_are_refused(self):
        for broken, message in (
            ({"mode": "loud"}, "mode"),
            ({"global_limits": [{"name": "x", "by": "cookie", "max": 1, "window": 1}]}, "by"),
            ({"global_limits": [{"name": "x", "by": "ip", "max": 0, "window": 1}]}, "max"),
            ({"global_limits": [{"name": "x", "by": "ip", "max": 1, "window": 1, "min_failure_ratio": 0.5}]},
             "min_failure_ratio"),
            ({"routes": [{"name": "r", "kind": "robot"}]}, "kind"),
            ({"routes": [{"name": "r", "allow_networks": ["nope"]}]}, "allow_networks"),
            ({"surprise": 1}, "unknown"),
            ({"trusted_networks": ["not-a-network"]}, "trusted_networks"),
            ({"global_limits": [{"name": "x", "by": "all", "max": 5, "window": 60}]}, "one action"),
        ):
            data = copy.deepcopy(POLICY)
            data.update(broken)
            with self.assertRaisesRegex(PolicyError, message):
                load_policy(data)


class CampaignTests(unittest.TestCase):
    def test_rotating_proxy_password_campaign(self):
        # Dec 13: 82 proxy addresses, about 3 tries each, every one with the same Chrome/121 Windows headers.
        eng, clock = engine()
        attacker = chrome_headers(CHROME_121)
        verdicts = []
        for i in range(82):
            ip = f"37.90.{i // 200}.{i % 200 + 1}"
            for _ in range(3):
                request, user = login(ip, attacker, user=f"staff{i % 7}")
                decision = eng.decide(request, target=user)
                verdicts.append(decision.verdict)
                eng.record_outcome(request, decision, 401)
                clock.now += 7
        caught = sum(v != "allow" for v in verdicts)
        self.assertEqual(verdicts[:3], ["allow"] * 3)  # one address alone looks like a forgetful user
        self.assertGreater(caught / len(verdicts), 0.85)
        self.assertEqual(verdicts[-1], "block")

        # A real user on current Chrome, from a fresh address, signs in fine during the campaign.
        request, user = login("37.89.10.20", chrome_headers(), user="ada")
        self.assertEqual(eng.decide(request, target=user).verdict, "allow")

    def test_real_users_who_share_a_browser_and_mistype(self):
        # Most customers run the same current browser, so they share a fingerprint. One in four mistypes once.
        eng, clock = engine()
        verdicts = []
        for i in range(60):
            request, user = login(f"91.112.{i // 200}.{i % 200 + 1}", chrome_headers(), user=f"user{i}")
            decision = eng.decide(request, target=user)
            verdicts.append(decision.verdict)
            eng.record_outcome(request, decision, 401 if i % 4 == 0 else 200)
            clock.now += 30
        self.assertEqual(set(verdicts), {"allow"})

    def test_many_addresses_against_one_account(self):
        eng, clock = engine()
        for i in range(6):
            headers = chrome_headers(**{"Accept-Language": f"en-{i},en;q=0.9"})  # a different client each time
            request, user = login(f"62.58.0.{i + 1}", headers, user="finance-admin")
            decision = eng.decide(request, target=user)
            eng.record_outcome(request, decision, 401)
            clock.now += 60
        request, user = login("62.58.9.9", chrome_headers(), user="finance-admin")
        decision = eng.decide(request, target=user)
        self.assertEqual(decision.verdict, "challenge")
        self.assertIn("account-spread", decision.limits)
        other, user = login("62.58.9.9", chrome_headers(), user="someone-else")
        self.assertEqual(eng.decide(other, target=user).verdict, "allow")

    def test_surge_across_the_whole_endpoint(self):
        # A careful attacker gives every proxy address its own real browser setup, so neither the address nor
        # the fingerprint repeats. The endpoint's failure count still jumps.
        policy = copy.deepcopy(POLICY)
        policy["actions"]["login"]["limits"].append(
            {"name": "login-surge", "by": "all", "outcome": "failure", "max": 20, "window": 600,
             "verdict": "challenge", "min_failure_ratio": 0.7})
        eng, clock = engine(policy)
        verdicts = []
        for i in range(60):
            headers = chrome_headers(**{"Accept-Language": f"en-{i},en;q=0.9"})
            request, user = login(f"37.90.7.{i + 1}", headers, user=f"staff{i}")
            decision = eng.decide(request, target=user)
            verdicts.append(decision.verdict)
            eng.record_outcome(request, decision, 401)
            clock.now += 5
        self.assertEqual(verdicts[:20], ["allow"] * 20)
        self.assertEqual(set(verdicts[20:]), {"challenge"})
        clock.now += 601
        request, user = login("37.89.10.20", chrome_headers(), user="ada")
        self.assertEqual(eng.decide(request, target=user).verdict, "allow")

    def test_one_address_that_keeps_failing(self):
        eng, clock = engine()
        for _ in range(5):
            request, user = login("37.89.10.20", chrome_headers())
            eng.record_outcome(request, eng.decide(request, target=user), 401)
        request, user = login("37.89.10.20", chrome_headers())
        self.assertEqual(eng.decide(request, target=user).verdict, "challenge")
        clock.now += 901
        self.assertEqual(eng.decide(request, target=user).verdict, "allow")

    def test_not_found_spray_then_flagged(self):
        # Dec 13: about 290 guessed API paths from a word list harvested from the frontend.
        eng, clock = engine()
        for i in range(20):
            probe = req(f"/api/v1/guess{i}/", host="pay.example.com", ip="151.210.1.1")
            eng.record_outcome(probe, eng.decide(probe), 404)
            clock.now += 2
        nxt = req("/api/v1/guess-more/", host="pay.example.com", ip="151.210.1.1")
        decision = eng.decide(nxt)
        self.assertEqual(decision.verdict, "block")
        self.assertIn("404-spray", decision.limits)
        clock.now += 700  # the counter window has passed, but the flag holds
        decision = eng.decide(req("/", host="pay.example.com", ip="151.210.1.1"))
        self.assertIn("flagged_actor", [s.key for s in decision.signals])
        self.assertEqual(eng.decide(req("/", host="other.example.com", ip="151.210.1.1")).verdict, "allow")

    def test_own_blocks_are_not_counted(self):
        eng, clock = engine()
        for i in range(30):
            probe = req("/admin-old/login", host="pay.example.com", ip=f"151.210.2.{i}")
            decision = eng.decide(probe)
            self.assertTrue(decision.enforced)
            eng.record_outcome(probe, decision, 404)
        self.assertEqual(eng.store.count("pay.example.com|*|404-spray|151.210.2.1", 600, clock.now), 0)


class SingleRequestTests(unittest.TestCase):
    def test_trusted_networks_skip_every_check(self):
        # The business's own servers call its APIs too; on Dec 12 one internal client failed sign-in 303 times.
        policy = dict(POLICY, trusted_networks=["198.51.100.10/32"])
        eng, _ = engine(policy)
        for _ in range(30):
            own, user = login("198.51.100.10", {"User-Agent": "axios/0.21.4"})
            decision = eng.decide(own, target=user)
            self.assertEqual((decision.verdict, decision.signals, decision.route), ("allow", [], "trusted"))
            eng.record_outcome(own, decision, 401)
        self.assertEqual(eng.decide(req("/.env", ip="198.51.100.10")).verdict, "allow")

    def test_hard_signal_blocks_whatever_the_score(self):
        eng, _ = engine()
        body = '{"url": "https://httpbin.org/redirect-to?url=http://169.254.169.254/latest/meta-data/"}'
        decision = eng.decide(req("/api/webhooks/", method="POST", body=body),
                              account=Account(email="ada@gmail.com", email_verified=True))
        self.assertEqual(decision.verdict, "block")

    def test_decoy_blocks_and_flags_the_address(self):
        eng, _ = engine()
        self.assertEqual(eng.decide(req("/admin-old/", ip="203.0.113.66")).verdict, "block")
        self.assertEqual(eng.decide(req("/", ip="203.0.113.66")).verdict, "block")

    def test_sms_callback_from_the_gateway(self):
        eng, _ = engine()
        callback = req("/sms-callback/", method="POST", host="core.example.com", headers={}, ip="192.0.2.10",
                       asn=16509, body="messageId=1&from=%2B15555550100&text=1")
        decision = eng.decide(callback)
        self.assertEqual(decision.verdict, "allow")
        self.assertEqual(decision.signals, [])

    def test_global_limits_skip_machine_routes(self):
        # One gateway address carries every customer's messages, so a per-address rate limit would cut off the
        # whole service at peak.
        policy = copy.deepcopy(POLICY)
        policy["global_limits"].append({"name": "ip-rate", "by": "ip", "outcome": "any", "max": 120, "window": 60,
                                        "verdict": "challenge"})
        eng, clock = engine(policy)
        for _ in range(300):
            callback = req("/sms-callback/", method="POST", host="core.example.com", headers={}, ip="192.0.2.10")
            decision = eng.decide(callback)
            eng.record_outcome(callback, decision, 404)
            clock.now += 0.1
        self.assertEqual(decision.verdict, "allow")
        self.assertEqual(eng.decide(req("/", host="core.example.com", ip="192.0.2.10")).verdict, "allow")

    def test_sms_callback_from_anywhere_else(self):
        eng, _ = engine()
        forged = req("/sms-callback/", method="POST", host="core.example.com", headers={}, ip="37.89.1.1",
                     asn=64511)
        decision = eng.decide(forged)
        self.assertEqual(decision.verdict, "block")
        self.assertIn("source_not_allowed", [s.key for s in decision.signals])

    def test_disposable_inbox_cannot_create_a_webhook(self):
        # Dec 14: attacker accounts on disposable inboxes created webhooks aimed at internal addresses.
        eng, _ = engine()
        body = '{"url": "https://hooks.example.org/in"}'
        throwaway = Account(email="qa@euploading.com", email_verified=True)
        real = Account(email="ada@gmail.com", email_verified=True)
        held = eng.decide(req("/api/webhooks/", method="POST", body=body), account=throwaway)
        self.assertEqual((held.verdict, held.trust), ("hold", 1))
        self.assertEqual(eng.decide(req("/api/webhooks/", method="POST", body=body), account=real).verdict, "allow")

    def test_shadow_mode_decides_but_does_not_enforce(self):
        eng, _ = engine(dict(POLICY, mode="shadow"))
        decision = eng.decide(req("/.env", headers={"User-Agent": "sqlmap/1.8"}, ip="203.0.113.66"))
        self.assertEqual(decision.verdict, "block")
        self.assertFalse(decision.enforced)

    def test_events_carry_a_reference_and_no_body(self):
        events = []
        eng, _ = engine(events=events)
        decision = eng.decide(req("/inquiry/", method="POST", body="msg=see http://a.b.dnslog.cn"))
        self.assertEqual(events[0]["reference"], decision.reference)
        self.assertEqual(events[0]["verdict"], "block")
        self.assertIn("oob_callback", events[0]["signals"])
        self.assertNotIn("dnslog", str(events[0]))

    def test_new_rule_pack_takes_effect_without_restart(self):
        eng, _ = engine()
        self.assertEqual(eng.decide(req("/", ip="203.0.113.7")).verdict, "allow")
        from oluso.rulepack import load_rulepack
        from tests.helpers import DEFAULT_RULEPACK
        import json
        with open(DEFAULT_RULEPACK) as fh:
            data = json.load(fh)
        data["version"] = "test-next"
        data["blocked_networks"].append({"cidr": "203.0.113.0/24", "reason": "test range"})
        eng.swap(rulepack=load_rulepack(data))
        decision = eng.decide(req("/", ip="203.0.113.7"))
        self.assertEqual((decision.verdict, decision.rulepack), ("block", "oluso-default@test-next"))


class LoneSurrogateTests(unittest.TestCase):
    """JSON can carry half of a surrogate pair on its own (\\ud800), and text holding one can't be encoded or
    hashed. Each becomes a question mark, as the sidecar's API does it, so a client can't make a check fail."""

    def test_half_of_a_pair_becomes_a_question_mark_in_every_text_field(self):
        r = req("/a\udc00", host="app.example.com", headers={"User-Agent": "x\ud800y", "X-\ud800": "1"},
                query="q=\ud800")
        self.assertEqual((r.path, r.query, r.header("user-agent")), ("/a?", "q=?", "x?y"))
        self.assertIn("x-?", r.headers)
        self.assertEqual(Request.build("G\ud800", "a.example.com\ud800", "/").host, "a.example.com?")

    def test_decide_and_record_take_one_in_a_header_a_key_or_a_target(self):
        pol = copy.deepcopy(POLICY)
        pol["keys"] = {"card": {}}
        pol["actions"]["login"]["limits"].append(
            {"name": "card-failures", "by": "card", "outcome": "failure", "max": 2, "window": 600})
        engine = Engine(load_policy(pol), rulepack())
        r = req("/api/auth/login", method="POST", host="pay.example.com",
                headers=chrome_headers(**{"Accept-Language": "en-US\ud800"}), ip="198.51.100.7")
        for _ in range(3):
            decision = engine.decide(r, target="user\ud800", keys={"card": "c\udfff"})
            engine.record_outcome(r, decision, 401, keys={"card": "c\udfff"})
        self.assertIn("card-failures", engine.decide(r, keys={"card": "c?"}).limits)


class BytesBodyTests(unittest.TestCase):
    """Most frameworks hand an app its body as bytes. Request.build takes them and reads them as UTF-8, the way the
    adapters do, so a body passed straight through still gets every body check."""

    def test_a_body_in_bytes_is_read_as_utf8_text(self):
        for body in (b"caf\xc3\xa9", bytearray(b"caf\xc3\xa9"), memoryview(b"caf\xc3\xa9")):
            self.assertEqual(Request.build("POST", "a.example.com", "/", body=body).body, "caf\u00e9")

    def test_bytes_that_arent_utf8_become_replacement_characters(self):
        self.assertEqual(Request.build("POST", "a.example.com", "/", body=b"a\xffb").body, "a\ufffdb")
        self.assertEqual(Request.build("POST", "a.example.com", "/", body=b"\xef\xbb\xbfa").body, "\ufeffa")

    def test_a_body_in_bytes_gets_the_body_checks(self):
        from oluso.signals import request_signals
        r = Request.build("POST", "a.example.com", "/api/auth/login", chrome_headers(**{
            "Content-Type": "application/x-www-form-urlencoded"}), ip="198.51.100.7",
            body=b"username=admin&password=%27+or+1%3D1--")
        self.assertIn("sql_injection", {s.key for s in request_signals(r, rulepack())})


if __name__ == "__main__":
    unittest.main()
