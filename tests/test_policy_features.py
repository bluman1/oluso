"""Policy features for many kinds of site: action names, wildcard hosts, path parameters, failure statuses,
surge limits, and flags that don't lock out everyone behind a shared address or client."""
import unittest

from oluso.engine import Engine
from oluso.policy import PolicyError, load_policy
from tests.helpers import CHROME_159, chrome_headers, req, rulepack

BASE = {"version": "v", "mode": "enforce", "actions": {"default": {"challenge_at": 60, "block_at": 100}}}
SAFARI = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 "
          "Safari/605.1.15")


def policy(**extra):
    data = dict(BASE, **extra)
    data["actions"] = dict(BASE["actions"], **extra.get("actions", {}))
    return load_policy(data)


class Clock:
    def __init__(self, now=1_800_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


def engine(pol):
    clock = Clock()
    return Engine(pol, rulepack(), clock=clock), clock


def safari_headers():
    return {"User-Agent": SAFARI, "Accept": "*/*", "Accept-Language": "en-GB,en;q=0.9",
            "Accept-Encoding": "gzip, deflate, br", "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors",
            "Sec-Fetch-Dest": "empty"}


def signal_keys(decision):
    return {s.key for s in decision.signals}


def message(text, **headers):
    import json
    return req("/api/support/messages", "POST", headers=dict(chrome_headers(**{"Content-Type": "application/json"}),
                                                              **headers), body=json.dumps({"message": text}))


class SitePathTests(unittest.TestCase):
    def test_a_scanner_path_the_site_declares_as_a_route_is_its_own(self):
        pol = policy(routes=[{"name": "wp-login", "path_prefix": "/wp-login.php", "methods": ["POST"]},
                             {"name": "wp-admin", "path_prefix": "/wp-admin/"}])
        eng, _ = engine(pol)
        for path, method in (("/wp-login.php", "POST"), ("/wp-admin/edit.php", "GET"), ("/wp-admin", "GET")):
            with self.subTest(path=path):
                self.assertNotIn("scanner_path", signal_keys(eng.decide(req(path, method))))
        for path in ("/.env", "/wp-admin/.git/config", "/wp-includes/x.php"):
            with self.subTest(path=path):
                self.assertIn("scanner_path", signal_keys(eng.decide(req(path))))
        plain, _ = engine(policy())
        self.assertIn("scanner_path", signal_keys(plain.decide(req("/wp-login.php", "POST"))))


class InternalUrlTests(unittest.TestCase):
    def test_a_private_address_mentioned_in_a_sentence_is_soft(self):
        eng, _ = engine(policy())
        decision = eng.decide(message("My app at http://localhost:3000 shows a blank page, and so does "
                                      "http://192.168.1.20:8080/admin"))
        self.assertNotIn("internal_url", signal_keys(decision))
        self.assertIn("internal_url_mention", signal_keys(decision))
        self.assertEqual(decision.verdict, "allow")

    def test_a_private_address_a_fetcher_would_read_is_still_hard(self):
        eng, _ = engine(policy())
        for text in ("http://10.0.0.5/x", "  http://10.0.0.5/x", "notes\nhttp://10.0.0.5/x",
                     "http://example.com/go?to=http://10.0.0.5/x"):
            with self.subTest(text=text):
                self.assertIn("internal_url", signal_keys(eng.decide(message(text))))
        for query in ("url=%20http://10.0.0.5/x", "url=+http://10.0.0.5/x", "next=see%20http://10.0.0.5/x"):
            with self.subTest(query=query):
                request = req("/api/import", query=query)
                key = "internal_url_mention" if query.startswith("next=see") else "internal_url"
                self.assertIn(key, signal_keys(eng.decide(request)))

    def test_a_mention_softens_only_loopback_private_addresses_localhost_and_service_names(self):
        eng, _ = engine(policy())
        for text in ("see http://127.0.0.1:8000/", "at http://[::1]:3000", "on http://10.1.2.3/", "at http://db:5432",
                     "on http://app.localhost:3000/", "at file:///tmp/report.html"):
            with self.subTest(text=text):
                found = signal_keys(eng.decide(message(text)))
                self.assertIn("internal_url_mention", found)
                self.assertNotIn("internal_url", found)
        # A wildcard DNS name can point at a metadata service, and an internal name at anything. A file:// URL
        # with a host is a network share on Windows.
        for text in ("see http://169.254.169.254.nip.io/latest", "at http://api.svc.cluster.local/",
                     "or http://kubernetes.default.svc/api", "via http://[fe80::1]/", "on http://100.64.0.9/",
                     "at file://fileserver/share/report.html", "at file:////fileserver/share/report.html"):
            with self.subTest(text=text):
                self.assertIn("internal_url", signal_keys(eng.decide(message(text))))
        # A pack without the metadata names in internal_hostnames still never softens one.
        from oluso.rulepack import load_rulepack
        bare = Engine(policy(), load_rulepack({"name": "bare", "version": "1"}))
        self.assertIn("internal_url", signal_keys(bare.decide(message("see http://metadata:80/computeMetadata"))))

    def test_cloud_metadata_and_ssrf_only_schemes_are_hard_anywhere(self):
        eng, _ = engine(policy())
        for text in ("try http://169.254.169.254/latest/meta-data please", "see http://metadata.google.internal/",
                     "or gopher://example.com:70/_x", "or http://[fd00:ec2::254]/latest",
                     "and http://100.100.100.200/latest/meta-data"):
            with self.subTest(text=text):
                self.assertIn("internal_url", signal_keys(eng.decide(message(text))))

    def test_an_action_that_fetches_urls_treats_a_mention_as_hard(self):
        pol = policy(routes=[{"name": "render", "path_prefix": "/api/support/messages", "action": "render"}],
                     actions={"render": {"fetches_urls": True}})
        eng, _ = engine(pol)
        self.assertIn("internal_url", signal_keys(eng.decide(message("<img src=x> see http://localhost:3000"))))


class ActionNameTests(unittest.TestCase):
    def test_check_warns_about_a_route_whose_action_has_no_settings(self):
        import contextlib, io, json, os, tempfile
        from oluso.__main__ import main
        pol = policy(routes=[{"name": "sign-in", "path_prefix": "/login", "action": "loign"}])
        self.assertEqual(pol.action("loign").name, "default")  # it still loads, on default's settings
        self.assertIn("loign", " ".join(pol.warnings()))
        self.assertEqual(policy(routes=[{"name": "sign-in", "path_prefix": "/login"}]).warnings(), [])
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump(dict(BASE, routes=[{"name": "sign-in", "path_prefix": "/login", "action": "loign"}]), fh)
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                main(["check", "--policy", fh.name])
        finally:
            os.unlink(fh.name)
        self.assertIn("warning: route sign-in: action loign", out.getvalue())


class HostAndPathTests(unittest.TestCase):
    def test_a_wildcard_host_covers_every_subdomain_as_one_site(self):
        pol = policy(routes=[{"name": "tenant", "hosts": ["*.Example.com"], "path_prefix": "/login"},
                             {"name": "apex", "hosts": ["example.com"], "path_prefix": "/about"}])
        self.assertEqual(pol.route_for(req("/login", host="acme.example.com")).name, "tenant")
        self.assertEqual(pol.route_for(req("/login", host="a.b.example.com")).name, "tenant")
        # The sender picks the Host header, so a path a route names on one host is covered on the others too.
        self.assertEqual(pol.route_for(req("/about", host="acme.example.com")).name, "apex")
        # Subdomains share one site, so a sender can't reset a counter by inventing a new one.
        self.assertEqual(pol.site(req("/", host="acme.example.com")), "*.example.com")
        self.assertEqual(pol.site(req("/", host="zz9.example.com")), "*.example.com")
        self.assertEqual(pol.site(req("/", host="example.com")), "example.com")
        self.assertEqual(pol.site(req("/", host="example.net")), "*other")
        self.assertEqual(pol.site(req("/", host="badexample.com")), "*other")
        with self.assertRaisesRegex(PolicyError, "hosts"):
            policy(hosts=["api.*.example.com"])

    def test_a_path_parameter_matches_one_segment(self):
        pol = policy(routes=[{"name": "pay", "path_prefix": "/api/orders/{id}/pay", "methods": ["POST"]}])
        route = pol.routes[0]
        for path in ("/api/orders/42/pay", "/API/Orders/ord_9f2/pay/", "/api/orders/42/pay/confirm"):
            self.assertTrue(route.matches(req(path, "POST")), path)
        for path in ("/api/orders/42/refund", "/api/orders/pay", "/api/orders/42/7/pay"):
            self.assertFalse(route.matches(req(path, "POST")), path)
        self.assertTrue(route.matches_literally(req("/api/orders/42/pay", "POST")))
        self.assertFalse(route.matches_literally(req("/api//orders/42/pay", "POST")))
        self.assertFalse(route.matches_literally(req("/API/orders/42/pay", "POST")))

    def test_an_encoded_slash_cant_move_a_request_off_a_path_parameter_route(self):
        # A router that splits the path before decoding it reads a%2fb as one segment, so this still reaches the
        # order's pay handler there.
        pol = policy(routes=[{"name": "pay", "path_prefix": "/api/orders/{id}/pay", "methods": ["POST"]}])
        eng, _ = engine(pol)
        for path in ("/api/orders/a%2fb/pay", "/api/orders/a%252Fb/pay", "/api/orders/a%5cb/pay",
                     "/api/orders/a\\b/pay"):
            with self.subTest(path=path):
                self.assertEqual(pol.route_for(req(path, "POST")).name, "pay")
                self.assertFalse(pol.routes[0].matches_literally(req(path, "POST")))
                self.assertIn("path_variant", [s.key for s in eng.decide(req(path, "POST")).signals])
        self.assertEqual(pol.route_for(req("/api/orders/42/7/pay", "POST")).name, "default")

    def test_when_the_two_readings_of_a_path_pick_different_routes_the_stricter_wins(self):
        # A decoding router sends /u/a%2fb/pay to /u/a/b/pay; a raw-path router sends it to /u/{id}/pay. Oluso
        # can't tell which one the app is, so list order mustn't let the sender pick the laxer route.
        actions = {"strict": {"challenge_at": 20, "block_at": 40}}
        lax_param = {"name": "lax-param", "path_prefix": "/u/{id}/pay"}
        strict_literal = {"name": "strict-literal", "path_prefix": "/u/a/b/pay", "action": "strict"}
        pol = policy(routes=[lax_param, strict_literal], actions=actions)
        self.assertEqual(pol.route_for(req("/u/a%2fb/pay")).name, "strict-literal")
        lax_literal = {"name": "lax-literal", "path_prefix": "/u/a/b/pay"}
        strict_param = {"name": "strict-param", "path_prefix": "/u/{id}/pay", "action": "strict"}
        pol = policy(routes=[lax_literal, strict_param], actions=actions)
        self.assertEqual(pol.route_for(req("/u/a%2fb/pay")).name, "strict-param")
        self.assertEqual(pol.route_for(req("/u/a/b/pay")).name, "lax-literal")  # one reading, list order

    def test_a_named_host_still_gets_the_route_its_path_matches_on_another_host(self):
        # One app often answers several names, so naming a host somewhere doesn't make it a different app.
        pol = policy(hosts=["api.example.com", "cms.example.com"], routes=[
            {"name": "sign-in", "hosts": ["app.example.com"], "path_prefix": "/login", "action": "login"},
            {"name": "assets", "hosts": ["*.example.com"], "path_prefix": "/static"},
            {"name": "trap", "hosts": ["www.example.com"], "path_prefix": "/admin", "decoy": True}],
            actions={"login": {"challenge_at": 40, "block_at": 70}})
        for host in ("evil.example.com", "api.example.com", "made-up.example.net"):
            with self.subTest(host=host):
                self.assertEqual(pol.route_for(req("/login", "POST", host)).name, "sign-in")
        # A decoy is a path that host doesn't serve, and another host the policy names may serve it for real.
        self.assertEqual(pol.route_for(req("/admin", host="cms.example.com")).name, "default")
        self.assertEqual(pol.route_for(req("/admin", host="evil.example.com")).name, "default")
        self.assertEqual(pol.route_for(req("/admin", host="made-up.example.net")).name, "trap")


class OutcomeTests(unittest.TestCase):
    POLICY = dict(
        routes=[{"name": "sign-in", "path_prefix": "/login", "methods": ["POST"], "action": "login"}],
        actions={"login": {"failure_statuses": [400, 401], "limits": [
            {"name": "ip-failures", "by": "ip", "outcome": "failure", "max": 2, "window": 600, "verdict": "challenge"}]}},
        global_limits=[{"name": "ip-failures-anywhere", "by": "ip", "outcome": "failure", "max": 2, "window": 600,
                        "verdict": "challenge"}],
    )

    def test_an_action_can_name_its_own_failure_statuses(self):
        eng, _ = engine(policy(**self.POLICY))
        login = req("/login", "POST", ip="198.51.100.1")
        for _ in range(2):
            eng.record_outcome(login, eng.decide(login), 400)  # this API answers a wrong password with 400
        self.assertEqual(eng.decide(login).verdict, "challenge")
        other = req("/search", "POST", ip="198.51.100.2")
        for _ in range(3):
            eng.record_outcome(other, eng.decide(other), 400)  # a bad search is not a failed sign-in
        self.assertEqual(eng.decide(other).verdict, "allow")

    def test_the_app_can_name_the_outcome_when_the_status_cant(self):
        eng, _ = engine(policy(**self.POLICY))
        login = req("/login", "POST", ip="198.51.100.3")
        for _ in range(2):
            eng.record_outcome(login, eng.decide(login), 200, outcome="failure")  # a form that re-renders with 200
        self.assertEqual(eng.decide(login).verdict, "challenge")
        with self.assertRaises(ValueError):
            eng.record_outcome(login, eng.decide(login), 200, outcome="maybe")

    def test_a_success_the_app_names_is_not_a_failure(self):
        eng, _ = engine(policy(**self.POLICY))
        login = req("/login", "POST", ip="198.51.100.4")
        for _ in range(3):
            eng.record_outcome(login, eng.decide(login), 401, outcome="success")
        self.assertEqual(eng.decide(login).verdict, "allow")

    def test_failure_statuses_must_be_status_codes(self):
        with self.assertRaisesRegex(PolicyError, "failure_statuses"):
            policy(actions={"login": {"failure_statuses": ["401"]}})


class SurgeTests(unittest.TestCase):
    def surge_policy(self, **limit):
        spec = dict({"name": "signup-surge", "by": "all", "max": 10, "window": 3600, "surge_factor": 3,
                     "baseline_windows": 24}, **limit)
        return policy(routes=[{"name": "sign-up", "path_prefix": "/register", "action": "signup"}],
                      actions={"signup": {"limits": [spec]}})

    def test_a_surge_limit_trips_on_a_jump_over_the_usual_rate(self):
        eng, clock = engine(self.surge_policy())
        signup = req("/register", "POST", ip="198.51.100.9")
        for _ in range(23):  # a normal day: 8 an hour
            for _ in range(8):
                self.assertEqual(eng.decide(signup).verdict, "allow")
            clock.now += 3600
        verdicts = [eng.decide(signup).verdict for _ in range(24)]  # a busy hour, three times the usual
        self.assertEqual(set(verdicts), {"allow"})
        self.assertEqual(eng.decide(signup).verdict, "challenge")  # one more is past three times the usual rate

    def test_a_surge_limit_with_no_history_is_a_plain_cap(self):
        eng, _ = engine(self.surge_policy())
        signup = req("/register", "POST", ip="198.51.100.9")
        verdicts = [eng.decide(signup).verdict for _ in range(11)]
        self.assertEqual(verdicts.count("challenge"), 1)

    def test_surge_settings_are_checked(self):
        with self.assertRaisesRegex(PolicyError, "surge"):
            self.surge_policy(by="ip")
        with self.assertRaisesRegex(PolicyError, "surge_factor"):
            self.surge_policy(surge_factor=0.5)
        with self.assertRaisesRegex(PolicyError, "baseline_windows"):
            self.surge_policy(baseline_windows=1)


class SharedClientTests(unittest.TestCase):
    def test_a_fingerprint_flag_blocks_the_networks_it_caught_and_challenges_the_client_elsewhere(self):
        pol = policy(routes=[{"name": "sign-in", "path_prefix": "/login", "methods": ["POST"], "action": "login"}],
                     actions={"login": {"limits": [
                         {"name": "client-spread", "by": "fingerprint_ips", "outcome": "failure", "max": 3,
                          "window": 600, "verdict": "block", "flag_ttl": 3600}]}})
        eng, clock = engine(pol)
        attackers = [f"198.51.100.{n}" for n in range(1, 6)]
        for ip in attackers:
            attempt = req("/login", "POST", ip=ip)
            eng.record_outcome(attempt, eng.decide(attempt), 401)
        self.assertEqual(eng.decide(req("/login", "POST", ip=attackers[0])).verdict, "block")
        clock.now += 601  # the burst is over; the flags remain
        self.assertEqual(eng.decide(req("/login", "POST", ip=attackers[0])).verdict, "block")
        # The limit counts one client across networks, so a fresh address still meets a challenge for the next
        # hour. Someone else with the same browser gets that challenge too, not a block.
        self.assertEqual(eng.decide(req("/login", "POST", ip="203.0.113.50")).verdict, "challenge")
        self.assertEqual(eng.decide(req("/", ip="203.0.113.50")).verdict, "allow")  # other actions are untouched

    def test_a_decoy_hit_blocks_the_address_unless_the_policy_shares_addresses(self):
        eng, _ = engine(policy(routes=pol_routes()))
        self.assertEqual(eng.decide(req("/admin-old/", ip="198.51.100.7")).verdict, "block")
        self.assertEqual(eng.decide(req("/", ip="198.51.100.7")).verdict, "block")  # the same client
        neighbor = req("/", ip="198.51.100.7", headers=safari_headers())  # another device on that address
        self.assertEqual(eng.decide(neighbor).verdict, "block")
        shared, _ = engine(policy(routes=pol_routes(), address_flag_verdict="challenge"))
        shared.decide(req("/admin-old/", ip="198.51.100.7"))
        self.assertEqual(shared.decide(req("/", ip="198.51.100.7")).verdict, "block")
        self.assertEqual(shared.decide(neighbor).verdict, "challenge")
        with self.assertRaisesRegex(PolicyError, "address_flag_verdict"):
            policy(address_flag_verdict="allow")

    def test_a_second_client_caught_on_a_shared_address_blocks_the_address(self):
        # One sender changing its user agent after a decoy hit, or a box running several scanners.
        eng, _ = engine(policy(routes=pol_routes(), address_flag_verdict="challenge"))
        eng.decide(req("/admin-old/", ip="198.51.100.7"))
        eng.decide(req("/admin-old/", ip="198.51.100.7", headers=safari_headers()))
        third = dict(safari_headers(), **{"Accept-Language": "fr-FR,fr;q=0.9"})
        self.assertEqual(eng.decide(req("/", ip="198.51.100.7", headers=third)).verdict, "block")

    def test_tripping_a_milder_limit_doesnt_lift_a_block(self):
        pol = policy(routes=pol_routes(), global_limits=[
            {"name": "burst", "by": "ip", "max": 2, "window": 60, "verdict": "challenge", "flag_ttl": 60}])
        eng, clock = engine(pol)
        eng.decide(req("/admin-old/", ip="198.51.100.7"))
        for _ in range(3):
            eng.decide(req("/", ip="198.51.100.7", headers=safari_headers()))
        clock.now += 61  # the burst flag would have ended; the decoy's block is still on
        self.assertEqual(eng.decide(req("/", ip="198.51.100.7", headers=safari_headers())).verdict, "block")


def pol_routes():
    return [{"name": "trap", "path_prefix": "/admin-old/", "decoy": True}]



class PassableLimitTests(unittest.TestCase):
    def test_only_a_challenge_limit_can_be_passable_and_the_value_is_a_boolean(self):
        def limit(**extra):
            return load_policy({"version": "v", "mode": "enforce", "actions": {"default": {"limits": [
                dict({"name": "burst", "by": "ip", "max": 5, "window": 60}, **extra)]}}})

        self.assertTrue(limit(passable=True).action("default").limits[0].passable)
        self.assertFalse(limit().action("default").limits[0].passable)
        with self.assertRaisesRegex(PolicyError, "only a challenge can be passable"):
            limit(passable=True, verdict="block")
        with self.assertRaisesRegex(PolicyError, "true or false"):
            limit(passable="yes")


class ActionFieldTests(unittest.TestCase):
    """An action's numbers and lists are what they look like, or the policy doesn't load."""

    def action(self, **fields):
        return policy(actions={"default": dict(BASE["actions"]["default"], **fields)}).action("default")

    def test_disabled_is_a_list_of_names(self):
        self.assertEqual(self.action(disabled=["ua_tool"]).disabled, ("ua_tool",))
        for value in ("ua_tool", [1], [""], {"ua_tool": True}):
            with self.subTest(value=value), self.assertRaisesRegex(PolicyError, "disabled must be a list"):
                self.action(disabled=value)

    def test_a_weight_is_a_whole_number_from_0_to_100(self):
        self.assertEqual(self.action(weights={"ua_tool": 0, "tor": 100}).weights, {"ua_tool": 0, "tor": 100})
        for value in (-50, 101, "50", 2.7, True, None):
            with self.subTest(value=value), self.assertRaisesRegex(PolicyError, "from 0 to 100"):
                self.action(weights={"ua_tool": value})
        for value in ([], "ua_tool", {"": 10}):
            with self.subTest(value=value), self.assertRaisesRegex(PolicyError, "weights maps"):
                self.action(weights=value)

    def test_min_trust_is_a_trust_tier(self):
        self.assertEqual(self.action(min_trust=5).min_trust, 5)
        for value in (9, -1, True, 2.0):
            with self.subTest(value=value), self.assertRaisesRegex(PolicyError, "trust tier from 0 to 5"):
                self.action(min_trust=value)

    def test_scores_are_whole_numbers_and_not_true_or_false(self):
        for key in ("challenge_at", "block_at"):
            for value in (True, False, 50.0, "50", -1):
                with self.subTest(key=key, value=value), self.assertRaisesRegex(PolicyError, "whole number"):
                    self.action(**{key: value})


if __name__ == "__main__":
    unittest.main()
