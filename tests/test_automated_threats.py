"""The OWASP Automated Threats list, used as a checklist: one test for each threat Oluso covers or partly covers,
run through the starter template a business of that kind would use, in enforce mode. docs/coverage.md lists every
threat and names the test that backs it. Each template also gets an ordinary customer, who must pass untouched."""
import unittest

from oluso.challenge import PASS_COOKIE, solve
from oluso.engine import Engine
from oluso.money import MoneyRules, MoneyWatcher, Movement
from oluso.policy import load_policy
from oluso.templates import TEMPLATES, template
from tests.helpers import CHROME_159, chrome_headers, req, rulepack

CHROME_MAC = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/159.0.0.0 Safari/537.36")


class Clock:
    def __init__(self, now=1_800_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


class Site:
    """A business running one template in enforce mode."""

    def __init__(self, name, challenge_secret=None, **changes):
        data = template(name)
        data["mode"] = "enforce"
        data.update(changes)
        self.policy = load_policy(data)
        self.clock = Clock()
        self.engine = Engine(self.policy, rulepack(), clock=self.clock, target_salt=b"salt",
                             challenge_secret=challenge_secret)

    def visit(self, path, method="POST", ip="203.0.113.10", session="s1", ua=CHROME_159, platform='"Windows"',
              status=200, outcome=None, target=None, keys=None, learned=None, query=""):
        cookie = self.policy.session_keys[0].replace("*", "0a1b2c3d")
        headers = chrome_headers(ua, platform=platform, **({"Cookie": f"{cookie}={session}"} if session else {}))
        r = req(path, method, headers=headers, ip=ip, query=query)
        d = self.engine.decide(r, target=target, keys=keys)
        self.engine.record_outcome(r, d, status, outcome, keys=learned)
        return d


def stopped(decision):
    return decision.verdict != "allow"


class OrdinaryCustomerTests(unittest.TestCase):
    """What a real person does in a day, on each template. None of it may be stopped."""

    def check(self, site, steps):
        for step in steps:
            d = site.visit(**step)
            self.assertEqual((d.verdict, d.limits), ("allow", []), step)
            site.clock.now += 20

    def accounts(self):
        return [dict(path="/login", status=401, target="ada@example.com"),
                dict(path="/login", status=200, target="ada@example.com"),
                dict(path="/password-reset", target="ada@example.com")]

    def test_every_template_has_an_ordinary_customer_test(self):
        tested = {name[len("test_"):].split("_")[0] for name in dir(self) if name.startswith("test_")}
        self.assertEqual(set(TEMPLATES) - tested, set())

    def test_basic(self):
        self.check(Site("basic"), self.accounts() + [dict(path="/contact"), dict(path="/", method="GET")])

    def test_store(self):
        site = Site("store")
        steps = self.accounts() + [dict(path=f"/products/item-{i}", method="GET") for i in range(40)]
        steps += [dict(path="/search", method="GET", query=f"q=shoes+{i}") for i in range(10)]
        steps += [dict(path="/codes/send", keys={"phone": "+447700900123"}),
                  dict(path="/codes/verify", keys={"phone": "+447700900123"}, outcome="code_verified"),
                  dict(path="/redeem", outcome="invalid_code", keys={"code": "SAVE1O"}),
                  dict(path="/redeem", keys={"code": "SAVE10"}),
                  dict(path="/reserve"), dict(path="/reserve"),
                  dict(path="/checkout", status=402, outcome="card_declined", learned={"card": "fp_old"}),
                  dict(path="/checkout", outcome="purchased", learned={"card": "fp_new"}),
                  dict(path="/reviews/order/8812", query="id=8812")]
        self.check(site, steps)

    def test_saas(self):
        site = Site("saas")
        steps = [dict(path="/signup"), dict(path="/verify-email", method="GET", outcome="email_verified")]
        steps += self.accounts() + [dict(path="/api/v1/items", method="GET", session=None,
                                         keys={"api_key": "k_live_1"}, ip=f"198.51.100.{i % 3 + 1}")
                                    for i in range(50)]
        steps += [dict(path="/export"), dict(path="/invites", target="grace@example.com"),
                  dict(path="/billing/checkout", learned={"card": "fp_1"})]
        self.check(site, steps)

    def test_marketplace(self):
        site = Site("marketplace")
        steps = self.accounts() + [dict(path=f"/listings/{i}", method="GET") for i in range(30)]
        steps += [dict(path="/listings/new"), dict(path="/messages", keys={"recipient": "u_51"}),
                  dict(path="/messages", keys={"recipient": "u_51"}), dict(path="/reviews/4417"),
                  dict(path="/checkout", learned={"card": "fp_1"})]
        self.check(site, steps)

    def test_wallet(self):
        site = Site("wallet")
        steps = self.accounts() + [dict(path="/transfers"), dict(path="/statements/2026-11", method="GET"),
                                   dict(path="/statements/2026-12", method="GET")]
        self.check(site, steps)
        self.assertEqual(site.visit("/webhooks/payments/", ip="192.0.2.20", session=None, ua="Processor/1.0").verdict,
                         "allow")

    def test_bookings(self):
        site = Site("bookings")
        steps = self.accounts() + [dict(path="/availability", method="GET", query=f"day={d}") for d in range(14)]
        steps += [dict(path="/reservations"), dict(path="/checkout", outcome="booked", learned={"card": "fp_1"}),
                  dict(path="/redeem", keys={"code": "GIFT-2210"})]
        self.check(site, steps)

    def test_content(self):
        site = Site("content")
        steps = self.accounts() + [dict(path=f"/articles/story-{i}", method="GET") for i in range(60)]
        steps += [dict(path="/comments"), dict(path="/comments"), dict(path="/subscribe")]
        self.check(site, steps)

    WORDPRESS = [dict(path="/wp-login.php", method="GET"),
                 dict(path="/wp-login.php", outcome="failure", target="ada"),
                 dict(path="/wp-login.php", status=302, target="ada"),
                 dict(path="/wp-login.php", query="action=lostpassword", status=302, target="ada"),
                 dict(path="/wp-login.php", query="action=register", status=302, target="grace"),
                 dict(path="/wp-comments-post.php", status=302),
                 dict(path="/wp-content/uploads/2026/12/menu.pdf", method="GET")]
    WORDPRESS += [dict(path=f"/2026/12/story-{i}/", method="GET") for i in range(20)]
    WORDPRESS += [dict(path="/wp-admin/admin-ajax.php") for _ in range(60)]
    WORDPRESS += [dict(path="/wp-json/oembed/1.0/embed", method="GET") for _ in range(20)]

    def test_wordpress(self):
        self.check(Site("wordpress"), self.WORDPRESS)

    def test_woocommerce(self):
        self.check(Site("woocommerce"), self.WORDPRESS + [
            dict(path="/my-account/", status=302, target="ada"),
            dict(path="/product/blue-shirt/", method="GET"),
            dict(path="/", query="wc-ajax=add_to_cart"),
            dict(path="/", query="wc-ajax=update_order_review"),
            dict(path="/", query="wc-ajax=checkout", outcome="card_declined"),
            dict(path="/", query="wc-ajax=checkout"),
            dict(path="/wp-json/wc/store/v1/checkout", method="GET"),
            dict(path="/wp-json/wc/store/v1/checkout", status=402, outcome="card_declined"),
            dict(path="/wp-json/wc/store/v1/checkout"),
            dict(path="/my-account/edit-address/billing/", status=302),
            dict(path="/my-account/add-payment-method/", status=302)]
            + [dict(path="/wp-json/wc/store/v1/batch", status=207) for _ in range(30)])


class AutomatedThreatTests(unittest.TestCase):
    def test_oat_001_carding(self):
        site = Site("store")
        for i in range(3):
            site.visit("/checkout", status=402, outcome="card_declined", learned={"card": f"fp_{i}"})
        d = site.visit("/checkout")
        self.assertEqual(d.verdict, "block")
        self.assertIn("checkout-cards-per-session", d.limits)

    def test_oat_001_carding_spread_over_sessions_and_addresses(self):
        site = Site("store")
        for i in range(30):
            site.visit("/checkout", ip=f"198.51.100.{i + 1}", session=f"s{i}", status=402, outcome="card_declined",
                       learned={"card": f"fp_{i}"})
        self.assertIn("checkout-decline-surge", site.visit("/checkout", ip="198.51.100.200", session="s99").limits)

    def test_oat_002_token_cracking(self):
        site = Site("store")
        for i in range(10):
            site.visit("/redeem", session=f"s{i}", outcome="invalid_code", keys={"code": f"SAVE{i:04d}"})
        self.assertIn("redeem-ip-invalid", site.visit("/redeem", session="s99", keys={"code": "SAVE9999"}).limits)

    def test_oat_002_token_cracking_over_proxies(self):
        site = Site("store")
        for i in range(10):
            site.visit("/redeem", ip=f"198.51.100.{i + 1}", session=f"s{i}", outcome="invalid_code",
                       keys={"code": f"GIFT{i:06d}"})
        d = site.visit("/redeem", ip="198.51.100.50", session="s50", keys={"code": "GIFT999999"})
        self.assertEqual(d.verdict, "block")
        self.assertIn("redeem-client-spread", d.limits)

    def test_oat_004_fingerprinting_probes_are_caught(self):
        site = Site("basic")
        for i in range(20):
            site.visit(f"/version-{i}.txt", "GET", status=404)
        self.assertIn("not-found-spray", site.visit("/about", "GET").limits)

    def test_oat_005_scalping_held_stock(self):
        self.assert_unbought_holds_are_stopped(Site("store"), "/reserve", "reserve-session-unbought")

    def test_oat_007_credential_cracking(self):
        site = Site("basic")
        for _ in range(10):  # a try every 3 seconds: under the pace limits
            site.visit("/login", status=401, target="ada@example.com")
            site.clock.now += 3
        self.assertIn("login-ip-failures", site.visit("/login", target="ada@example.com").limits)

    def test_oat_007_a_script_that_signs_in_every_second_is_stopped_at_the_fifth_try(self):
        site = Site("basic")
        for i in range(40):
            d = site.visit("/login", status=401, target="ada@example.com")
            self.assertEqual(stopped(d), i >= 4, i)
            form = site.visit("/login", "GET")  # the form it loads between tries, which carries the same session
            self.assertEqual(stopped(form), i >= 4, i)
            site.clock.now += 1.1
        self.assertIn("login-session-pace", d.limits)
        site.clock.now += 500
        self.assertTrue(stopped(site.visit("/", "GET", ip="198.51.100.77")))  # the session is flagged, wherever it goes

    def test_oat_007_a_script_without_cookies_is_stopped_at_the_sixth_try(self):
        site = Site("basic")
        for i in range(20):
            d = site.visit("/login", session=None, status=401)
            self.assertEqual(d.limits, ["login-ip-pace"] if i >= 5 else [], i)
            site.clock.now += 1.1
        site.clock.now += 11  # no flag: once the tries stop, the address is clear
        self.assertFalse(stopped(site.visit("/login", session=None)))

    def test_oat_008_credential_stuffing_from_one_address(self):
        site = Site("basic")
        for i in range(10):  # a try every 3 seconds: under the pace limits
            site.visit("/login", session=f"s{i}", status=401, target=f"user{i}@example.com")
            site.clock.now += 3
        self.assertIn("login-accounts-per-ip", site.visit("/login", session="s99", target="new@example.com").limits)

    def test_oat_008_credential_stuffing_over_proxies(self):
        site = Site("basic")
        for i in range(10):
            site.visit("/login", ip=f"198.51.100.{i + 1}", session=f"s{i}", status=401, target=f"user{i}@example.com")
        d = site.visit("/login", ip="198.51.100.77", session="s77", target="new@example.com")
        self.assertEqual(d.verdict, "block")
        self.assertIn("login-client-spread", d.limits)

    def test_oat_010_card_cracking(self):
        site = Site("store")
        for i in range(3):
            site.visit("/checkout", ip=f"198.51.100.{i + 1}", session=f"s{i}", status=402, outcome="card_declined",
                       keys={"card": "fp_stolen"})
        d = site.visit("/checkout", ip="198.51.100.9", session="s9", keys={"card": "fp_stolen"})
        self.assertEqual(d.verdict, "block")
        self.assertIn("checkout-card-declines", d.limits)

    def test_oat_011_scraping(self):
        site = Site("content")
        for i in range(300):  # one page every 1.5 seconds: under the per-minute rate, over the reading limit
            self.assertFalse(stopped(site.visit(f"/articles/story-{i}", "GET", session=None)), i)
            site.clock.now += 1.5
        self.assertIn("browse-pages-per-ip", site.visit("/articles/story-300", "GET", session=None).limits)

    def test_oat_011_scraping_records_by_number(self):
        site = Site("wallet")
        for i in range(100):
            site.visit(f"/statements/{1000 + i}", "GET", session=None)
        self.assertIn("record-harvest", site.visit("/statements/2000", "GET", session=None).limits)

    def test_oat_012_cashing_out(self):
        watcher = MoneyWatcher(MoneyRules(dormant_floor=20_000, fast_out_floor=10_000, uncovered_slack=500))
        t = 1_800_000_000.0
        self.assertEqual(watcher.record(Movement("d1", "w1", "deposit", 50_000, t)), [])
        self.assertEqual(watcher.record(Movement("p1", "w1", "payout", 20_000, t + 600, destination="acct-a")), [])
        flags = watcher.record(Movement("p2", "w1", "payout", 25_000, t + 1200, destination="acct-a"))
        self.assertEqual([f.rule for f in flags], ["fast_cash_out"])

    def test_oat_012_cashing_out_through_a_shared_account(self):
        watcher = MoneyWatcher(MoneyRules(dormant_floor=20_000, fast_out_floor=10_000, uncovered_slack=500))
        t = 1_800_000_000.0
        for i in range(5):
            watcher.record(Movement(f"p{i}", f"w{i}", "payout", 5_000, t + i, destination="acct-mule"))
        flags = watcher.record(Movement("p9", "w9", "payout", 5_000, t + 60, destination="acct-mule"))
        self.assertEqual([f.rule for f in flags], ["shared_payout_account"])

    def test_oat_012_cashing_out_needs_a_trusted_account(self):
        site = Site("marketplace")
        d = site.visit("/payouts")
        self.assertEqual(d.verdict, "hold")

    def test_oat_014_vulnerability_scanning(self):
        site = Site("basic")
        self.assertEqual(site.visit("/.env", "GET", ua="sqlmap/1.8", session=None).verdict, "block")
        d = site.visit("/contact", query="q=1' OR '1'='1", session=None)
        self.assertEqual(d.verdict, "block")

    def test_oat_015_denial_of_service_slows_one_sender(self):
        site = Site("basic")
        for _ in range(120):
            site.visit("/", "GET", session=None)
        self.assertIn("ip-rate", site.visit("/", "GET", session=None).limits)

    def test_oat_017_spamming_comments(self):
        site = Site("content")
        for _ in range(5):
            site.visit("/comments")
        self.assertIn("comment-session", site.visit("/comments").limits)

    def test_oat_017_spamming_messages(self):
        site = Site("marketplace")
        for i in range(20):
            site.visit("/messages", keys={"recipient": f"u_{i}"})
            site.clock.now += 60
        self.assertIn("message-recipients-per-session", site.visit("/messages", keys={"recipient": "u_99"}).limits)

    def test_oat_017_spamming_reviews(self):
        site = Site("marketplace")
        for i in range(10):
            site.visit(f"/reviews/{5000 + i}")
            site.clock.now += 600
        self.assertIn("review-items-per-session", site.visit("/reviews/6000").limits)

    def test_oat_018_footprinting_a_decoy(self):
        site = Site("basic")
        self.assertEqual(site.visit("/admin-backup/", "GET").verdict, "block")
        self.assertTrue(stopped(site.visit("/", "GET")))

    def test_oat_019_account_creation(self):
        site = Site("basic")
        for i in range(5):
            site.visit("/signup", session=f"s{i}")
        self.assertIn("signup-ip", site.visit("/signup", session="s9").limits)

    def test_oat_019_accounts_never_verified(self):
        site = Site("saas")
        for i in range(3):
            site.visit("/signup", session=f"s{i}")
            site.clock.now += 7200  # past the hourly sign-up limit
        self.assertIn("signup-unverified", site.visit("/signup", session="s9").limits)

    def test_oat_020_account_aggregation_a_session_in_two_programs(self):
        site = Site("basic")
        site.visit("/account", "GET", session="shared")
        d = site.visit("/account", "GET", session="shared", ua=CHROME_MAC, platform='"macOS"')
        self.assertIn("session-clone", d.limits)

    def test_oat_021_denial_of_inventory(self):
        self.assert_unbought_holds_are_stopped(Site("bookings"), "/reservations", "reserve-session-unbought")

    def test_oat_021_holds_that_get_booked_are_fine(self):
        site = Site("bookings")
        for _ in range(10):
            self.assertFalse(stopped(site.visit("/reservations")))
            site.visit("/checkout", outcome="booked")

    def assert_unbought_holds_are_stopped(self, site, path, limit):
        for _ in range(5):
            self.assertFalse(stopped(site.visit(path)))
        self.assertIn(limit, site.visit(path).limits)


class BeyondTheListTests(unittest.TestCase):
    """Abuse the OWASP list doesn't name on its own."""

    def test_sms_pumping_to_one_number_range(self):
        site = Site("store")
        for i in range(10):
            site.visit("/codes/send", ip=f"198.51.100.{i + 1}", session=f"s{i}", keys={"phone": f"+88216000{i:04d}"})
        d = site.visit("/codes/send", ip="198.51.100.50", session="s50", keys={"phone": "+882160009999"})
        self.assertEqual((d.verdict, d.limits), ("challenge", ["code-unverified-prefix"]))

    def test_pumping_cant_shut_a_number_range_for_everyone(self):
        site = Site("store", challenge_secret=b"a test secret that is long enough", challenge={"difficulty": 8})
        for i in range(11):
            site.visit("/codes/send", ip=f"198.51.100.{i + 1}", session=f"s{i}", keys={"phone": f"+88216000{i:04d}"})

        def person(cookie=""):
            headers = chrome_headers(CHROME_159, platform='"Windows"', Cookie=f"sessionid=p1{cookie}")
            return req("/codes/send", "POST", headers=headers, ip="192.0.2.20")
        first = site.engine.decide(person(), keys={"phone": "+882160001234"})
        self.assertEqual((first.verdict, first.passable, first.limits),
                         ("challenge", True, ["code-unverified-prefix"]))
        puzzle = site.engine.issue_challenge(person())
        value = site.engine.submit_challenge(person(), puzzle["token"], solve(puzzle["token"], puzzle["difficulty"]))
        self.assertEqual(site.engine.decide(person(f"; {PASS_COOKIE}={value}"), keys={"phone": "+882160001234"})
                         .verdict, "allow")

    def test_texts_only_to_the_destinations_a_business_serves(self):
        data = template("store")
        data["actions"]["send_code"]["key_values"] = {"phone_prefix": ["44", "1"]}
        site = Site("store", actions=data["actions"])
        self.assertFalse(stopped(site.visit("/codes/send", keys={"phone": "+44 7700 900123"})))
        self.assertEqual(site.visit("/codes/send", keys={"phone": "+882 16 0001234"}).verdict, "block")

    def test_one_phone_flooded_with_codes(self):
        site = Site("store")
        spellings = ("+447700900123", "+44 7700 900123", "447700900123", "+44-7700-900-123", "0044 7700 900123")
        for i, phone in enumerate(spellings):  # one number, written five ways
            site.visit("/codes/send", ip=f"198.51.100.{i + 1}", session=f"s{i}", keys={"phone": phone})
        self.assertIn("code-number", site.visit("/codes/send", ip="198.51.100.9", session="s9",
                                                keys={"phone": "+44 7700 900 123"}).limits)

    def test_an_api_key_used_from_many_networks(self):
        site = Site("saas")
        for i in range(20):
            site.visit("/api/v1/items", "GET", ip=f"198.51.{i}.1", session=None, keys={"api_key": "k_live_leaked"})
        self.assertIn("api-key-networks", site.visit("/api/v1/items", "GET", ip="203.0.113.99", session=None,
                                                     keys={"api_key": "k_live_leaked"}).limits)

    def test_a_double_spend_race(self):
        site = Site("wallet")
        for _ in range(3):
            site.visit("/transfers")
        self.assertEqual(site.visit("/transfers").verdict, "block")


class CoveragePageTests(unittest.TestCase):
    """docs/coverage.md names only tests that exist, and every threat test appears there."""

    def test_the_coverage_page_and_the_tests_agree(self):
        import os
        import re
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "docs", "coverage.md"), encoding="utf-8") as fh:
            page = fh.read()
        named = set(re.findall(r"`(test_\w+)`", page))
        defined = {name for cls in (AutomatedThreatTests, BeyondTheListTests) for name in dir(cls)
                   if name.startswith("test_")}
        self.assertEqual(named - defined, set())
        self.assertEqual(defined - named, set())
        rows = re.findall(r"^\| OAT-(\d{3}) \| [^|]+ \| (Covered|Partly|Not covered) \|", page, re.M)
        self.assertEqual([int(n) for n, _ in rows], list(range(1, 22)))
        for n, coverage in rows:
            tested = any(name.startswith(f"test_oat_{n}_") for name in defined)
            self.assertEqual(tested, coverage != "Not covered", f"OAT-{n}")
