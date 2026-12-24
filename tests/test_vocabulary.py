"""The vocabulary any business can use: outcomes the app names, keys the app names (a card, a phone number, an
API key, a code), distinct counts of any of them, attempts that are never confirmed, and allowed key values."""
import json
import unittest

from oluso.engine import Engine
from oluso.policy import PolicyError, load_policy
from tests.helpers import CHROME_159, chrome_headers, req, rulepack

BASE = {"version": "v", "mode": "enforce", "actions": {"default": {"challenge_at": 60, "block_at": 100}}}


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
    return Engine(pol, rulepack(), clock=clock, target_salt=b"salt"), clock


def from_ip(ip, path="/checkout", method="POST", ua=CHROME_159, **headers):
    return req(path, method, headers=chrome_headers(ua, **headers), ip=ip)


CHECKOUT = {"routes": [{"name": "checkout", "path_prefix": "/checkout", "action": "checkout"}],
            "outcomes": {"declined": "failure", "paid": "success"},
            "keys": {"card": {}}}


class OutcomeParsingTests(unittest.TestCase):
    def test_a_limit_can_count_an_outcome_the_policy_declares(self):
        pol = policy(**CHECKOUT, actions={"checkout": {"limits": [
            {"name": "declines", "by": "ip", "outcome": "declined", "max": 3, "window": 3600}]}})
        self.assertEqual(pol.action("checkout").limits[0].outcome, "declined")
        self.assertEqual(pol.outcome_names, ("failure", "success", "not_found", "declined", "paid"))

    def test_a_limit_on_an_undeclared_outcome_is_refused(self):
        with self.assertRaisesRegex(PolicyError, "outcome must be one of"):
            policy(actions={"checkout": {"limits": [
                {"name": "declines", "by": "ip", "outcome": "declined", "max": 3, "window": 3600}]}})

    def test_built_in_and_badly_spelled_outcome_names_are_refused(self):
        for name in ("failure", "any", "error", "other", "Declined", "has space", "x" * 40, ""):
            with self.subTest(name=name), self.assertRaises(PolicyError):
                policy(outcomes={name: "failure"})

    def test_an_outcome_counts_as_failure_success_or_not_found(self):
        with self.assertRaisesRegex(PolicyError, "failure, success, or not_found"):
            policy(outcomes={"declined": "error"})
        with self.assertRaises(PolicyError):
            policy(outcomes=["declined"])


class KeyParsingTests(unittest.TestCase):
    def test_a_limit_can_count_by_a_declared_key(self):
        pol = policy(**CHECKOUT, actions={"checkout": {"limits": [
            {"name": "per-card", "by": "card", "outcome": "declined", "max": 3, "window": 86400}]}})
        limit = pol.action("checkout").limits[0]
        self.assertEqual((limit.subject, limit.member), ("card", ""))

    def test_a_limit_on_an_undeclared_key_is_refused(self):
        with self.assertRaisesRegex(PolicyError, "by must be one of"):
            policy(actions={"checkout": {"limits": [
                {"name": "per-card", "by": "card", "max": 3, "window": 86400}]}})

    def test_key_names_that_clash_with_built_in_subjects_are_refused(self):
        for name in ("ip", "fingerprint", "target", "session", "all", "client", "object", "Card", "a-b", ""):
            with self.subTest(name=name), self.assertRaises(PolicyError):
                policy(keys={name: {}})

    def test_a_prefix_key_names_a_declared_key_and_a_digit_count(self):
        pol = policy(keys={"phone": {}, "phone_prefix": {"prefix_of": "phone", "digits": 4}})
        self.assertEqual(pol.keys["phone_prefix"].prefix_of, "phone")
        for spec in ({"prefix_of": "card"}, {"prefix_of": "phone", "digits": 0}, {"prefix_of": "phone", "digits": 16},
                     {"prefix_of": "phone", "digits": True}, {"prefix_of": "phone_prefix", "digits": 2},
                     {"color": "red"}):
            with self.subTest(spec=spec), self.assertRaises(PolicyError):
                policy(keys={"phone": {}, "phone_prefix": spec})


class DistinctParsingTests(unittest.TestCase):
    def test_distinct_counts_any_member_per_any_subject(self):
        pol = policy(**CHECKOUT, actions={"checkout": {"limits": [
            {"name": "cards-per-client", "by": "fingerprint", "distinct": "card", "outcome": "declined", "max": 4,
             "window": 3600},
            {"name": "accounts-per-ip", "by": "ip", "distinct": "target", "outcome": "failure", "max": 5,
             "window": 3600}]}})
        cards, accounts = pol.action("checkout").limits
        self.assertEqual((cards.subject, cards.member, cards.distinct), ("fingerprint", "card", True))
        self.assertEqual((accounts.subject, accounts.member), ("ip", "target"))

    def test_the_older_compound_names_still_load(self):
        pol = policy(actions={"orders": {"limits": [
            {"name": "harvest", "by": "ip_objects", "max": 100, "window": 600}]}})
        limit = pol.action("orders").limits[0]
        self.assertEqual((limit.by, limit.subject, limit.member, limit.counts_objects), ("ip_objects", "ip", "object",
                                                                                         True))

    def test_bad_distinct_combinations_are_refused(self):
        for limit in ({"by": "ip_objects", "distinct": "card"}, {"by": "ip", "distinct": "ip"},
                      {"by": "ip", "distinct": "nothing"}, {"by": "all", "distinct": "ip", "surge_factor": 3}):
            with self.subTest(limit=limit), self.assertRaises(PolicyError):
                policy(**CHECKOUT, actions={"checkout": {"limits": [
                    dict({"name": "x", "max": 3, "window": 60}, **limit)]}})


class ConfirmedParsingTests(unittest.TestCase):
    CODES = {"outcomes": {"verified": "success"}, "keys": {"phone": {}}}

    def test_confirmed_by_names_a_declared_outcome(self):
        pol = policy(**self.CODES, actions={"send_code": {"limits": [
            {"name": "unverified", "by": "ip", "max": 5, "window": 3600, "confirmed_by": "verified",
             "min_unconfirmed_ratio": 0.8}]}})
        limit = pol.action("send_code").limits[0]
        self.assertEqual((limit.confirmed_by, limit.min_unconfirmed_ratio), ("verified", 0.8))

    def test_bad_confirmed_limits_are_refused(self):
        for extra in ({"confirmed_by": "paid"}, {"confirmed_by": "success"},
                      {"confirmed_by": "verified", "outcome": "failure"},
                      {"confirmed_by": "verified", "distinct": "phone"},
                      {"confirmed_by": "verified", "min_failure_ratio": 0.5},
                      {"min_unconfirmed_ratio": 0.5}, {"confirmed_by": "verified", "min_unconfirmed_ratio": 2}):
            with self.subTest(extra=extra), self.assertRaises(PolicyError):
                policy(**self.CODES, actions={"send_code": {"limits": [
                    dict({"name": "x", "by": "ip", "max": 5, "window": 3600}, **extra)]}})


class KeyValuesParsingTests(unittest.TestCase):
    def test_an_action_lists_the_values_a_key_may_take(self):
        pol = policy(keys={"country": {}}, actions={"send_code": {"key_values": {"country": ["GB", "ie"]}}})
        self.assertEqual(pol.action("send_code").key_values, {"country": frozenset({"gb", "ie"})})
        for values in ({"phone": ["GB"]}, {"country": "GB"}, {"country": [1]}, {"country": []}):
            with self.subTest(values=values), self.assertRaises(PolicyError):
                policy(keys={"country": {}}, actions={"send_code": {"key_values": values}})

    def test_routes_actions_and_limits_take_a_description(self):
        pol = policy(routes=[{"name": "r", "path_prefix": "/x", "description": "Your sign-in form."}],
                     actions={"login": {"description": "Sign-in.", "limits": [
                         {"name": "x", "by": "ip", "max": 5, "window": 60, "description": "Per address."}]}})
        self.assertEqual(pol.action("login").limits[0].name, "x")


class NamedOutcomeTests(unittest.TestCase):
    def setUp(self):
        self.pol = policy(**CHECKOUT, actions={"checkout": {"limits": [
            {"name": "declines", "by": "ip", "outcome": "declined", "max": 3, "window": 3600, "verdict": "block"},
            {"name": "failures", "by": "ip", "outcome": "failure", "max": 5, "window": 3600, "verdict": "block"}]}})
        self.eng, self.clock = engine(self.pol)

    def attempt(self, ip, outcome, status=200):
        r = from_ip(ip)
        d = self.eng.decide(r)
        self.eng.record_outcome(r, d, status, outcome)
        return d

    def test_a_named_outcome_counts_for_the_limits_that_name_it(self):
        for _ in range(3):
            self.assertEqual(self.attempt("203.0.113.5", "declined").verdict, "allow")
        d = self.eng.decide(from_ip("203.0.113.5"))
        self.assertEqual((d.verdict, d.limits), ("block", ["declines"]))

    def test_a_named_outcome_also_counts_as_its_class(self):
        pol = policy(**CHECKOUT, actions={"checkout": {"limits": [
            {"name": "failures", "by": "ip", "outcome": "failure", "max": 5, "window": 3600, "verdict": "block"}]}})
        self.eng, _ = engine(pol)
        for _ in range(5):
            self.attempt("203.0.113.6", "declined")
        self.assertEqual(self.eng.decide(from_ip("203.0.113.6")).limits, ["failures"])

    def test_a_success_class_outcome_counts_for_nothing(self):
        for _ in range(8):
            self.attempt("203.0.113.7", "paid")
        self.assertEqual(self.eng.decide(from_ip("203.0.113.7")).verdict, "allow")

    def test_a_plain_failure_doesnt_count_as_a_named_outcome(self):
        for _ in range(3):
            self.attempt("203.0.113.8", "failure")
        self.assertEqual(self.eng.decide(from_ip("203.0.113.8")).limits, [])

    def test_an_undeclared_outcome_is_an_error(self):
        r = from_ip("203.0.113.9")
        with self.assertRaisesRegex(ValueError, "declined"):
            self.eng.record_outcome(r, self.eng.decide(r), 200, "refunded")

    def test_a_ratio_limit_compares_a_named_outcome_with_every_answer(self):
        pol = policy(**CHECKOUT, actions={"checkout": {"limits": [
            {"name": "decline-share", "by": "ip", "outcome": "declined", "max": 3, "window": 3600,
             "min_failure_ratio": 0.5}]}})
        eng, _ = engine(pol)
        for outcome in ["paid"] * 6 + ["declined"] * 3:
            r = from_ip("198.51.100.4")
            eng.record_outcome(r, eng.decide(r), 200, outcome)
        self.assertEqual(eng.decide(from_ip("198.51.100.4")).limits, [])  # 3 of 9 declined
        for _ in range(4):
            r = from_ip("198.51.100.4")
            eng.record_outcome(r, eng.decide(r), 200, "declined")
        # 6 of 12: the request that tripped it was stopped, so it wasn't counted
        self.assertEqual(eng.decide(from_ip("198.51.100.4")).limits, ["decline-share"])


class KeyTests(unittest.TestCase):
    def test_a_key_limit_counts_one_card_across_addresses(self):
        pol = policy(**CHECKOUT, actions={"checkout": {"limits": [
            {"name": "per-card", "by": "card", "outcome": "declined", "max": 3, "window": 86400,
             "verdict": "block"}]}})
        eng, _ = engine(pol)
        for i in range(3):
            r = from_ip(f"203.0.113.{i + 1}")
            d = eng.decide(r, keys={"card": "fp_4242"})
            eng.record_outcome(r, d, 402, "declined")
        d = eng.decide(from_ip("203.0.113.99"), keys={"card": "fp_4242"})
        self.assertEqual((d.verdict, d.limits), ("block", ["per-card"]))
        self.assertEqual(eng.decide(from_ip("203.0.113.99"), keys={"card": "fp_5555"}).verdict, "allow")

    def test_keys_named_only_when_the_outcome_is_known_count_too(self):
        pol = policy(**CHECKOUT, actions={"checkout": {"limits": [
            {"name": "cards-per-client", "by": "fingerprint", "distinct": "card", "outcome": "declined", "max": 4,
             "window": 3600, "verdict": "block"}]}})
        eng, _ = engine(pol)
        for i in range(4):
            r = from_ip(f"203.0.113.{i + 1}")
            eng.record_outcome(r, eng.decide(r), 402, "declined", keys={"card": f"fp_{i}"})
        r = from_ip("203.0.113.50")
        eng.record_outcome(r, eng.decide(r), 402, "declined", keys={"card": "fp_0"})  # the same card again
        d = eng.decide(from_ip("203.0.113.60"))
        self.assertEqual((d.verdict, d.limits), ("block", ["cards-per-client"]))

    def test_one_card_declined_many_times_isnt_many_cards(self):
        pol = policy(**CHECKOUT, actions={"checkout": {"limits": [
            {"name": "cards-per-client", "by": "fingerprint", "distinct": "card", "outcome": "declined", "max": 4,
             "window": 3600}]}})
        eng, _ = engine(pol)
        for _ in range(10):
            r = from_ip("203.0.113.1")
            eng.record_outcome(r, eng.decide(r), 402, "declined", keys={"card": "fp_mine"})
        self.assertEqual(eng.decide(from_ip("203.0.113.1")).verdict, "allow")

    def test_distinct_accounts_per_address(self):
        pol = policy(actions={"default": {"limits": [
            {"name": "accounts-per-ip", "by": "ip", "distinct": "target", "outcome": "failure", "max": 5,
             "window": 3600, "verdict": "block"}]}})
        eng, _ = engine(pol)
        for i in range(5):
            r = from_ip("203.0.113.1", "/login")
            eng.record_outcome(r, eng.decide(r, target=f"user{i}@example.com"), 401)
        d = eng.decide(from_ip("203.0.113.1", "/login"), target="user9@example.com")
        self.assertEqual((d.verdict, d.limits), ("block", ["accounts-per-ip"]))

    def test_a_key_limit_with_a_flag_blocks_that_key_from_any_address(self):
        pol = policy(keys={"api_key": {}}, actions={"default": {"limits": [
            {"name": "key-burst", "by": "api_key", "max": 5, "window": 60, "verdict": "block", "flag_ttl": 3600}]}})
        eng, clock = engine(pol)
        for i in range(6):
            eng.decide(from_ip(f"203.0.113.{i + 1}", "/api/v1/items", "GET"), keys={"api_key": "k_live_1"})
        clock.now += 120  # the window has passed; the flag hasn't
        d = eng.decide(from_ip("198.51.100.7", "/api/v1/items", "GET"), keys={"api_key": "k_live_1"})
        self.assertEqual(d.verdict, "block")
        self.assertIn("flagged_actor", {s.key for s in d.signals})
        self.assertEqual(eng.decide(from_ip("198.51.100.7", "/api/v1/items", "GET"),
                                    keys={"api_key": "k_live_2"}).verdict, "allow")

    def test_keys_are_compared_without_case_or_surrounding_space(self):
        pol = policy(keys={"code": {}}, actions={"default": {"limits": [
            {"name": "per-code", "by": "code", "max": 2, "window": 60, "verdict": "block"}]}})
        eng, _ = engine(pol)
        for value in ("SAVE10", " save10 "):
            eng.decide(from_ip("203.0.113.1"), keys={"code": value})
        self.assertEqual(eng.decide(from_ip("203.0.113.2"), keys={"code": "Save10"}).verdict, "block")

    def test_undeclared_keys_are_ignored(self):
        eng, _ = engine(policy())
        self.assertEqual(eng.decide(from_ip("203.0.113.1"), keys={"card": "fp_1"}).verdict, "allow")

    def test_key_values_never_reach_the_event_or_the_store(self):
        events = []
        pol = policy(keys={"phone": {}}, actions={"default": {"limits": [
            {"name": "per-phone", "by": "phone", "max": 1, "window": 60}]}})
        eng = Engine(pol, rulepack(), sink=events.append, target_salt=b"salt")
        for _ in range(3):
            eng.decide(from_ip("203.0.113.1"), keys={"phone": "+447700900123"})
        self.assertTrue(events)
        self.assertNotIn("7700900123", json.dumps(events))
        self.assertNotIn("7700900123", repr(eng.store.__dict__))


class PrefixKeyTests(unittest.TestCase):
    KEYS = {"phone": {}, "phone_prefix": {"prefix_of": "phone", "digits": 4}}

    def test_a_prefix_key_counts_every_number_that_shares_its_first_digits(self):
        pol = policy(keys=self.KEYS, actions={"default": {"limits": [
            {"name": "per-prefix", "by": "phone_prefix", "max": 3, "window": 3600, "verdict": "block"}]}})
        eng, _ = engine(pol)
        for i, ip in enumerate(("203.0.113.1", "203.0.113.2", "203.0.113.3")):
            eng.decide(from_ip(ip, "/codes"), keys={"phone": f"+1 (268) 555-010{i}"})
        d = eng.decide(from_ip("203.0.113.4", "/codes"), keys={"phone": "+12685550199"})
        self.assertEqual((d.verdict, d.limits), ("block", ["per-prefix"]))
        self.assertEqual(eng.decide(from_ip("203.0.113.4", "/codes"), keys={"phone": "+12125550199"}).verdict, "allow")

    def test_a_value_with_too_few_digits_has_no_prefix(self):
        pol = policy(keys=self.KEYS, actions={"default": {"limits": [
            {"name": "per-prefix", "by": "phone_prefix", "max": 1, "window": 3600, "verdict": "block"}]}})
        eng, _ = engine(pol)
        for _ in range(3):
            d = eng.decide(from_ip("203.0.113.1", "/codes"), keys={"phone": "+44"})
        self.assertEqual(d.limits, [])


class KeyValuesTests(unittest.TestCase):
    def setUp(self):
        pol = policy(keys={"phone": {}, "phone_prefix": {"prefix_of": "phone", "digits": 2}},
                     routes=[{"name": "codes", "path_prefix": "/codes", "action": "send_code"}],
                     actions={"send_code": {"key_values": {"phone_prefix": ["44", "33"]}}})
        self.eng, _ = engine(pol)

    def test_a_value_outside_the_list_blocks(self):
        d = self.eng.decide(from_ip("203.0.113.1", "/codes"), keys={"phone": "+88216123456"})
        self.assertEqual(d.verdict, "block")
        self.assertIn("key_not_listed", {s.key for s in d.signals})

    def test_a_listed_value_and_a_missing_key_pass(self):
        self.assertEqual(self.eng.decide(from_ip("203.0.113.1", "/codes"), keys={"phone": "+447700900123"}).signals, [])
        self.assertEqual(self.eng.decide(from_ip("203.0.113.1", "/codes")).signals, [])

    def test_the_weight_can_be_lowered_to_a_challenge(self):
        pol = policy(keys={"country": {}}, actions={"default": {"key_values": {"country": ["gb"]},
                                                                "weights": {"key_not_listed": 60}}})
        eng, _ = engine(pol)
        self.assertEqual(eng.decide(from_ip("203.0.113.1"), keys={"country": "FR"}).verdict, "challenge")


class ConfirmedTests(unittest.TestCase):
    def setUp(self):
        pol = policy(outcomes={"verified": "success"}, keys={"phone": {}},
                     routes=[{"name": "send", "path_prefix": "/codes/send", "action": "send_code"},
                             {"name": "verify", "path_prefix": "/codes/verify", "action": "verify_code"}],
                     actions={"send_code": {"limits": [
                         {"name": "unverified-ip", "by": "ip", "max": 3, "window": 3600, "verdict": "block",
                          "confirmed_by": "verified"},
                         {"name": "unverified-phone", "by": "phone", "max": 2, "window": 3600,
                          "confirmed_by": "verified"}]},
                         "verify_code": {"limits": []}})
        self.eng, self.clock = engine(pol)

    def send(self, ip, phone):
        return self.eng.decide(from_ip(ip, "/codes/send"), keys={"phone": phone})

    def verify(self, ip, phone):
        r = from_ip(ip, "/codes/verify")
        d = self.eng.decide(r, keys={"phone": phone})
        self.eng.record_outcome(r, d, 200, "verified")

    def test_codes_that_are_never_verified_trip_the_limit(self):
        for i in range(3):
            self.assertEqual(self.send("203.0.113.1", f"+4477009001{i:02d}").verdict, "allow")
        d = self.send("203.0.113.1", "+447700900199")
        self.assertEqual((d.verdict, d.limits), ("block", ["unverified-ip"]))

    def test_verified_codes_dont_count(self):
        for i in range(6):
            phone = f"+4477009001{i:02d}"
            self.assertEqual(self.send("203.0.113.2", phone).verdict, "allow", i)
            self.verify("203.0.113.2", phone)

    def test_a_confirmation_counts_for_the_same_subject_only(self):
        for i in range(3):
            self.send("203.0.113.3", f"+4477009002{i:02d}")
            self.verify("198.51.100.9", f"+4477009002{i:02d}")  # verified from somewhere else
        self.assertEqual(self.send("203.0.113.3", "+447700900299").limits, ["unverified-ip"])

    def test_the_ratio_spares_a_busy_subject_that_mostly_confirms(self):
        pol = policy(outcomes={"verified": "success"}, keys={"country": {}}, actions={"default": {"limits": [
            {"name": "country", "by": "country", "max": 5, "window": 3600, "verdict": "block",
             "confirmed_by": "verified", "min_unconfirmed_ratio": 0.8}]}})
        eng, _ = engine(pol)
        for i in range(30):
            r = from_ip(f"203.0.113.{i + 1}", "/codes")
            d = eng.decide(r, keys={"country": "gb"})
            self.assertEqual(d.verdict, "allow", i)
            if i % 3:
                eng.record_outcome(r, d, 200, "verified")
        for i in range(30):
            d = eng.decide(from_ip(f"198.51.100.{i + 1}", "/codes"), keys={"country": "xx"})
        self.assertEqual((d.verdict, d.limits), ("block", ["country"]))



ARABIC_INDIC = str.maketrans("0123456789", "\u0660\u0661\u0662\u0663\u0664\u0665\u0666\u0667\u0668\u0669")


class KeyReadingTests(unittest.TestCase):
    """A key is read the way an app reads it, so writing a value another way doesn't make it a new value or slip it
    past a list."""
    PREFIX = {"phone": {}, "phone_prefix": {"prefix_of": "phone", "digits": 4}}

    def test_digits_in_another_script_give_the_same_prefix(self):
        pol = policy(keys=self.PREFIX, actions={"default": {"limits": [
            {"name": "per-prefix", "by": "phone_prefix", "max": 1, "window": 3600, "verdict": "block"}]}})
        eng, _ = engine(pol)
        eng.decide(from_ip("203.0.113.1", "/codes"), keys={"phone": "+447700900123"})
        d = eng.decide(from_ip("203.0.113.2", "/codes"), keys={"phone": "+447700900456".translate(ARABIC_INDIC)})
        self.assertEqual(d.limits, ["per-prefix"])

    def test_a_number_in_another_script_is_checked_against_the_list(self):
        pol = policy(keys=self.PREFIX, actions={"default": {"key_values": {"phone_prefix": ["44"]}}})
        eng, _ = engine(pol)
        listed = eng.decide(from_ip("203.0.113.1"), keys={"phone": "+447700900123".translate(ARABIC_INDIC)})
        self.assertEqual(listed.signals, [])
        d = eng.decide(from_ip("203.0.113.1"), keys={"phone": "+88216123456".translate(ARABIC_INDIC)})
        self.assertIn("key_not_listed", {s.key for s in d.signals})

    def test_a_number_too_short_for_a_listed_prefix_is_not_listed(self):
        pol = policy(keys=self.PREFIX, actions={"default": {"key_values": {"phone_prefix": ["4477"]}}})
        eng, _ = engine(pol)
        for phone in ("+44", "+44 7", "phone"):
            with self.subTest(phone=phone):
                d = eng.decide(from_ip("203.0.113.1", "/codes"), keys={"phone": phone})
                self.assertIn("key_not_listed", {s.key for s in d.signals})

    def test_a_key_that_cant_be_read_is_not_listed(self):
        pol = policy(keys={"country": {}}, actions={"default": {"key_values": {"country": ["gb"]}}})
        eng, _ = engine(pol)
        for value in (["gb"], {"code": "gb"}, True):
            with self.subTest(value=value):
                d = eng.decide(from_ip("203.0.113.1"), keys={"country": value})
                self.assertIn("key_not_listed", {s.key for s in d.signals})
        self.assertEqual(eng.decide(from_ip("203.0.113.1"), keys={"country": " GB "}).signals, [])
        self.assertEqual(eng.decide(from_ip("203.0.113.1"), keys={"country": ""}).signals, [])  # names nothing

    def test_a_digits_key_is_one_number_however_it_is_written(self):
        pol = policy(keys={"phone": {"normalize": "digits"}}, actions={"default": {"limits": [
            {"name": "per-number", "by": "phone", "max": 3, "window": 3600, "verdict": "block"}]}})
        eng, _ = engine(pol)
        for phone in ("+1 (212) 555-0100", "12125550100", "+1.212.555.0100"):
            self.assertEqual(eng.decide(from_ip("203.0.113.1", "/codes"), keys={"phone": phone}).verdict, "allow")
        d = eng.decide(from_ip("203.0.113.2", "/codes"), keys={"phone": "0012125550100".translate(ARABIC_INDIC)})
        self.assertEqual(d.limits, ["per-number"])

    def test_a_text_key_keeps_its_punctuation(self):
        pol = policy(keys={"code": {}}, actions={"default": {"limits": [
            {"name": "per-code", "by": "code", "max": 1, "window": 3600, "verdict": "block"}]}})
        eng, _ = engine(pol)
        eng.decide(from_ip("203.0.113.1"), keys={"code": "SAVE-10"})
        self.assertEqual(eng.decide(from_ip("203.0.113.1"), keys={"code": "SAVE10"}).limits, [])
        self.assertEqual(eng.decide(from_ip("203.0.113.1"), keys={"code": " save-10 "}).limits, ["per-code"])

    def test_normalize_is_digits_or_text_and_not_on_a_prefix_key(self):
        self.assertEqual(policy(keys={"phone": {"normalize": "digits"}}).keys["phone"].normalize, "digits")
        self.assertEqual(policy(keys={"code": {}}).keys["code"].normalize, "text")
        for keys in ({"phone": {"normalize": "lower"}}, {"phone": {"normalize": 1}},
                     {"phone": {}, "phone_prefix": {"prefix_of": "phone", "digits": 4, "normalize": "digits"}}):
            with self.subTest(keys=keys), self.assertRaises(PolicyError):
                policy(keys=keys)

    def test_a_digits_keys_list_is_read_the_same_way(self):
        pol = policy(keys={"phone": {"normalize": "digits"}},
                     actions={"default": {"key_values": {"phone": ["+44 7700 900123"]}}})
        eng, _ = engine(pol)
        self.assertEqual(eng.decide(from_ip("203.0.113.1"), keys={"phone": "447700900123"}).signals, [])
        with self.assertRaises(PolicyError):
            policy(keys={"phone": {"normalize": "digits"}}, actions={"default": {"key_values": {"phone": ["uk"]}}})


class StoppedAttemptTests(unittest.TestCase):
    """An attempt Oluso stops never reached the app, so it isn't one the app failed to confirm. Counting it would let
    a block feed itself, since everyone it stops would keep the subject looking unconfirmed."""

    def run_attack(self, mode):
        pol = policy(mode=mode, outcomes={"verified": "success"},
                     routes=[{"name": "send", "path_prefix": "/codes/send", "action": "send_code"},
                             {"name": "verify", "path_prefix": "/codes/verify", "action": "verify_code"}],
                     actions={"send_code": {"limits": [
                         {"name": "unverified-ip", "by": "ip", "max": 3, "window": 3600, "verdict": "block",
                          "confirmed_by": "verified"}]},
                         "verify_code": {"limits": []}})
        eng, _ = engine(pol)
        for _ in range(3):
            eng.decide(from_ip("203.0.113.1", "/codes/send"))
        for _ in range(10):
            stopped = eng.decide(from_ip("203.0.113.1", "/codes/send"))
        self.assertEqual(stopped.limits, ["unverified-ip"])
        r = from_ip("203.0.113.1", "/codes/verify")
        eng.record_outcome(r, eng.decide(r), 200, "verified")
        return eng.decide(from_ip("203.0.113.1", "/codes/send"))

    def test_an_attempt_oluso_stopped_isnt_counted(self):
        self.assertEqual(self.run_attack("enforce").verdict, "allow")

    def test_in_shadow_mode_every_attempt_reaches_the_app_and_counts(self):
        self.assertEqual(self.run_attack("shadow").limits, ["unverified-ip"])

    def test_attempts_sent_at_once_cant_all_slip_under_the_limit(self):
        import threading
        import time

        from oluso.store import MemoryStore

        class SlowStore(MemoryStore):
            def count(self, key, window, now):  # widens the gap a request between a check and its count could use
                time.sleep(0.02)
                return super().count(key, window, now)

        pol = policy(outcomes={"verified": "success"}, actions={"default": {"limits": [
            {"name": "unverified-ip", "by": "ip", "max": 3, "window": 3600, "verdict": "block",
             "confirmed_by": "verified"}]}})
        eng = Engine(pol, rulepack(), store=SlowStore(), clock=Clock(), target_salt=b"salt")
        verdicts = []

        def send():
            verdicts.append(eng.decide(from_ip("203.0.113.1", "/codes")).verdict)
        threads = [threading.Thread(target=send) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(verdicts.count("allow"), 3)


# Adapters

ADAPTER_POLICY = {
    "version": "vocabulary-adapters", "mode": "enforce",
    "outcomes": {"declined": "failure", "invalid_code": "failure"},
    "keys": {"card": {}, "code": {}, "api_key": {}},
    "routes": [{"name": "pay", "path_prefix": "/pay", "action": "checkout"},
               {"name": "redeem", "path_prefix": "/redeem", "action": "redeem"},
               {"name": "api", "path_prefix": "/api/", "action": "api"}],
    "actions": {
        "default": {"challenge_at": 60, "block_at": 100},
        "checkout": {"limits": [{"name": "cards-per-client", "by": "fingerprint", "distinct": "card",
                                 "outcome": "declined", "max": 2, "window": 3600, "verdict": "block"}]},
        "redeem": {"limits": [{"name": "per-code", "by": "code", "max": 2, "window": 3600, "verdict": "block"}]},
        "api": {"limits": [{"name": "per-key", "by": "api_key", "max": 2, "window": 60, "verdict": "block"}]},
    },
}


class AdapterBase(unittest.TestCase):
    def setUp(self):
        import os
        import tempfile
        from tests.helpers import DEFAULT_RULEPACK
        self.dir = tempfile.mkdtemp()
        path = os.path.join(self.dir, "policy.json")
        with open(path, "w") as fh:
            json.dump(ADAPTER_POLICY, fh)
        self.settings = {"POLICY": path, "RULEPACK": DEFAULT_RULEPACK, "LOG_EVENTS": False,
                         "KEY_FIELDS": {"code": ["coupon", "promo_code"]}, "KEY_HEADERS": {"api_key": "X-API-Key"}}

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)


def declining_app(environ, start_response):
    """A payment page whose processor declines every card, and says which card it was."""
    environ["oluso.outcome"] = "declined"
    environ["oluso.keys"] = {"card": environ.get("HTTP_X_TEST_CARD", "")}
    start_response("402 Payment Required", [("Content-Type", "application/json")])
    return [b"{}"]


def coupon_app(environ, start_response):
    environ["wsgi.input"].read()
    start_response("200 OK", [("Content-Type", "application/json"), ("X-Oluso-Outcome", "invalid_code")])
    return [b"{}"]


class WSGIVocabularyTests(AdapterBase):
    def call(self, app, path, method="POST", body=b"", **headers):
        from oluso.contrib.wsgi import OlusoWSGI
        from tests.test_adapters import call_wsgi, wsgi_environ
        wrapped = self.apps.setdefault(app, OlusoWSGI(app, self.settings))
        return call_wsgi(wrapped, wsgi_environ(path, method, headers=dict(chrome_headers(), **headers), body=body))

    def setUp(self):
        super().setUp()
        self.apps = {}

    def test_the_app_reports_a_declined_card_after_answering(self):
        for card in ("fp_1", "fp_2"):
            self.assertEqual(self.call(declining_app, "/pay", **{"X-Test-Card": card})[0], 402)
        self.assertEqual(self.call(declining_app, "/pay", **{"X-Test-Card": "fp_3"})[0], 403)

    def test_a_declared_outcome_in_the_header_counts_and_never_leaves(self):
        status, headers, _ = self.call(coupon_app, "/redeem", body=b'{"coupon": "SAVE10"}',
                                       **{"Content-Type": "application/json"})
        self.assertEqual(status, 200)
        self.assertNotIn("X-Oluso-Outcome", headers)

    def test_a_key_comes_from_a_body_field(self):
        for _ in range(2):
            self.assertEqual(self.call(coupon_app, "/redeem", body=b'{"promo_code": "SAVE10"}',
                                       **{"Content-Type": "application/json"})[0], 200)
        self.assertEqual(self.call(coupon_app, "/redeem", body=b"coupon=save10",
                                   **{"Content-Type": "application/x-www-form-urlencoded"})[0], 403)

    def test_a_key_sent_as_a_number_counts_like_text(self):
        for body in (b'{"coupon": 4821}', b'{"coupon": "4821"}'):
            self.assertEqual(self.call(coupon_app, "/redeem", body=body, **{"Content-Type": "application/json"})[0],
                             200)
        self.assertEqual(self.call(coupon_app, "/redeem", body=b'{"coupon": 4821}',
                                   **{"Content-Type": "application/json"})[0], 403)

    def test_a_key_comes_from_a_header(self):
        for _ in range(2):
            self.assertEqual(self.call(coupon_app, "/api/items", "GET", **{"X-API-Key": "k_live_1"})[0], 200)
        self.assertEqual(self.call(coupon_app, "/api/items", "GET", **{"X-API-Key": "k_live_1"})[0], 403)
        self.assertEqual(self.call(coupon_app, "/api/items", "GET", **{"X-API-Key": "k_live_2"})[0], 200)


class RuntimeVocabularyTests(AdapterBase):
    def test_an_undeclared_outcome_is_ignored_with_a_warning(self):
        from oluso.contrib.common import Runtime
        rt = Runtime(self.settings)
        r = from_ip("203.0.113.1", "/pay")
        with self.assertLogs("oluso", "WARNING") as logs:
            rt.record(r, rt.check(r), 200, "refunded")
        self.assertIn("declined", logs.output[0])

    def test_key_settings_are_checked(self):
        from oluso.contrib.common import Runtime
        for bad in ({"KEY_FIELDS": {"code": "coupon"}}, {"KEY_FIELDS": ["coupon"]}, {"KEY_HEADERS": {"x": 1}}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                Runtime(dict(self.settings, **bad))

    def test_a_key_provider_adds_keys_the_request_doesnt_carry(self):
        from oluso.contrib.common import Runtime
        rt = Runtime(dict(self.settings, KEY_PROVIDER=lambda request: {"api_key": request["key"]}))
        r = from_ip("203.0.113.1", "/api/items", "GET")
        for _ in range(2):
            self.assertEqual(rt.check(r, keys=rt.keys(r, {"key": "k_1"})).verdict, "allow")
        self.assertEqual(rt.check(r, keys=rt.keys(r, {"key": "k_1"})).verdict, "block")

    def test_no_keys_are_read_when_the_policy_declares_none(self):
        import os
        from oluso.contrib.common import Runtime
        path = os.path.join(self.dir, "plain.json")
        with open(path, "w") as fh:
            json.dump(dict(BASE), fh)
        calls = []
        rt = Runtime(dict(self.settings, POLICY=path, KEY_PROVIDER=lambda request: calls.append(1) or {}))
        self.assertEqual(rt.keys(from_ip("203.0.113.1"), object()), {})
        self.assertEqual(calls, [])


class ASGIVocabularyTests(AdapterBase):
    def test_the_app_reports_an_outcome_and_keys_in_its_state(self):
        from oluso.contrib.asgi import OlusoASGI
        from tests.test_adapters import asgi_scope, call_asgi

        async def app(scope, receive, send):
            while (await receive()).get("more_body"):
                pass
            scope["state"]["oluso_outcome"] = "declined"
            scope["state"]["oluso_keys"] = {"card": dict(scope["headers"]).get(b"x-test-card", b"").decode()}
            await send({"type": "http.response.start", "status": 402, "headers": []})
            await send({"type": "http.response.body", "body": b"{}"})

        wrapped = OlusoASGI(app, self.settings)
        for card in ("fp_1", "fp_2"):
            scope = asgi_scope("/pay", "POST", headers=dict(chrome_headers(), **{"X-Test-Card": card}))
            self.assertEqual(call_asgi(wrapped, scope)[0], 402)
        scope = asgi_scope("/pay", "POST", headers=dict(chrome_headers(), **{"X-Test-Card": "fp_3"}))
        self.assertEqual(call_asgi(wrapped, scope)[0], 403)


class SidecarVocabularyTests(AdapterBase):
    def test_the_sidecar_reads_a_key_from_a_header(self):
        from oluso.contrib.forward_auth import Sidecar
        sidecar = Sidecar(dict(self.settings, PROXY="nginx", TRUSTED_PROXIES=["127.0.0.1/32"]))

        def ask(key):
            headers = dict(chrome_headers(), **{"X-Original-URI": "/api/items", "X-Original-Method": "GET",
                                                "X-Forwarded-For": "198.51.100.7", "X-API-Key": key})
            return sidecar.answer("GET", "/auth", headers.items(), "127.0.0.1").status

        self.assertEqual([ask("k_live_1") for _ in range(3)], [200, 200, 403])
        self.assertEqual(ask("k_live_2"), 200)


class PathMemberTests(unittest.TestCase):
    def test_distinct_paths_count_pages_whose_addresses_carry_no_id(self):
        pol = policy(actions={"default": {"limits": [
            {"name": "pages-per-ip", "by": "ip", "distinct": "path", "max": 3, "window": 600}]}})
        eng, _ = engine(pol)
        for slug in ("blue-shirt", "red-shirt", "blue-shirt", "green-hat"):
            self.assertEqual(eng.decide(from_ip("203.0.113.1", f"/products/{slug}", "GET")).verdict, "allow")
        again = req("/products/blue-shirt", "GET", ip="203.0.113.1", query="ref=home")
        self.assertEqual(eng.decide(again).limits, [])  # a page already read, with a query, isn't a new page
        d = eng.decide(from_ip("203.0.113.1", "/products/black-boots", "GET"))
        self.assertEqual(d.limits, ["pages-per-ip"])


class PrefixListTests(unittest.TestCase):
    def setUp(self):
        pol = policy(keys={"phone": {}, "phone_prefix": {"prefix_of": "phone", "digits": 4}},
                     actions={"default": {"key_values": {"phone_prefix": ["44", "1268", "1"]}}})
        self.eng, _ = engine(pol)

    def test_a_listed_prefix_covers_every_number_that_starts_with_it(self):
        for phone in ("+44 7700 900123", "+1 268 555 0100", "+1 212 555 0100"):
            with self.subTest(phone=phone):
                self.assertEqual(self.eng.decide(from_ip("203.0.113.1"), keys={"phone": phone}).signals, [])
        d = self.eng.decide(from_ip("203.0.113.1"), keys={"phone": "+882 1612 3456"})
        self.assertEqual(d.verdict, "block")

    def test_a_prefix_list_holds_only_digits_no_longer_than_the_prefix(self):
        for values in (["+44"], ["44777"], ["uk"]):
            with self.subTest(values=values), self.assertRaises(PolicyError):
                policy(keys={"phone": {}, "phone_prefix": {"prefix_of": "phone", "digits": 4}},
                       actions={"default": {"key_values": {"phone_prefix": values}}})


class WarningTests(unittest.TestCase):
    def test_keys_and_outcomes_no_limit_uses_are_flagged_by_check(self):
        pol = policy(keys={"card": {}, "cart": {}}, outcomes={"declined": "failure", "refunded": "success"},
                     actions={"default": {"limits": [
                         {"name": "x", "by": "card", "outcome": "declined", "max": 3, "window": 60}]}})
        warnings = pol.warnings()
        self.assertEqual(len([w for w in warnings if "cart" in w]), 1)
        self.assertEqual(len([w for w in warnings if "refunded" in w]), 1)
        self.assertFalse([w for w in warnings if "card" in w.split() or "declined" in w])

    def test_a_limit_on_a_number_range_that_anyone_can_trip_for_everyone_is_flagged(self):
        keys = {"phone": {}, "phone_prefix": {"prefix_of": "phone", "digits": 4}}
        for extra in ({"verdict": "block"}, {"verdict": "challenge"}):
            with self.subTest(extra=extra):
                pol = policy(keys=keys, actions={"default": {"limits": [
                    dict({"name": "pumping", "by": "phone_prefix", "max": 10, "window": 3600}, **extra)]}})
                self.assertEqual(len([w for w in pol.warnings() if w.startswith("limit pumping")]), 1)
        pol = policy(keys=keys, actions={"default": {"limits": [
            {"name": "pumping", "by": "phone_prefix", "max": 10, "window": 3600, "passable": True}]}})
        self.assertEqual(pol.warnings(), [])

    def test_a_prefix_keys_source_counts_as_used(self):
        pol = policy(keys={"phone": {}, "phone_prefix": {"prefix_of": "phone", "digits": 4}},
                     actions={"default": {"key_values": {"phone_prefix": ["44"]}}})
        self.assertEqual(pol.warnings(), [])
