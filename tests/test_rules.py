"""Custom rules: conditions written as data in a rule pack, judged through the same machinery as built-in signals."""
import json
import os
import tempfile
import time
import unittest

from oluso.contrib.common import Runtime
from oluso.engine import Engine
from oluso.policy import load_policy
from oluso.replay import Entry, replay
from oluso.request import Request
from oluso.rulepack import RulepackError, load_rulepack
from oluso.store import MemoryStore
from oluso.trust import Account
from tests.helpers import chrome_headers, req

STOPS = {"stops": [{"path": "/"}]}


def rule(when, rule_id="acme/test-rule", **extra):
    return {"id": rule_id, "version": 1, "description": "A rule for a test.", "weight": 60, "when": when,
            "examples": STOPS, **extra}


def leaf(field, op, value=None, **extra):
    out = {"field": field, "op": op, **extra}
    if value is not None:
        out["value"] = value
    return out


def pack(*rules, **extra):
    return load_rulepack({"name": "acme", "version": "1", "rules": list(rules), **extra})


def policy(**extra):
    data = {"version": "test", "mode": "enforce", "actions": {"default": {}, "transfer": {}},
            "routes": [{"name": "transfers", "path_prefix": "/transfers", "action": "transfer"}],
            "keys": {"device": {}, "phone": {"normalize": "digits"}}}
    data.update(extra)
    return load_policy(data)


def engine(*rules, pol=None, sink=None, **extra):
    return Engine(pol or policy(), pack(*rules, **extra), store=MemoryStore(), sink=sink)


def fires(when, request=None, **decide):
    decision = engine(rule(when)).decide(request or req(), **decide)
    return "acme/test-rule" in [s.key for s in decision.signals]


def post(body, content_type="application/json", **kwargs):
    return req("/transfers", method="POST", headers=chrome_headers(**{"Content-Type": content_type}),
               body=body if isinstance(body, str) else json.dumps(body), **kwargs)


class FieldTests(unittest.TestCase):
    def test_method_host_path_route_and_action(self):
        r = req("/API/%54ransfers/", method="POST", host="Shop.Example.com")
        self.assertTrue(fires(leaf("method", "equals", "post"), r))
        self.assertTrue(fires(leaf("host", "equals", "SHOP.example.com"), r))
        self.assertTrue(fires(leaf("path", "equals", "/api/Transfers/"), r))
        self.assertTrue(fires(leaf("path", "prefix", "/api/"), r))
        self.assertTrue(fires(leaf("route", "equals", "transfers"), req("/transfers")))
        self.assertTrue(fires(leaf("action", "equals", "transfer"), req("/transfers")))
        self.assertFalse(fires(leaf("action", "equals", "transfer"), req("/other")))
        self.assertTrue(fires(leaf("action", "equals", "transfer"), req("/other"), action="transfer"))

    def test_a_method_override_header_counts_as_the_method_too(self):
        r = req(method="POST", headers=chrome_headers(**{"X-HTTP-Method-Override": "DELETE"}))
        self.assertTrue(fires(leaf("method", "equals", "DELETE"), r))
        self.assertTrue(fires(leaf("method", "equals", "POST"), r))

    def test_query_fields_match_any_repeated_value_and_names_keep_their_case(self):
        r = req(query="debug=0&debug=1&Name=a%20b")
        self.assertTrue(fires(leaf("query:debug", "equals", "1"), r))
        self.assertTrue(fires(leaf("query:Name", "equals", "a b"), r))
        self.assertFalse(fires(leaf("query:name", "exists"), r))

    def test_header_names_ignore_case_and_values_do_not_unless_asked(self):
        r = req(headers=chrome_headers(**{"X-App": "Mobile"}))
        self.assertTrue(fires(leaf("header:x-APP", "equals", "Mobile"), r))
        self.assertFalse(fires(leaf("header:X-App", "equals", "mobile"), r))
        self.assertTrue(fires(leaf("header:X-App", "equals", "mobile", ignore_case=True), r))

    def test_body_fields_are_the_top_level_ones_in_json_forms_and_multipart(self):
        self.assertTrue(fires(leaf("body:amount", "gt", 100), post({"amount": 500})))
        self.assertFalse(fires(leaf("body:amount", "exists"), post({"order": {"amount": 500}})))
        self.assertTrue(fires(leaf("body:amount", "gt", 100),
                              post("amount=1&amount=500", "application/x-www-form-urlencoded")))
        parts = '--x\r\nContent-Disposition: form-data; name="amount"\r\n\r\n500\r\n--x--\r\n'
        self.assertTrue(fires(leaf("body:amount", "gt", 100), post(parts, "multipart/form-data; boundary=x")))

    def test_country_asn_ip_user_agent_and_trust(self):
        r = req(ip="203.0.113.9", country="fr", asn=64500)
        self.assertTrue(fires(leaf("country", "in", ["FR", "de"]), r))
        self.assertTrue(fires(leaf("asn", "equals", 64500), r))
        self.assertTrue(fires(leaf("ip", "in_network", ["203.0.113.0/24"]), r))
        self.assertTrue(fires(leaf("ip", "equals", "::ffff:203.0.113.9"), r))
        self.assertTrue(fires(leaf("user_agent", "contains", "Chrome/"), r))
        self.assertTrue(fires(leaf("trust", "lt", 2), r, account=Account()))
        self.assertFalse(fires(leaf("trust", "lt", 2), r, account=Account(email_verified=True)))

    def test_a_key_compares_the_value_the_engine_computes(self):
        self.assertTrue(fires(leaf("key:device", "equals", "New"), keys={"device": " NEW "}))
        self.assertTrue(fires(leaf("key:phone", "prefix", "44"), keys={"phone": "+44 7700 900123"}))
        self.assertTrue(fires(leaf("key:device", "missing"), keys={}))
        # Nobody named any keys (a log replay), or the policy doesn't declare this one: Oluso can't say.
        self.assertFalse(fires(leaf("key:device", "missing")))
        self.assertFalse(fires(leaf("key:other", "missing"), keys={}))
        # The app named a value Oluso can't read. It isn't missing.
        self.assertFalse(fires(leaf("key:device", "missing"), keys={"device": ["x"]}))


class OperatorTests(unittest.TestCase):
    def test_text_operators(self):
        r = req(query="code=PROMO-2026")
        for op, yes, no in (("equals", "PROMO-2026", "PROMO"), ("in", ["A", "PROMO-2026"], ["A"]),
                            ("prefix", "PROMO", "2026"), ("suffix", "2026", "PROMO"), ("contains", "O-2", "x"),
                            ("matches", r"^[A-Z]+-\d{4}$", r"^\d+$"), ("longer_than", 9, 10)):
            with self.subTest(op=op):
                self.assertTrue(fires(leaf("query:code", op, yes), r))
                self.assertFalse(fires(leaf("query:code", op, no), r))

    def test_number_operators_read_numbers_and_numeric_text(self):
        for value in (5000, 5000.0, "5000", " 5e3 "):
            for op, yes, no in (("gt", 4999, 5000), ("gte", 5000, 5001), ("lt", 5001, 5000), ("lte", 5000, 4999),
                                ("equals", 5000, 1)):
                with self.subTest(value=value, op=op):
                    self.assertTrue(fires(leaf("body:amount", op, yes), post({"amount": value})))
                    self.assertFalse(fires(leaf("body:amount", op, no), post({"amount": value})))
        for value in ("lots", True, None, {"a": 1}, "nan"):
            self.assertFalse(fires(leaf("body:amount", "gt", 1), post({"amount": value})))
            self.assertFalse(fires({"not": leaf("body:amount", "gt", 1)}, post({"amount": value})))

    def test_a_blank_or_null_value_is_missing(self):
        for body in ({"device": ""}, {"device": "  "}, {"device": None}, {"other": 1}):
            self.assertTrue(fires(leaf("body:device", "missing"), post(body)))
            self.assertFalse(fires(leaf("body:device", "exists"), post(body)))
        for body in ({"device": 0}, {"device": False}, {"device": {"id": 1}}):
            self.assertTrue(fires(leaf("body:device", "exists"), post(body)))

    def test_all_any_and_not_combine(self):
        r = req("/transfers", country="FR")
        yes, no = leaf("country", "equals", "FR"), leaf("country", "equals", "DE")
        self.assertTrue(fires({"all": [yes, {"not": no}]}, r))
        self.assertFalse(fires({"all": [yes, no]}, r))
        self.assertTrue(fires({"any": [no, yes]}, r))
        self.assertFalse(fires({"not": {"any": [no, yes]}}, r))

    def test_a_comparison_on_something_the_request_lacks_never_fires_even_under_not(self):
        outside = {"not": leaf("country", "in", ["FR", "DE"])}
        self.assertTrue(fires(outside, req(country="US")))
        self.assertFalse(fires(outside, req()))
        self.assertFalse(fires(outside, req(country="XX")))  # what some CDNs send when they can't tell
        self.assertTrue(fires({"any": [leaf("country", "missing"), outside]}, req()))

    def test_what_a_log_or_adapter_did_not_keep_is_not_missing(self):
        nginx = Request.build("GET", "a.example", "/", {"User-Agent": "x"}, headers_complete=False)
        self.assertFalse(fires(leaf("header:x-app", "missing"), nginx))
        self.assertTrue(fires(leaf("header:x-app", "missing"), req()))
        self.assertFalse(fires(leaf("body:device", "missing"), req(method="POST")))  # no body arrived
        self.assertFalse(fires(leaf("body:device", "missing"), post({"a": 1}, body_complete=False)))


class LoadingTests(unittest.TestCase):
    def refused(self, pattern, *rules, **extra):
        with self.assertRaisesRegex(RulepackError, pattern):
            pack(*rules, **extra)

    def test_errors_name_the_rule_and_the_bad_part(self):
        ok = leaf("path", "equals", "/")
        self.refused(r"rules\[0\].*object", "x")
        self.refused(r"rules\[0\]: id", rule(ok, rule_id="Bad Id"))
        self.refused(r"acme/test-rule: unknown field color", rule(ok, color="red"))
        self.refused(r"acme/test-rule: version", rule(ok, version=0))
        self.refused(r"acme/test-rule: description", rule(ok, description=" "))
        for weight in (-1, 101, True, "5"):
            self.refused(r"acme/test-rule: weight", rule(ok, weight=weight))
        self.refused(r"acme/test-rule: mode", rule(ok, mode="loud"))
        self.refused(r"acme/test-rule: replaces", rule(ok, replaces="x"))
        self.refused(r"acme/test-rule: replaces", rule(ok, replaces=["acme/test-rule"]))
        self.refused(r"acme/test-rule: origin", rule(ok, origin={"id": "a/b"}))
        self.refused(r"acme/test-rule: examples.*stops", rule(ok, examples={"passes": [{}]}))
        self.refused(r"acme/test-rule: examples.stops\[0\]: unknown field pth",
                     rule(ok, examples={"stops": [{"pth": "/"}]}))
        self.refused(r"acme/test-rule: when.all\[1\]: field", rule({"all": [ok, leaf("colour", "exists")]}))
        self.refused(r"acme/test-rule: when: op", rule(leaf("path", "is", "/")))
        self.refused(r"acme/test-rule: when: .*in_network", rule(leaf("path", "in_network", ["10.0.0.0/8"])))
        self.refused(r"acme/test-rule: when: .*network", rule(leaf("ip", "in_network", ["nope"])))
        self.refused(r"acme/test-rule: when: .*number", rule(leaf("body:a", "gt", "5")))
        self.refused(r"acme/test-rule: when: .*value", rule(leaf("body:a", "exists", "5")))
        self.refused(r"acme/test-rule: when.*one of all, any, not", rule({"all": [ok], "any": [ok]}))
        self.refused(r"acme/test-rule: when.all", rule({"all": []}))
        self.refused(r"listed twice", rule(ok), rule(ok))
        self.refused(r"built-in signal", rule(ok, rule_id="tor"))

    def test_the_number_of_rules_and_conditions_is_capped(self):
        ok = leaf("path", "equals", "/")
        self.refused("500", *[rule(ok, rule_id=f"acme/r{i}") for i in range(501)])
        self.refused("conditions", rule({"any": [ok] * 51}))
        deep = ok
        for _ in range(12):
            deep = {"not": deep}
        self.refused("deep", rule(deep))

    def test_patterns_that_can_take_exponential_or_long_time_are_refused(self):
        for bad in (r"(a+)+$", r"(a|a)*b", r"(a|ab)*c", r"(.*a){20}", r"a*a*a*a*b", r"(?=a)b", r"(a)\1", r"[", "",
                    r"\d+-\d+", "x" * 201, r"((a?){9}){9}"):
            with self.subTest(pattern=bad):
                self.refused("matches", rule(leaf("query:a", "matches", bad)))
        for good in (r"^\d+-\d+$", r"\d{1,20}-\d{1,20}", r"^(?:\d{1,3}\.){3}\d{1,3}$", r"(?:foo|bar)-\d+", r"[a-z]+$"):
            with self.subTest(pattern=good):
                pack(rule(leaf("query:a", "matches", good)))

    def test_accepted_patterns_stay_fast_on_hostile_input(self):
        for pattern, value in ((r"^\d+-?\d+$", "1" * 512), (r"[a-z]+\d", "a" * 5000), (r"^a*a*b", "a" * 512),
                               (r"\d{1,20}-?\d{1,20}x", "1" * 5000)):
            eng = engine(rule(leaf("query:a", "matches", pattern)))
            r = req(query="a=" + value)
            start = time.perf_counter()
            eng.decide(r)
            self.assertLess(time.perf_counter() - start, 0.5, pattern)

    def test_a_pattern_tied_to_the_end_never_matches_a_value_that_was_cut(self):
        self.assertFalse(fires(leaf("query:a", "matches", "^[a-z]+$"), req(query="a=" + "a" * 600 + "!")))
        self.assertTrue(fires(leaf("query:a", "matches", "^[a-z]+"), req(query="a=" + "a" * 600 + "!")))

    def test_a_pack_without_rules_keeps_its_digest(self):
        data = {"name": "acme", "version": "1", "scanner_paths": ["/x"]}
        import hashlib
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        self.assertEqual(load_rulepack(data).digest, hashlib.sha256(canonical.encode()).hexdigest())


class FingerprintTests(unittest.TestCase):
    def fp(self, when, **extra):
        return pack(rule(when, **extra)).rules[0].fingerprint

    def test_only_the_conditions_count(self):
        ok = leaf("path", "equals", "/a")
        self.assertRegex(self.fp(ok), r"^[0-9a-f]{16}$")
        self.assertEqual(self.fp(ok), self.fp(ok, weight=5, version=9, description="Other.", mode="shadow"))
        self.assertNotEqual(self.fp(ok), self.fp(leaf("path", "equals", "/b")))

    def test_order_case_and_spelling_that_mean_the_same_do_not_count(self):
        a, b = leaf("header:X-App", "exists"), leaf("method", "in", ["get", "POST"])
        self.assertEqual(self.fp({"all": [a, b]}),
                         self.fp({"all": [leaf("method", "in", ["POST", "GET", "GET"]), leaf("header:x-app", "exists")]}))
        self.assertEqual(self.fp({"all": [a]}), self.fp(a))
        self.assertEqual(self.fp(leaf("body:n", "gt", 5)), self.fp(leaf("body:n", "gt", 5.0)))
        self.assertNotEqual(self.fp({"all": [a, b]}), self.fp({"any": [a, b]}))
        self.assertNotEqual(self.fp(leaf("body:n", "equals", "1")), self.fp(leaf("body:n", "equals", 1)))


class EngineTests(unittest.TestCase):
    when = leaf("path", "prefix", "/transfers")

    def test_a_rule_adds_a_signal_with_its_weight_and_reason(self):
        decision = engine(rule(self.when)).decide(req("/transfers"))
        found = [s for s in decision.signals if s.key == "acme/test-rule"]
        self.assertEqual([(s.weight, s.reason, s.hard) for s in found], [(60, "A rule for a test.", False)])
        self.assertEqual(decision.verdict, "challenge")

    def test_an_action_reweights_or_switches_off_a_rule_by_id(self):
        heavy = policy(actions={"transfer": {"weights": {"acme/test-rule": 100}}})
        off = policy(actions={"transfer": {"disabled": ["acme/test-rule"]}})
        self.assertEqual(engine(rule(self.when), pol=heavy).decide(req("/transfers")).verdict, "block")
        self.assertEqual(engine(rule(self.when), pol=off).decide(req("/transfers")).signals, [])

    def test_a_shadow_rule_is_recorded_and_never_changes_a_verdict(self):
        events = []
        heavy = policy(actions={"transfer": {"weights": {"acme/test-rule": 100}}})
        eng = engine(rule(self.when, mode="shadow", weight=100), pol=heavy, sink=events.append)
        decision = eng.decide(req("/transfers"))
        self.assertEqual((decision.verdict, decision.score), ("allow", 0))
        self.assertEqual([(s.key, s.weight) for s in decision.signals], [("acme/test-rule", 0)])
        # An allowed request logs no event otherwise, and a shadow period needs something to read.
        self.assertEqual(events[0]["signals"], ["acme/test-rule"])
        self.assertEqual(events[0]["shadow_rules"], ["acme/test-rule"])
        self.assertEqual(events[0]["verdict"], "allow")

    def test_events_without_shadow_rules_keep_their_shape(self):
        events = []
        eng = engine(rule(self.when), sink=events.append)
        eng.decide(req("/transfers"))
        eng.decide(req("/other"))
        self.assertEqual(len(events), 1)
        self.assertNotIn("shadow_rules", events[0])
        self.assertEqual(json.loads(json.dumps(events[0]))["signals"], ["acme/test-rule"])

    def test_a_rule_runs_on_machine_routes_too(self):
        pol = policy(routes=[{"name": "hook", "path_prefix": "/hook", "kind": "machine"}])
        self.assertEqual(engine(rule(leaf("header:x-sig", "missing")), pol=pol).decide(req("/hook")).verdict,
                         "challenge")

    def test_five_hundred_rules_stay_cheap(self):
        rules = [rule({"all": [leaf("action", "equals", "transfer"), leaf("body:amount", "gt", i)]},
                      rule_id=f"acme/r{i}") for i in range(500)]
        eng = engine(*rules)
        r = post({"amount": -1})
        start = time.perf_counter()
        for _ in range(20):
            eng.decide(r)
        self.assertLess((time.perf_counter() - start) / 20, 0.05)

    def test_an_adapter_looks_up_the_account_only_when_a_trust_rule_could_fire(self):
        folder = tempfile.mkdtemp()
        paths = {}
        for name, data in (("policy", {"version": "1", "routes": [
                {"name": "transfers", "path_prefix": "/transfers", "action": "transfer"}],
                "actions": {"transfer": {}, "off": {"disabled": ["acme/test-rule"]}}}),
                ("rulepack", {"name": "a", "version": "1", "rules": [rule(
                    {"all": [leaf("action", "equals", "transfer"), leaf("trust", "lt", 2)]})]})):
            paths[name] = os.path.join(folder, name + ".json")
            with open(paths[name], "w") as fh:
                json.dump(data, fh)
        rt = Runtime({"POLICY": paths["policy"], "RULEPACK": paths["rulepack"], "TRUST_PROVIDER": lambda r: None})
        self.assertTrue(rt.needs_account(req("/transfers")))
        self.assertFalse(rt.needs_account(req("/other")))


class ReplayTests(unittest.TestCase):
    def test_replay_counts_every_request_a_rule_fires_on_by_kind(self):
        entries = [Entry(i, req("/transfers" if i % 2 else "/", ip="203.0.113.5" if i < 6 else "198.51.100.5",
                                ts=i), 200) for i in range(10)]
        labels = [{"name": "bad", "kind": "attack", "ips": ["203.0.113.5"]},
                  {"name": "fine", "kind": "good", "ips": ["198.51.100.5"]}]
        shadow = pack(rule(leaf("path", "prefix", "/transfers"), mode="shadow"))
        report = replay([], policy(), shadow, labels, entries=entries)
        self.assertEqual(report["rules"], {"acme/test-rule": {"attack": 3, "good": 2, "other": 0, "unlabeled": 0}})
        self.assertEqual(report["labeled_requests"], {"attack": 6, "good": 4, "other": 0, "unlabeled": 0})
        self.assertNotIn("rules", replay([], policy(), pack(), labels, entries=entries))


if __name__ == "__main__":
    unittest.main()
