"""The commands a business or its coding agent uses on custom rules: check, init, test, contribute, and update."""
import io
import json
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout

from oluso.__main__ import main
from oluso.rulepack import load_rulepack
from tests.test_rule_layers import OTHER, WHEN, LayerCase, rule


class CommandCase(LayerCase):
    def setUp(self):
        super().setUp()
        self.policy = os.path.join(self.folder, "policy.json")
        self.write_policy()

    def write_policy(self, **extra):
        with open(self.policy, "w") as fh:
            json.dump({"version": "p1", "routes": [], **extra}, fh)

    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = main(list(argv))
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def read(self):
        with open(self.path) as fh:
            return json.load(fh)

    def logs(self, *lines):
        """An nginx log of (address, path) requests, and labels: 203.0.113.0/24 attacks, 198.51.100.0/24 is good."""
        log, labels = os.path.join(self.folder, "access.log"), os.path.join(self.folder, "labels.json")
        with open(log, "w") as fh:
            for i, (ip, path) in enumerate(lines):
                fh.write(f'{ip} - - [21/Dec/2026:10:{i:02d}:00 +0000] "GET {path} HTTP/1.1" 200 5 "-" "acme-app/3"\n')
        with open(labels, "w") as fh:
            json.dump({"labels": [{"name": "secret-incident", "kind": "attack", "cidrs": ["203.0.113.0/24"]},
                                  {"name": "secret-customer", "kind": "good", "cidrs": ["198.51.100.0/24"]}]}, fh)
        return ["--policy", self.policy, "--labels", labels, "--logs", log]


class CheckTests(CommandCase):
    def check(self, *extra):
        return self.run_main("check", "--policy", self.policy, "--rulepack", self.path, *extra)

    def test_it_warns_about_a_pattern_the_javascript_engine_cant_read(self):
        def pattern(name, value):
            return rule(f"acme/{name}", {"field": "query:q", "op": "matches", "value": value})
        self.ship()
        self.write(pattern("named", r"^caf\N{LATIN SMALL LETTER E WITH ACUTE}"), pattern("coded", r"^caf\u00e9"),
                   pattern("literal", r"^\\N{2}"))
        code, out, _ = self.check()
        self.assertEqual(code, 0)
        self.assertIn(r"rule acme/named: the pattern names a character with \N{...}, which the JavaScript engine can't "
                      r"read; write it as \u and its four hex digits", out)
        self.assertNotIn("acme/coded: the pattern", out)
        self.assertNotIn("acme/literal: the pattern", out)

    def test_it_reports_each_duplicate_pair_and_what_waits_for_review(self):
        self.ship(rule("oluso/a"), rule("oluso/b", OTHER))
        self.write(rule("acme/a"), upstream={"version": "0", "reviewed": {}})
        code, out, _ = self.check()
        self.assertEqual(code, 0)
        self.assertIn("oluso/a and acme/a are the same rule (same conditions); acme/a runs", out)
        self.assertIn("oluso/b", out)
        self.assertIn("in shadow until you review", out)
        self.assertIn("rules: 1 active, 1 in shadow, 0 switched off", out)

    def test_a_pack_without_rules_prints_what_it_always_did(self):
        self.ship()
        self.write()
        self.assertEqual(len(self.check()[1].splitlines()), 2)

    def test_it_warns_about_names_the_policy_does_not_have(self):
        self.ship()
        both = {"all": [{"field": "action", "op": "equals", "value": "tranfer"},
                        {"field": "route", "op": "in", "value": ["nowhere"]},
                        {"field": "key:device", "op": "exists"}, {"field": "trust", "op": "lt", "value": 2}]}
        self.write(rule("acme/a", both), overrides={"oluso/gone": {"weight": 1}})
        self.write_policy(actions={"login": {"weights": {"acme/typo": 5}, "disabled": ["acme/other-typo"]}})
        out = self.check()[1]
        for text in ("action tranfer", "route nowhere", "key device", "oluso/gone", "acme/typo", "acme/other-typo"):
            self.assertIn(text, out)

    def test_a_key_only_a_rule_uses_is_not_reported_as_unused(self):
        self.ship()
        self.write_policy(keys={"device": {}})
        self.write(rule("acme/a", {"field": "key:device", "op": "exists"}))
        self.assertNotIn("key device", self.check()[1])

    def test_a_digits_key_compared_with_other_characters_is_reported(self):
        self.ship()
        self.write_policy(keys={"phone": {"normalize": "digits"}})
        self.write(rule("acme/a", {"field": "key:phone", "op": "prefix", "value": "+44"}))
        self.assertIn("only digits", self.check()[1])

    def test_json_output_for_an_agent(self):
        self.ship(rule("oluso/a"), rule("oluso/b", OTHER))
        self.write(rule("acme/a"), upstream={"version": "0", "reviewed": {}})
        code, out, err = self.check("--json")
        data = json.loads(out)
        self.assertEqual((code, err, data["ok"], data["errors"]), (0, "", True, []))
        self.assertEqual(data["duplicates"], [{"upstream": "oluso/a", "local": "acme/a", "runs": "acme/a",
                                               "reason": "same conditions"}])
        self.assertEqual(data["needs_review"], [{"id": "oluso/b", "why": "new"}])
        self.assertEqual([(r["id"], r["mode"], r["source"]) for r in data["rules"]],
                         [("oluso/b", "shadow", "upstream"), ("acme/a", "active", "local")])
        self.assertEqual(data["policy"]["version"], "p1")
        self.assertTrue(all(set(w) == {"file", "message"} for w in data["warnings"]))

    def test_json_output_lists_the_errors_in_both_files(self):
        self.ship()
        self.write(rule("acme/a", {"field": "nope", "op": "exists"}))
        self.write_policy(mode="loud")
        code, out, _ = self.check("--json")
        data = json.loads(out)
        self.assertEqual((code, data["ok"]), (1, False))
        self.assertEqual([e["file"] for e in data["errors"]], ["policy", "rulepack"])
        self.assertIn("acme/a", data["errors"][1]["message"])


class InitTests(CommandCase):
    def test_it_writes_a_business_pack_that_has_reviewed_the_current_rules(self):
        self.ship(rule("oluso/a"))
        app = os.path.join(self.folder, "app")
        os.mkdir(app)
        code, out, _ = self.run_main("init", "--dir", app, "--out", os.path.join(self.folder, "found.json"),
                                     "--rulepack", self.path)
        self.assertEqual(code, 0)
        self.assertIn(self.path, out)
        pack = load_rulepack(self.path)
        self.assertEqual([(r.id, r.mode) for r in pack.rules], [("oluso/a", "active")])
        self.assertEqual(self.read()["upstream"]["version"], "1")
        self.assertEqual(self.read()["upstream"]["reviewed"]["oluso/a"], {
            "fingerprint": pack.rules[0].fingerprint, "weight": 60, "mode": "active", "replaces": [], "origin": None})
        self.ship(rule("oluso/a"), rule("oluso/b", OTHER), version="2")
        self.assertEqual([(r.id, r.mode) for r in load_rulepack(self.path).rules],
                         [("oluso/a", "active"), ("oluso/b", "shadow")])

    def test_it_writes_the_policy_and_the_pack_together_or_neither(self):
        self.ship()
        out_path = os.path.join(self.folder, "new-policy.json")
        args = ("init", "--template", "store", "--out", out_path, "--rulepack", self.path)
        self.write()
        code, _, err = self.run_main(*args)
        self.assertEqual(code, 1)
        self.assertIn("already exists", err)
        self.assertFalse(os.path.exists(out_path))
        self.assertEqual(self.run_main(*args, "--force")[0], 0)
        self.assertEqual(self.run_main("check", "--policy", out_path, "--rulepack", self.path)[0], 0)

    def test_the_policy_on_standard_output_stays_plain_json(self):
        self.ship()
        code, out, _ = self.run_main("init", "--template", "basic", "--rulepack", self.path)
        self.assertEqual(code, 0)
        json.loads(out)


class RunExamplesTests(CommandCase):
    def test_passing_examples_exit_zero(self):
        self.ship()
        good = rule("acme/a", {"all": [{"field": "action", "op": "equals", "value": "transfer"},
                                       {"field": "body:amount", "op": "gt", "value": 5},
                                       {"field": "key:device_new", "op": "equals", "value": "yes"},
                                       {"field": "trust", "op": "lt", "value": 3},
                                       {"field": "route", "op": "equals", "value": "transfers"}]})
        full = {"method": "POST", "path": "/t", "route": "transfers", "action": "transfer", "trust": 2,
                "body": {"amount": 9}, "keys": {"device_new": "yes"}}
        good["examples"] = {"stops": [full], "passes": [dict(full, trust=3), dict(full, body={"amount": 5}),
                                                        dict(full, keys={})]}
        self.write(good)
        code, out, _ = self.run_main("test", "--rulepack", self.path)
        self.assertEqual(code, 0, out)
        self.assertIn("4 examples of 1 rule passed", out)

    def test_failing_examples_are_named_and_exit_one(self):
        self.ship()
        bad = rule("acme/a", examples={"stops": [{"path": "/x", "note": "a probe"}], "passes": [{"path": "/probe"}]})
        self.write(bad)
        code, out, _ = self.run_main("test", "--rulepack", self.path)
        self.assertEqual(code, 1)
        self.assertIn("acme/a: examples.stops[0] (a probe): the rule didn't fire", out)
        self.assertIn("acme/a: examples.passes[0]: the rule fired", out)
        data = json.loads(self.run_main("test", "--rulepack", self.path, "--json")[1])
        self.assertEqual((data["ok"], data["passed"], len(data["failed"])), (False, 0, 2))

    def test_a_shadow_rule_is_tested_and_a_broken_pack_fails(self):
        self.ship()
        self.write(rule("acme/a", mode="shadow"))
        self.assertEqual(self.run_main("test", "--rulepack", self.path)[0], 0)
        self.write(rule("Bad"))
        code, _, err = self.run_main("test", "--rulepack", self.path)
        self.assertEqual(code, 1)
        self.assertIn("id", err)

    def test_the_policy_decides_the_route_and_says_why_an_example_fails(self):
        self.ship()
        by_route = rule("acme/a", {"field": "route", "op": "equals", "value": "pay"},
                        examples={"stops": [{"path": "/pay", "route": "pay"}]})
        self.write(by_route)
        args = ("test", "--rulepack", self.path, "--policy", self.policy)
        self.write_policy(routes=[{"name": "pay", "path_prefix": "/pay"}])
        self.assertEqual(self.run_main(*args)[0], 0)
        self.write_policy(routes=[{"name": "pay", "path_prefix": "/payments"}])
        code, out, _ = self.run_main(*args)
        self.assertEqual(code, 1)
        self.assertIn("route default, not pay", out)
        self.write(rule("acme/a", examples={"stops": [{"path": "/probe", "ip": "203.0.113.5"}]}))
        self.write_policy(trusted_networks=["203.0.113.0/24"])
        self.assertIn("trusted network", self.run_main(*args)[1])

    def test_a_rule_the_policy_switches_off_is_skipped_and_said_so(self):
        self.ship()
        self.write(rule("acme/a"))
        self.write_policy(actions={"default": {"disabled": ["acme/a"]}})
        code, out, _ = self.run_main("test", "--rulepack", self.path, "--policy", self.policy)
        self.assertEqual(code, 0)
        self.assertIn("skipped", out)


class ContributeTests(CommandCase):
    def setUp(self):
        super().setUp()
        self.ship(rule("oluso/a", OTHER))
        self.out = os.path.join(self.folder, "bundle")

    def contribute(self, name="acme/a", *extra):
        return self.run_main("contribute", name, "--rulepack", self.path, "--out", self.out, *extra)

    def bundle(self, name):
        with open(os.path.join(self.out, name)) as fh:
            return fh.read()

    def test_the_bundle_is_a_pack_that_passes_its_own_tests(self):
        self.write(rule("acme/a", weight=35))
        code, out, err = self.contribute()
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(sorted(os.listdir(self.out)), ["README.md", "evidence.json", "rule.json"])
        path = os.path.join(self.out, "rule.json")
        self.assertEqual(self.run_main("test", "--rulepack", path)[0], 0)
        shared = load_rulepack(path).rules[0]
        fingerprint = load_rulepack(self.path).ruleset.local[0].fingerprint
        self.assertEqual((shared.id, shared.weight, shared.fingerprint), ("acme/a", 35, fingerprint))
        self.assertEqual((shared.origin_id, shared.origin_fingerprint), ("acme/a", fingerprint))
        self.assertIn(fingerprint, self.bundle("README.md"))
        self.assertIsNone(json.loads(self.bundle("evidence.json"))["replay"])

    def test_evidence_holds_counts_and_nothing_that_names_anyone(self):
        self.write(rule("acme/a"))
        logs = self.logs(("203.0.113.5", "/probe"), ("203.0.113.6", "/x"), ("198.51.100.7", "/x"))
        self.assertEqual(self.contribute("acme/a", *logs)[0], 0)
        evidence = json.loads(self.bundle("evidence.json"))
        self.assertEqual(evidence["replay"]["attack"], {"requests": 2, "fired_on": 1})
        self.assertEqual(evidence["replay"]["good"], {"requests": 1, "fired_on": 0})
        everything = "".join(self.bundle(n) for n in os.listdir(self.out))
        for private in ("203.0.113", "198.51.100", "secret-incident", "secret-customer", self.folder, "p1"):
            self.assertNotIn(private, everything)

    def test_evidence_says_when_logs_cannot_show_what_the_rule_reads(self):
        self.write(rule("acme/a", {"any": [WHEN, {"field": "body:amount", "op": "gt", "value": 5}]}))
        self.contribute("acme/a", *self.logs(("203.0.113.5", "/probe")))
        self.assertEqual(json.loads(self.bundle("evidence.json"))["not_in_access_logs"], ["body:amount"])

    def test_credentials_in_examples_are_refused(self):
        for name in ("Cookie", "authorization", "Proxy-Authorization", "X-Api-Key", "X-Session-Token"):
            for kind in ("stops", "passes"):
                examples = {"stops": [{"path": "/probe"}], "passes": []}
                examples[kind] = [{"path": "/probe" if kind == "stops" else "/", "headers": {name: "x"}}]
                self.write(rule("acme/a", examples=examples))
                code, _, err = self.contribute()
                self.assertEqual(code, 1)
                self.assertIn(name, err)
                self.assertFalse(os.path.exists(self.out))

    def test_credentials_in_an_example_query_or_body_are_refused(self):
        form = {"Content-Type": "application/x-www-form-urlencoded"}
        parts = '--x\r\nContent-Disposition: form-data; name="password"\r\n\r\nhunter2\r\n--x--\r\n'
        for name, request in (
                ("password", {"path": "/probe?password=hunter2"}),
                ("access_token", {"path": "/probe?a=1&access%5Ftoken=hunter2"}),
                ("access_token", {"path": "/probe#access_token=hunter2"}),
                ("api_key", {"query": "api_key=hunter2"}), ("api_key", {"query": {"api_key": "hunter2"}}),
                ("password", {"body": {"password": "hunter2"}}), ("password", {"body": '{"password": "hunter2"}'}),
                ("client_secret", {"body": {"login": [{"client_secret": "hunter2"}]}}),
                ("password", {"body": "user=a&password=hunter2", "headers": form}),
                ("password", {"body": parts, "headers": {"Content-Type": "multipart/form-data; boundary=x"}})):
            for kind in ("stops", "passes"):
                with self.subTest(request=request, kind=kind):
                    example = {"path": "/probe" if kind == "stops" else "/", "method": "POST", **request}
                    if kind == "passes":
                        example["path"] = example["path"].replace("/probe", "/")
                    self.write(rule("acme/a", examples={"stops": [{"path": "/probe"}], kind: [example]}))
                    code, _, err = self.contribute()
                    self.assertEqual(code, 1)
                    self.assertIn(name, err)
                    self.assertNotIn("hunter2", err)
                    self.assertFalse(os.path.exists(self.out))

    def test_an_example_too_big_to_read_in_full_is_refused(self):
        body = {f"f{i}": "x" for i in range(3000)}
        self.write(rule("acme/a", examples={"stops": [{"path": "/probe", "body": body}]}))
        code, _, err = self.contribute()
        self.assertEqual(code, 1)
        self.assertIn("too big", err)

    def test_an_encoded_personal_value_in_a_path_is_reported(self):
        self.write(rule("acme/a", examples={"stops": [{"path": "/probe?to=ana%40corp.test"}]}))
        self.assertIn("email address", self.contribute()[2])

    def test_values_that_look_personal_are_reported(self):
        self.write(rule("acme/a", description="Seen from ana@corp.test.", examples={"stops": [
            {"path": "/probe", "body": {"to": "+44 7700 900123"}, "ip": "8.8.4.4"}],
            "passes": [{"path": "/", "body": {"amount": 5000000}, "ip": "203.0.113.5"}]}))
        code, _, err = self.contribute()
        self.assertEqual(code, 0)
        self.assertEqual(len([line for line in err.splitlines() if line.startswith("warning")]), 3)
        self.assertNotIn("900123", err)

    def test_it_refuses_a_rule_that_is_not_yours_fails_its_examples_or_has_nowhere_to_go(self):
        self.write(rule("acme/a"), rule("acme/b", OTHER, examples={"stops": [{"path": "/"}]}))
        self.assertIn("ships with Oluso", self.contribute("oluso/a")[2])
        self.assertIn("no rule", self.contribute("acme/zzz")[2])
        self.assertIn("didn't fire", self.contribute("acme/b")[2])
        os.mkdir(self.out)
        with open(os.path.join(self.out, "mine.txt"), "w"):
            pass
        code, _, err = self.contribute()
        self.assertEqual(code, 1)
        self.assertIn("isn't empty", err)

    def test_logs_need_labels_and_a_policy(self):
        self.write(rule("acme/a"))
        code, _, err = self.contribute("acme/a", "--logs", self.policy)
        self.assertEqual(code, 1)
        self.assertIn("--labels", err)


class UpdateTests(CommandCase):
    def update(self, *extra):
        return self.run_main("update", "--rulepack", self.path, *extra)

    def start(self, *shipped, local=(), **extra):
        self.ship(*shipped)
        self.write(*local, upstream=self.reviewed(), **extra)

    def test_the_plan_lists_every_kind_of_change_and_writes_nothing(self):
        self.start(rule("oluso/changed"), rule("oluso/gone", {"field": "path", "op": "equals", "value": "/gone"}),
                   rule("oluso/heavier", {"field": "path", "op": "equals", "value": "/h"}, weight=10),
                   local=[rule("acme/mine", {"field": "path", "op": "equals", "value": "/mine"})],
                   overrides={"oluso/changed": {"weight": 5}, "oluso/gone": {"weight": 5}})
        self.ship(rule("oluso/changed", OTHER, version=2),
                  rule("oluso/heavier", {"field": "path", "op": "equals", "value": "/h"}, weight=90),
                  rule("oluso/new", {"field": "path", "op": "equals", "value": "/new"}, replaces=["oluso/gone"]),
                  rule("oluso/twin", {"field": "path", "op": "equals", "value": "/mine"}), version="2")
        before = self.read()
        code, out, _ = self.update()
        self.assertEqual(code, 0)
        self.assertEqual(self.read(), before)
        plan = json.loads(self.update("--json")[1])
        self.assertEqual([r["id"] for r in plan["new"]], ["oluso/new"])
        self.assertEqual([r["id"] for r in plan["changed"]], ["oluso/changed"])
        self.assertEqual(plan["settings"], [{"id": "oluso/heavier", "weight": [10, 90], "mode": ["active", "active"]}])
        self.assertEqual(plan["removed"], [{"id": "oluso/gone", "replaced_by": "oluso/new"}])
        self.assertEqual([(d["upstream"], d["local"]) for d in plan["duplicates"]], [("oluso/twin", "acme/mine")])
        self.assertEqual(plan["overrides"], [{"id": "oluso/changed", "why": "changed"},
                                             {"id": "oluso/gone", "why": "removed"}])
        self.assertFalse(plan["accepted"])
        for text in ("oluso/new", "oluso/twin", "--drop-local acme/mine", "--accept"):
            self.assertIn(text, out)

    def test_a_change_to_what_a_rule_replaces_is_in_the_plan_and_the_review(self):
        a, b = rule("oluso/a", {"any": [WHEN, OTHER]}), rule("oluso/b")
        self.start(a, b)
        origin = {"id": "acme/z", "fingerprint": "0" * 16}
        self.ship(dict(a, replaces=["oluso/b"], origin=origin), b, version="2")
        changed = json.loads(self.update("--json")[1])["changed"]
        self.assertEqual([(c["id"], c["what"]) for c in changed], [("oluso/a", ["replaces", "origin"])])
        self.assertEqual(changed[0]["replaces"], [[], ["oluso/b"]])
        self.assertEqual(changed[0]["origin"], [None, origin])
        out = self.update()[1]
        self.assertIn("replaces nothing before, oluso/b now", out)
        self.assertIn("comes from nothing before, acme/z now", out)
        self.assertEqual(self.update("--accept")[0], 0)
        self.assertEqual(self.read()["upstream"]["reviewed"]["oluso/a"]["replaces"], ["oluso/b"])
        self.assertEqual([r.id for r in load_rulepack(self.path).rules], ["oluso/a"])
        self.assertIn("Nothing to review", self.update()[1])

    def test_a_record_from_before_links_were_kept_is_reviewed_once(self):
        self.start(rule("oluso/a"))
        data = self.read()
        for name in ("replaces", "origin"):
            del data["upstream"]["reviewed"]["oluso/a"][name]
        with open(self.path, "w") as fh:
            json.dump(data, fh)
        self.assertEqual(json.loads(self.update("--json")[1])["changed"][0]["what"], ["replaces", "origin"])
        self.assertIn("not recorded before", self.update()[1])
        self.assertEqual(self.update("--accept")[0], 0)
        self.assertIn("Nothing to review", self.update()[1])

    def test_accept_records_the_review_and_keeps_the_rest_of_the_file(self):
        self.start(rule("oluso/a"), local=[rule("acme/x", {"field": "path", "op": "equals", "value": "/x"})],
                   overrides={"oluso/b": {"weight": 7}}, scanner_paths=["/mine"])
        self.ship(rule("oluso/a", {"any": [WHEN, OTHER]}), rule("oluso/b", OTHER), version="2")
        before = self.read()
        code, out, _ = self.update("--accept")
        self.assertEqual(code, 0, out)
        after = self.read()
        self.assertEqual({k: v for k, v in after.items() if k != "upstream"},
                         {k: v for k, v in before.items() if k != "upstream"})
        self.assertEqual(after["upstream"]["version"], "2")
        pack = load_rulepack(self.path)
        self.assertEqual({r.id: (r.mode, r.weight) for r in pack.rules},
                         {"oluso/a": ("active", 60), "oluso/b": ("active", 7), "acme/x": ("active", 60)})
        self.assertIn("put the previous", out)
        self.assertIn("Nothing to review", self.update()[1])

    def test_a_failing_example_stops_the_accept(self):
        self.start(rule("oluso/a"))
        self.ship(rule("oluso/a"), rule("oluso/b", OTHER, examples={"stops": [{"path": "/"}]}), version="2")
        before = self.read()
        code, out, _ = self.update("--accept")
        self.assertEqual(code, 1)
        self.assertIn("oluso/b", out)
        self.assertEqual(self.read(), before)

    def test_a_replay_that_flags_more_good_traffic_stops_the_accept(self):
        self.start(rule("oluso/a"))
        self.ship(rule("oluso/a"), rule("oluso/b", OTHER, weight=90), version="2")
        before = self.read()
        code, out, _ = self.update("--accept", *self.logs(("203.0.113.5", "/x"), ("198.51.100.7", "/other")))
        self.assertEqual(code, 1)
        self.assertIn("good", out)
        self.assertEqual(self.read(), before)
        code, _, _ = self.update("--accept", *self.logs(("203.0.113.5", "/other"), ("198.51.100.7", "/x")))
        self.assertEqual(code, 0)
        self.assertNotEqual(self.read(), before)

    def test_a_replay_that_catches_less_stops_the_accept(self):
        self.start(rule("oluso/a", weight=90))
        self.ship(rule("oluso/a", weight=0), version="2")
        code, out, _ = self.update("--accept", *self.logs(("203.0.113.5", "/probe")))
        self.assertEqual(code, 1)
        self.assertIn("attack", out)

    def test_drop_local_moves_to_the_upstream_rule_and_keeps_the_settings(self):
        self.start(local=[rule("acme/a", weight=33, mode="shadow"), rule("acme/b", OTHER)])
        self.ship(rule("oluso/a", weight=80), version="2")
        code, out, _ = self.update("--accept", "--drop-local", "acme/a")
        self.assertEqual(code, 0, out)
        after = self.read()
        self.assertEqual([r["id"] for r in after["rules"]], ["acme/b"])
        self.assertEqual(after["overrides"], {"oluso/a": {"weight": 33, "mode": "shadow"}})
        pack = load_rulepack(self.path)
        self.assertEqual(pack.ruleset.duplicates, ())
        self.assertEqual([(r.id, r.weight, r.mode) for r in pack.rules],
                         [("oluso/a", 33, "shadow"), ("acme/b", 60, "active")])

    def test_drop_local_refuses_a_rule_that_is_not_a_duplicate(self):
        self.start(rule("oluso/a"), local=[rule("acme/b", OTHER)])
        code, _, err = self.update("--accept", "--drop-local", "acme/b")
        self.assertEqual(code, 1)
        self.assertIn("acme/b", err)
        self.assertEqual(self.update("--drop-local", "acme/b")[0], 1)

    def test_accepting_leaves_a_duplicate_unreviewed(self):
        # Deleting the local copy later mustn't switch on conditions nobody looked at.
        self.start(local=[rule("oluso/a", weight=33)])
        self.ship(rule("oluso/a", OTHER), rule("oluso/b", {"field": "path", "op": "equals", "value": "/b"}))
        self.assertEqual(self.update("--accept")[0], 0)
        self.assertEqual(list(self.read()["upstream"]["reviewed"]), ["oluso/b"])

    def test_a_pack_with_no_upstream_section_can_start_one(self):
        self.ship(rule("oluso/a"))
        self.write()
        self.assertIn("no upstream section", self.update()[1])
        self.assertEqual(self.update("--accept")[0], 0)
        self.assertEqual(list(self.read()["upstream"]["reviewed"]), ["oluso/a"])

    def test_it_never_writes_to_a_pack_that_ships_with_oluso(self):
        self.ship(rule("oluso/a"))
        path = os.path.join(self.shipped, "community.json")
        code, _, err = self.run_main("update", "--rulepack", path, "--accept")
        self.assertEqual(code, 1)
        self.assertIn("ships with Oluso", err)
        with open(path) as fh:
            self.assertNotIn("upstream", json.load(fh))

    def test_a_pack_that_extends_no_shipped_rules_is_told_how(self):
        self.ship()
        self.write()
        code, out, _ = self.update()
        self.assertEqual(code, 0)
        self.assertIn("oluso:community", out)


if __name__ == "__main__":
    unittest.main()
