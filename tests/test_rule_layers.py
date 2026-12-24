"""The business's own rules over the ones that ship with Oluso: duplicates, review state, and overrides."""
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from oluso import rulepack as rulepack_module
from oluso.engine import Engine
from oluso.policy import load_policy
from oluso.replay import browser_headers
from oluso.rulepack import PACKS_DIR, RulepackError, load_rulepack
from oluso.store import MemoryStore
from tests.helpers import chrome_headers, req

WHEN = {"field": "path", "op": "prefix", "value": "/probe"}
OTHER = {"field": "path", "op": "prefix", "value": "/other"}


def rule(rule_id, when=None, **extra):
    path = (when or WHEN).get("value")
    path = path if isinstance(path, str) and path.startswith("/") else "/probe"
    return {"id": rule_id, "version": 1, "description": f"The rule {rule_id}.", "weight": 60, "when": when or WHEN,
            "examples": {"stops": [{"path": path}]}, **extra}


class LayerCase(unittest.TestCase):
    """A stand-in for the packs that ship with Oluso, so a test can publish an update."""

    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.folder)
        self.shipped = os.path.join(self.folder, "shipped")
        os.mkdir(self.shipped)
        patch = mock.patch.object(rulepack_module, "PACKS_DIR", self.shipped)
        patch.start()
        self.addCleanup(patch.stop)
        self.path = os.path.join(self.folder, "rulepack.json")

    def ship(self, *rules, version="1"):
        with open(os.path.join(self.shipped, "community.json"), "w") as fh:
            json.dump({"name": "oluso-community", "version": version, "rules": list(rules)}, fh)

    def write(self, *rules, **extra):
        data = {"name": "acme", "version": "1", "extends": "oluso:community", "rules": list(rules), **extra}
        with open(self.path, "w") as fh:
            json.dump(data, fh)
        return data

    def load(self, *rules, **extra):
        self.write(*rules, **extra)
        return load_rulepack(self.path)

    def reviewed(self, *ids):
        self.write()
        return {"pack": "oluso-community", "version": "1", "reviewed": {
            r.id: r.record
            for r in load_rulepack(self.path).ruleset.upstream if not ids or r.id in ids}}

    def fired(self, pack, path="/probe"):
        eng = Engine(load_policy({"version": "1", "mode": "enforce"}), pack, store=MemoryStore())
        decision = eng.decide(req(path))
        return {s.key: s.weight for s in decision.signals}


class DuplicateTests(LayerCase):
    def one_runs(self, upstream, local, reason):
        self.ship(upstream)
        pack = self.load(local)
        self.assertEqual(self.fired(pack), {local["id"]: 30})
        self.assertEqual([(d.upstream, d.local) for d in pack.ruleset.duplicates], [(upstream["id"], local["id"])])
        self.assertIn(reason, pack.ruleset.duplicates[0].reason)

    def test_the_same_id_runs_once_as_the_local_copy(self):
        self.one_runs(rule("oluso/a", OTHER), rule("oluso/a", weight=30), "same id")

    def test_an_upstream_rule_that_replaces_the_local_one_runs_once(self):
        self.one_runs(rule("oluso/a", {"any": [WHEN, OTHER]}, replaces=["acme/a"]), rule("acme/a", weight=30),
                      "replaces")

    def test_an_upstream_rule_accepted_from_the_local_one_runs_once(self):
        origin = {"id": "acme/a", "fingerprint": "0" * 16}
        self.one_runs(rule("oluso/a", {"any": [WHEN, OTHER]}, origin=origin), rule("acme/a", weight=30), "came from")

    def test_the_same_conditions_under_two_ids_run_once(self):
        self.one_runs(rule("oluso/a"), rule("acme/a", {"all": [WHEN]}, weight=30), "same conditions")

    def test_a_local_rule_that_replaces_the_upstream_one_runs_alone(self):
        self.one_runs(rule("oluso/a", {"any": [WHEN, OTHER]}), rule("acme/a", weight=30, replaces=["oluso/a"]),
                      "linked")

    def test_an_origin_fingerprint_links_a_local_rule_that_was_renamed(self):
        self.ship(rule("oluso/a"))
        fingerprint = self.load().rules[0].fingerprint
        self.one_runs(rule("oluso/a", {"any": [WHEN, OTHER]}, origin={"id": "acme/old", "fingerprint": fingerprint}),
                      rule("acme/new", weight=30), "linked")

    def test_a_shadow_local_copy_still_stands_in_for_the_upstream_rule(self):
        self.ship(rule("oluso/a"))
        self.assertEqual(self.fired(self.load(rule("acme/a", mode="shadow"))), {"acme/a": 0})

    def test_an_outer_business_pack_replaces_a_rule_in_the_one_it_extends(self):
        self.ship()
        with open(os.path.join(self.folder, "base.json"), "w") as fh:
            json.dump({"name": "base", "version": "1", "rules": [rule("acme/a", weight=10)]}, fh)
        self.assertEqual(self.fired(self.load(rule("acme/a", weight=20), extends="base.json")), {"acme/a": 20})
        self.assertEqual(self.fired(self.load(rule("acme/b", weight=20, replaces=["acme/a"]), extends="base.json")),
                         {"acme/b": 20})

    def test_rules_that_replace_each_other_are_refused(self):
        self.ship()
        with self.assertRaisesRegex(RulepackError, "circle"):
            self.load(rule("acme/a", replaces=["acme/b"]), rule("acme/b", OTHER, replaces=["acme/a"]))


class ReviewTests(LayerCase):
    def test_without_an_upstream_section_every_rule_is_active(self):
        self.ship(rule("oluso/a"))
        self.assertEqual(self.fired(self.load()), {"oluso/a": 60})

    def test_a_rule_nobody_reviewed_runs_in_shadow(self):
        self.ship(rule("oluso/a"))
        seen = self.reviewed()
        self.assertEqual(self.fired(self.load(upstream=seen)), {"oluso/a": 60})
        self.ship(rule("oluso/a"), rule("oluso/b", {"any": [WHEN, OTHER]}), version="2")
        pack = self.load(upstream=seen)
        self.assertEqual(self.fired(pack), {"oluso/a": 60, "oluso/b": 0})
        self.assertEqual(dict(pack.ruleset.pending), {"oluso/b": "new"})

    def test_a_rule_whose_conditions_changed_runs_in_shadow(self):
        self.ship(rule("oluso/a"))
        seen = self.reviewed()
        self.ship(rule("oluso/a", {"any": [WHEN, OTHER]}, version=2), version="2")
        # Not even an override makes it active.
        pack = self.load(upstream=seen, overrides={"oluso/a": {"mode": "active", "weight": 100}})
        self.assertEqual(self.fired(pack), {"oluso/a": 0})
        self.assertEqual(dict(pack.ruleset.pending), {"oluso/a": "changed"})

    def test_a_new_weight_or_mode_waits_for_the_review_too(self):
        self.ship(rule("oluso/a", weight=20), rule("oluso/b", {"any": [WHEN, OTHER]}, mode="shadow"))
        seen = self.reviewed()
        self.ship(rule("oluso/a", weight=100), rule("oluso/b", {"any": [WHEN, OTHER]}), version="2")
        pack = self.load(upstream=seen)
        self.assertEqual(self.fired(pack), {"oluso/a": 20, "oluso/b": 0})
        self.assertEqual(pack.ruleset.held, ("oluso/a", "oluso/b"))

    def test_a_replacement_in_shadow_leaves_the_old_rule_running(self):
        self.ship(rule("oluso/a"))
        seen = self.reviewed()
        newer = rule("oluso/b", {"any": [WHEN, OTHER]}, replaces=["oluso/a"])
        self.ship(rule("oluso/a"), newer, version="2")
        self.assertEqual(self.fired(self.load(upstream=seen)), {"oluso/a": 60, "oluso/b": 0})
        self.assertEqual(self.fired(self.load()), {"oluso/b": 60})

    def test_a_reviewed_rule_that_starts_replacing_another_waits_for_the_review(self):
        a, b = rule("oluso/a", {"any": [WHEN, OTHER]}), rule("oluso/b")
        self.ship(a, b)
        seen = self.reviewed()
        self.ship(dict(a, replaces=["oluso/b"]), b, version="2")
        pack = self.load(upstream=seen)
        self.assertEqual(self.fired(pack), {"oluso/a": 0, "oluso/b": 60})
        self.assertEqual(dict(pack.ruleset.pending), {"oluso/a": "changed"})
        self.assertEqual(self.fired(self.load(upstream=self.reviewed())), {"oluso/a": 60})

    def test_a_reviewed_rule_that_gains_a_link_to_a_local_one_waits_for_the_review(self):
        # The link makes them one rule, and the local copy would then run alone.
        a, mine = rule("oluso/a", {"any": [WHEN, OTHER]}), rule("acme/x", weight=30)
        for link in ({"replaces": ["acme/x"]}, {"origin": {"id": "acme/x", "fingerprint": "0" * 16}}):
            self.ship(a)
            seen = self.reviewed()
            self.ship(dict(a, **link), version="2")
            pack = self.load(mine, upstream=seen)
            self.assertEqual(self.fired(pack), {"oluso/a": 0, "acme/x": 30})
            self.assertEqual(dict(pack.ruleset.pending), {"oluso/a": "changed"})

    def test_a_link_nobody_reviewed_does_not_reach_a_rule_through_another(self):
        a, b = rule("oluso/a", {"any": [WHEN, OTHER]}, replaces=["oluso/b"]), rule("oluso/b", OTHER)
        self.ship(a, b)
        seen = self.reviewed()
        self.ship(a, dict(b, origin={"id": "acme/x", "fingerprint": "0" * 16}), version="2")
        pack = self.load(rule("acme/x", {"not": OTHER}, weight=30), upstream=seen)
        self.assertEqual(self.fired(pack), {"oluso/a": 60, "acme/x": 30})

    def test_an_upstream_rule_never_switches_off_a_local_one(self):
        mine = rule("acme/x", weight=30)
        for link in ({"replaces": ["acme/x"]}, {"origin": {"id": "acme/x", "fingerprint": "0" * 16}}):
            self.ship(rule("oluso/a", {"any": [WHEN, OTHER]}, **link))
            for extra in ({}, {"upstream": {"reviewed": {}}}, {"upstream": self.reviewed()}):
                self.assertEqual(self.fired(self.load(mine, **extra))["acme/x"], 30)

    def test_a_record_without_the_links_counts_as_changed(self):
        self.ship(rule("oluso/a"))
        for name in ("replaces", "origin"):
            seen = self.reviewed()
            seen["reviewed"]["oluso/a"].pop(name, None)
            self.assertEqual(dict(self.load(upstream=seen).ruleset.pending), {"oluso/a": "changed"})

    def test_a_bad_section_is_refused(self):
        self.ship(rule("oluso/a"))
        for bad in ([], {"version": "1"}, {"reviewed": {"oluso/a": "abc"}}, {"reviewed": {}, "x": 1},
                    {"reviewed": {"oluso/a": {"fingerprint": "zz", "weight": 1, "mode": "active"}}}):
            with self.assertRaisesRegex(RulepackError, "upstream"):
                self.load(upstream=bad)


class OverrideTests(LayerCase):
    def test_weight_mode_and_off_apply_by_id_and_survive_an_update(self):
        ids = [rule("oluso/a"), rule("oluso/b", {"any": [WHEN, OTHER]}), rule("oluso/c", {"not": OTHER})]
        self.ship(*ids)
        overrides = {"oluso/a": {"weight": 5}, "oluso/b": {"mode": "shadow"}, "oluso/c": {"enabled": False}}
        for version in ("1", "2"):
            self.ship(*[dict(r, version=int(version), description="Reworded.") for r in ids], version=version)
            pack = self.load(upstream=self.reviewed(), overrides=overrides)
            self.assertEqual(self.fired(pack), {"oluso/a": 5, "oluso/b": 0})
            self.assertEqual(pack.ruleset.off, ("oluso/c",))

    def test_an_override_for_a_rule_that_is_gone_still_loads(self):
        self.ship()
        self.assertEqual(self.load(overrides={"oluso/gone": {"weight": 5}}).rules, ())

    def test_a_bad_override_is_refused(self):
        self.ship(rule("oluso/a"))
        for bad in ([], {"oluso/a": 5}, {"oluso/a": {"weight": 500}}, {"oluso/a": {"mode": "off"}},
                    {"oluso/a": {"enabled": "no"}}, {"oluso/a": {"wieght": 5}}):
            with self.assertRaisesRegex(RulepackError, "overrides"):
                self.load(overrides=bad)

    def test_the_digest_says_which_rules_ran(self):
        self.ship(rule("oluso/a"))
        plain = self.load()
        self.assertEqual(plain.digest, self.load().digest)
        self.assertNotEqual(plain.digest, self.load(overrides={"oluso/a": {"weight": 5}}).digest)


class CommunityPackTests(unittest.TestCase):
    def setUp(self):
        self.pack = load_rulepack({"name": "x", "version": "1", "extends": "oluso:community"})
        self.engine = Engine(load_policy({"version": "1"}), self.pack, store=MemoryStore())

    def signals(self, **kwargs):
        return {s.key for s in self.engine.decide(req(**kwargs)).signals}

    def test_it_extends_the_default_pack_and_the_default_pack_has_no_rules(self):
        default = load_rulepack()
        self.assertEqual(default.rules, ())
        self.assertEqual(self.pack.scanner_paths, default.scanner_paths)
        self.assertGreaterEqual(len(self.pack.rules), 2)
        self.assertTrue(all(r.upstream and r.id.startswith("oluso/") for r in self.pack.rules))

    def test_browser_traffic_and_ordinary_api_calls_trip_none_of_them(self):
        ids = {r.id for r in self.pack.rules}
        for headers in (chrome_headers(), browser_headers(150, "macOS"), {"User-Agent": "acme-app/3.1"},
                        chrome_headers(Range="bytes=0-1023, 4096-8191"), chrome_headers(Range="bytes=0-")):
            for method in ("GET", "HEAD", "POST", "DELETE"):
                self.assertFalse(ids & self.signals(method=method, headers=headers, query="q=debug+session&page=2"))
        override = chrome_headers(**{"X-HTTP-Method-Override": "PATCH"})
        self.assertFalse(ids & self.signals(method="POST", headers=override))  # how the header is meant to be used

    def test_each_one_fires_on_what_it_describes(self):
        for name in ("X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"):
            self.assertIn("oluso/write-disguised-as-read",
                          self.signals(headers=chrome_headers(**{name: "delete"})))
        self.assertIn("oluso/debugger-session", self.signals(query="XDEBUG_SESSION_START=phpstorm"))
        many = "bytes=" + ",".join(f"{i}-{i + 1}" for i in range(0, 600, 2))
        self.assertIn("oluso/byte-range-flood", self.signals(headers=chrome_headers(Range=many)))

    def test_no_shipped_rule_blocks_on_its_own(self):
        self.assertTrue(all(r.weight < 100 for r in self.pack.rules))
        self.assertTrue(os.path.isfile(os.path.join(PACKS_DIR, "community.json")))


if __name__ == "__main__":
    unittest.main()
