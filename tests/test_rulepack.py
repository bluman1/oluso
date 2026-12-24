import json
import os
import tempfile
import unittest

from oluso.rulepack import DEFAULT_PACK, RulepackError, load_rulepack
from tests.helpers import DEFAULT_RULEPACK, INCIDENT_RULEPACK


class RulepackTests(unittest.TestCase):
    def setUp(self):
        with open(DEFAULT_RULEPACK) as fh:
            self.data = json.load(fh)

    def test_default_pack_loads(self):
        pack = load_rulepack(DEFAULT_RULEPACK)
        self.assertEqual(pack.name, "oluso-default")
        self.assertEqual(len(pack.digest), 64)
        self.assertIn("dnslog.cn", pack.oob_domains)
        self.assertEqual(pack.min_browser_versions["chrome"], 140)

    def test_digest_ignores_key_order_and_whitespace(self):
        shuffled = dict(reversed(list(self.data.items())))
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump(shuffled, fh, indent=4)
        try:
            self.assertEqual(load_rulepack(fh.name).digest, load_rulepack(DEFAULT_RULEPACK).digest)
        finally:
            os.unlink(fh.name)

    def test_a_changed_entry_changes_the_digest(self):
        changed = dict(self.data, scanner_paths=self.data["scanner_paths"] + ["/new-probe"])
        self.assertNotEqual(load_rulepack(changed).digest, load_rulepack(self.data).digest)

    def test_unknown_field_is_refused(self):
        with self.assertRaisesRegex(RulepackError, "unknown field"):
            load_rulepack(dict(self.data, oob_domain=["x.example"]))

    def test_wrong_type_is_refused(self):
        with self.assertRaisesRegex(RulepackError, "scanner_paths"):
            load_rulepack(dict(self.data, scanner_paths="/.env"))

    def test_bad_network_is_refused(self):
        with self.assertRaisesRegex(RulepackError, "blocked_networks"):
            load_rulepack(dict(self.data, blocked_networks=[{"cidr": "not-a-network", "reason": "x"}]))

    def test_version_is_required(self):
        data = dict(self.data)
        del data["version"]
        with self.assertRaisesRegex(RulepackError, "version"):
            load_rulepack(data)

    def test_check_uses_the_shipped_pack_without_a_path(self):
        import contextlib, io
        from oluso.__main__ import main
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(["check", "--policy", os.path.join(os.path.dirname(DEFAULT_RULEPACK), "..", "..",
                                                                     "examples", "policy.example.json")]), 0)
        self.assertIn("oluso-default", out.getvalue())

    def test_the_default_pack_ships_inside_the_package(self):
        import oluso
        self.assertTrue(os.path.abspath(DEFAULT_PACK).startswith(os.path.dirname(os.path.abspath(oluso.__file__))))
        self.assertEqual(load_rulepack().digest, load_rulepack(DEFAULT_RULEPACK).digest)

    def test_an_incident_pack_adds_to_the_pack_it_extends(self):
        base = load_rulepack(DEFAULT_RULEPACK)
        incident = load_rulepack(INCIDENT_RULEPACK)
        self.assertEqual(incident.name, "oluso-incident-2026-12")
        self.assertTrue(set(base.scanner_paths) <= set(incident.scanner_paths))
        self.assertTrue(set(base.bad_user_agents) < set(incident.bad_user_agents))
        crawlers = os.path.join(os.path.dirname(os.path.abspath(DEFAULT_RULEPACK)), "crawlers.json")
        self.assertEqual(set(incident.sources), {crawlers, os.path.abspath(DEFAULT_RULEPACK),
                                                 os.path.abspath(INCIDENT_RULEPACK)})
        with tempfile.TemporaryDirectory() as tmp:
            for name, extends in (("a.json", "b.json"), ("b.json", "a.json")):
                with open(os.path.join(tmp, name), "w") as fh:
                    json.dump({"name": name, "version": "1", "extends": extends}, fh)
            with self.assertRaisesRegex(RulepackError, "extends"):
                load_rulepack(os.path.join(tmp, "a.json"))
        with self.assertRaisesRegex(RulepackError, "extends"):
            load_rulepack({"name": "x", "version": "1", "extends": "default.json"})  # no file to resolve it from

    def test_a_pack_can_extend_a_shipped_pack_by_name_from_anywhere(self):
        pack = load_rulepack({"name": "mine", "version": "1", "extends": "oluso:default",
                              "bad_user_agents": ["campaign-x/1.0"]})
        self.assertIn("campaign-x/1.0", pack.bad_user_agents)
        self.assertIn("googlebot", {c.name for c in pack.verified_crawlers})
        with tempfile.TemporaryDirectory() as tmp:  # a copy of the default pack, edited somewhere else
            with open(os.path.join(tmp, "default.json"), "w") as fh:
                json.dump(self.data, fh)
            self.assertIn("googlebot", {c.name for c in load_rulepack(os.path.join(tmp, "default.json")).verified_crawlers})
        for bad in ("oluso:nothing", "oluso:../default", "oluso:"):
            with self.subTest(extends=bad), self.assertRaisesRegex(RulepackError, "extends"):
                load_rulepack({"name": "x", "version": "1", "extends": bad})

    def test_a_blocked_network_stops_counting_once_it_expires(self):
        pack = load_rulepack(dict(self.data, blocked_networks=[
            {"cidr": "198.51.100.0/24", "reason": "x", "added": "2026-12-01", "expires": "2027-06-01"}]))
        before, after = 1_796_000_000, 1_812_000_000  # 2026-11-30 and 2027-06-03, in UTC
        self.assertIsNotNone(pack.blocked_network_for("198.51.100.7", before))
        self.assertIsNone(pack.blocked_network_for("198.51.100.7", after))
        with self.assertRaisesRegex(RulepackError, "expires"):
            load_rulepack(dict(self.data, blocked_networks=[{"cidr": "198.51.100.0/24", "expires": "June"}]))


if __name__ == "__main__":
    unittest.main()
