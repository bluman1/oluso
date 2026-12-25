import json
import os
import tempfile
import unittest

from oluso.rulepack import _LIST_FIELDS, DEFAULT_PACK, RulepackError, load_rulepack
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

    def mine(self, **fields):
        return {"name": "mine", "version": "1", "extends": "oluso:default", **fields}

    def test_a_pack_leaves_out_entries_of_the_pack_it_extends(self):
        default = load_rulepack()
        pack = load_rulepack(self.mine(remove={"scanner_user_agent_markers": [" CensysInspect "],
                                               "bad_user_agent_markers": ["openvas"], "bad_user_agents": ["ZmEu"],
                                               "tool_headers": ["Trace-Test: Nikto"], "oob_domains": ["interact.sh"]}))
        self.assertEqual(set(default.scanner_user_agent_markers) - set(pack.scanner_user_agent_markers),
                         {"censysinspect"})
        self.assertEqual(set(default.bad_user_agent_markers) - set(pack.bad_user_agent_markers), {"openvas"})
        self.assertEqual(default.bad_user_agents - pack.bad_user_agents, {"ZmEu"})
        self.assertEqual(set(default.tool_headers) - set(pack.tool_headers), {("trace-test", "nikto")})
        self.assertTrue(default.oob_pattern.search("a.interact.sh"))
        self.assertFalse(pack.oob_pattern.search("a.interact.sh"))
        self.assertEqual(pack.injection_markers, default.injection_markers)
        self.assertEqual([w for w in pack.warnings() if w.startswith("remove")], [])

    def test_removing_what_no_pack_lists_is_a_warning(self):
        # An upgrade of Oluso can drop or rename an entry, and that can't stop a business's pack from loading.
        pack = load_rulepack(self.mine(remove={"scanner_paths": ["/nothing-lists-this", "/.env"],
                                               "bad_user_agents": ["zmeu"]}))
        self.assertNotIn("/.env", pack.scanner_paths)
        self.assertIn("ZmEu", pack.bad_user_agents)
        self.assertEqual([w for w in pack.warnings() if w.startswith("remove")], [
            "remove: no pack this one extends lists '/nothing-lists-this' in scanner_paths, so nothing was removed",
            "remove: no pack this one extends lists 'zmeu' in bad_user_agents, so nothing was removed"])

    def test_a_removed_entry_can_be_added_back(self):
        # remove looks only at the packs this one extends, so its own entries stay.
        pack = load_rulepack(self.mine(remove={"scanner_paths": ["/.env"]}, scanner_paths=["/.env", "/ours"]))
        self.assertEqual(pack.scanner_paths[-2:], ("/.env", "/ours"))
        with tempfile.TemporaryDirectory() as folder:
            with open(os.path.join(folder, "group.json"), "w") as fh:
                json.dump(self.mine(remove={"scanner_paths": ["/.env"]}), fh)
            with open(os.path.join(folder, "shop.json"), "w") as fh:
                json.dump({"name": "shop", "version": "1", "extends": "group.json"}, fh)
            self.assertNotIn("/.env", load_rulepack(os.path.join(folder, "shop.json")).scanner_paths)

    def test_the_digest_covers_what_a_pack_removes(self):
        plain = load_rulepack(self.mine())
        self.assertNotEqual(load_rulepack(self.mine(remove={"scanner_paths": ["/.env"]})).digest, plain.digest)
        self.assertEqual(load_rulepack(self.mine(remove={"scanner_paths": ["/not-listed"]})).digest, plain.digest)

    def test_a_remove_of_the_wrong_shape_is_refused(self):
        shape = "remove must map a list, such as scanner_paths, to the entries to leave out"
        none = "remove leaves entries out of the pack this one extends, and this one extends none"
        for pack, message in (
                (self.mine(remove=["/.env"]), shape), (self.mine(remove=None), shape),
                (self.mine(remove={"scanner_path": ["/.env"]}), "remove: unknown list: scanner_path"),
                (self.mine(remove={"rules": ["oluso/debugger-session"]}), "remove: unknown list: rules"),
                (self.mine(remove={"scanner_paths": "/.env"}), "remove: scanner_paths must be a list of strings"),
                (self.mine(remove={"scanner_paths": [1]}), "remove: scanner_paths must be a list of strings"),
                ({"name": "x", "version": "1", "remove": {}}, none),
                ({"name": "x", "version": "1", "tool_headers": ["Two Words"]},
                 "tool_headers: 'two words' isn't a header name, or a name, a colon, and a value")):
            with self.subTest(pack=pack), self.assertRaises(RulepackError) as raised:
                load_rulepack(pack)
            self.assertEqual(str(raised.exception), message)

    def test_a_tool_header_is_a_name_and_perhaps_a_value(self):
        pack = load_rulepack({"name": "x", "version": "1",
                              "tool_headers": ["X-Example-Scan", " Trace-Test:  Example ", "a:"]})
        self.assertEqual(pack.tool_headers, (("x-example-scan", ""), ("trace-test", "example"), ("a", "")))
        for bad in ("two words", ": value", "trace test: x", "name : x"):
            with self.subTest(bad=bad), self.assertRaisesRegex(RulepackError, "tool_headers"):
                load_rulepack({"name": "x", "version": "1", "tool_headers": [bad]})

    def test_the_default_packs_lists_repeat_nothing(self):
        for key in _LIST_FIELDS:
            entries = self.data.get(key, [])
            self.assertEqual(len(entries), len(set(entries)), key)
        self.assertEqual(set(self.data["bad_user_agent_markers"]) & set(self.data["scanner_user_agent_markers"]), set())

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
