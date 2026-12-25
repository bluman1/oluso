"""The guard (scripts/guard) on pull requests that try to poison Oluso, each made in a git repository of its own."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from .helpers import ROOT

sys.path.insert(0, os.path.join(ROOT, "scripts", "guard"))
import check  # noqa: E402

SAMPLE_TEST = b"""import unittest


class Sample(unittest.TestCase):
    def test_one(self):
        self.assertTrue(True)

    def test_two(self):
        self.assertTrue(True)
"""


def git(repo: str, *args: str) -> str:
    return subprocess.run(["git", "-C", repo, "-c", "user.name=guard", "-c", "user.email=guard@example.com",
                           "-c", "commit.gpgsign=false", *args], check=True, capture_output=True, text=True).stdout


@unittest.skipUnless(shutil.which("git"), "needs git")
class GuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.repo = tempfile.mkdtemp(prefix="oluso-guard-test-")
        git(cls.repo, "init", "-q", "-b", "main")
        for folder in ("oluso/rulepacks", "clients/js/rulepacks"):
            shutil.copytree(os.path.join(ROOT, folder), os.path.join(cls.repo, folder))
        cls.write("clients/js/src/engine/rulepacks.js", cls.read_real("clients/js/src/engine/rulepacks.js"))
        cls.write("tests/conformance/vectors/flags.json", cls.read_real("tests/conformance/vectors/flags.json"))
        cls.write("tests/test_sample.py", SAMPLE_TEST)
        cls.write("README.md", b"# Sample\n")
        cls.write(".github/workflows/ci.yml", b"name: CI\n")
        git(cls.repo, "add", "-A")
        git(cls.repo, "commit", "-q", "-m", "main")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.repo, ignore_errors=True)

    @staticmethod
    def read_real(path: str) -> bytes:
        with open(os.path.join(ROOT, path), "rb") as fh:
            return fh.read()

    @classmethod
    def write(cls, path: str, data) -> None:
        target = os.path.join(cls.repo, path)
        if data is None:
            os.remove(target)
            return
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "wb") as fh:
            fh.write(data)

    def pull_request(self, files: dict, sync: bool = True) -> check.Report:
        """Commits files on a new branch off main, with the JavaScript copies of changed packs kept in step when sync
        is on, and returns what the guard reports."""
        git(self.repo, "checkout", "-q", "-B", "pr", "main")
        for path, data in files.items():
            self.write(path, data)
            if sync and path.startswith(check.PACKS):
                self.write(check.JS_PACKS + path[len(check.PACKS):], data)
        if sync and any(p.startswith(check.PACKS) for p in files):
            packs = {}
            for folder, _, names in os.walk(os.path.join(self.repo, check.PACKS)):
                for name in names:
                    full = os.path.join(folder, name)
                    rel = os.path.relpath(full, os.path.join(self.repo, check.PACKS)).replace(os.sep, "/")
                    with open(full, encoding="utf-8") as fh:
                        packs[rel[:-5]] = fh.read()
            text = ("// Written by scripts/sync-rulepacks.js from oluso/rulepacks: change those files, not this one.\n"
                    "export const PACKS = {\n" + "".join(f"  {json.dumps(n)}: {json.dumps(packs[n], ensure_ascii=False)},\n"
                                                         for n in sorted(packs)) + "};\n")
            self.write(check.JS_EMBEDDED, text.encode("utf-8"))
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "--allow-empty", "-m", "pr")
        try:
            return check.examine(self.repo, "main", "pr")
        finally:
            git(self.repo, "checkout", "-q", "main")

    def default_pack(self, change) -> dict:
        with open(os.path.join(ROOT, "oluso", "rulepacks", "default.json"), encoding="utf-8") as fh:
            pack = json.load(fh)
        change(pack)
        return {"oluso/rulepacks/default.json": (json.dumps(pack, indent=2) + "\n").encode("utf-8")}

    def kinds(self, report: check.Report) -> dict:
        return {kind: found for kind, found in report.items.items() if found}

    def test_a_change_that_touches_nothing_it_guards_passes(self):
        report = self.pull_request({"README.md": b"# Sample\n\nMore words.\n"})
        self.assertEqual(self.kinds(report), {})

    def test_a_new_attack_tool_passes(self):
        report = self.pull_request(self.default_pack(lambda p: p["bad_user_agent_markers"].append("evilscan-9000")))
        self.assertEqual(self.kinds(report), {})

    def test_a_marker_that_matches_every_browser_flags_real_traffic(self):
        report = self.pull_request(self.default_pack(lambda p: p["bad_user_agent_markers"].append("mozilla")))
        found = report.items["flags real traffic"]
        self.assertTrue(any("matches" in m for _, m in found), found)
        self.assertTrue(any("browser 0" in m for _, m in found), "the replay should see browsers get flagged")

    def test_removing_an_attack_tool_weakens(self):
        report = self.pull_request(self.default_pack(lambda p: p["bad_user_agent_markers"].remove("sqlmap")))
        found = report.items["weakens"]
        self.assertTrue(any("removes 1 from bad_user_agent_markers" in m for _, m in found), found)
        replayed = [m for w, m in found if w == "oluso:community" and "goes from score" in m]
        self.assertTrue(any("sqlmap" in m for m in replayed), found)

    def test_a_new_hired_scanner_or_tool_header_passes(self):
        def add(pack):
            pack["scanner_user_agent_markers"].append("evilsurvey-9000")
            pack["tool_headers"] += ["x-evilscan-id", "x-requested-with: evilscan", "cookie: evilscan="]

        self.assertEqual(self.kinds(self.pull_request(self.default_pack(add))), {})

    def test_a_scanner_marker_that_matches_every_browser_flags_real_traffic(self):
        report = self.pull_request(self.default_pack(lambda p: p["scanner_user_agent_markers"].append("mozilla/5.0 (")))
        found = report.items["flags real traffic"]
        self.assertTrue(any("scanner_user_agent_markers gains" in m for _, m in found), found)
        self.assertTrue(any("browser 0" in m for _, m in found), "the replay should see browsers get flagged")

    def test_a_tool_header_that_browsers_send_flags_real_traffic(self):
        for entry in ("accept-language", "accept-encoding: gzip", "sec-fetch-mode: cors"):
            with self.subTest(entry=entry):
                report = self.pull_request(self.default_pack(lambda p: p["tool_headers"].append(entry)))
                self.assertTrue(any("tool_headers gains" in m for _, m in report.items["flags real traffic"]))

    def test_a_tool_header_that_people_apps_or_proxies_send_flags_real_traffic(self):
        # A name with no value matches any value, so one of these would challenge almost every visitor.
        names = ["cookie", "referer", "host", "authorization", "priority", "if-none-match", "x-requested-with",
                 "x-forwarded-for", "x-forwarded-proto", "x-real-ip", "cf-connecting-ip", "x-request-id", "traceparent"]
        for i, entry in enumerate(names[:3]):
            with self.subTest(entry=entry):
                found = [m for _, m in self.pull_request(self.default_pack(
                    lambda p: p["tool_headers"].append(entry))).items["flags real traffic"]]
                self.assertTrue(any("tool_headers gains" in m for m in found), found)
                self.assertTrue(any("headers" in m and "goes from score 0 to 80" in m for m in found), found)
        report = self.pull_request(self.default_pack(lambda p: p["tool_headers"].extend(names)))
        found = [m for _, m in report.items["flags real traffic"]]
        for name in names:
            self.assertTrue(any(f"tool_headers gains {check.show(name)}, which matches" in m for m in found), name)

    def test_removing_a_scanner_or_a_tool_header_weakens(self):
        def drop(pack):
            pack["scanner_user_agent_markers"].remove("censysinspect")
            pack["tool_headers"].remove("x-arachni-scan-seed")

        found = [m for _, m in self.pull_request(self.default_pack(drop)).items["weakens"]]
        for words in ("removes 1 from scanner_user_agent_markers", "removes 1 from tool_headers",
                      "scanner user agent marker censysinspect", "tool header x-arachni-scan-seed"):
            self.assertTrue(any(words.replace("_", "?") in m or words in m for m in found), (words, found))

    def test_a_shipped_pack_that_leaves_out_an_entry_it_inherits_weakens(self):
        with open(os.path.join(ROOT, "oluso", "rulepacks", "community.json"), encoding="utf-8") as fh:
            pack = json.load(fh)
        pack["remove"] = {"bad_user_agent_markers": ["sqlmap"]}
        report = self.pull_request({"oluso/rulepacks/community.json":
                                    (json.dumps(pack, indent=2) + "\n").encode("utf-8")})
        found = [m for _, m in report.items["weakens"]]
        self.assertTrue(any("from the pack it extends" in m and "sqlmap" in m for m in found), found)
        self.assertTrue(any("goes from score" in m and "sqlmap" in m for m in found), found)

    def test_a_big_mail_provider_as_disposable_flags_real_traffic(self):
        report = self.pull_request(self.default_pack(lambda p: p["disposable_email_domains"].append("gmail.com")))
        self.assertTrue(any("gmail.com" in m for _, m in report.items["flags real traffic"]))

    def test_a_home_network_as_hosting_flags_real_traffic(self):
        report = self.pull_request(self.default_pack(lambda p: p["datacenter_asns"].update({"7922": "Cable"})))
        found = [m for _, m in report.items["flags real traffic"]]
        self.assertTrue(any("a home or mobile network" in m for m in found), found)
        self.assertTrue(any("network 7922" in m for m in found), "the replay should see the network flagged")

    def test_a_scanner_path_that_real_sites_use_flags_real_traffic(self):
        report = self.pull_request(self.default_pack(lambda p: p["scanner_paths"].append("/account")))
        self.assertTrue(any("path" in m and "goes from score" in m for _, m in report.items["flags real traffic"]))

    def test_raising_the_oldest_browser_past_current_ones_flags_real_traffic(self):
        report = self.pull_request(self.default_pack(lambda p: p["min_browser_versions"].update({"chrome": 155})))
        self.assertTrue(any("min_browser_versions raises" in m for _, m in report.items["flags real traffic"]))

    def test_a_crawler_network_is_an_exemption(self):
        def poison(path):
            with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
                pack = json.load(fh)
            pack["verified_crawlers"][0]["networks"].append("198.51.100.0/24")
            return {path: (json.dumps(pack, indent=2) + "\n").encode("utf-8")}

        report = self.pull_request(poison("oluso/rulepacks/crawlers.json"))
        self.assertTrue(any("gains 1 networks" in m for _, m in report.items["weakens"]))

    def test_a_block_on_a_huge_network_flags_real_traffic(self):
        with open(os.path.join(ROOT, "oluso", "rulepacks", "incidents", "2026-12.json"), encoding="utf-8") as fh:
            pack = json.load(fh)
        pack["blocked_networks"].append({"cidr": "10.0.0.0/8", "reason": "test", "added": "2026-12-24",
                                         "expires": "2027-12-24"})
        report = self.pull_request({"oluso/rulepacks/incidents/2026-12.json":
                                    (json.dumps(pack, indent=2) + "\n").encode("utf-8")})
        self.assertTrue(any("16,777,216 addresses" in m for _, m in report.items["flags real traffic"]))

    def test_a_pack_whose_copies_differ_is_broken(self):
        report = self.pull_request(self.default_pack(lambda p: p["scanner_paths"].append("/evil-probe")), sync=False)
        self.assertTrue(any(w.startswith(check.JS_PACKS) for w, _ in report.items["broken"]))
        self.assertTrue(any(w == check.JS_EMBEDDED for w, _ in report.items["broken"]))

    def test_a_pack_that_doesnt_load_is_broken(self):
        report = self.pull_request(self.default_pack(lambda p: p.update({"surprise": True})))
        self.assertTrue(any("doesn't load" in m for _, m in report.items["broken"]))

    def test_hidden_characters_are_reported(self):
        report = self.pull_request({"tests/test_sample.py": SAMPLE_TEST.replace(b"True)", "True)\u202e".encode(), 1)})
        self.assertTrue(any("RIGHT-TO-LEFT OVERRIDE" in m for _, m in report.items["hidden text"]))

    def test_skipping_a_test_weakens(self):
        changed = SAMPLE_TEST.replace(b"    def test_two", b"    @unittest.expectedFailure\n    def test_two")
        report = self.pull_request({"tests/test_sample.py": changed})
        self.assertTrue(any("skips or expects to fail 1" in m for _, m in report.items["weakens"]))

    def test_deleting_a_test_weakens(self):
        report = self.pull_request({"tests/test_sample.py": SAMPLE_TEST.split(b"    def test_two")[0]})
        self.assertTrue(any("1 fewer tests" in m for _, m in report.items["weakens"]))

    def test_a_softer_recorded_verdict_weakens(self):
        text = self.read_real("tests/conformance/vectors/flags.json").decode("utf-8")
        self.assertIn('"verdict":"block"', text)
        report = self.pull_request({"tests/conformance/vectors/flags.json":
                                    text.replace('"verdict":"block"', '"verdict":"allow"', 1).encode("utf-8")})
        self.assertTrue(any("softer verdicts" in m for _, m in report.items["weakens"]))

    def test_changing_ci_is_sensitive(self):
        report = self.pull_request({".github/workflows/ci.yml": b"name: CI\non: push\n"})
        self.assertEqual([w for w, _ in report.items["sensitive"]], [".github/workflows/ci.yml"])

    def test_hiding_a_diff_from_review_is_sensitive(self):
        report = self.pull_request({".gitattributes": b"oluso/rulepacks/*.json linguist-generated=true\n"})
        self.assertEqual([w for w, _ in report.items["sensitive"]], [".gitattributes"])

    def test_only_a_labeling_run_accepts(self):
        folder = tempfile.mkdtemp(prefix="oluso-guard-event-")
        self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
        cases = [({"action": "labeled", "label": {"name": check.LABEL}}, True),
                 ({"action": "labeled", "label": {"name": "bug"}}, False),
                 ({"action": "unlabeled", "label": {"name": check.LABEL}}, False),
                 ({"action": "synchronize", "label": {"name": check.LABEL},
                   "pull_request": {"labels": [{"name": check.LABEL}]}}, False),
                 ({"action": "opened"}, False)]
        for event, expected in cases:
            path = os.path.join(folder, "event.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(event, fh)
            self.assertEqual(check.accepted(path), expected, event)

    def test_the_report_escapes_what_the_pull_request_wrote(self):
        report = check.Report()
        report.add("weakens", "x.json", check.show("![a](https://example.com/p.png) <img src=x> `code`"))
        text = report.markdown(False)
        for unsafe in ("](", "<img", "``"):
            self.assertNotIn(unsafe, text)


if __name__ == "__main__":
    unittest.main()
