"""Search and AI crawlers, from the networks their operators publish, skip the browser checks they can't pass."""
import importlib.util
import json
import os
import tempfile
import unittest

from oluso.engine import Engine
from oluso.policy import load_policy
from oluso.rulepack import RulepackError, load_rulepack
from tests.helpers import ROOT, req, rulepack

GOOGLEBOT_DESKTOP = ("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Googlebot/2.1; "
                     "+http://www.google.com/bot.html) Chrome/131.0.6778.204 Safari/537.36")
GOOGLEBOT_PHONE = ("Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like "
                   "Gecko) Chrome/131.0.6778.204 Mobile Safari/537.36 (compatible; Googlebot/2.1; "
                   "+http://www.google.com/bot.html)")
EXAMPLEBOT = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; examplebot/1.0) Chrome/116.0.0.0 Safari/537.36"
GOOGLE_V4, GOOGLE_V6, GOOGLE_ASN = "66.249.66.1", "2001:4860:4801:10::1", 15169
SCRIPT = os.path.join(ROOT, "scripts", "update_crawlers.py")


def crawler_headers(ua):
    """What a crawler sends: no Accept-Language, no Sec-Fetch headers, no client hints."""
    return {"User-Agent": ua, "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Encoding": "gzip, deflate, br"}


def engine(rp=None):
    pol = load_policy({"version": "v", "mode": "enforce",
                       "actions": {"default": {"challenge_at": 60, "block_at": 100}}})
    return Engine(pol, rp or rulepack())


def keys(decision):
    return {s.key for s in decision.signals}


def examplebot_pack(**entry):
    crawler = dict({"name": "examplebot", "markers": ["examplebot"], "networks": ["157.55.39.0/24"]}, **entry)
    return {"name": "t", "version": "1", "min_browser_versions": {"chrome": 140}, "verified_crawlers": [crawler]}


class VerifiedCrawlerTests(unittest.TestCase):
    def test_googlebot_from_a_google_network_is_allowed(self):
        for ua, ip in ((GOOGLEBOT_DESKTOP, GOOGLE_V4), (GOOGLEBOT_PHONE, GOOGLE_V6)):
            with self.subTest(ip=ip):
                decision = engine().decide(req("/products/42", headers=crawler_headers(ua), ip=ip,
                                               asn=GOOGLE_ASN, scheme="https"))
                self.assertEqual(decision.verdict, "allow", keys(decision))
                self.assertIn("verified crawler googlebot", decision.notes)

    def test_googlebot_from_anywhere_else_keeps_every_check(self):
        decision = engine().decide(req("/products/42", headers=crawler_headers(GOOGLEBOT_DESKTOP),
                                       ip="203.0.113.9", asn=16509, scheme="https"))
        self.assertIn("crawler_unverified", keys(decision))
        self.assertTrue({"no_fetch_metadata", "client_hints_missing", "datacenter"} <= keys(decision))
        self.assertEqual(decision.verdict, "block")

    def test_a_list_without_ipv6_says_nothing_about_an_ipv6_claim(self):
        decision = engine(load_rulepack(examplebot_pack())).decide(
            req("/", headers=crawler_headers(EXAMPLEBOT), ip="2620:1ec:c11::200", scheme="https"))
        self.assertNotIn("crawler_unverified", keys(decision))
        self.assertIn("no_fetch_metadata", keys(decision))

    def test_a_verified_crawler_still_gets_the_content_checks(self):
        decision = engine().decide(req("/search", headers=crawler_headers(
            GOOGLEBOT_DESKTOP), ip=GOOGLE_V4, asn=GOOGLE_ASN, scheme="https", query="q=1%27%20OR%20%271%27%3D%271"))
        self.assertIn("sql_injection", keys(decision))
        self.assertEqual(decision.verdict, "block")

    def test_a_verified_crawler_still_gets_the_attack_tool_checks(self):
        ua = "sqlmap/1.8 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
        decision = engine().decide(req("/", headers=crawler_headers(ua), ip=GOOGLE_V4, asn=GOOGLE_ASN, scheme="https"))
        self.assertIn("ua_attack_tool", keys(decision))

    def test_a_marker_counts_only_as_a_whole_word(self):
        ua = "MyGooglebotChecker/1.0"
        decision = engine().decide(req("/", headers=crawler_headers(ua), ip="203.0.113.9", scheme="https"))
        self.assertNotIn("crawler_unverified", keys(decision))
        for claim in ("Googlebot-Image/1.0", "Mozilla/5.0 (compatible; Googlebot/2.1)", "googlebot"):
            with self.subTest(claim=claim):
                self.assertEqual(rulepack().crawler_claim("203.0.113.9", claim)[0].name, "googlebot")

    def test_check_warns_when_a_crawler_list_is_old(self):
        stale = load_rulepack(examplebot_pack(checked="2020-01-01"))
        self.assertTrue(any("examplebot" in w and "2020-01-01" in w for w in stale.warnings()))
        self.assertTrue(any("examplebot" in w for w in load_rulepack(examplebot_pack()).warnings()))  # never checked
        with self.assertRaises(RulepackError):
            load_rulepack(examplebot_pack(checked="last week"))

    def test_crawler_entries_are_checked(self):
        bad = {"a private network": {"networks": ["10.0.0.0/8"]}, "a network that wide": {"networks": ["66.0.0.0/8"]},
               "a short marker": {"markers": ["bot"]}, "an unknown field": {"verify": "dns"},
               "a bad name": {"name": "Example Bot!"}, "not a network": {"networks": ["google"]}}
        for what, entry in bad.items():
            with self.subTest(what=what), self.assertRaises(RulepackError):
                load_rulepack(examplebot_pack(**entry))

    def test_the_shipped_pack_knows_the_major_crawlers(self):
        crawlers = {c.name: c for c in rulepack().verified_crawlers}
        for name in ("googlebot", "bingbot", "applebot", "gptbot", "oai-searchbot", "duckduckbot"):
            with self.subTest(name=name):
                self.assertGreaterEqual(len(crawlers[name].networks), 5)


def load_script():
    spec = importlib.util.spec_from_file_location("update_crawlers", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class UpdateScriptTests(unittest.TestCase):
    def test_it_builds_from_saved_lists_and_keeps_an_entry_whose_new_list_is_bad(self):
        script = load_script()
        with tempfile.TemporaryDirectory() as tmp:
            saved = os.path.join(tmp, "saved")
            os.mkdir(saved)
            with open(os.path.join(saved, "googlebot.json"), "w") as fh:
                json.dump({"creationTime": "2026-12-21T00:00:00", "prefixes": [
                    {"ipv4Prefix": "66.249.64.0/27"}, {"ipv6Prefix": "2001:4860:4801:10::/64"}]}, fh)
            with open(os.path.join(saved, "bingbot.json"), "w") as fh:
                json.dump({"prefixes": [{"ipv4Prefix": "10.0.0.0/8"}]}, fh)  # a private range: refused
            previous = {"verified_crawlers": [{"name": "bingbot", "markers": ["bingbot"],
                                               "networks": ["157.55.39.0/24"]}]}
            out, problems = script.build(script.read_saved(saved), previous, today="2026-12-21")
        by_name = {c["name"]: c for c in out["verified_crawlers"]}
        self.assertEqual(by_name["googlebot"]["networks"], ["66.249.64.0/27", "2001:4860:4801:10::/64"])
        self.assertEqual(by_name["bingbot"]["networks"], ["157.55.39.0/24"])
        self.assertEqual(by_name["googlebot"]["checked"], "2026-12-21")
        self.assertNotIn("checked", by_name["bingbot"])  # kept from before, with the date it had
        self.assertTrue(any("bingbot" in p for p in problems))
        self.assertNotIn("applebot", by_name)  # no saved list and no earlier entry
        load_rulepack(dict(out, name="t", version="1"))  # what it writes is a pack the loader accepts

    def test_the_shipped_file_is_what_the_script_writes(self):
        script = load_script()
        with open(script.OUTPUT, encoding="utf-8") as fh:
            shipped = fh.read()
        self.assertEqual(shipped, script.render(json.loads(shipped)))


if __name__ == "__main__":
    unittest.main()
