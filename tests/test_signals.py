"""Request checks, against real browsers and the incident's attacker requests."""
import json
import unittest
from urllib.parse import quote

from oluso.signals import BROWSER_CHECKS, request_signals
from tests.helpers import (ANDROID_WEBVIEW, CHROME_121, CHROME_159, IPHONE_SAFARI_15, chrome_headers, incident_rulepack,
                           req, rulepack)

RP = rulepack()
INCIDENT_RP = incident_rulepack()


def keys(request):
    return {s.key for s in request_signals(request, RP)}


class RealClientsTests(unittest.TestCase):
    def test_current_chrome_raises_nothing(self):
        self.assertEqual(keys(req("/api/v1/orders/")), set())

    def test_android_app_raises_nothing(self):
        self.assertEqual(keys(req(headers={"User-Agent": "okhttp/4.12.0", "Accept-Encoding": "gzip"})), set())

    def test_old_iphone_without_fetch_metadata_raises_nothing(self):
        headers = {"User-Agent": IPHONE_SAFARI_15, "Accept": "*/*", "Accept-Language": "en-GB,en;q=0.9",
                   "Origin": "https://app.example.com"}
        self.assertEqual(keys(req(method="POST", headers=headers)), set())

    def test_in_app_webview_without_fetch_metadata_raises_nothing(self):
        headers = {"User-Agent": ANDROID_WEBVIEW, "Accept": "*/*", "Accept-Language": "en-GB,en;q=0.9"}
        self.assertEqual(keys(req(headers=headers)), set())

    def test_a_log_that_kept_only_the_user_agent_does_not_look_like_a_bot(self):
        self.assertEqual(keys(req(headers={"User-Agent": CHROME_121.replace("121", "159")}, headers_complete=False)),
                         set())


class UserAgentTests(unittest.TestCase):
    def test_incident_bot_truncated_user_agent(self):
        # Dec 12: forged Origin, truncated user agent, no Accept-Language.
        headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "Origin": "https://partner.example.com",
                   "Accept": "*/*"}
        self.assertIn("ua_forged", keys(req(method="POST", headers=headers)))
        incident = {s.key for s in request_signals(req(method="POST", headers=headers), INCIDENT_RP)}
        self.assertTrue({"ua_attack_tool", "ua_forged"} <= incident)

    def test_forged_mozilla_without_gecko(self):
        self.assertIn("ua_forged", keys(req(headers={"User-Agent": "Mozilla/5.0 (X11; Linux) SomeBot"})))

    def test_compatible_crawler_is_not_forged(self):
        ua = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
        self.assertNotIn("ua_forged", keys(req(headers={"User-Agent": ua})))

    def test_scanner_tool_names(self):
        for ua in ("sqlmap/1.8", "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)"):
            self.assertIn("ua_attack_tool", keys(req(headers={"User-Agent": ua})), ua)

    def test_incident_campaign_names_are_in_the_incident_pack_only(self):
        ua = "bissa-nemesiis/1.0"
        incident = {s.key for s in request_signals(req(headers={"User-Agent": ua}), INCIDENT_RP)}
        self.assertIn("ua_attack_tool", incident)
        self.assertNotIn("ua_attack_tool", keys(req(headers={"User-Agent": ua})))

    def test_headless_chrome(self):
        ua = CHROME_121.replace("Chrome/121", "HeadlessChrome/159")
        self.assertIn("ua_automation", keys(req(headers=chrome_headers(ua))))

    def test_command_line_tools(self):
        self.assertIn("ua_tool", keys(req(headers={"User-Agent": "curl/7.88.1", "Accept": "*/*"})))

    def test_missing_user_agent(self):
        self.assertIn("ua_missing", keys(req(headers={"Accept": "*/*"})))

    def test_year_old_desktop_chrome_is_stale(self):
        # Dec 13: every request in the password spray came from Chrome/121 on Windows, through a proxy service.
        self.assertEqual(keys(req(headers=chrome_headers(CHROME_121))), {"ua_stale_browser"})

    def test_windows_7_on_its_last_chrome_is_not_stale(self):
        ua = CHROME_121.replace("Windows NT 10.0", "Windows NT 6.1").replace("Chrome/121", "Chrome/109")
        self.assertNotIn("ua_stale_browser", keys(req(headers=chrome_headers(ua))))

    def test_firefox_115_on_its_last_systems_is_not_stale(self):
        for system in ("Windows NT 6.1; Win64; x64", "Windows NT 6.3; Win64; x64", "Macintosh; Intel Mac OS X 10.14"):
            ua = f"Mozilla/5.0 ({system}; rv:115.0) Gecko/20100101 Firefox/115.0"
            self.assertNotIn("ua_stale_browser", keys(req(headers={"User-Agent": ua, "Accept": "*/*"})), system)

    def test_firefox_115_on_a_current_system_is_stale(self):
        for system in ("Windows NT 10.0; Win64; x64", "Macintosh; Intel Mac OS X 10.15", "X11; Linux x86_64"):
            ua = f"Mozilla/5.0 ({system}; rv:115.0) Gecko/20100101 Firefox/115.0"
            self.assertIn("ua_stale_browser", keys(req(headers={"User-Agent": ua, "Accept": "*/*"})), system)

    def test_old_mobile_chrome_is_not_stale(self):
        headers = {"User-Agent": ANDROID_WEBVIEW.replace("; wv", ""), "Accept": "*/*",
                   "Accept-Language": "en-GB", "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors"}
        self.assertNotIn("ua_stale_browser", keys(req(headers=headers)))


class HeaderTests(unittest.TestCase):
    def test_browser_without_accept_language(self):
        headers = chrome_headers()
        del headers["Accept-Language"]
        self.assertIn("no_accept_language", keys(req(headers=headers)))

    def test_chrome_without_fetch_metadata(self):
        headers = {k: v for k, v in chrome_headers().items() if not k.startswith("Sec-Fetch")}
        self.assertIn("no_fetch_metadata", keys(req(headers=headers)))

    def test_forged_origin_from_a_full_browser_user_agent(self):
        headers = {k: v for k, v in chrome_headers().items() if not k.startswith("Sec-")}
        headers["Origin"] = "https://partner.example.com"
        found = keys(req(method="POST", headers=headers))
        self.assertIn("origin_without_fetch_metadata", found)
        self.assertNotIn("no_fetch_metadata", found)

    def test_client_hints_that_contradict_the_user_agent(self):
        self.assertIn("client_hints_mismatch", keys(req(headers=chrome_headers(platform='"macOS"'))))

    def test_headless_chrome_without_fetch_metadata(self):
        ua = CHROME_121.replace("Chrome/121", "HeadlessChrome/159")
        headers = {k: v for k, v in chrome_headers(ua).items() if not k.startswith("Sec-Fetch")}
        self.assertIn("no_fetch_metadata", keys(req(headers=headers)))

    def test_chromebook_client_hints_match(self):
        ua = ("Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 "
              "Safari/537.36")
        self.assertEqual(keys(req(headers=chrome_headers(ua, platform='"Chrome OS"'))), set())

    def test_headless_brand_in_client_hints(self):
        headers = chrome_headers(**{"Sec-Ch-Ua": '"HeadlessChrome";v="159", "Chromium";v="159"'})
        self.assertIn("ua_automation", keys(req(headers=headers)))


class PathTests(unittest.TestCase):
    def test_scanner_paths(self):
        for path in ("/.env", "/api/.git/config", "/wp-admin/js/", "/backup.zip", "/(X(A))/a"):
            self.assertIn("scanner_path", keys(req(path)), path)

    def test_app_paths(self):
        for path in ("/api/v1/customers/", "/billing/api/v1/auth/login/", "/environment-report"):
            self.assertNotIn("scanner_path", keys(req(path)), path)

    def test_scripts_attackers_go_after_in_cgi_bin(self):
        for path in ("/cgi-bin/.%2e/.%2e/.%2e/bin/sh", "/cgi-bin/%%32%65%%32%65/bin/sh", "/cgi-bin/%2e%2e/etc/passwd",
                     "/cgi-bin/x/.%2e/.%2e/bin/sh", "/cgi-bin/x/%252e%252e/y", "/cgi-bin/%c0%ae%c0%ae/y",
                     "/cgi-bin/x/..%2f..%2fy", "/cgi-bin/x\\..\\y", "/cgi-bin/x/..",
                     "/cgi-bin/;uname$IFS-a", "/cgi-bin/luci", "/cgi-bin/luci/;stok=/locale", "/cgi-bin/luci;stok=a/b",
                     "/cgi-bin/php", "/cgi-bin/php-cgi.exe", "/CGI-BIN/PHP5", "/cgi-bin/php.cgi", "/cgi-bin/bash",
                     "/cgi-bin/printenv.pl", "/cgi-bin/test.cgi", "/cgi-bin/ViewLog.asp", "//cgi-bin//cstecgi.cgi",
                     "/cgi-bin/nas_sharing.cgi", "/cgi-bin/webproc", "/cgi-bin/ExportSettings.sh",
                     "/cgi-bin/DownloadCfg/RouterCfm.cfg", "/ztp/cgi-bin/handler"):
            with self.subTest(path=path):
                found = keys(req(path))
                self.assertIn("scanner_path", found)
                self.assertNotIn("cgi_path", found)

    def test_a_listed_script_counts_whatever_follows_its_name(self):
        # A server runs the script and hands it the rest of the path, so an asset's name at the end changes nothing.
        listed = [entry.rstrip("/") for entry in RP.scanner_paths if "/cgi-bin/" in entry]
        self.assertGreater(len(listed), 30)
        for path in (*[entry + tail for entry in listed for tail in ("/x.css", "/a/b.png") if entry != "/ztp/cgi-bin"],
                     "/ztp/cgi-bin/handler/x.css", "/%63gi-bin/luci/x.css", "/cgi-bin;a/luci/x.css", "/cgi-bin//;id",
                     "/cgi-bin/%3bid/x.css", "/cgi-bin/php-cgi%3f.css", "/cgi-bin/php-cgi%00.css"):
            with self.subTest(path=path):
                self.assertIn("scanner_path", keys(req(path)))

    def test_climbing_out_of_cgi_bin_counts_however_the_path_is_spelled(self):
        for path in ("/%63gi-bin/.%2e/.%2e/bin/sh", "/cgi-bin%2f.%2e/.%2e/bin/sh", "/CGI%2dBIN/%2e%2e/bin/sh",
                     "/%63gi-bin/%%32%65%%32%65/bin/sh", "/cgi-bin/x/%%32e%%32e/y", "/cgi-bin%2f%c0%ae%c0%ae/bin/sh",
                     "/%63gi-bin/x/../y", "/cgi-bin\\..\\y"):
            for tail in ("", "/x.css"):
                with self.subTest(path=path + tail):
                    self.assertIn("scanner_path", keys(req(path + tail)))
        for path in ("/a/../b", "/images/.%2e/logo.gif", "/docs/cgi-binaries/../a"):  # no script folder on the way
            with self.subTest(path=path):
                self.assertNotIn("scanner_path", keys(req(path)))

    def test_other_scripts_in_cgi_bin_are_a_weak_sign(self):
        for path in ("/cgi-bin/m", "/cgi-bin/gn", "/cgi-bin/sync.cgi", "/cgi-bin/ads/show-banner.pl", "/cgi-bin/",
                     "/cgi-bin", "/%63gi-bin/m", "/cgi-bin/phpThumb.cgi", "/cgi-bin/phonebook.pl", "/cgi-bin/lucid.cgi",
                     "/cgi-bin/bash-reference.cgi", "/cgi-bin/%E3%81%82.cgi", "/cgi-bin/v1.%2ex", "/cgi-bin/a/.../b"):
            with self.subTest(path=path):
                self.assertEqual(keys(req(path, query="ci=site-1&at=view&rt=banner&r=128")), {"cgi_path"})

    def test_a_scripts_own_assets_count_as_the_script_does(self):
        # Repository browsers, wikis, and galleries serve their styles and pictures under their own name. A suffix gets
        # a guessed name no further than the bare name gets.
        for path in ("/cgi-bin/viewvc.cgi/*docroot*/styles.css", "/cgi-bin/search.pl/style.css", "/cgi-bin/x.sh/a.css",
                     "/cgi-bin/phpThumb/logo.jpg", "/cgi-bin/luci-static/a.css", "/cgi-bin/images/x.sh/a.gif",
                     "/x.php/cgi-bin/a.png"):
            with self.subTest(path=path):
                self.assertEqual(keys(req(path)), {"cgi_path"})

    def test_assets_that_no_script_in_cgi_bin_serves_never_count(self):
        for path in ("/fcgi-bin/dispatch.fcgi", "/docs/cgi-binaries", "/cgi-bin/logo.gif", "/cgi-bin//logo.gif",
                     "/cgi-bin/%E3%81%82.png", "/cgi-bin/%61.png", "/cgi-bin/my%20logo.gif", "/ztp/cgi-bin/logo.gif",
                     "/cgi-bin/images/logo.gif", "/cgi-bin/images/nav/logo.gif", "/cgi-bin/css/site.css"):
            with self.subTest(path=path):
                self.assertEqual(keys(req(path)), set())


class ContentTests(unittest.TestCase):
    def test_dnslog_link_in_a_landing_page_inquiry(self):
        body = '{"name": "QA", "message": "please check http://r1.fq3kxp.dnslog.cn/a"}'
        signals = request_signals(req("/inquiry/", method="POST", body=body), RP)
        oob = [s for s in signals if s.key == "oob_callback"]
        self.assertTrue(oob and oob[0].hard)

    def test_dnslog_address_in_a_newsletter_sign_up(self):
        self.assertIn("oob_callback", keys(req("/newsletter/", method="POST", body="email=qa%40x7.dnslog.cn")))

    def test_a_domain_that_only_ends_like_one_is_not_a_callback(self):
        self.assertNotIn("oob_callback", keys(req(method="POST", body="site=https://mydnslog.cnn.example/")))

    def test_webhook_through_an_open_redirect_to_cloud_metadata(self):
        # Dec 14 and 15: webhooks and integrations aimed at metadata through httpbin's redirect-to.
        body = ('{"url": "https://httpbin.org/redirect-to?url=http://169.254.169.254/latest/meta-data/'
                'iam/security-credentials/"}')
        found = keys(req("/api/webhooks/", method="POST", body=body))
        self.assertTrue({"internal_url", "open_redirector"} <= found)

    def test_encoded_internal_addresses(self):
        for url in ("http://2852039166/latest/", "http://0xa9fea9fe/latest/", "http://169.254.169.254.nip.io/",
                    "http://metadata.google.internal/computeMetadata/v1/", "http://127.0.0.1:6379/",
                    "http://[::1]:8000/admin", "http://localhost:8000/", "http://[::ffff:169.254.169.254]/",
                    "http://0251.0376.0251.0376/", "gopher://hooks.example.org:6379/_INFO"):
            self.assertIn("internal_url", keys(req(method="POST", body=f'{{"url": "{url}"}}')), url)

    def test_json_escaped_slashes(self):
        self.assertIn("internal_url", keys(req(method="POST", body='{"url": "http:\\/\\/169.254.169.254\\/x"}')))

    def test_url_in_the_query_string(self):
        self.assertIn("internal_url", keys(req("/import", query="src=http%3A%2F%2F10.0.0.5%2Fadmin")))

    def test_public_webhook_url(self):
        self.assertEqual(keys(req(method="POST", body='{"url": "https://hooks.example.org/in"}')), set())

    def test_injection_strings_in_a_sign_in(self):
        self.assertIn("injection_probe", keys(req(method="POST", body="username=%27+or+1%3D1--&password=x")))


class AttackToolCatalogTests(unittest.TestCase):
    """The default pack's list of attack tools: a sample of each category and each kind of fingerprint, and the closest
    honest traffic, which has to stay clean."""

    def user_agent(self, ua, **options):
        return {s.key: s for s in request_signals(req(headers={"User-Agent": ua}, **options), RP)}

    def test_a_tool_of_each_category_by_its_user_agent(self):
        for category, ua in (
                ("scanner", "Mozilla/5.0 (Windows NT 6.1; WOW64) acunetix-product/wvs"),
                ("scanner", "Mozilla/5.0 [en] (X11, U; OpenVAS 9.0.3)"),
                ("site scanner", "WPrecon - Wordpress Recon (Vulnerability Scanner)"),
                ("fuzzer", "Fuzz Faster U Fool v2.1.0-dev"),
                ("fuzzer", "Wfuzz/3.1.0"),
                ("brute-forcer", "Mozilla/5.0 (Hydra)"),
                ("brute-forcer", "Mozilla/4.0 (Hydra Proxy)"),
                ("injection tool", "commix/v4.0-stable (https://commixproject.com)"),
                ("exploit", "() { :; }; php2shell"),
                ("port scanner", "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)"),
                ("recon tool", "SpiderFoot"),
                ("AI attack agent", "CyberStrikeAI/1.0"),
                ("botnet", "libredtail-http"),
                ("botnet", "Hello, Polaris Botnet"),
                ("old campaign", "Mozlila/5.0 (Linux; Android 7.0; SM-G892A Bulid/NRD90M; wv)"),
                ("web shell client", "antSword/v2.1")):
            with self.subTest(category=category, ua=ua):
                found = self.user_agent(ua)
                self.assertIn("ua_attack_tool", found)
                self.assertNotIn("ua_scanner", found)

    def test_a_name_too_short_to_search_for_counts_only_as_the_whole_user_agent(self):
        for ua in ("Hakai/2.0", " ZmEu ", "afrog", "polaris", "XTC"):
            self.assertIn("ua_attack_tool", self.user_agent(ua), ua)
        for ua in ("hakai/2.0", "PolarisOffice/9.0", "Polaris", "XTC-Music/1.2", "Dark Reader/4.9"):
            self.assertNotIn("ua_attack_tool", self.user_agent(ua), ua)

    def test_user_agents_that_only_look_like_a_tool(self):
        firefox = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:158.0) Gecko/20100101 Firefox/158.0"
        self.assertEqual(self.user_agent(firefox).keys() & {"ua_attack_tool", "ua_scanner"}, set())
        for ua in ("ORY Hydra/v2.2.0", "hydra-client/1.4", "WiFiMap/5.4 (iPhone; iOS 18.1)", "Zapier", "Zap/3.1",
                   "Nikon Transfer/2.0", "NucleusApp/4.0", "CyberMessenger/2.0", "Havija-Reisen/1.0", "Maria-X/1.0",
                   "Morfeus/3.2", "Katana/2.0", "Vega/3.1", "Monsoon/1.0", "Commixture/1.0", "ExpanseTracker/1.0",
                   "okhttp/4.12.0", "python-requests/2.32.0", "Go-http-client/2.0", "curl/8.5.0"):
            with self.subTest(ua=ua):
                self.assertEqual(self.user_agent(ua).keys() & {"ua_attack_tool", "ua_scanner"}, set())

    def test_a_scanner_that_names_itself_openly_counts_for_less(self):
        for ua, entry in (
                ("Mozilla/5.0 (compatible; CensysInspect/1.1; +https://about.censys.io/)", "censysinspect"),
                ("Mozilla/5.0 (compatible; Detectify) +https://detectify.com/bot/", "(compatible; detectify")):
            found = self.user_agent(ua)
            self.assertNotIn("ua_attack_tool", found)
            self.assertEqual(found["ua_scanner"].weight, 40)
            self.assertTrue(found["ua_scanner"].reason.endswith(": " + entry), found["ua_scanner"].reason)

    def test_a_scanners_name_adds_nothing_to_a_browser_string_the_browser_checks_fault(self):
        """Several scanners put their name in an old or partial browser string. Each scores as the string would
        without the name."""
        chrome = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 13_0_1) AppleWebKit/537.36 (KHTML, like Gecko) "
                  "Chrome/107.0.0.0 Safari/537.36")
        firefox = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:84.0) Gecko/20100101 Firefox/84.0"
        for named, plain in (
                (chrome + " ISSCyberRiskCrawler/1.1.4", chrome),
                ("Mozilla/5.0 researchscan.comsys.rwth-aachen.de", "Mozilla/5.0 survey.example.com"),
                ("Mozilla/5.0 (l9scan/2.0; +https://github.com/LeakIX/l9scan)", "Mozilla/5.0 (x/2.0; +https://x.test)"),
                (firefox.replace("(Windows", "(watchTowr; Windows"), firefox),
                ("Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; Netcraft SSL Server Survey - contact "
                 "info@netcraft.com)", "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)")):
            with self.subTest(ua=named):
                found = self.user_agent(named)
                self.assertTrue(found.keys() & BROWSER_CHECKS, found.keys())
                self.assertEqual(found.keys(), self.user_agent(plain).keys())
                self.assertEqual(self.user_agent(named, asn=16509).keys(), self.user_agent(plain, asn=16509).keys())

    def test_a_scanners_name_never_lowers_a_score(self):
        name = " CensysInspect/1.1"
        headless = CHROME_159.replace("Chrome/159", "HeadlessChrome/159")
        for ua in (CHROME_159, CHROME_121, headless, "Mozilla/5.0 (Windows NT 10.0) Chrome/159.0.0.0", "curl/8.5.0"):
            for headers in ({"User-Agent": ua}, chrome_headers(ua)):
                with self.subTest(ua=ua, browser_headers=len(headers) > 1):
                    plain = request_signals(req(headers=headers), RP)
                    named = request_signals(req(headers=dict(headers, **{"User-Agent": ua + name})), RP)
                    self.assertGreaterEqual(sum(s.weight for s in named), sum(s.weight for s in plain))
        # A current Chrome string without the headers Chrome sends keeps every fault the browser checks find.
        self.assertEqual(self.user_agent(CHROME_159 + name).keys(), self.user_agent(CHROME_159).keys())
        # When the browser checks find nothing, the name counts.
        found = {s.key for s in request_signals(req(headers=chrome_headers(CHROME_159 + name)), RP)}
        self.assertEqual(found, {"ua_scanner"})
        self.assertEqual(self.user_agent("Mozilla/5.0 (compatible; CensysInspect/1.1)").keys(), {"ua_scanner"})
        # A policy that disables the signal still knows what the scanner is.
        found = request_signals(req(headers={"User-Agent": "Mozilla/5.0 (compatible; CensysInspect/1.1)"}), RP,
                                disabled=["ua_scanner"])
        self.assertEqual(found, [])

    def test_a_scanners_name_hides_nothing_else(self):
        name = " CensysInspect/1.1"
        self.assertIn("ua_automation", self.user_agent(CHROME_121.replace("Chrome/121", "HeadlessChrome/159") + name))
        self.assertEqual(self.user_agent("curl/8.5.0" + name).keys(), {"ua_scanner", "ua_tool"})
        found = self.user_agent("Mozilla/5.0 sqlmap/1.8" + name)
        self.assertEqual(found.keys(), {"ua_attack_tool", "ua_forged"})
        self.assertIn("scanner_path", {s.key for s in request_signals(
            req("/.env", headers={"User-Agent": "Mozilla/5.0" + name}), RP)})

    def test_headers_only_an_attack_tool_sends(self):
        for name, value, entry in (("X-Arachni-Scan-Seed", "5d1", "x-arachni-scan-seed"),
                                   ("x-zap-scan-id", "", "x-zap-scan-id"),
                                   ("Trace-Test", "Nikto", "trace-test: nikto"),
                                   ("Cookie", "a=1; CustomCookie=WebInspect0", "cookie: customcookie=webinspect"),
                                   ("Origin", "http://w3af.org", "origin: http://w3af.org")):
            with self.subTest(name=name):
                found = {s.key: s for s in request_signals(req(headers=chrome_headers(**{name: value})), RP)}
                self.assertEqual(found["attack_tool_header"].weight, 80)
                self.assertTrue(found["attack_tool_header"].reason.endswith("sends: " + entry))

    def test_headers_that_only_look_like_a_tools(self):
        for name, value in (("Trace-Test", "1"), ("X-Scan-Id", "5d1"), ("X-Zap-Scan", "1"),
                            ("Cookie", "tool=webinspect"), ("Origin", "https://app.example.com"),
                            ("X-Note", "x-arachni-scan-seed"),
                            ("Keep-Alive", "timeout=15, max=1000")):
            self.assertNotIn("attack_tool_header", keys(req(headers=chrome_headers(**{name: value}))), name)

    def test_paths_only_a_scanner_asks_for(self):
        for path in ("/nmaplowercheck1766500000", "/NmapUpperCheck1766500000", "/Nmap/folder/check1766500000", "/HNAP1",
                     "/nice%20ports%2C/Tri%6Eity.txt%2ebak", "/nice ports,/Trinity.txt.bak",
                     "/w00tw00t.at.ISC.SANS.DFind:)", "/lib/phpunit/src/Util/PHP/eval-stdin.php", "/tmUnblock.cgi",
                     "/GponForm/diag_Form", "/davtestdir_x1", "/nikto-test-AbCd1234.html", "/wapiti3-8f2k1a"):
            self.assertIn("scanner_path", keys(req(path)), path)
        for path in ("/blog/nmap-guide", "/ports/nice", "/trinity", "/careers/nessus-analyst", "/davtest",
                     "/forms/gpon", "/tools/nikto-review", "/nikto", "/animals/wapiti"):
            self.assertNotIn("scanner_path", keys(req(path)), path)

    def test_text_an_injection_tool_leaves_in_a_value(self):
        for text in ("<b class=dalfox>", "arachni_name", "${${::-j}ndi:x}", "vega.invalid", "androxgh0st",
                     "/shell?cd /tmp;rm -rf *", "<pwn>&hack;</pwn>", "%u000aX-Injected-Header-By:crlfuzz"):
            self.assertIn("injection_probe", keys(req("/search", query="q=" + quote(text))), text)
        for value in ("${${lower:j}ndi:x}", "echo 93e4r0-CVE-2014-6271: true"):
            self.assertIn("injection_probe", keys(req(headers=chrome_headers(**{"X-Api-Version": value}))), value)

    def test_writing_about_a_tool_is_not_using_it(self):
        for text in ("nmap", "how to stop nikto and sqlmap scans", "acunetix vs nessus", "hydra",
                     "Polaris botnet report", "zap the bug", "mozi", "arachnid", "vega", "is dalfox any good?"):
            with self.subTest(text=text):
                self.assertEqual(keys(req("/search", query="q=" + quote(text))), set())
                self.assertEqual(keys(req("/reviews", method="POST", body=json.dumps({"review": text}))), set())

    def test_callback_domains_match_whole_domains(self):
        for host in ("interact.sh", "a1.interact.sh", "oast.pro", "x.y.oast.fun", "oast.me", "OAST.LIVE", "a.odiss.eu"):
            self.assertIn("oob_callback",
                          keys(req(method="POST", body=json.dumps({"site": f"see https://{host}/x"}))), host)
        for host in ("toast.pro", "my-oast.pro", "interact.shop", "interact.sh.example.com", "interact.example.com",
                     "coast.fun", "melodiss.eu"):
            self.assertNotIn("oob_callback",
                             keys(req(method="POST", body=json.dumps({"site": f"see https://{host}/x"}))), host)


class NetworkTests(unittest.TestCase):
    def test_tor(self):
        self.assertIn("tor", keys(req(country="T1")))

    def test_datacenter(self):
        self.assertIn("datacenter", keys(req(asn=16509)))

    def test_blocked_network(self):
        signals = request_signals(req(ip="2400:8d60:3::1"), INCIDENT_RP)
        self.assertTrue(any(s.key == "blocked_network" and s.hard for s in signals))

    def test_the_default_pack_blocks_no_networks(self):
        self.assertEqual(RP.blocked_networks, ())

    def test_an_ordinary_mobile_carrier_address(self):
        self.assertEqual(keys(req(ip="37.89.10.20", country="BR", asn=64511)), set())


if __name__ == "__main__":
    unittest.main()
