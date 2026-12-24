"""Request checks, against real browsers and the incident's attacker requests."""
import unittest

from oluso.signals import request_signals
from tests.helpers import (ANDROID_WEBVIEW, CHROME_121, IPHONE_SAFARI_15, chrome_headers, incident_rulepack, req,
                           rulepack)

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
        for ua in ("bissa-nemesiis/1.0", "Mozlila/5.0"):
            incident = {s.key for s in request_signals(req(headers={"User-Agent": ua}), INCIDENT_RP)}
            self.assertIn("ua_attack_tool", incident, ua)
            self.assertNotIn("ua_attack_tool", keys(req(headers={"User-Agent": ua})), ua)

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
