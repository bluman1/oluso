import gzip
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from oluso.replay import load_asn_table, load_labels, main, parse_caddy, parse_nginx, replay
from tests.helpers import CHROME_121, DEFAULT_RULEPACK, chrome_headers

T0 = 1_797_000_000.0  # Dec 2026

POLICY = {
    "version": "replay-test",
    "mode": "enforce",
    "routes": [
        {"name": "login", "hosts": ["pay.example.com"], "path_prefix": "/api/auth/login", "methods": ["POST"],
         "action": "login"},
        {"name": "sms", "hosts": ["core.example.com"], "path_prefix": "/sms-callback", "action": "sms",
         "kind": "machine", "allow_networks": ["192.0.2.10/32"]},
    ],
    "actions": {
        "default": {"challenge_at": 60, "block_at": 100},
        "login": {"limits": [{"name": "client-spread", "by": "fingerprint_ips", "outcome": "failure", "max": 5,
                              "window": 3600, "verdict": "block", "flag_ttl": 3600,
                              "min_failure_ratio": 0.6}]},
    },
    "global_limits": [{"name": "404-spray", "by": "ip", "outcome": "not_found", "max": 10, "window": 600,
                       "verdict": "block", "flag_ttl": 3600}],
}


def caddy_line(ts, host, method, uri, headers, status, ip):
    headers = dict(headers, **{"Cf-Connecting-Ip": ip, "Cf-Ipcountry": "BR"})
    return json.dumps({
        "level": "info", "ts": ts, "logger": "http.log.access", "msg": "handled request",
        "request": {"remote_ip": "172.70.1.1", "client_ip": "172.70.1.1", "method": method, "host": host,
                    "uri": uri, "headers": {k: [v] for k, v in headers.items()}},
        "status": status, "size": 10, "duration": 0.01,
    })


class ParserTests(unittest.TestCase):
    def test_caddy_line(self):
        line = caddy_line(T0, "pay.example.com:443", "POST", "/api/auth/login?next=%2F", chrome_headers(), 401,
                          "37.90.0.1")
        entry = parse_caddy(line)
        self.assertEqual((entry.req.host, entry.req.path, entry.req.query), ("pay.example.com", "/api/auth/login",
                                                                             "next=%2F"))
        self.assertEqual((entry.req.ip, entry.req.country, entry.status, entry.ts), ("37.90.0.1", "BR", 401, T0))
        self.assertTrue(entry.req.headers_complete)

    def test_caddy_without_cloudflare_uses_the_client_address(self):
        line = json.loads(caddy_line(T0, "a.example.com", "GET", "/", {}, 200, "x"))
        del line["request"]["headers"]["Cf-Connecting-Ip"]
        self.assertEqual(parse_caddy(json.dumps(line)).req.ip, "172.70.1.1")

    def test_the_browsers_scheme(self):
        def scheme(tls, **headers):
            line = json.loads(caddy_line(T0, "a.example.com", "GET", "/", headers, 200, "37.89.1.1"))
            if tls:
                line["request"]["tls"] = {"version": 772}
            return parse_caddy(json.dumps(line)).req.scheme
        self.assertEqual(scheme(True), "https")
        self.assertEqual(scheme(True, **{"X-Forwarded-Proto": "http"}), "http")  # the CDN says the browser used HTTP
        self.assertEqual(scheme(False, **{"X-Forwarded-Proto": "https"}), "http")  # no TLS on the logged connection

    def test_not_an_access_line(self):
        self.assertIsNone(parse_caddy('{"level": "info", "msg": "server running"}'))
        self.assertIsNone(parse_caddy("not json"))

    def test_nginx_combined(self):
        line = ('151.210.1.1 - - [13/Dec/2026:21:26:03 +0000] "GET /wp-login.php?x=1 HTTP/1.1" 404 162 "-" '
                '"Mozilla/5.0 (Windows NT 10.0; Win64; x64)"')
        entry = parse_nginx(line, host="pay.example.com")
        self.assertEqual((entry.req.ip, entry.req.path, entry.req.query, entry.status),
                         ("151.210.1.1", "/wp-login.php", "x=1", 404))
        self.assertFalse(entry.req.headers_complete)
        self.assertEqual(entry.req.user_agent, "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")


class ReplayTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        lines = []
        ts = T0
        # A rotating-proxy password campaign: 30 addresses, same client, 2 tries each, all failing.
        for i in range(30):
            for _ in range(2):
                lines.append(caddy_line(ts, "pay.example.com", "POST", "/api/auth/login",
                                        chrome_headers(CHROME_121), 401, f"37.90.0.{i + 1}"))
                ts += 5
        # The SMS gateway, all day.
        for i in range(40):
            lines.append(caddy_line(ts + i, "core.example.com", "POST", "/sms-callback/", {}, 200, "192.0.2.10"))
        # Real users signing in on current browsers, some mistyping once.
        for i in range(20):
            lines.append(caddy_line(ts + 100 + i, "pay.example.com", "POST", "/api/auth/login", chrome_headers(),
                                    401 if i % 4 == 0 else 200, f"91.112.0.{i + 1}"))
        self.log = os.path.join(self.dir, "access.log")
        with open(self.log, "w") as fh:
            fh.write("\n".join(lines) + "\n")
        self.policy = os.path.join(self.dir, "policy.json")
        with open(self.policy, "w") as fh:
            json.dump(POLICY, fh)
        self.labels = os.path.join(self.dir, "labels.json")
        with open(self.labels, "w") as fh:
            json.dump({"labels": [
                {"name": "campaign", "kind": "attack", "hosts": ["pay.example.com"], "ua_contains": ["Chrome/121"]},
                {"name": "gateway", "kind": "good", "ips": ["192.0.2.10"]},
                {"name": "users", "kind": "good", "cidrs": ["91.112.0.0/16"]},
            ]}, fh)

    def tearDown(self):
        for name in os.listdir(self.dir):
            os.unlink(os.path.join(self.dir, name))
        os.rmdir(self.dir)

    def test_report(self):
        report = replay([self.log], POLICY, DEFAULT_RULEPACK, load_labels(self.labels))
        self.assertEqual(report["requests"], 120)
        campaign = report["labels"]["campaign"]
        self.assertEqual(campaign["requests"], 60)
        self.assertGreater(campaign["caught"], 45)
        self.assertEqual(campaign["first_caught_at_request"], 10)
        self.assertEqual(report["labels"]["gateway"]["flagged"], 0)
        self.assertEqual(report["labels"]["users"]["flagged"], 0)
        self.assertNotIn("37.90.0.1", json.dumps(report))

    def test_attack_requests_the_app_answered_with_success(self):
        report = replay([self.log], POLICY, DEFAULT_RULEPACK, load_labels(self.labels))
        self.assertEqual(report["labels"]["campaign"]["app_success"], 0)
        self.assertEqual(report["labels"]["users"]["app_success"], 15)
        self.assertEqual(report["unlabeled_flagged_by_status"], {})

    def test_exact_user_agent_and_signed_in_sessions(self):
        labels = load_labels({"labels": [
            {"name": "exact", "kind": "attack", "ua_equals": [chrome_headers(CHROME_121)["User-Agent"]]},
            {"name": "not-exact", "kind": "attack", "ua_equals": ["Mozilla/5.0"]},
            {"name": "signed-in", "kind": "good",
             "sessions_from": {"path_prefixes": ["/api/auth/login"], "methods": ["POST"], "statuses": [200]}},
            {"name": "operator", "kind": "other", "ips": ["91.112.0.1"]},
        ]})
        report = replay([self.log], POLICY, DEFAULT_RULEPACK, labels)
        self.assertEqual(report["labels"]["exact"]["requests"], 60)
        self.assertEqual(report["labels"]["not-exact"]["requests"], 0)
        # Users 2, 3, 4, 6, ... signed in; their address and browser mark the whole session as real.
        self.assertEqual(report["labels"]["signed-in"]["requests"], 15)
        self.assertEqual(report["labels"]["operator"]["kind"], "other")

    def test_disguised_attackers(self):
        # Rerun the labeled attacks as if the attacker had sent a current browser's full headers: first one
        # setup for every address, then a different setup per address.
        labels = load_labels(self.labels)
        plain = replay([self.log], POLICY, DEFAULT_RULEPACK, labels)
        one = replay([self.log], POLICY, DEFAULT_RULEPACK, labels, disguise="one-config")
        many = replay([self.log], POLICY, DEFAULT_RULEPACK, labels, disguise="per-address")
        self.assertEqual((one["disguise"], many["disguise"]), ("one-config", "per-address"))
        self.assertIn("ua_stale_browser", dict(plain["labels"]["campaign"]["top_reasons"]))
        self.assertNotIn("ua_stale_browser", dict(one["labels"]["campaign"]["top_reasons"]))
        self.assertGreater(one["labels"]["campaign"]["caught"], 45)  # one setup still spreads across addresses
        self.assertLess(many["labels"]["campaign"]["caught"], 10)  # nothing ties the addresses together
        self.assertEqual(many["labels"]["users"]["flagged"], 0)

    def test_ips_only_on_request(self):
        report = replay([self.log], POLICY, DEFAULT_RULEPACK, load_labels(self.labels), show_ips=True)
        self.assertIn("37.90.0.", json.dumps(report["top_flagged_ips"]))

    def test_time_window_labels(self):
        labels = {"labels": [{"name": "early", "kind": "attack", "start": T0, "end": T0 + 49}]}
        report = replay([self.log], POLICY, DEFAULT_RULEPACK, labels["labels"])
        self.assertEqual(report["labels"]["early"]["requests"], 10)

    def test_lines_that_arent_access_entries_are_counted_not_dropped(self):
        with open(self.log, "a") as fh:
            fh.write('{"level": "error", "msg": "tls handshake"}\nnot a log line at all\n')
        report = replay([self.log], POLICY, None, load_labels(self.labels))
        self.assertEqual((report["requests"], report["unreadable_lines"]), (120, 2))
        out = io.StringIO()
        with redirect_stdout(out):
            main([self.log, "--policy", self.policy])
        self.assertIn("Skipped 2 lines", out.getvalue())

    def test_command_line(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main([self.log, "--policy", self.policy, "--rulepack", DEFAULT_RULEPACK, "--labels",
                         self.labels])
        self.assertEqual(code, 0)
        self.assertIn("campaign", out.getvalue())


class AsnTableTests(unittest.TestCase):
    """A table of address ranges gives logs without an ASN the network each address is on, so a replay can measure
    the datacenter signal that a CDN's ASN header feeds on a live site."""

    TABLE = ("1.0.0.0\t1.0.0.255\t13335\tAU\tCLOUDFLARENET\n"
             "3.0.0.0\t3.0.255.255\t16509\tUS\tAMAZON-02\n"
             "10.0.0.0\t10.255.255.255\t0\tNone\tNot routed\n"
             "2600:1f00::\t2600:1fff:ffff:ffff:ffff:ffff:ffff:ffff\t16509\tUS\tAMAZON-02\n")

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(lambda: [os.unlink(os.path.join(self.dir, n)) for n in os.listdir(self.dir)]
                        and os.rmdir(self.dir))
        self.table = self.write("ip2asn.tsv", self.TABLE)

    def write(self, name, text):
        path = os.path.join(self.dir, name)
        with (gzip.open(path, "wt") if name.endswith(".gz") else open(path, "w")) as fh:
            fh.write(text)
        return path

    def test_each_address_gets_the_as_number_of_its_range(self):
        ips = ["3.0.1.2", "1.0.0.9", "10.1.1.1", "2600:1f10::5", "9.9.9.9", "not an address", "1.0.0.9"]
        want = {"3.0.1.2": 16509, "1.0.0.9": 13335, "2600:1f10::5": 16509}
        self.assertEqual(load_asn_table(self.table, ips), want)
        self.assertEqual(load_asn_table(self.write("t.gz", self.TABLE), ips), want)

    def test_a_file_that_isnt_a_table_is_refused(self):
        with self.assertRaisesRegex(ValueError, "no address ranges"):
            load_asn_table(self.write("t.txt", "range_start,range_end,asn\n"), ["3.0.1.2"])

    def test_the_replay_looks_up_addresses_and_a_hosting_network_counts(self):
        lines = [caddy_line(T0 + i, "pay.example.com", "GET", "/", chrome_headers(), 200, ip)
                 for i, ip in enumerate(["3.0.1.2", "3.0.1.3", "91.112.0.1"])]
        lines.append(caddy_line(T0 + 9, "core.example.com", "POST", "/sms-callback/", {}, 200, "3.0.1.4"))
        line = json.loads(caddy_line(T0 + 10, "pay.example.com", "GET", "/", chrome_headers(), 200, "3.0.1.5"))
        line["request"]["headers"]["Cf-Asn"] = ["64500"]  # the log's own ASN wins over the table's
        lines.append(json.dumps(line))
        log = self.write("access.log", "\n".join(lines) + "\n")
        labels = [{"name": "cloud", "kind": "other", "cidrs": ["3.0.0.0/16"]}]
        strict = dict(POLICY, actions=dict(POLICY["actions"], default={"challenge_at": 20, "block_at": 100}))
        report = replay([log], strict, DEFAULT_RULEPACK, labels, asn_table=self.table, asn_header="cf-asn")
        self.assertEqual(report["asn_from_table"], 3)
        self.assertEqual(report["labels"]["cloud"]["hosting_network"], 3)  # the gateway's route is a machine one
        self.assertIn(("datacenter", 2), report["top_signals"])
        self.assertEqual(replay([log], POLICY, DEFAULT_RULEPACK, labels)["labels"]["cloud"]["hosting_network"], 0)
        out = io.StringIO()
        with redirect_stdout(out):
            main([log, "--policy", os.path.join(self.write("p.json", json.dumps(POLICY))), "--asn-table",
                  self.table])
        self.assertIn("Found the network of 4 of 5 requests in the ASN table.", out.getvalue())


if __name__ == "__main__":
    unittest.main()
