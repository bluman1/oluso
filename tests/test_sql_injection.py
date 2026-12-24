"""SQL injection: the probes from the December 2026 incident, the families sqlmap and AI agents send, and the
ordinary text that must not trip the checks."""
import json
import unittest
from urllib.parse import quote

from oluso.engine import Engine
from oluso.policy import load_policy
from oluso.signals import request_signals
from tests.helpers import chrome_headers, req, rulepack

RP = rulepack()

POLICY = {
    "version": "sqli-test-1",
    "mode": "enforce",
    "routes": [{"name": "users", "path_prefix": "/api/users", "action": "users"}],
    "actions": {
        "default": {"challenge_at": 60, "block_at": 100},
        "users": {"limits": [{"name": "client-errors", "by": "fingerprint", "outcome": "error", "max": 5,
                              "window": 600, "verdict": "challenge"}]},
    },
}


def keys(request):
    return {s.key for s in request_signals(request, RP)}


def form(body):
    return req("/api/auth/login", method="POST", body=body,
               headers=chrome_headers(**{"Content-Type": "application/x-www-form-urlencoded"}))


def as_json(data, path="/api/search"):
    return req(path, method="POST", body=json.dumps(data),
               headers=chrome_headers(**{"Content-Type": "application/json"}))


class ReceivedTests(unittest.TestCase):
    """The three SQL injection attempts in the incident logs."""

    def test_quote_after_an_id(self):
        self.assertIn("sql_probe", keys(req("/api/users", query="id=1'")))

    def test_quote_before_a_value(self):
        self.assertIn("sql_probe", keys(req("/api/users", query="role='1")))

    def test_tautology_typed_into_a_login_form(self):
        found = keys(form("username=admin&password=" + quote("' or 1=1--")))
        self.assertIn("sql_injection", found)


class SqlmapFamilyTests(unittest.TestCase):
    STRONG = [
        "1 AND 2786=2786",
        "1' AND 2786=2786 AND 'xYzW'='xYzW",
        "1' AND 7614=8105-- -",
        "admin' OR '1'='1",
        "1' AND SLEEP(5)-- -",
        "1);SELECT PG_SLEEP(5)--",
        "1 WAITFOR DELAY '0:0:5'--",
        "1 AND BENCHMARK(5000000,MD5(1))",
        "-1 UNION ALL SELECT NULL,NULL,NULL-- -",
        "1/**/UNION/**/SELECT/**/1,2",
        "1 /*!50000UNION*/ /*!50000SELECT*/ 1,2",
        "1 AND EXTRACTVALUE(1,CONCAT(0x5c,VERSION()))",
        "1 AND 1=CONVERT(INT,@@version)",
        "1' ORDER BY 5-- -",
        "1; DROP TABLE users--",
        "1 UNION SELECT table_name FROM information_schema.tables",
    ]

    def test_each_family_in_the_query(self):
        for payload in self.STRONG:
            with self.subTest(payload=payload):
                self.assertIn("sql_injection", keys(req("/api/items", query="id=" + quote(payload))))

    def test_double_encoded(self):
        self.assertIn("sql_injection", keys(req("/api/items", query="id=1%2527%2520OR%25201%253D1")))

    def test_in_a_json_body(self):
        self.assertIn("sql_injection", keys(as_json({"username": "admin' OR '1'='1", "password": "x"})))
        self.assertIn("sql_injection", keys(as_json({"filter": {"id": "1 AND SLEEP(5)"}})))

    def test_in_a_path_segment(self):
        self.assertIn("sql_injection", keys(req("/api/items/1%20AND%202786%3D2786")))

    def test_sqlmap_heuristic_characters(self):
        self.assertIn("sql_probe", keys(req("/api/items", query="id=" + quote("1)(.,\"\"'.("))))


class OrdinaryTextTests(unittest.TestCase):
    TEXT = [
        "O'Brien", "D'Angelo", "rock 'n' roll", "Terms and Conditions", "it's 1 or 2",
        "2 and 3 = 5", "Trade union select committee", "union select 2 players", "Sleep (8 hours) and rest",
        "Done; update me later", "#fff", "Mama's shop, Main Street", "SELECT a seat", "drop me a line",
        "ada@example.com", "50% off -- today only", "what's new?", "ok.....", "Wait.... what?!",
    ]

    def test_query_values(self):
        for text in self.TEXT:
            with self.subTest(text=text):
                found = keys(req("/api/search", query="q=" + quote(text)))
                self.assertFalse(found & {"sql_injection", "sql_probe"}, found)

    def test_json_values(self):
        for text in self.TEXT:
            with self.subTest(text=text):
                found = keys(as_json({"note": text, "color": "#fff"}))
                self.assertFalse(found & {"sql_injection", "sql_probe"}, found)


class ErrorOutcomeTests(unittest.TestCase):
    def setUp(self):
        self.now = 1_800_000_000.0
        self.engine = Engine(load_policy(POLICY), rulepack(), clock=lambda: self.now)

    def test_a_probe_that_breaks_the_app_flags_the_sender(self):
        probe = req("/api/users", query="id=1'", ip="203.0.113.5")
        first = self.engine.decide(probe)
        self.assertEqual(first.verdict, "allow")  # a lone quote alone is too weak to stop
        self.engine.record_outcome(probe, first, 500)
        later = self.engine.decide(req("/api/users", query="page=1", ip="203.0.113.5"))
        self.assertEqual(later.verdict, "block")
        self.assertIn("flagged_actor", {s.key for s in later.signals})

    def test_a_probe_the_app_handles_is_not_flagged(self):
        probe = req("/api/users", query="id=1'", ip="203.0.113.6")
        self.engine.record_outcome(probe, self.engine.decide(probe), 400)
        self.assertEqual(self.engine.decide(req("/api/users", ip="203.0.113.6")).verdict, "allow")

    def test_server_errors_count_toward_error_limits(self):
        for n in range(5):
            request = req("/api/users", query=f"sort=col{n}", ip=f"198.51.100.{n + 1}")
            self.engine.record_outcome(request, self.engine.decide(request), 500)
        decision = self.engine.decide(req("/api/users", ip="198.51.100.77"))
        self.assertIn("client-errors", decision.limits)

    def test_the_flag_time_comes_from_the_policy(self):
        policy = dict(POLICY, probe_flag_ttl=60)
        engine = Engine(load_policy(policy), rulepack(), clock=lambda: self.now)
        probe = req("/api/users", query="id=1'", ip="203.0.113.7")
        engine.record_outcome(probe, engine.decide(probe), 500)
        self.now += 61
        self.assertEqual(engine.decide(req("/api/users", ip="203.0.113.7")).verdict, "allow")


# The 17 requests the attacker sent to an unprotected user list on 12 December 2026, in the order the app's log
# listed them. The endpoint had a bug that made every answer a 500.
INCIDENT_QUERIES = [
    "", "", "user_id=1", "search=a", "role='1", "page=1&limit=10", "page=1", "page=0", "page=-1", "offset=0",
    "limit=10", "id=1'", "id=1", "email=a@b.com", "account_id=1", "/me", "/1",
]


def incident_request(item, ip, headers):
    path, query = ("/api/users" + item, "") if item.startswith("/") else ("/api/users", item)
    return req(path, query=query, ip=ip, headers=headers)


class IncidentSequenceTests(unittest.TestCase):
    def run_sequence(self, policy, rotate):
        engine = Engine(load_policy(policy), rulepack(), clock=lambda: 1_800_000_000.0)
        verdicts = []
        for n, item in enumerate(INCIDENT_QUERIES):
            ip = f"198.51.100.{n + 1}" if rotate else "203.0.113.50"
            headers = chrome_headers(**{"Accept-Language": f"en-US,en;q=0.{n % 9 + 1}"}) if rotate else None
            request = incident_request(item, ip, headers if headers else chrome_headers())
            decision = engine.decide(request)
            verdicts.append(decision.verdict)
            engine.record_outcome(request, decision, 500)
        return verdicts

    def test_one_address_is_blocked_after_its_first_quote_probe(self):
        verdicts = self.run_sequence(POLICY, rotate=False)
        self.assertEqual(verdicts[:5], ["allow"] * 5)  # up to and including role='1
        self.assertEqual(verdicts[5:], ["block"] * 12)

    def test_rotating_addresses_meet_an_endpoint_error_limit(self):
        policy = json.loads(json.dumps(POLICY))
        policy["actions"]["users"]["limits"] = [
            {"name": "users-errors", "by": "all", "outcome": "error", "max": 5, "window": 600,
             "verdict": "challenge", "min_failure_ratio": 0.5}]
        verdicts = self.run_sequence(policy, rotate=True)
        self.assertEqual(verdicts[:5], ["allow"] * 5)
        self.assertEqual(verdicts[5:], ["challenge"] * 12)


if __name__ == "__main__":
    unittest.main()


class LinearScanTests(unittest.TestCase):

    # The windows of a long value are the ones the whole value's normal form gives, though only its start and end
    # are put in compatibility form.
    def test_long_value_windows_match_the_whole_normal_form(self):
        import random
        from oluso.signals import VALUE_WINDOW, _sql_normal, _sql_windows, _windows
        rng = random.Random(3)
        pieces = ["a", "'", " ", "  ", "\t", "/**/", "/*", "*/", "--", "%27", "%2527", "\u00a0", "\u3000", "\ufdfa",
                  "\uff07", "\u2474", "union select ", "1 or 1=1", "\n"]
        for _ in range(150):
            value = "".join(rng.choice(pieces) for _ in range(rng.choice([5, 50, 2000, 9000, 20000])))
            self.assertEqual(_sql_windows(value), _windows(_sql_normal(value)), repr(value[:40]))
        self.assertEqual(len(_sql_windows("\ufdfa" * 100_000)[0]), VALUE_WINDOW)

    """Scans that replaced patterns which backtracked give the patterns' answers. Each runs on every string of a
    small alphabet up to 6 characters, and on random longer ones."""

    @staticmethod
    def cases(alphabet, extra=()):
        import itertools
        import random
        found = ["".join(p) for n in range(1, 7) for p in itertools.product(alphabet, repeat=n)]
        rng = random.Random(7)
        found += ["".join(rng.choice(alphabet) for _ in range(rng.randint(7, 40))) for _ in range(20000)]
        return found + list(extra)

    def test_header_after_a_line_break(self):
        import re
        from oluso.signals import _crlf_header
        old = re.compile(r"[\r\n\u560a\u560d]\s*[a-z0-9-]{2,40}\s*:", re.I)
        for value in self.cases(["\n", "\r", " ", "\x0b", "a", "K", "\u212a", "-", ":", "\u560a"],
                                ["\r\nSet-Cookie: a=1", "x\n\n\n  Location :", "\n" + "a" * 41 + ":"]):
            self.assertEqual(_crlf_header(value), old.search(value) is not None, repr(value))

    def test_sqlmap_characters(self):
        import re
        from oluso.signals import _SQLMAP_CHARACTERS
        old = re.compile(r"""(?=[()'".,]*['"])(?=[()'".,]*[()])[()'".,]{5,}""")
        for value in self.cases(["(", ")", "'", '"', ".", ",", "a"], ["1)(.,\"\"'.(", "'" * 5, "(" * 5]):
            self.assertEqual(_SQLMAP_CHARACTERS.search(value) is not None, old.search(value) is not None, repr(value))

    def test_order_by_column_count(self):
        import re
        from oluso.signals import _ORDER_BY
        old = re.compile(r"""(?:^|['")])\s*\)*\s*order\s+by\s+\d+\s*(?:--|#|$)""")
        for value in self.cases([")", "'", " ", "\n", "x", "order by 1", "--"],
                                ["1' order by 3--", "1) ) order by 2#", "x order by 1", "' ) ) order by 1"]):
            self.assertEqual(_ORDER_BY.search(value) is not None, old.search(value) is not None, repr(value))

    def test_sql_comments(self):
        import re
        from oluso.signals import _strip_sql_comments
        versioned, plain = re.compile(r"/\*!\d*(.*?)\*/", re.S), re.compile(r"/\*.*?\*/", re.S)
        for value in self.cases(list("/*!1a \n") + ["\u0661"], ["UNION/**/SELECT", "/*!50000UNION*/ SELECT", "/*!*/",
                                                         "/*/", "a/*b*/c/*!12d*/e/*", "/*!x /* y */z*/"]):
            self.assertEqual(_strip_sql_comments(value), plain.sub(" ", versioned.sub(r" \1 ", value)), repr(value))
