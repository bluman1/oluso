"""Several services that keep one store, each with its own policy and its own site: what one catches the others know,
and nothing else is shared. The JavaScript engine has the same tests in clients/js/test/shared-sites.test.js."""
import contextlib
import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

from oluso.engine import Engine
from oluso.policy import load_policy
from oluso.store import MemoryStore, RedisStore, SQLiteStore
from oluso.templates import template
from tests.helpers import ROOT, chrome_headers, req, rulepack
from tests.test_fingerprint_store_trust import FakeRedis

HOSTS = ("shop.example.com", "pay.example.com", "blog.example.com", "help.example.com")
SHOP, PAY = HOSTS[:2]
SCANNER, VISITOR = "198.51.100.66", "203.0.113.10"
LISTED = {"known_paths": [{"paths": ["/", "/login", "/orders/{id}"]}]}
EVERY_SITE = "@every-site|caught|"


def policy(host, **extra):
    return {"version": f"{host}-1", "mode": "shadow", "hosts": [host], "caught_elsewhere": {},
            "session_keys": ["sid"], "routes": [
                {"name": "sign-in", "path_prefix": "/login", "methods": ["POST"], "action": "login"},
                {"name": "old-admin", "path_prefix": "/admin-old", "decoy": True}],
            "global_limits": [
                {"name": "busy", "by": "ip", "max": 5, "window": 600, "verdict": "challenge", "flag_ttl": 600},
                {"name": "missing", "by": "ip", "outcome": "not_found", "max": 3, "window": 600,
                 "verdict": "challenge", "passable": True}],
            "actions": {"default": {"challenge_at": 60, "block_at": 100}, "login": {"limits": [
                {"name": "failures", "by": "target", "outcome": "failure", "max": 3, "window": 900}]}}, **extra}


class KeepingKeys(MemoryStore):
    """A store that notes every key it's asked about."""

    def __init__(self):
        super().__init__()
        self.keys = set()

    def __getattribute__(self, name):
        found = super().__getattribute__(name)
        if name not in ("hit", "count", "add_member", "members", "member_names", "flag", "flag_reason"):
            return found

        def noting(key, *args):
            self.keys.add(key)
            return found(key, *args)
        return noting


class Sites:
    """An engine for each site, on one store or on one each."""

    def __init__(self, store=None, names=HOSTS, **extra):
        self.now = 1_800_000_000.0
        self.engines = {host: Engine(load_policy(policy(host, **extra)), rulepack(), store=store or MemoryStore(),
                                     clock=lambda: self.now, target_salt=b"salt") for host in names}

    def visit(self, host, path="/", status=200, ip=VISITOR, method="GET", target=None, **headers):
        self.now += 1
        r = req(path, method, host=host, ip=ip, headers=chrome_headers(**headers))
        decision = self.engines[host].decide(r, target=target)
        self.engines[host].record_outcome(r, decision, status)
        return decision


def seen(decision):
    """What a decision says, without its random reference."""
    return (decision.verdict, decision.score, [(s.key, s.weight, s.reason) for s in decision.signals],
            decision.limits)


def busy_day(sites, hosts=HOSTS):
    """Ordinary visitors on every site: pages, a mistyped password, a dead link, and a signed-in session. Each comes
    from an address of its own, except that one person uses every site."""
    out = []
    for n, host in enumerate(hosts):
        ip = f"203.0.113.{20 + n}"
        out += [sites.visit(host, ip=ip), sites.visit(host, "/login", 401, ip, "POST", "ada@example.com"),
                sites.visit(host, "/login", 200, ip, "POST", "ada@example.com"),
                sites.visit(host, "/gone", 404, ip), sites.visit(host, "/orders/7", ip=ip, Cookie="sid=a"),
                sites.visit(host), sites.visit(host, "/orders/8", Cookie="sid=b")]
    return out


class SharedStoreTests(unittest.TestCase):
    def stores(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
        return MemoryStore(), SQLiteStore(os.path.join(folder, "o.db")), RedisStore(FakeRedis())

    def test_an_address_caught_on_one_site_is_caught_on_the_first_request_to_each_other(self):
        for store in self.stores():
            with self.subTest(store=type(store).__name__):
                sites = Sites(store)
                self.assertNotEqual(sites.visit(SHOP, "/.env", 404, SCANNER).verdict, "allow")
                for host in HOSTS[1:]:
                    decision = sites.visit(host, ip=SCANNER)
                    self.assertEqual(decision.verdict, "challenge")
                    self.assertEqual([(s.key, s.reason) for s in decision.signals],
                                     [("caught_elsewhere", f"caught earlier on {SHOP}")])

    def test_with_a_store_each_the_same_first_request_gets_through(self):
        sites = Sites()
        self.assertNotEqual(sites.visit(SHOP, "/.env", 404, SCANNER).verdict, "allow")
        for host in HOSTS[1:]:
            self.assertEqual(seen(sites.visit(host, ip=SCANNER)), ("allow", 0, [], []))

    def test_each_site_counts_its_own_requests(self):
        for store in self.stores():
            with self.subTest(store=type(store).__name__):
                sites = Sites(store)
                for host in HOSTS:  # 20 requests from one address, and no site has seen more than 5
                    for _ in range(5):
                        self.assertEqual(sites.visit(host).verdict, "allow")
                self.assertEqual(sites.visit(SHOP).limits, ["busy"])
                self.assertEqual(sites.visit("blog.example.com").limits, ["busy"])

    def test_one_sites_flag_on_an_address_is_not_a_flag_on_another(self):
        sites = Sites(MemoryStore())
        self.assertEqual(sites.visit(SHOP, "/admin-old", 404, SCANNER).verdict, "block")
        self.assertEqual(sites.visit(SHOP, ip=SCANNER).verdict, "block")
        decision = sites.visit(PAY, ip=SCANNER)
        self.assertEqual((decision.verdict, [s.key for s in decision.signals]), ("challenge", ["caught_elsewhere"]))

    def test_one_account_name_on_two_sites_is_two_accounts(self):
        sites = Sites(MemoryStore())
        for n in range(3):
            sites.visit(SHOP, "/login", 401, f"192.0.2.{n + 1}", "POST", "ada@example.com")
        self.assertEqual(sites.visit(SHOP, "/login", 401, method="POST", target="ada@example.com").limits, ["failures"])
        self.assertEqual(sites.visit(PAY, "/login", 401, "192.0.2.9", "POST", "ada@example.com").limits, [])

    def test_ordinary_visitors_get_the_same_answers_as_with_a_store_each(self):
        shared, alone = Sites(MemoryStore()), Sites()
        for sites in (shared, alone):  # a scan of the first site, from an address none of the visitors use
            for path in ("/.env", "/admin-old", "/wp-config.php"):
                sites.visit(SHOP, path, 404, SCANNER)
        mine, theirs = busy_day(shared), busy_day(alone)
        self.assertEqual([seen(d) for d in mine], [seen(d) for d in theirs])
        self.assertEqual({d.verdict for d in mine}, {"allow"})

    def test_a_path_missing_from_a_sites_known_paths_is_a_catch_for_every_site_even_when_the_app_answers_it(self):
        # So a list has to have an endpoint before the site ships it. A catch shares what the site decided, and the
        # answer comes later: one customer who uses the new endpoint is challenged on every other site for the ttl.
        for path, status, method in (("/just-shipped", 200, "GET"), ("/just-shipped", 204, "OPTIONS")):
            with self.subTest(method=method):
                sites = Sites(MemoryStore(), **LISTED)
                first = sites.visit(SHOP, path, status, method=method)
                self.assertEqual((first.verdict, [s.key for s in first.signals]), ("challenge", ["unknown_path"]))
                for host in HOSTS[1:]:
                    decision = sites.visit(host)
                    self.assertEqual((decision.verdict, [s.key for s in decision.signals]),
                                     ("challenge", ["caught_elsewhere"]))
                self.assertEqual(sites.visit(SHOP).verdict, "allow")  # its own site holds nothing against the address
                self.assertEqual(sites.visit(PAY, ip="203.0.113.11").verdict, "allow")

    def test_paths_a_site_lists_mark_nobody_whatever_the_app_answers(self):
        sites = Sites(MemoryStore(), **LISTED)
        for path, status, method in (("/orders/7", 200, "GET"), ("/orders/8", 404, "GET"),
                                     ("/orders/7", 204, "OPTIONS"), ("/login", 401, "POST")):
            self.assertEqual(seen(sites.visit(SHOP, path, status, method=method)), ("allow", 0, [], []))
        for host in HOSTS[1:]:
            self.assertEqual(seen(sites.visit(host)), ("allow", 0, [], []))

    def test_every_key_names_its_site_except_the_mark_for_a_caught_address(self):
        store = KeepingKeys()
        sites, used = Sites(store), {}
        for host in HOSTS:
            store.keys = set()
            busy_day(sites, [host])
            for path in ("/.env", "/admin-old", "/items?id=1"):
                sites.visit(host, path, 404, SCANNER)
            for _ in range(8):
                sites.visit(host, ip="192.0.2.44")
            common = {key for key in store.keys if key.startswith(EVERY_SITE)}
            self.assertTrue(common)
            used[host] = store.keys - common
            for key in used[host]:
                self.assertIn(host, key.split("|")[:2], key)
        self.assertEqual(sum(map(len, used.values())), len(set().union(*used.values())))

    def test_policies_that_name_no_hosts_count_as_one_site_and_check_warns(self):
        sites = Sites(MemoryStore(), names=(SHOP, PAY), hosts=[])
        for _ in range(5):
            sites.visit(SHOP)
        self.assertEqual(sites.visit(PAY).limits, ["busy"])  # the shop's five and this one
        warnings = load_policy(policy(SHOP, hosts=[])).warnings()
        self.assertTrue(any("list each site in hosts" in w for w in warnings), warnings)
        self.assertEqual(load_policy(policy(SHOP)).warnings(), [])


class BusyAddressTests(unittest.TestCase):
    """A stop that only says an address is busy stays on the site that made it. Every other stop is still shared."""

    def elsewhere(self, sites):
        """What the other site gives someone else at the visitor's address, up to a day later."""
        found = []
        for wait in (30, 3600, 80_000):
            sites.now += wait
            found.append(sites.visit(PAY, **{"Accept-Language": "fr"}).verdict)
        return found

    def test_only_a_limit_that_says_the_address_is_busy_is_kept_to_its_site(self):
        for name, shared, limit in (
                ("counts requests", False, {"by": "ip", "passable": True}),
                ("counts one session", False, {"by": "session", "passable": True}),
                ("flags one session", False, {"by": "session", "passable": True, "flag_ttl": 600}),
                ("counts everyone", False, {"by": "all", "passable": True}),
                ("flags the address", True, {"by": "ip", "passable": True, "flag_ttl": 600}),
                ("nobody can pass it", True, {"by": "ip"}),
                ("a session nobody can pass", True, {"by": "session", "flag_ttl": 600}),
                ("counts failures", True, {"by": "ip", "passable": True, "outcome": "failure"}),
                ("counts one session's failures", True, {"by": "session", "passable": True, "outcome": "failure"}),
                ("counts what nobody confirmed", True, {"by": "ip", "passable": True, "confirmed_by": "bought"})):
            with self.subTest(limit=name):
                sites = Sites(MemoryStore(), (SHOP, PAY), mode="enforce", outcomes={"bought": "success"}, actions={
                    "default": {"limits": [{"name": "it", "max": 2, "window": 600, "verdict": "challenge", **limit}]}})
                stopped = [sites.visit(SHOP, "/", 401, Cookie="sid=a") for _ in range(3)][-1]
                self.assertEqual((stopped.verdict, stopped.limits), ("challenge", ["it"]))
                again = sites.visit(SHOP, "/", 401, Cookie="sid=a")  # the flag, where there is one, says no more
                self.assertEqual(again.verdict, "challenge")
                self.assertEqual(self.elsewhere(sites), ["challenge" if shared else "allow"] * 3)

    def test_a_passable_limit_that_counts_many_accounts_is_shared(self):
        # Guessing passwords for many accounts from one address is more than busy, even when people can pass it.
        sites = Sites(MemoryStore(), (SHOP, PAY), mode="enforce", actions={"default": {"limits": [
            {"name": "it", "by": "ip", "distinct": "target", "max": 2, "window": 600, "verdict": "challenge",
             "passable": True}]}})
        stopped = [sites.visit(SHOP, "/login", 401, method="POST", target=f"p{n}@example.com") for n in range(3)][-1]
        self.assertEqual((stopped.verdict, stopped.limits), ("challenge", ["it"]))
        self.assertEqual(self.elsewhere(sites), ["challenge"] * 3)

    def test_an_attack_in_a_session_with_that_flag_is_shared(self):
        sites = Sites(MemoryStore(), (SHOP, PAY), mode="enforce", global_limits=[
            {"name": "it", "by": "session", "max": 2, "window": 600, "verdict": "challenge", "passable": True,
             "flag_ttl": 600}])
        for path in ("/", "/", "/", "/.env"):
            sites.visit(SHOP, path, Cookie="sid=a")
        self.assertEqual(self.elsewhere(sites), ["challenge"] * 3)

    def test_an_offices_sign_ins_on_one_starter_policy_challenge_nobody_on_the_next(self):
        def pair():
            sites = Sites(MemoryStore(), (SHOP, PAY))
            for host, name in ((SHOP, "basic"), (PAY, "store")):
                sites.engines[host].swap(policy=load_policy({**template(name), "mode": "enforce", "hosts": [host],
                                                             "caught_elsewhere": {}}))
            return sites

        def sign_in(sites, person, status=200):
            return sites.visit(SHOP, "/login", status, method="POST", target=f"p{person}@example.com",
                               Cookie=f"sessionid=s{person}")
        for limit, people in (("login-ip-pace", range(6)), ("login-session-pace", [0] * 5)):
            with self.subTest(limit=limit):
                sites = pair()
                self.assertEqual([sign_in(sites, person).limits for person in people][-1], [limit])
                self.assertEqual(self.elsewhere(sites), ["allow"] * 3)
        # A script that goes on guessing trips a limit that is shared, whatever the site tells Oluso about its answers.
        for limit, status in (("login-ip-failures", 401), ("login-ip-burst", 200)):
            with self.subTest(limit=limit):
                sites, tripped = pair(), set()
                for person in range(31):
                    sites.now += 4
                    tripped.update(sign_in(sites, person, status).limits)
                self.assertIn(limit, tripped)
                self.assertEqual(self.elsewhere(sites), ["challenge"] * 3)


def load_script():
    path = os.path.join(ROOT, "scripts", "replay_sites.py")
    spec = importlib.util.spec_from_file_location("replay_sites", path)
    module = sys.modules[spec.name] = importlib.util.module_from_spec(spec)  # dataclasses looks its module up
    spec.loader.exec_module(module)
    return module


def caddy_line(ts, host, uri, status, ip, headers=None):
    named = {k: [v] for k, v in (chrome_headers() if headers is None else headers).items()}
    return json.dumps({"ts": ts, "status": status, "request": {
        "method": "GET", "host": host, "uri": uri, "tls": {}, "headers": {**named, "Cf-Connecting-Ip": [ip]}}})


class ReplaySitesTests(unittest.TestCase):
    """scripts/replay_sites.py on a scan that goes through three sites, with visitors on each."""

    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.folder, ignore_errors=True)
        self.script = load_script()
        self.now = 1_800_000_000
        self.hosts = HOSTS[:3]
        self.args = []
        self.common = []
        for host in self.hosts:
            # The scan asks each site for an ordinary page first, then for a file no visitor asks for.
            lines = [self.line(host, "/", 200, SCANNER), self.line(host, "/api/v1", 200, SCANNER),
                     self.line(host, "/.env", 404, SCANNER), self.line(host, "/", 200, SCANNER)]
            lines += [self.line(host, f"/orders/{n}", 200, f"203.0.113.{n}") for n in range(1, 6)]
            self.common += lines
            self.args += ["--site", host, self.write(f"{host}.json", json.dumps(policy(host))),
                          self.write(f"{host}.log", "\n".join(lines))]
        self.labels = self.write("labels.json", json.dumps({"labels": [
            {"name": "scan", "kind": "attack", "ips": [SCANNER]},
            {"name": "customers", "kind": "good", "cidrs": ["203.0.113.0/24"]}]}))

    def line(self, *args):
        self.now += 1
        return caddy_line(self.now, *args)

    def write(self, name, text):
        path = os.path.join(self.folder, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def run_script(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(self.script.main(list(args)), 0)
        return out.getvalue()

    def test_it_counts_what_sharing_adds_for_each_site_and_kind(self):
        report = json.loads(self.run_script(*self.args, "--labels", self.labels, "--json"))
        self.assertEqual((report["requests"], report["unreadable_lines"], report["other_host_lines"]), (27, 0, 0))
        first, *later = (report["sites"][host]["runs"] for host in self.hosts)
        # Nothing is known before the first site's catch, so its first two requests get through either way.
        self.assertEqual(first["separate"]["attack"], first["shared"]["attack"] | {"added": 0})
        self.assertEqual(first["shared"]["attack_before_first_catch"], 2)
        for runs in later:
            self.assertEqual(runs["separate"]["attack_before_first_catch"], 2)
            self.assertEqual(runs["shared"]["attack_before_first_catch"], 0)
            attack = runs["shared"]["attack"]
            self.assertEqual((attack["requests"], attack["stopped"], attack["rate"]), (4, 4, 1.0))
            self.assertEqual((attack["added_addresses"], attack["dropped"]), (1, 0))
            self.assertEqual(attack["added"], 4 - runs["separate"]["attack"]["stopped"])
        for runs in (first, *later, report["all_sites"]):
            for run in runs.values():
                self.assertEqual((run["good"]["stopped"], run["good"]["added"]), (0, 0))
        everything = report["all_sites"]["shared"]
        self.assertEqual(everything["attack"]["requests"], 12)
        self.assertEqual(everything["attack_before_first_catch"], 2)

    def test_a_good_visitor_behind_the_scanners_address_is_counted(self):
        # The false alarm that sharing can add: someone else on the address that was caught.
        labels = self.write("shared-address.json", json.dumps([
            {"name": "scan", "kind": "attack", "ips": [SCANNER], "hosts": [SHOP]},
            {"name": "office", "kind": "good", "ips": [SCANNER], "hosts": [PAY], "path_prefixes": ["/api"]}]))
        report = json.loads(self.run_script(*self.args, "--labels", labels, "--json"))
        good = report["sites"][PAY]["runs"]["shared"]["good"]
        self.assertEqual((good["requests"], good["added"], good["added_addresses"], good["added_app_success"]),
                         (1, 1, 1, 1))

    def test_each_ttl_is_a_run_of_its_own(self):
        report = json.loads(self.run_script(*self.args, "--labels", self.labels, "--ttl", "1", "--ttl", "86400",
                                            "--json"))
        runs = report["all_sites"]
        self.assertEqual(list(runs), ["separate", "shared", "shared, ttl 1", "shared, ttl 86400"])
        self.assertEqual(runs["shared, ttl 86400"], runs["shared"])
        self.assertEqual(runs["shared, ttl 1"], runs["separate"])

    def test_a_run_can_keep_stops_for_an_unlisted_path_alone_to_the_site_that_made_them(self):
        # Customers use an endpoint the first site ships before its list has it, and then the other sites.
        listed = {"known_paths": [{"paths": ["/", "/api/*", "/orders/{id}"]}]}
        sites = []
        for host in self.hosts:
            sites += ["--site", host, self.write(f"{host}-listed.json", json.dumps(policy(host, **listed)))]
        lines = [self.line(self.hosts[0], "/just-shipped", 200, f"203.0.113.{n}") for n in range(1, 6)] + [
            self.line(host, "/", 200, f"203.0.113.{n}") for host in self.hosts for n in range(1, 6)] + [
            self.line(host, path, 404, SCANNER) for path in ("/.env", "/") for host in self.hosts]
        report = json.loads(self.run_script(*sites, "--log", self.write("new.log", "\n".join(lines)), "--labels",
                                            self.labels, "--keep-unlisted", "--json"))
        kept = "shared, unlisted paths kept"
        self.assertEqual(list(report["all_sites"]), ["separate", "shared", kept])
        for host in self.hosts[1:]:
            runs = report["sites"][host]["runs"]
            self.assertEqual([runs[name]["good"]["stopped"] for name in runs], [0, 5, 0])
            self.assertEqual(runs["shared"]["attack"], runs[kept]["attack"])  # the scan's /.env is shared either way
            self.assertEqual(runs[kept]["attack_before_first_catch"], 0)
        first = report["sites"][self.hosts[0]]["runs"]  # the site itself still stops what its list leaves out
        self.assertEqual([first[name]["good"]["stopped"] for name in first], [5, 5, 5])

    def test_one_log_can_hold_every_site(self):
        common = self.write("all.log", "\n".join(self.common + [
            "not a log line", self.line("other.example.com", "/", 200, VISITOR)]))
        sites = [a for a in self.args if not a.endswith(".log")]
        report = json.loads(self.run_script(*sites, "--log", common, "--labels", self.labels, "--json"))
        self.assertEqual((report.pop("unreadable_lines"), report.pop("other_host_lines")), (1, 1))
        apart = json.loads(self.run_script(*self.args, "--labels", self.labels, "--json"))
        self.assertEqual(report, {k: v for k, v in apart.items() if not k.endswith("_lines")})

    def test_a_combined_log_belongs_to_the_site_it_is_named_for(self):
        line = f'{VISITOR} - - [15/Jan/2027:08:00:00 +0000] "GET /orders/1 HTTP/1.1" 200 12 "-" "Mozilla/5.0"'
        log = self.write("combined.log", line)
        policies = [a for a in self.args if a.endswith(".json")]
        report = json.loads(self.run_script("--site", SHOP, policies[0], log, "--site", PAY, policies[1], log,
                                            "--json"))
        self.assertEqual([site["requests"] for site in report["sites"].values()], [1, 1])

    def test_the_text_report_names_no_address_or_path(self):
        text = self.run_script(*self.args, "--labels", self.labels, "--ttl", "60")
        self.assertIn("added by sharing, attack:", text)
        for private in (SCANNER, "203.0.113.", "/orders", "/api"):
            self.assertNotIn(private, text)

    def test_a_policy_that_does_not_name_its_site_is_refused(self):
        nameless = self.write("nameless.json", json.dumps(policy(PAY, hosts=[])))
        error = io.StringIO()
        with contextlib.redirect_stderr(error), self.assertRaises(SystemExit):
            self.script.main([*self.args[:4], "--site", PAY, nameless])
        self.assertIn("doesn't name it in hosts", error.getvalue())


if __name__ == "__main__":
    unittest.main()
