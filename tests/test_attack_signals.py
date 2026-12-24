"""Signals for attacks spread over many addresses that look like real browsers: caught on another site, failures from
one network block, paths the site doesn't have, repeated not-founds, and a site under attack. Each is off until the
policy turns it on, and each has the ordinary traffic that must not trip it."""
import json
import os
import re
import shutil
import tempfile
import unittest

from oluso.challenge import PASS_COOKIE, solve
from oluso.engine import Engine
from oluso.policy import PolicyError, load_policy
from oluso.replay import Entry, _print_text, replay
from oluso.request import network_block
from oluso.store import MemoryStore, RedisStore, SQLiteStore
from oluso.templates import template
from oluso.trust import Account
from tests.helpers import ROOT, chrome_headers, req, rulepack
from tests.test_fingerprint_store_trust import FakeRedis

SHOP, PAY = "shop.example.com", "pay.example.com"
BASE = {"version": "v", "mode": "enforce", "hosts": [SHOP, PAY],
        "actions": {"default": {"challenge_at": 60, "block_at": 100}}}
ELSEWHERE = {"caught_elsewhere": {"verdict": "challenge", "ttl": 86400}}
BLOCK_LIMIT = {"name": "block-failures", "by": "ip_network", "outcome": "failure", "max": 10, "window": 3600,
               "distinct": "ip", "min_distinct": 3, "verdict": "challenge", "passable": True, "flag_ttl": 3600}
UNDER_ATTACK = {"name": "under-attack", "by": "all", "outcome": "failure", "max": 20, "window": 600,
                "verdict": "challenge", "passable": True, "spare": {"within": 86400}}
NOT_FOUND = {"name": "repeat-not-found", "by": "ip", "outcome": "not_found", "max": 3, "window": 600,
             "verdict": "challenge", "passable": True}
TOOL = {"User-Agent": "curl/8.5.0", "Accept": "*/*"}
PATHS = {"known_paths": [{"hosts": [SHOP], "paths": ["/", "/login", "/orders/{id}", "/static/*"]}]}


def data(**extra):
    out = dict(BASE, **extra)
    out["actions"] = dict(BASE["actions"], **extra.get("actions", {}))
    return out


def policy(**extra):
    return load_policy(data(**extra))


class Clock:
    def __init__(self, now=1_800_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


def signal_keys(decision):
    return {s.key for s in decision.signals}


class World:
    """An engine and its clock. Several can share one store, as several services do."""

    def __init__(self, pol, store=None, clock=None, secret=None):
        self.clock = clock or Clock()
        self.store = store or MemoryStore()
        self.engine = Engine(pol, rulepack(), store=self.store, clock=self.clock, challenge_secret=secret)

    def visit(self, path="/", status=200, ip="203.0.113.10", host=SHOP, method="GET", account=None, outcome=None,
              headers=None):
        r = req(path, method, host=host, ip=ip, headers=headers)
        d = self.engine.decide(r, account=account)
        self.engine.record_outcome(r, d, status, outcome)
        return d

    def solve(self, ip, host):
        r = req("/", host=host, ip=ip)
        puzzle = self.engine.issue_challenge(r)
        cookie = self.engine.submit_challenge(r, puzzle["token"], solve(puzzle["token"], puzzle["difficulty"]))
        return chrome_headers(Cookie=f"{PASS_COOKIE}={cookie}")


class EveryStore(unittest.TestCase):
    """Each kind of store, for a test to loop over."""

    def stores(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
        return MemoryStore(), SQLiteStore(os.path.join(folder, "o.db")), RedisStore(FakeRedis())


class CaughtElsewhereTests(EveryStore):
    def catch(self, world, host=SHOP, ip="203.0.113.10"):
        d = world.visit("/.env", 404, ip=ip, host=host)
        self.assertNotEqual(d.verdict, "allow")

    def test_an_address_caught_on_one_site_is_challenged_on_another(self):
        for store in self.stores():
            world = World(policy(**ELSEWHERE), store)
            self.assertEqual(world.visit(host=PAY).verdict, "allow")
            self.catch(world)
            d = world.visit(host=PAY)
            self.assertEqual(d.verdict, "challenge")
            self.assertIn("caught_elsewhere", signal_keys(d))
            self.assertEqual(world.visit(host=PAY, ip="203.0.113.11").verdict, "allow")

    def test_it_lasts_for_the_ttl(self):
        for store in self.stores():
            world = World(policy(**ELSEWHERE), store)
            self.catch(world)
            world.clock.now += 86399
            self.assertEqual(world.visit(host=PAY).verdict, "challenge")
            world.clock.now += 1
            self.assertEqual(world.visit(host=PAY).verdict, "allow")

    def test_a_sites_own_catch_is_not_elsewhere(self):
        for store in self.stores():
            world = World(policy(**ELSEWHERE), store)
            self.catch(world)
            d = world.visit()
            self.assertEqual((d.verdict, signal_keys(d)), ("allow", set()))

    def test_the_mark_does_not_feed_itself_between_sites(self):
        for store in self.stores():
            world = World(policy(**ELSEWHERE), store)
            self.catch(world)
            for _ in range(5):  # stopped on PAY only because of SHOP, which must not mark it as caught on PAY
                world.clock.now += 20000
                world.visit(host=PAY)
            self.assertEqual(world.visit(host=SHOP).verdict, "allow")
            self.assertEqual(world.visit(host=PAY).verdict, "allow")  # 100,000 s after the only real catch

    def test_a_raised_weight_does_not_make_it_feed_itself_either(self):
        world = World(policy(**ELSEWHERE, actions={"default": {"weights": {"caught_elsewhere": 100}}}))
        self.catch(world)
        self.assertEqual(world.visit(host=PAY).verdict, "block")
        self.assertEqual(world.visit(host=SHOP).verdict, "allow")

    def test_a_person_behind_a_shared_address_gets_through_with_a_solved_challenge(self):
        world = World(policy(**ELSEWHERE, challenge={"difficulty": 8}), secret=b"0123456789abcdef")
        self.catch(world)
        d = world.visit(host=PAY)
        self.assertEqual((d.verdict, d.passable), ("challenge", True))
        self.assertEqual(world.visit(host=PAY, headers=world.solve("203.0.113.10", PAY)).verdict, "allow")

    def test_a_block_can_be_chosen_and_takes_no_pass(self):
        world = World(policy(caught_elsewhere={"verdict": "block"}), secret=b"0123456789abcdef")
        self.catch(world)
        d = world.visit(host=PAY)
        self.assertEqual((d.verdict, d.passable), ("block", False))

    def test_services_with_their_own_policies_share_it_through_the_store(self):
        store, clock = MemoryStore(), Clock()
        shop = World(policy(hosts=[SHOP], **ELSEWHERE), store, clock)
        pay = World(policy(hosts=[PAY], **ELSEWHERE), store, clock)
        off = World(policy(hosts=["blog.example.com"]), store, clock)
        self.catch(off, host="blog.example.com")
        self.assertEqual(pay.visit(host=PAY).verdict, "allow")  # a site with the option off records nothing
        self.catch(shop)
        self.assertEqual(pay.visit(host=PAY).verdict, "challenge")
        self.assertEqual(off.visit(host="blog.example.com").verdict, "allow")  # and is told nothing

    def test_a_catch_in_shadow_mode_stops_nobody_on_an_enforcing_site(self):
        store, clock = MemoryStore(), Clock()
        trial = World(policy(mode="shadow", hosts=[SHOP], **ELSEWHERE), store, clock)
        live = World(policy(hosts=[PAY], **ELSEWHERE), store, clock)
        other_trial = World(policy(mode="shadow", hosts=["blog.example.com"], **ELSEWHERE), store, clock)
        self.catch(trial)
        self.assertEqual(live.visit(host=PAY).verdict, "allow")
        self.assertEqual(other_trial.visit(host="blog.example.com").verdict, "challenge")

    def test_sites_with_different_ttls_do_not_drop_each_others_marks(self):
        for store in self.stores():
            clock = Clock()
            brief = World(policy(hosts=[SHOP], caught_elsewhere={"ttl": 60}), store, clock)
            long = World(policy(hosts=[PAY], caught_elsewhere={"ttl": 7 * 86400}), store, clock)
            blog = World(policy(hosts=["blog.example.com"], caught_elsewhere={"ttl": 3600}), store, clock)
            self.catch(blog, host="blog.example.com")
            clock.now += 1800
            self.catch(brief)  # its write mustn't drop the blog's mark
            clock.now += 61
            self.assertEqual(brief.visit().verdict, "allow")  # 1,861 s is too old for a ttl of 60
            self.assertEqual(blog.visit(host="blog.example.com").verdict, "challenge")  # the shop's, 61 s old
            reasons = [s.reason for s in long.visit(host=PAY).signals]
            self.assertEqual(reasons, [f"caught earlier on blog.example.com, {SHOP}"])
            clock.now += 6 * 86400
            self.assertEqual(blog.visit(host="blog.example.com").verdict, "allow")
            self.assertEqual(long.visit(host=PAY).verdict, "challenge")

    def test_a_visitor_stopped_only_because_the_site_is_under_attack_is_not_marked(self):
        for store in self.stores():
            world = World(policy(**ELSEWHERE, global_limits=[UNDER_ATTACK]), store)
            for i in range(20):
                world.visit("/login", 401, ip=f"198.51.{i}.1")
            self.assertEqual(world.visit(ip="203.0.113.99").limits, ["under-attack"])
            self.assertEqual(world.visit(ip="203.0.113.99", host=PAY).verdict, "allow")

    def test_a_visitor_stopped_only_by_its_network_block_is_not_marked(self):
        # A block's limit and its flag say the neighborhood looks bad, not this address.
        for store in self.stores():
            world = World(policy(**ELSEWHERE, global_limits=[dict(BLOCK_LIMIT, flag_ttl=7200)]), store)
            for i in range(10):
                world.visit("/login", 401, ip=f"198.51.100.{i % 3 + 1}")
            self.assertEqual(world.visit(ip="198.51.100.200").limits, ["block-failures"])
            self.assertEqual(world.visit(ip="198.51.100.200", host=PAY).verdict, "allow")
            world.clock.now += 3601  # past the window, so only the block's flag stops it
            d = world.visit(ip="198.51.100.201")
            self.assertEqual((d.verdict, d.limits), ("challenge", []))
            self.assertEqual(world.visit(ip="198.51.100.201", host=PAY).verdict, "allow")

    def test_an_address_with_its_own_flag_in_a_flagged_block_is_still_marked(self):
        world = World(policy(**ELSEWHERE, global_limits=[BLOCK_LIMIT, NOT_FOUND]))
        for _ in range(3):
            world.visit("/missing", 404, ip="198.51.100.200")
        for i in range(10):
            world.visit("/login", 401, ip=f"198.51.100.{i % 3 + 1}")
        self.assertIn("repeat-not-found", world.visit(ip="198.51.100.200").limits)
        self.assertEqual(world.visit(ip="198.51.100.200", host=PAY).verdict, "challenge")

    def test_a_visitor_stopped_only_for_how_its_client_looks_is_not_marked(self):
        # Every site checks user agents and headers for itself, and people run scripts too.
        strict = {"default": {"challenge_at": 60, "block_at": 100, "weights": {"ua_tool": 60}}}
        for store in self.stores():
            world = World(policy(**ELSEWHERE, actions=strict), store)
            self.assertEqual(world.visit(headers=TOOL).verdict, "challenge")
            self.assertEqual(world.visit(host=PAY).verdict, "allow")

    def test_the_client_signals_are_signals_oluso_has(self):
        from oluso.signals import CLIENT_SIGNALS, DEFAULT_WEIGHTS
        self.assertLessEqual(CLIENT_SIGNALS, set(DEFAULT_WEIGHTS))

    def test_an_attack_from_a_tool_is_still_marked(self):
        world = World(policy(**ELSEWHERE))
        self.assertEqual(world.visit("/.env", 404, headers=TOOL).verdict, "challenge")
        self.assertEqual(world.visit(host=PAY).verdict, "challenge")

    def test_an_account_stopped_only_by_a_trust_floor_is_not_marked(self):
        world = World(policy(**ELSEWHERE, routes=[{"name": "payout", "path_prefix": "/payout", "action": "payout"}],
                             actions={"payout": {"min_trust": 3, "below_trust": "block"}}))
        self.assertEqual(world.visit("/payout", account=Account(email="new@gmail.com")).verdict, "block")
        self.assertEqual(world.visit(host=PAY).verdict, "allow")

    def test_a_real_signal_marks_the_address_even_when_those_fire_too(self):
        attacked = World(policy(**ELSEWHERE, global_limits=[UNDER_ATTACK]))
        for i in range(20):
            attacked.visit("/login", 401, ip=f"198.51.{i}.1")
        self.assertEqual(attacked.visit("/.env", 404).limits, ["under-attack"])
        self.assertEqual(attacked.visit(host=PAY).verdict, "challenge")
        floor = World(policy(**ELSEWHERE, actions={"default": {"min_trust": 3}}))
        floor.visit("/.env", 404)
        proven = Account(email="ada@gmail.com", email_verified=True, phone_verified=True)
        self.assertEqual(floor.visit(host=PAY, account=proven).verdict, "challenge")

    def test_an_ordinary_limit_marks_the_address_during_an_attack(self):
        world = World(policy(**ELSEWHERE, global_limits=[NOT_FOUND, UNDER_ATTACK]))
        for i in range(20):
            world.visit("/login", 401, ip=f"198.51.{i}.1")
        world.clock.now += 1
        for i in range(3):
            world.store.hit(f"{SHOP}|*|repeat-not-found|203.0.113.99", 600, world.clock.now)
        self.assertEqual(world.visit(ip="203.0.113.99").limits, ["repeat-not-found", "under-attack"])
        self.assertEqual(world.visit(ip="203.0.113.99", host=PAY).verdict, "challenge")

    def test_machine_routes_and_actions_that_disable_it_are_left_out(self):
        world = World(policy(**ELSEWHERE, routes=[
            {"name": "hook", "path_prefix": "/hook", "kind": "machine", "action": "hook"},
            {"name": "help", "path_prefix": "/help", "action": "help"}],
            actions={"help": {"disabled": ["caught_elsewhere"]}}))
        self.catch(world)
        self.assertEqual(world.visit("/hook", host=PAY).verdict, "allow")
        self.assertEqual(world.visit("/help", host=PAY).verdict, "allow")
        self.assertEqual(world.visit("/", host=PAY).verdict, "challenge")

    def test_off_by_default(self):
        world = World(policy())
        self.catch(world)
        self.assertEqual(world.visit(host=PAY).verdict, "allow")

    def test_bad_settings_are_refused(self):
        for value in (True, [], {"verdict": "allow"}, {"verdict": "ban"}, {"ttl": 0}, {"ttl": 604801}, {"ttl": True}, {"ttl": "1d"},
                      {"days": 1}):
            with self.subTest(value=value), self.assertRaisesRegex(PolicyError, "caught_elsewhere"):
                policy(caught_elsewhere=value)
        self.assertEqual(policy(caught_elsewhere={}).caught_elsewhere.ttl, 86400)

    def test_check_warns_about_a_lasting_block_and_a_lone_site(self):
        self.assertTrue(any("caught_elsewhere" in w for w in policy(caught_elsewhere={"verdict": "block"}).warnings()))
        self.assertTrue(any("caught_elsewhere" in w for w in policy(hosts=[], **ELSEWHERE).warnings()))
        self.assertEqual(policy(**ELSEWHERE).warnings(), [])


class NetworkBlockTests(EveryStore):
    def spray(self, world, count=10, addresses=3, prefix="198.51.100.", **kwargs):
        for i in range(count):
            self.assertEqual(world.visit("/login", 401, ip=f"{prefix}{i % addresses + 1}", **kwargs).verdict, "allow")

    def test_the_block_of_an_address(self):
        self.assertEqual(network_block("198.51.100.7"), "198.51.100.0/24")
        self.assertEqual(network_block("2001:db8:1:2::7"), "2001:db8:1::/48")
        self.assertEqual(network_block("198.51.100.7", 16, 32), "198.51.0.0/16")
        self.assertEqual(network_block("junk"), "junk")

    def test_failures_across_a_block_flag_the_whole_block(self):
        for store in self.stores():
            world = World(policy(global_limits=[BLOCK_LIMIT]), store)
            self.spray(world)
            d = world.visit(ip="198.51.100.200")
            self.assertEqual((d.verdict, d.limits), ("challenge", ["block-failures"]))
            self.assertEqual(world.visit(ip="198.51.101.200").verdict, "allow")
            self.assertEqual(world.visit(ip="198.51.100.200", host=PAY).verdict, "allow")

    def test_nine_failures_are_not_enough(self):
        for store in self.stores():
            world = World(policy(global_limits=[BLOCK_LIMIT]), store)
            self.spray(world, 9)
            self.assertEqual(world.visit(ip="198.51.100.200").verdict, "allow")

    def test_two_addresses_are_not_enough_however_often_they_fail(self):
        for store in self.stores():
            world = World(policy(global_limits=[BLOCK_LIMIT]), store)
            self.spray(world, 40, addresses=2)
            self.assertEqual(world.visit(ip="198.51.100.200").verdict, "allow")

    def test_addresses_that_only_succeed_do_not_count_toward_the_spread(self):
        world = World(policy(global_limits=[BLOCK_LIMIT]))
        self.spray(world, 12, addresses=2)
        for i in range(20, 30):
            world.visit(ip=f"198.51.100.{i}")
        self.assertEqual(world.visit(ip="198.51.100.200").verdict, "allow")

    def test_ipv6_counts_by_48_and_its_addresses_by_64(self):
        world = World(policy(global_limits=[BLOCK_LIMIT]))
        for i in range(12):  # one /64, which is one sender
            world.visit("/login", 401, ip=f"2001:db8:1:1::{i + 1:x}")
        self.assertEqual(world.visit(ip="2001:db8:1:ffff::1").verdict, "allow")
        for i in range(12):
            world.visit("/login", 401, ip=f"2001:db8:2:{i % 3 + 1}::1")
        self.assertEqual(world.visit(ip="2001:db8:2:ffff::1").verdict, "challenge")

    def test_prefix_lengths_can_change(self):
        world = World(policy(global_limits=[BLOCK_LIMIT], network_prefixes={"ipv4": 16}))
        for i in range(10):
            world.visit("/login", 401, ip=f"198.51.{i}.1")
        self.assertEqual(world.visit(ip="198.51.200.1").verdict, "challenge")

    def test_the_flag_outlasts_the_window_and_a_person_can_pass_it(self):
        world = World(policy(global_limits=[dict(BLOCK_LIMIT, window=60)], challenge={"difficulty": 8}),
                      secret=b"0123456789abcdef")
        self.spray(world)
        world.visit(ip="198.51.100.200")
        world.clock.now += 1000
        d = world.visit(ip="198.51.100.201")
        self.assertEqual((d.verdict, d.passable, d.limits), ("challenge", True, []))
        self.assertEqual(world.visit(ip="198.51.100.201", headers=world.solve("198.51.100.201", SHOP)).verdict, "allow")

    def test_the_flag_is_a_passable_challenge_even_when_the_limit_blocks(self):
        world = World(policy(global_limits=[dict(BLOCK_LIMIT, window=60, verdict="block", passable=False)]),
                      secret=b"0123456789abcdef")
        self.spray(world)
        self.assertEqual(world.visit(ip="198.51.100.200").verdict, "block")
        world.clock.now += 1000
        d = world.visit(ip="198.51.100.201")
        self.assertEqual((d.verdict, d.passable), ("challenge", True))

    def test_a_block_flag_leaves_machine_routes_alone(self):
        world = World(policy(global_limits=[BLOCK_LIMIT], routes=[
            {"name": "hook", "path_prefix": "/hook", "kind": "machine", "action": "hook"}],
            actions={"hook": {"limits": []}}))
        self.spray(world)
        self.assertEqual(world.visit(ip="198.51.100.200").verdict, "challenge")
        self.assertEqual(world.visit("/hook", ip="198.51.100.200").verdict, "allow")

    def test_min_distinct_works_on_attempts_and_other_subjects(self):
        world = World(policy(global_limits=[{"name": "client-burst", "by": "fingerprint_ips", "max": 5, "window": 60,
                                             "min_distinct": 3}]))
        for _ in range(9):
            self.assertEqual(world.visit(ip="198.51.100.1").verdict, "allow")
        self.assertEqual(world.visit(ip="198.51.100.2").verdict, "allow")
        self.assertEqual(world.visit(ip="198.51.100.3").verdict, "challenge")

    def test_a_block_can_be_what_a_limit_counts(self):
        world = World(policy(global_limits=[{"name": "client-blocks", "by": "fingerprint", "distinct": "ip_network",
                                             "max": 2, "window": 60}]))
        for ip in ("198.51.100.1", "198.51.100.2", "203.0.113.1"):
            self.assertEqual(world.visit(ip=ip).verdict, "allow")
        self.assertEqual(world.visit(ip="192.0.2.1").verdict, "challenge")

    def test_bad_settings_are_refused(self):
        for change in ({"min_distinct": 1}, {"min_distinct": True}, {"min_distinct": "3"}, {"distinct": ""},
                       {"distinct": "ip_network"}):
            with self.subTest(change=change), self.assertRaisesRegex(PolicyError, "distinct"):
                policy(global_limits=[dict(BLOCK_LIMIT, **change)])
        for value in ([], {"ipv4": 33}, {"ipv4": 7}, {"ipv6": 65}, {"ipv6": 15}, {"ipv4": True}, {"v4": 24}):
            with self.subTest(value=value), self.assertRaisesRegex(PolicyError, "network_prefixes"):
                policy(network_prefixes=value)
        with self.assertRaises(PolicyError):
            policy(keys={"ip_network": {}})

    def test_check_warns_unless_it_is_a_passable_challenge(self):
        self.assertEqual(policy(global_limits=[BLOCK_LIMIT]).warnings(), [])
        warnings = policy(global_limits=[dict(BLOCK_LIMIT, verdict="block", passable=False)]).warnings()
        self.assertTrue(any("block-failures" in w for w in warnings))


class KnownPathTests(unittest.TestCase):
    def test_a_path_the_site_does_not_have_is_challenged(self):
        world = World(policy(**PATHS))
        for path in ("/nope", "/login/extra", "/orders", "/orders/5/items", "/staticfile", "/orders/"):
            with self.subTest(path=path):
                d = world.visit(path)
                self.assertEqual((d.verdict, signal_keys(d)), ("challenge", {"unknown_path"}))

    def test_paths_the_site_has_pass(self):
        world = World(policy(**PATHS))
        for path in ("/", "/login", "/login/", "/orders/5", "/orders/a%2fb", "/static", "/static/js/app.js"):
            with self.subTest(path=path):
                self.assertEqual(world.visit(path).verdict, "allow")

    def test_a_site_that_lists_no_paths_is_left_alone(self):
        world = World(policy(**PATHS))
        self.assertEqual(world.visit("/nope", 404, host=PAY).verdict, "allow")
        self.assertEqual(World(policy()).visit("/nope", 404).verdict, "allow")

    def test_a_made_up_host_does_not_dodge_the_list(self):
        world = World(policy(**PATHS))
        self.assertEqual(world.visit("/nope", host="made-up.example.net").verdict, "challenge")
        self.assertEqual(world.visit("/login", host="made-up.example.net").verdict, "allow")

    def test_a_made_up_name_under_a_wildcard_does_not_dodge_the_list(self):
        lists = [{"hosts": [SHOP], "paths": ["/", "/login"]}, {"hosts": ["www.example.org"], "paths": ["/about"]}]
        world = World(policy(hosts=["*.example.com", "blog.example.com", "www.example.org"], known_paths=lists))
        for host, path, verdict in (("made-up.example.com", "/nope", "challenge"),
                                    ("made-up.example.com", "/login", "allow"),
                                    ("made-up.example.com", "/about", "challenge"),  # another site's path
                                    ("blog.example.com", "/nope", "allow")):  # named, and lists nothing
            with self.subTest(host=host, path=path):
                self.assertEqual(world.visit(path, host=host).verdict, verdict)
        lone = World(policy(hosts=["*.example.com", "www.example.org"], known_paths=lists[1:]))
        self.assertEqual(lone.visit("/nope", host="made-up.example.com").verdict, "challenge")
        self.assertEqual(lone.visit("/about", host="made-up.example.com").verdict, "allow")

    def test_check_warns_about_a_wildcard_with_only_some_names_listed(self):
        def warned(hosts):
            pol = policy(hosts=["*.example.com"], known_paths=[{"hosts": hosts, "paths": ["/"]}])
            return any("*.example.com" in w and "known_paths" in w for w in pol.warnings())
        self.assertTrue(warned([SHOP]))
        self.assertFalse(warned(["*.example.com"]))
        self.assertFalse(warned([]))
        self.assertEqual(policy(hosts=["*.example.com"]).warnings(), [])

    def test_encoded_dot_segments_do_not_pass_as_a_parameter(self):
        world = World(policy(known_paths=[{"paths": ["/", "/login", "/orders/{id}", "/static/*", "/files/{name}"]}]))
        for path in ("/orders/..%2fadmin", "/static/..%2fadmin", "/orders/..%5cadmin", "/static/..%5cadmin",
                     "/orders/..%252fadmin", "/static/..%252fadmin", "/static/%2e%2e%2fadmin",
                     "/static/x%2f..%2f..%2fadmin", "/orders/..;x%2fadmin", "/login;x%2f..%2f..%2fadmin", "/static/..\\admin"):
            with self.subTest(path=path):
                self.assertIn("unknown_path", signal_keys(world.visit(path)))
        for path in ("/files/a%2fb", "/files/a%252fb", "/files/a%5cb", "/files/a..b%2fc", "/static/..%2flogin"):
            with self.subTest(path=path):
                self.assertNotIn("unknown_path", signal_keys(world.visit(path)))

    def test_a_list_without_hosts_covers_every_site(self):
        world = World(policy(known_paths=[{"paths": ["/"]}, {"hosts": [PAY], "paths": ["/pay"]}]))
        self.assertEqual(world.visit("/nope", host=PAY).verdict, "challenge")
        self.assertEqual(world.visit("/pay", host=PAY).verdict, "allow")
        self.assertEqual(world.visit("/pay", host=SHOP).verdict, "challenge")

    def test_the_policy_sets_the_weight(self):
        actions = {"default": {"weights": {"unknown_path": 100}}, "beta": {"disabled": ["unknown_path"]}}
        world = World(policy(**PATHS, actions=actions,
                             routes=[{"name": "beta", "path_prefix": "/beta", "action": "beta"}]))
        self.assertEqual(world.visit("/nope").verdict, "block")
        self.assertEqual(world.visit("/beta/x").verdict, "allow")

    def test_machine_routes_and_verified_crawlers_are_left_out(self):
        world = World(policy(**PATHS, routes=[{"name": "hook", "path_prefix": "/hook", "kind": "machine"}]))
        self.assertEqual(world.visit("/hook/5").verdict, "allow")
        googlebot = {"User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"}
        d = world.visit("/an-old-link", 404, ip="66.249.66.1", headers=googlebot)
        self.assertEqual((d.verdict, d.notes), ("allow", ["verified crawler googlebot"]))

    def test_a_challenge_for_it_is_passable(self):
        d = World(policy(**PATHS), secret=b"0123456789abcdef").visit("/nope")
        self.assertTrue(d.passable)

    def test_bad_lists_are_refused(self):
        good = {"paths": ["/"]}
        for value in ({}, ["/"], [{}], [{"paths": []}], [{"paths": "/"}], [{"paths": ["login"]}], [{"paths": [5]}],
                      [{"paths": ["/*"]}], [{"paths": ["//*"]}], [{"paths": ["/a*"]}], [{"paths": ["/a/*/b"]}],
                      [{"paths": ["/a/{}"]}], [{"paths": ["/a/{id"]}], [{"paths": ["/a?b=1"]}], [{"paths": ["/a#b"]}],
                      [dict(good, hosts="shop")], [dict(good, hosts=["unlisted.example.com"])],
                      [dict(good, color=1)]):
            with self.subTest(value=value), self.assertRaisesRegex(PolicyError, "known_paths"):
                policy(known_paths=value)

    def test_a_host_under_a_listed_wildcard_is_accepted(self):
        pol = policy(hosts=["*.example.com"], known_paths=[{"hosts": ["shop.example.com"], "paths": ["/"]}])
        self.assertEqual(World(pol).visit("/nope").verdict, "challenge")

    def test_check_warns_about_a_route_the_list_leaves_out(self):
        routes = [{"name": "sign-in", "path_prefix": "/login"}, {"name": "orders", "path_prefix": "/orders/"},
                  {"name": "order", "path_prefix": "/orders/{order_id}"},
                  {"name": "refunds", "path_prefix": "/refunds"},
                  {"name": "trap", "path_prefix": "/old-admin/", "decoy": True},
                  {"name": "pay", "path_prefix": "/pay", "hosts": [PAY]}]
        warnings = policy(**PATHS, routes=[dict(r, action="default") for r in routes]).warnings()
        self.assertEqual([w.split(":")[0] for w in warnings], ["route refunds"])


class RepeatedNotFoundTests(EveryStore):
    def test_the_fourth_request_after_three_not_founds_is_challenged(self):
        for store in self.stores():
            world = World(policy(global_limits=[NOT_FOUND]), store)
            for i in range(3):
                self.assertEqual(world.visit(f"/missing-{i}", 404).verdict, "allow")
            d = world.visit()
            self.assertEqual((d.verdict, d.limits), ("challenge", ["repeat-not-found"]))
            world.clock.now += 601
            self.assertEqual(world.visit().verdict, "allow")

    def test_a_single_not_found_is_nothing(self):
        world = World(policy(global_limits=[NOT_FOUND]))
        world.visit("/typo", 404)
        for _ in range(20):
            self.assertEqual(world.visit().verdict, "allow")

    def test_refused_sign_ins_do_not_count(self):
        world = World(policy(global_limits=[NOT_FOUND]))
        for status in (401, 403) * 5:
            self.assertEqual(world.visit("/login", status).verdict, "allow")

    def test_the_wallet_template_uses_it_on_record_pages(self):
        pol = load_policy(dict(template("wallet"), mode="enforce"))
        world = World(pol)
        world.visit("/statements/2026-10", 404)
        self.assertEqual(world.visit("/statements/2026-11").verdict, "allow")
        for i in range(2):
            world.visit(f"/statements/{i}", 404)
        self.assertIn("record-missing", world.visit("/statements/2026-11").limits)


class UnderAttackTests(EveryStore):
    def attack(self, world, count=20, host=SHOP):
        for i in range(count):
            self.assertEqual(world.visit("/login", 401, ip=f"198.51.{i}.1", host=host).verdict, "allow")

    def test_new_clients_are_challenged_and_recent_ones_are_not(self):
        for store in self.stores():
            world = World(policy(global_limits=[UNDER_ATTACK]), store)
            world.visit(ip="203.0.113.10", status=302)
            world.clock.now += 80000
            self.attack(world)
            d = world.visit(ip="203.0.113.99")
            self.assertEqual((d.verdict, d.limits), ("challenge", ["under-attack"]))
            d = world.visit(ip="203.0.113.10", status=401)
            self.assertEqual((d.verdict, d.limits), ("allow", []))
            world.clock.now += 599
            self.assertEqual(world.visit(ip="203.0.113.99", host=PAY).verdict, "allow")

    def test_the_pass_runs_out(self):
        for store in self.stores():
            world = World(policy(global_limits=[UNDER_ATTACK]), store)
            world.visit(ip="203.0.113.10")
            world.clock.now += 86400
            self.attack(world)
            self.assertEqual(world.visit(ip="203.0.113.10").verdict, "challenge")

    def test_a_limit_with_a_short_memory_does_not_shorten_anothers(self):
        brief = dict(UNDER_ATTACK, name="brief", max=1, spare={"within": 60})
        for store in self.stores():
            world = World(policy(actions={"brief": {"limits": [brief]}, "long": {"limits": [UNDER_ATTACK]}},
                                 routes=[{"name": n, "path_prefix": f"/{n}", "action": n} for n in ("brief", "long")]),
                          store)
            world.visit(ip="203.0.113.10")
            world.clock.now += 3600
            world.visit("/brief", 401, ip="198.51.100.1")
            for i in range(20):
                world.visit("/long", 401, ip=f"198.51.{i}.1")
            self.assertEqual(world.visit("/brief", 401, ip="203.0.113.10").verdict, "challenge")
            self.assertEqual(world.visit("/long", ip="203.0.113.10").verdict, "allow")

    def test_nineteen_failures_are_not_an_attack_and_it_ends(self):
        world = World(policy(global_limits=[UNDER_ATTACK]))
        self.attack(world, 19)
        self.assertEqual(world.visit(ip="203.0.113.99").verdict, "allow")
        self.attack(world, 1)
        self.assertEqual(world.visit(ip="203.0.113.98").verdict, "challenge")
        world.clock.now += 601
        self.assertEqual(world.visit(ip="203.0.113.98").verdict, "allow")

    def test_failures_on_every_action_add_up_only_in_a_global_limit(self):
        actions = {"login": {"limits": []}, "reset": {"limits": []}}
        routes = [{"name": n, "path_prefix": f"/{n}", "action": n} for n in ("login", "reset")]

        def after(pol):
            world = World(pol)
            for i in range(20):
                world.visit(("/login", "/reset")[i % 2], 403, ip=f"198.51.{i}.1")
            return world.visit("/login", ip="203.0.113.99").verdict
        self.assertEqual(after(policy(global_limits=[UNDER_ATTACK], actions=actions, routes=routes)), "challenge")
        per_action = {name: {"limits": [UNDER_ATTACK]} for name in actions}
        self.assertEqual(after(policy(actions=per_action, routes=routes)), "allow")

    def test_a_success_on_another_site_or_a_failure_earns_nothing(self):
        world = World(policy(global_limits=[UNDER_ATTACK]))
        world.visit(ip="203.0.113.10", host=PAY)
        world.visit("/typo", 404, ip="203.0.113.11")
        world.visit("/login", 200, ip="203.0.113.12", outcome="failure")
        self.attack(world, 19)
        for last in (10, 11, 12):
            self.assertEqual(world.visit("/", 401, ip=f"203.0.113.{last}").verdict, "challenge")

    def test_a_person_passes_the_challenge_and_is_spared_after_that(self):
        world = World(policy(global_limits=[UNDER_ATTACK], challenge={"difficulty": 8}), secret=b"0123456789abcdef")
        self.attack(world)
        self.assertTrue(world.visit(ip="203.0.113.99").passable)
        self.assertEqual(world.visit(ip="203.0.113.99", headers=world.solve("203.0.113.99", SHOP)).verdict, "allow")
        self.assertEqual(world.visit(ip="203.0.113.99").verdict, "allow")

    def test_a_stricter_mark_than_any_success(self):
        limit = dict(UNDER_ATTACK, spare={"within": 86400, "outcome": "signed_in"})
        world = World(policy(global_limits=[limit], outcomes={"signed_in": "success"}))
        world.visit(ip="203.0.113.10")  # any visitor can fetch a page
        world.visit("/login", ip="203.0.113.11", outcome="signed_in")
        self.attack(world)
        self.assertEqual(world.visit(ip="203.0.113.10").verdict, "challenge")
        self.assertEqual(world.visit(ip="203.0.113.11").verdict, "allow")

    def test_a_trusted_account_is_spared_on_any_address(self):
        world = World(policy(global_limits=[dict(UNDER_ATTACK, spare={"min_trust": 3})]))
        self.attack(world)
        self.assertTrue(world.engine.needs_account(req("/")))
        self.assertFalse(World(policy(global_limits=[UNDER_ATTACK])).engine.needs_account(req("/")))
        proven = Account(email="ada@gmail.com", email_verified=True, phone_verified=True)
        self.assertEqual(world.visit(account=proven).verdict, "allow")
        self.assertEqual(world.visit(account=Account(email="new@gmail.com")).verdict, "challenge")
        self.assertEqual(world.visit().verdict, "challenge")

    def test_spare_works_with_a_surge_on_one_action(self):
        limit = {"name": "surge", "by": "all", "max": 5, "window": 60, "surge_factor": 2, "passable": True,
                 "spare": {"within": 600}}
        world = World(policy(actions={"default": {"limits": [limit]}}))
        world.visit(ip="203.0.113.10")
        for i in range(4):
            world.visit("/login", 401, ip=f"198.51.{i}.1")
        self.assertEqual(world.visit(ip="203.0.113.99").verdict, "challenge")
        self.assertEqual(world.visit(ip="203.0.113.10").verdict, "allow")

    def test_bad_settings_are_refused(self):
        for spare in (True, {}, {"within": 0}, {"within": True}, {"within": "1d"}, {"min_trust": 0}, {"min_trust": 6},
                      {"min_trust": True}, {"outcome": "success"}, {"within": 60, "outcome": "failure"},
                      {"within": 60, "outcome": "undeclared"}, {"within": 60, "outcome": "declined"}, {"for": 60}):
            with self.subTest(spare=spare), self.assertRaisesRegex(PolicyError, "spare"):
                policy(global_limits=[dict(UNDER_ATTACK, spare=spare)], outcomes={"declined": "failure"})
        with self.assertRaisesRegex(PolicyError, "spare"):
            policy(global_limits=[dict(NOT_FOUND, spare={"within": 60})])
        without = {k: v for k, v in UNDER_ATTACK.items() if k != "spare"}
        with self.assertRaisesRegex(PolicyError, "one action"):
            policy(global_limits=[without])

    def test_check_warns_unless_it_is_a_passable_challenge(self):
        self.assertEqual(policy(global_limits=[UNDER_ATTACK]).warnings(), [])
        warnings = policy(global_limits=[dict(UNDER_ATTACK, passable=False)]).warnings()
        self.assertTrue(any("under-attack" in w for w in warnings))


class DocumentationTests(unittest.TestCase):
    def test_every_example_loads_and_warns_of_nothing(self):
        with open(os.path.join(ROOT, "docs", "spread-attacks.md"), encoding="utf-8") as fh:
            examples = [json.loads(text) for text in re.findall(r"```json\n(.*?)```", fh.read(), re.S)]
        self.assertEqual(len(examples), 6)
        for example in examples:
            with self.subTest(example=example):
                self.assertEqual(load_policy(dict(example, version="docs")).warnings(), [])
        limits = {limit["name"]: limit for example in examples[:5] for limit in example.get("global_limits", [])}
        self.assertEqual(limits, {limit["name"]: limit for limit in (NOT_FOUND, BLOCK_LIMIT, UNDER_ATTACK)})


class ReplayTests(unittest.TestCase):
    def test_the_replay_takes_every_option_and_counts_each_rule(self):
        pol = data(**ELSEWHERE, **PATHS, network_prefixes={"ipv4": 24, "ipv6": 48},
                   global_limits=[NOT_FOUND, BLOCK_LIMIT, UNDER_ATTACK])
        entries, now = [], 1_797_000_000.0

        def add(path, status, ip, host=SHOP, ua=None):
            nonlocal now
            now += 1
            headers = chrome_headers(ua) if ua else None
            entries.append(Entry(now, req(path, host=host, ip=ip, headers=headers), status))
        add("/", 200, "203.0.113.10")
        for i in range(20):
            add("/login", 401, f"198.51.100.{i % 4 + 1}")
        add("/", 200, "203.0.113.50")           # under attack: no success yet
        add("/", 200, "203.0.113.10")           # a recent customer
        add("/nope", 404, "192.0.2.1")
        for i in range(4):
            add(f"/gone-{i}", 404, "192.0.2.2", host=PAY)
        add("/", 200, "192.0.2.1", host=PAY)    # caught on the shop
        labels = [{"name": "customer", "kind": "good", "ips": ["203.0.113.10"]},
                  {"name": "farm", "kind": "attack", "cidrs": ["198.51.100.0/24", "192.0.2.0/24"]}]
        for disguise in ("none", "per-address"):
            with self.subTest(disguise=disguise):
                report = replay([], pol, labels=labels, entries=entries, disguise=disguise)
                self.assertEqual(report["labels"]["customer"]["flagged"], 0)
                self.assertGreater(report["labels"]["farm"]["caught"], 0)
                self.assertTrue({"unknown_path", "caught_elsewhere"} <= dict(report["top_signals"]).keys())
                self.assertEqual(set(dict(report["top_limits"])),
                                 {"repeat-not-found", "block-failures", "under-attack"})
                json.dumps(report)
                with open(os.devnull, "w", encoding="utf-8") as out:
                    _print_text(report, out)

    def test_new_rules_show_even_below_the_top_of_the_list(self):
        noisy = [{"name": f"busy-{i}", "by": "ip", "max": 1, "window": 600} for i in range(12)]
        entries = [Entry(1000.0 + i, req("/", ip="203.0.113.10"), 200) for i in range(30)]
        entries += [Entry(2000.0 + i, req("/login", ip=f"198.51.100.{i % 3 + 1}"), 401) for i in range(11)]
        report = replay([], data(global_limits=noisy + [BLOCK_LIMIT]), entries=entries)
        self.assertIn("block-failures", dict(report["top_limits"]))


if __name__ == "__main__":
    unittest.main()
