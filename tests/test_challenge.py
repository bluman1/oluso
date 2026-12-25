"""The proof-of-work challenge: tokens, answers, pass cookies, and the engine taking a pass for a challenge."""
import hashlib
import json
import os
import shutil
import subprocess
import unittest

from oluso.challenge import (MAX_EXTRA_BITS, NETWORK_MAX_EXTRA_BITS, NETWORK_SOLVES_PER_EXTRA_BIT, PASS_COOKIE,
                             SOLVES_PER_EXTRA_BIT, Challenges, leading_zero_bits, solve)
from oluso.engine import Engine
from oluso.policy import load_policy
from oluso.store import MemoryStore
from tests.helpers import ROOT, chrome_headers, req, rulepack

SECRET = b"a test secret that is long enough"
SITE = "*"


class Clock:
    def __init__(self, now=1_800_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


def policy(**challenge):
    return load_policy({"version": "v", "mode": "enforce", "challenge": dict({"difficulty": 8}, **challenge),
                        "actions": {"default": {"challenge_at": 60, "block_at": 100}}})


def with_cookie(request_headers, value):
    return dict(request_headers, Cookie=f"{PASS_COOKIE}={value}")


class ChallengeTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.store = MemoryStore()
        self.challenges = Challenges(SECRET, self.store, self.clock)
        self.config = policy().challenge
        self.client = req("/", ip="198.51.100.7")

    def issue(self, client=None):
        return self.challenges.issue(client or self.client, SITE, self.config)

    def solve_fresh(self, n):
        """n solves from this address by clients that hold no pass, as many people behind one address would."""
        for _ in range(n):
            puzzle = self.issue()
            self.assertIsNotNone(self.challenges.solve(self.client, SITE, self.config, puzzle["token"],
                                                       solve(puzzle["token"], puzzle["difficulty"])))

    def solve_holding(self, n, value=None):
        """n solves by one client that sends the pass it earned last time with each one. Returns the last pass."""
        for _ in range(n):
            holder = req("/", ip="198.51.100.7", headers=with_cookie(chrome_headers(), value) if value else None)
            puzzle = self.issue(holder)
            value = self.challenges.solve(holder, SITE, self.config, puzzle["token"],
                                          solve(puzzle["token"], puzzle["difficulty"]))
            self.assertIsNotNone(value)
        return value

    def test_a_correct_answer_earns_a_pass_for_that_client(self):
        puzzle = self.issue()
        self.assertEqual(puzzle["algorithm"], "sha256-leading-zero-bits")
        answer = solve(puzzle["token"], puzzle["difficulty"])
        value = self.challenges.solve(self.client, SITE, self.config, puzzle["token"], answer)
        self.assertIsNotNone(value)
        self.assertTrue(self.challenges.redeem(req("/", ip="198.51.100.7", headers=with_cookie(chrome_headers(),
                                                                                              value)), SITE,
                                               self.config))

    def test_a_wrong_answer_a_forged_token_or_a_reused_one_earns_nothing(self):
        puzzle = self.issue()
        token, answer = puzzle["token"], solve(puzzle["token"], puzzle["difficulty"])
        wrong = next(str(n) for n in range(10_000) if leading_zero_bits(
            hashlib.sha256(f"{token}:{n}".encode()).digest()) < puzzle["difficulty"])
        self.assertIsNone(self.challenges.solve(self.client, SITE, self.config, token, wrong))
        easier = token.replace(f".{puzzle['difficulty']}.", ".1.", 1)  # the difficulty is signed into the token
        self.assertIsNone(self.challenges.solve(self.client, SITE, self.config, easier, solve(easier, 1)))
        self.assertIsNone(self.challenges.solve(self.client, "other.example.com", self.config, token, answer))
        self.assertIsNotNone(self.challenges.solve(self.client, SITE, self.config, token, answer))
        self.assertIsNone(self.challenges.solve(self.client, SITE, self.config, token, answer))  # replayed
        for junk in ("", "x" * 500, "v1.a.b.c.d.e", None, 42):
            self.assertIsNone(self.challenges.solve(self.client, SITE, self.config, junk, "1"))

    def test_a_token_expires_and_belongs_to_one_client(self):
        puzzle = self.issue()
        answer = solve(puzzle["token"], puzzle["difficulty"])
        elsewhere = req("/", ip="203.0.113.50")
        self.assertIsNone(self.challenges.solve(elsewhere, SITE, self.config, puzzle["token"], answer))
        self.clock.now += self.config.token_ttl + 10
        self.assertIsNone(self.challenges.solve(self.client, SITE, self.config, puzzle["token"], answer))

    def test_a_pass_runs_out_of_uses_and_time_and_stays_with_its_client(self):
        config = policy(max_uses=2, pass_ttl=600).challenge
        puzzle = self.challenges.issue(self.client, SITE, config)
        value = self.challenges.solve(self.client, SITE, config, puzzle["token"],
                                      solve(puzzle["token"], puzzle["difficulty"]))
        holder = req("/", ip="198.51.100.7", headers=with_cookie(chrome_headers(), value))
        copied = req("/", ip="203.0.113.50", headers=with_cookie(chrome_headers(), value))
        self.assertFalse(self.challenges.redeem(copied, SITE, config))
        self.assertTrue(self.challenges.redeem(holder, SITE, config))
        self.assertTrue(self.challenges.redeem(holder, SITE, config))
        self.assertFalse(self.challenges.redeem(holder, SITE, config))  # two uses
        puzzle = self.challenges.issue(self.client, SITE, config)
        value = self.challenges.solve(self.client, SITE, config, puzzle["token"],
                                      solve(puzzle["token"], puzzle["difficulty"]))
        self.clock.now += 601
        self.assertFalse(self.challenges.redeem(req("/", ip="198.51.100.7", headers=with_cookie(
            chrome_headers(), value)), SITE, config))
        for junk in ("x", "v1.a.b.c.d", "v1.ü.1.2.3"):
            self.assertFalse(self.challenges.redeem(req("/", ip="198.51.100.7", headers=with_cookie(
                chrome_headers(), junk)), SITE, config))

    def test_five_page_assets_use_a_pass_once(self):
        # A page with 40 images used to spend a pass of 30 on itself, so its last 11 images were missing.
        config = policy(max_uses=30).challenge

        def redeems(paths, method="GET"):
            """How many of the paths a fresh pass opens, in order, before it is used up."""
            puzzle = self.challenges.issue(self.client, SITE, config)
            headers = with_cookie(chrome_headers(), self.challenges.solve(
                self.client, SITE, config, puzzle["token"], solve(puzzle["token"], puzzle["difficulty"])))
            opened = [self.challenges.redeem(req(path, method, ip="198.51.100.7", headers=headers), SITE, config)
                      for path in paths]
            self.assertEqual(opened, sorted(opened, reverse=True))  # once it's used up, it stays used up
            return sum(opened)
        page = ["/account"] + [f"/img/{n}.png" for n in range(40)]
        self.assertEqual(redeems(page * 3 + ["/account"]), 3 * 41 + 1)
        self.assertEqual(redeems(["/a"] * 40), 30)
        self.assertEqual(redeems(["/a.css"] * 200), 150)
        self.assertEqual(redeems(["/a.css"] + ["/a"] * 40), 30)  # part of five is one use
        # An asset the engine counts as a page, on a route the policy names, uses the pass in full.
        puzzle = self.challenges.issue(self.client, SITE, config)
        headers = with_cookie(chrome_headers(), self.challenges.solve(
            self.client, SITE, config, puzzle["token"], solve(puzzle["token"], puzzle["difficulty"])))
        self.assertEqual(sum(self.challenges.redeem(req("/search/x.png", ip="198.51.100.7", headers=headers), SITE,
                                                    config, asset=False) for _ in range(40)), 30)
        # What only looks like an asset uses the pass in full.
        for path, method in (("/login.php/x.png", "GET"), ("/login;/x.png", "GET"), ("/a.css", "POST")):
            with self.subTest(path=path, method=method):
                self.assertEqual(redeems([path] * 40, method), 30)

    def test_a_token_kept_from_before_must_meet_todays_difficulty(self):
        stockpiled = self.issue()
        d = stockpiled["difficulty"]
        exact = next(str(n) for n in range(10_000_000) if leading_zero_bits(hashlib.sha256(
            f"{stockpiled['token']}:{n}".encode()).digest()) == d)
        self.solve_fresh(NETWORK_SOLVES_PER_EXTRA_BIT * 2)  # two more bits for the whole address
        self.assertIsNone(self.challenges.solve(self.client, SITE, self.config, stockpiled["token"], exact))
        harder = solve(stockpiled["token"], self.issue()["difficulty"])
        self.assertIsNotNone(self.challenges.solve(self.client, SITE, self.config, stockpiled["token"], harder))

    def test_junk_from_one_device_doesnt_stop_its_neighbors_solving(self):
        for n in range(200):
            self.challenges.solve(self.client, SITE, self.config, f"v1.x.{n}.8.y.z", "1")
        neighbor = req("/", ip="198.51.100.7", headers=dict(chrome_headers(), **{"Accept-Language": "fr-FR"}))
        puzzle = self.challenges.issue(neighbor, SITE, self.config)
        self.assertIsNotNone(self.challenges.solve(neighbor, SITE, self.config, puzzle["token"],
                                                   solve(puzzle["token"], puzzle["difficulty"])))

    def test_a_token_takes_five_wrong_answers_then_is_spent(self):
        puzzle = self.issue()
        token, d = puzzle["token"], puzzle["difficulty"]
        wrong = [str(n) for n in range(100_000) if leading_zero_bits(
            hashlib.sha256(f"{token}:{n}".encode()).digest()) < d][:5]
        for answer in wrong:
            self.assertIsNone(self.challenges.solve(self.client, SITE, self.config, token, answer))
        self.assertIsNone(self.challenges.solve(self.client, SITE, self.config, token, solve(token, d)))

    def test_a_client_that_keeps_solving_raises_its_own_puzzles(self):
        base = self.issue()["difficulty"]
        value = self.solve_holding(SOLVES_PER_EXTRA_BIT * 2)
        holder = req("/", ip="198.51.100.7", headers=with_cookie(chrome_headers(), value))
        self.assertEqual(self.issue(holder)["difficulty"], base + 2)
        self.assertEqual(self.issue()["difficulty"], base)  # the same address, no pass: someone else
        value = self.solve_holding(SOLVES_PER_EXTRA_BIT * (MAX_EXTRA_BITS + 4), value)
        holder = req("/", ip="198.51.100.7", headers=with_cookie(chrome_headers(), value))
        self.assertEqual(self.issue(holder)["difficulty"], base + MAX_EXTRA_BITS)

    def test_many_people_behind_one_address_raise_its_puzzles_slowly_and_only_a_little(self):
        # A carrier or office address carries thousands of people, and nothing tells them from one client posing
        # as many, so the address as a whole rises slowly and stops low enough for a slow phone. Anyone on the
        # address can push it to the top by solving, so the top is what a busy address's people meet: 5 bits,
        # 32 times the work.
        base = self.issue()["difficulty"]
        self.solve_fresh(NETWORK_SOLVES_PER_EXTRA_BIT - 1)
        self.assertEqual(self.issue()["difficulty"], base)
        self.solve_fresh(1)
        self.assertEqual(self.issue()["difficulty"], base + 1)
        self.solve_fresh(NETWORK_SOLVES_PER_EXTRA_BIT * 7)
        self.assertEqual(self.issue()["difficulty"], base + 5)
        self.assertEqual(NETWORK_MAX_EXTRA_BITS, 5)
        self.assertLess(NETWORK_MAX_EXTRA_BITS, MAX_EXTRA_BITS)

    def test_a_client_on_many_runs_still_raises_its_address(self):
        # Every pass counts on the address, a run's or not. If only a run's first pass counted, one client could
        # start many runs once and then renew each a few times an hour at the base difficulty.
        base = self.issue()["difficulty"]
        runs = NETWORK_SOLVES_PER_EXTRA_BIT // 2
        passes = [self.solve_holding(1) for _ in range(runs)]
        for _ in range(SOLVES_PER_EXTRA_BIT - 2):  # each run stays below its own first bit
            passes = [self.solve_holding(1, value) for value in passes]
        holder = req("/", ip="198.51.100.7", headers=with_cookie(chrome_headers(), passes[0]))
        self.assertEqual(self.issue(holder)["difficulty"], base + 2)  # 25 runs of 4 passes: 100 on the address
        self.assertEqual(self.issue()["difficulty"], base + 2)

    def test_a_pass_that_isnt_this_clients_or_is_forged_sets_no_run(self):
        value = self.solve_holding(SOLVES_PER_EXTRA_BIT * 2)
        base = self.issue()["difficulty"]
        other_network = req("/", ip="203.0.113.50", headers=with_cookie(chrome_headers(), value))
        self.assertEqual(self.challenges.issue(other_network, SITE, self.config)["difficulty"], base)
        for junk in ("x", "v1.a.b.c.d", "v1.a.b.c.d.e", "v1." + "ü" * 40):
            holder = req("/", ip="198.51.100.7", headers=with_cookie(chrome_headers(), junk))
            self.assertEqual(self.issue(holder)["difficulty"], base)

    def test_a_secret_must_be_long(self):
        with self.assertRaises(ValueError):
            Challenges(b"short", self.store)


class EngineChallengeTests(unittest.TestCase):
    def test_a_pass_turns_a_challenge_into_allow_and_never_touches_a_block(self):
        clock = Clock()
        pol = load_policy({"version": "v", "mode": "enforce", "challenge": {"difficulty": 8},
                           "actions": {"default": {"challenge_at": 20, "block_at": 100}}})
        eng = Engine(pol, rulepack(), clock=clock, challenge_secret=SECRET)
        headers = chrome_headers(**{"Accept-Language": ""})
        del headers["Accept-Language"]  # no_accept_language: 30, a challenge here
        client = req("/", ip="198.51.100.7", headers=headers)
        first = eng.decide(client)
        self.assertEqual((first.verdict, first.passable), ("challenge", True))
        puzzle = eng.issue_challenge(client)
        value = eng.submit_challenge(client, puzzle["token"], solve(puzzle["token"], puzzle["difficulty"]))
        passed = eng.decide(req("/", ip="198.51.100.7", headers=with_cookie(headers, value)))
        self.assertEqual(passed.verdict, "allow")
        self.assertIn("passed a challenge", passed.notes)
        scanner = req("/.env", ip="198.51.100.7", headers=with_cookie(headers, value))
        self.assertEqual(eng.decide(scanner).verdict, "block")

    def test_a_pass_lifts_only_a_challenge_from_a_passable_source(self):
        def engine(passable):
            pol = load_policy({"version": "v", "mode": "enforce", "challenge": {"difficulty": 8}, "actions": {
                "default": {"challenge_at": 60, "block_at": 100, "limits": [
                    {"name": "burst", "by": "ip", "max": 1, "window": 60, "verdict": "challenge", "flag_ttl": 600,
                     "passable": passable}]},
                "account": {"min_trust": 3, "below_trust": "challenge"}},
                "routes": [{"name": "settings", "path_prefix": "/settings", "action": "account"}]})
            return Engine(pol, rulepack(), clock=Clock(), challenge_secret=SECRET)

        for passable, after in ((False, "challenge"), (True, "allow")):
            with self.subTest(passable=passable):
                eng = engine(passable)
                client = req("/", ip="198.51.100.7")
                eng.decide(client)
                challenged = eng.decide(client)
                self.assertEqual(challenged.verdict, "challenge")
                # An adapter shows the puzzle only when solving it would let the client through.
                self.assertEqual(challenged.passable, passable)
                puzzle = eng.issue_challenge(client)
                value = eng.submit_challenge(client, puzzle["token"], solve(puzzle["token"], puzzle["difficulty"]))
                holder = req("/", ip="198.51.100.7", headers=with_cookie(chrome_headers(), value))
                self.assertEqual(eng.decide(holder).verdict, after)
                eng.clock.now += 61  # the limit's window is over; its flag isn't
                self.assertEqual(eng.decide(holder).verdict, after)
        # Trust is about the account, and work doesn't change it.
        eng = engine(True)
        client = req("/settings", ip="203.0.113.50")
        self.assertFalse(eng.decide(client).passable)
        puzzle = eng.issue_challenge(client)
        value = eng.submit_challenge(client, puzzle["token"], solve(puzzle["token"], puzzle["difficulty"]))
        holder = req("/settings", ip="203.0.113.50", headers=with_cookie(chrome_headers(), value))
        self.assertEqual(eng.decide(holder).verdict, "challenge")

    def test_without_a_secret_there_is_no_challenge_to_pass(self):
        eng = Engine(policy(), rulepack())
        self.assertIsNone(eng.issue_challenge(req("/")))
        headers = chrome_headers()
        del headers["Accept-Language"]
        decision = Engine(load_policy({"version": "v", "mode": "enforce", "actions": {
            "default": {"challenge_at": 20, "block_at": 100}}}), rulepack()).decide(req("/", headers=headers))
        self.assertEqual((decision.verdict, decision.passable), ("challenge", False))


@unittest.skipUnless(shutil.which("node"), "node isn't installed")
class BrowserSolverTests(unittest.TestCase):
    def test_the_page_script_finds_answers_the_server_accepts(self):
        from oluso.challenge import PAGE_SCRIPT
        token = "v1.abcdef0123456789.1800000000.12.0011223344556677.ffff"
        script = PAGE_SCRIPT + f"\nconsole.log(JSON.stringify([sha256hex('abc'), sha256hex(''), " \
                               f"sha256hex('x'.repeat(1000)), solve({json.dumps(token)}, 12)]));"
        out = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=60, cwd=ROOT)
        self.assertEqual(out.returncode, 0, out.stderr)
        abc, empty, long, answer = json.loads(out.stdout)
        self.assertEqual(abc, hashlib.sha256(b"abc").hexdigest())
        self.assertEqual(empty, hashlib.sha256(b"").hexdigest())
        self.assertEqual(long, hashlib.sha256(b"x" * 1000).hexdigest())
        self.assertGreaterEqual(leading_zero_bits(hashlib.sha256(f"{token}:{answer}".encode()).digest()), 12)

    def test_the_page_finds_the_first_answer_for_tokens_of_any_length(self):
        # The page hashes the token's fixed blocks once, so check tokens whose answer lands in one block or two,
        # and answers of one digit to several, in the search that runs in slices too.
        from oluso.challenge import PAGE_SCRIPT
        cases = [("t" * length, d) for length in (1, 54, 55, 63, 64, 100, 118, 119, 127, 128, 190) for d in (1, 5, 10)]
        cases += [("v1.abcdef0123456789.1800000000.14.0011223344556677.0123456789abcdef0123456789abcdef", 14)]
        script = PAGE_SCRIPT + f"""
var cases = {json.dumps(cases)}, sync = cases.map(function (c) {{ return solve(c[0], c[1]); }});
Promise.all(cases.map(function (c) {{ return solveSoon(c[0], c[1]); }})).then(function (soon) {{
  console.log(JSON.stringify([sync, soon]));
}});"""
        out = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=60, cwd=ROOT)
        self.assertEqual(out.returncode, 0, out.stderr)
        sync, soon = json.loads(out.stdout)
        expected = [solve(token, d) for token, d in cases]
        self.assertEqual(sync, expected)
        self.assertEqual(soon, expected)

    def test_the_page_script_tries_at_least_800000_answers_a_second(self):
        # Speed on a person's device is what lets a busy address rise without locking its people out. The page
        # hashes the token's fixed first block once, then one block for each try. On a 2023 laptop, hashing every
        # try whole took about 4 seconds for this puzzle's million tries; the page now takes about 0.3.
        from oluso.challenge import PAGE_SCRIPT
        token = "v1.abcdef0123456789.1800000000.20.0011223344556600.0123456789abcdef0123456789abcdef"
        script = PAGE_SCRIPT + f"""
var started = Date.now(), answer = solve({json.dumps(token)}, 20), seconds = (Date.now() - started) / 1000;
console.log(JSON.stringify([answer, (Number(answer) + 1) / seconds]));"""
        out = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=60, cwd=ROOT)
        self.assertEqual(out.returncode, 0, out.stderr)
        answer, rate = json.loads(out.stdout)
        self.assertEqual(answer, solve(token, 20))
        self.assertGreater(rate, 800_000)

    def test_the_page_solves_a_fresh_puzzle_when_the_first_answer_is_refused(self):
        # The difficulty can rise while a person's browser works, so a refusal carries a new puzzle to solve.
        from oluso.challenge import _RUN, PAGE_SCRIPT
        first = "v1.abcdef0123456789.1800000000.8.0011223344556677.ffff"
        second = "v1.abcdef0123456789.1800000000.10.8899aabbccddeeff.eeee"
        data = json.dumps({"token": first, "difficulty": 8, "submit": "/.oluso/challenge", "reload": True})
        stubs = f"""
var status = {{textContent: ""}}, posts = [];
var document = {{getElementById: function (id) {{
  return id === "oluso-challenge" ? {{textContent: {json.dumps(data)}}} : status; }}}};
var location = {{reload: function () {{ console.log(JSON.stringify({{status: status.textContent, posts: posts}})); }}}};
function fetch(url, options) {{
  posts.push(JSON.parse(options.body));
  if (posts.length === 1) return Promise.resolve({{ok: false, json: function () {{
    return Promise.resolve({{error: "Challenge", challenge: {{token: {json.dumps(second)}, difficulty: 10}}}}); }}}});
  return Promise.resolve({{ok: true}});
}}
"""
        out = subprocess.run(["node", "-e", PAGE_SCRIPT + stubs + _RUN], capture_output=True, text=True, timeout=60,
                             cwd=ROOT)
        self.assertEqual(out.returncode, 0, out.stderr)
        result = json.loads(out.stdout)
        self.assertEqual(result["status"], "Verified")
        self.assertEqual([p["token"] for p in result["posts"]], [first, second])
        answer = result["posts"][1]["answer"]
        self.assertGreaterEqual(leading_zero_bits(hashlib.sha256(f"{second}:{answer}".encode()).digest()), 10)


if __name__ == "__main__":
    unittest.main()
