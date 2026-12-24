"""Challenge providers: Turnstile, hCaptcha, and reCAPTCHA checked against a siteverify server on this machine, and the
page, the JSON, and the pass they lead to. No test here leaves the machine unless OLUSO_LIVE_PROVIDER_TESTS is 1."""
import asyncio
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from urllib.parse import parse_qs

from oluso.challenge import MAX_WRONG_ANSWERS, PASS_COOKIE, page_policy, solve
from oluso.contrib.asgi import OlusoASGI
from oluso.contrib.common import MAX_SUBMIT, Runtime
from oluso.contrib.forward_auth import Sidecar
from oluso.contrib.wsgi import OlusoWSGI
from oluso.engine import Engine
from oluso.live import build_engine
from oluso.policy import PolicyError, load_policy
from oluso.providers import (BUILT_IN, Expected, HCaptcha, Provider, RecaptchaV2, RecaptchaV3, Result, Turnstile,
                             load_providers)
from oluso.store import MemoryStore, SQLiteStore
from tests.helpers import DEFAULT_RULEPACK, ROOT, chrome_headers, req, rulepack
from tests.test_adapters import POLICY, Base, asgi_scope, call_asgi, call_wsgi, echo_app, wsgi_environ

SECRET = b"a test secret that is long enough"
KEY = "test-site-key"
HOST = "app.example.com"
PROVIDER_SECRET = "a-provider-secret"
NAMES = ("turnstile", "hcaptcha", "recaptcha_v2", "recaptcha_v3")
SITEVERIFY = {"turnstile": "https://challenges.cloudflare.com/turnstile/v0/siteverify",
              "hcaptcha": "https://api.hcaptcha.com/siteverify",
              "recaptcha_v2": "https://www.google.com/recaptcha/api/siteverify",
              "recaptcha_v3": "https://www.google.com/recaptcha/api/siteverify"}


_quiet = logging.NullHandler()


def setUpModule():
    logging.getLogger("oluso").addHandler(_quiet)  # most tests here are refusals, and each one is logged


def tearDownModule():
    logging.getLogger("oluso").removeHandler(_quiet)


class Clock:
    def __init__(self, now=1_800_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


class Siteverify:
    """A provider's siteverify endpoint. It answers with `reply`, and keeps the forms it was sent."""

    def __init__(self):
        self.reply, self.status, self.delay, self.forms, self.headers = {"success": True}, 200, 0.0, [], {}
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                fake.forms.append({k: v[0] for k, v in parse_qs(body, keep_blank_values=True).items()})
                time.sleep(fake.delay)
                reply = fake.reply(fake.forms[-1]) if callable(fake.reply) else fake.reply
                data = reply if isinstance(reply, bytes) else json.dumps(reply).encode()
                try:
                    self.send_response(fake.status)
                    for name, value in fake.headers.items():
                        self.send_header(name, value)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                except OSError:
                    pass  # the caller gave up waiting

            do_GET = do_POST

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/siteverify"
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def providers(self):
        return [cls(siteverify=self.url) for cls in (Turnstile, HCaptcha, RecaptchaV2, RecaptchaV3)]


def config(name="turnstile", **provider):
    """A provider's settings, with room for more checks a minute than one test makes. CapTests has the default."""
    return {"difficulty": 8, "provider": dict({"name": name, "site_key": KEY, "hosts": [HOST],
                                               "max_checks_per_minute": 1000,
                                               "max_checks_per_client_minute": 1000}, **provider)}


def policy(name="turnstile", **provider):
    return load_policy({"version": "v", "mode": "enforce", "challenge": config(name, **provider)})


class ProviderBase(unittest.TestCase):
    def setUp(self):
        self.fake = Siteverify()
        self.addCleanup(self.fake.close)
        self.clock, self.store = Clock(), MemoryStore()
        self.client = req("/", ip="198.51.100.7")
        self.sent = 0

    def engine(self, name="turnstile", secret=PROVIDER_SECRET, store=None, **provider):
        return Engine(policy(name, **provider), rulepack(), store=store or self.store, clock=self.clock,
                      challenge_secret=SECRET, provider_secrets={name: secret}, providers=self.fake.providers())

    def good(self, name, challenge, **changes):
        """What the provider says of an answer to this challenge, given on the site itself."""
        reply = {"success": True, "hostname": HOST, "challenge_ts": "2027-01-15T08:00:00Z"}
        provider = challenge["provider"]
        if name == "turnstile":
            reply.update(action=provider["action"], cdata=provider["cdata"])
        if name == "recaptcha_v3":
            reply.update(action=provider["action"], score=0.9)
        reply.update(changes)
        return {k: v for k, v in reply.items() if v is not None}

    def submit(self, engine, challenge, provider_token=None, client=None):
        self.sent += 1
        return engine.submit_challenge(client or self.client, challenge["token"],
                                       provider_token=provider_token or f"provider-token-{self.sent}")


class VerifyTests(ProviderBase):
    def test_a_verified_answer_earns_the_same_pass_as_a_solved_puzzle(self):
        for name in NAMES:
            with self.subTest(name=name):
                engine = self.engine(name)
                challenge = engine.issue_challenge(self.client)
                self.fake.reply = self.good(name, challenge)
                value = self.submit(engine, challenge)
                self.assertIsNotNone(value)
                holder = req("/", ip="198.51.100.7", headers=dict(chrome_headers(), Cookie=f"{PASS_COOKIE}={value}"))
                elsewhere = req("/", ip="203.0.113.50", headers=dict(chrome_headers(),
                                                                     Cookie=f"{PASS_COOKIE}={value}"))
                challenges, conf = engine.challenges, engine.policy.challenge
                self.assertFalse(challenges.redeem(elsewhere, "*", conf))
                for _ in range(conf.max_uses):
                    self.assertTrue(challenges.redeem(holder, "*", conf))
                self.assertFalse(challenges.redeem(holder, "*", conf))

    def test_what_is_sent_to_the_provider(self):
        for name in NAMES:
            for send_ip in (False, True):
                with self.subTest(name=name, send_ip=send_ip):
                    engine = self.engine(name, send_ip=send_ip)
                    challenge = engine.issue_challenge(self.client)
                    self.fake.reply = self.good(name, challenge)
                    token = f"token-{name}-{send_ip}"
                    self.assertIsNotNone(self.submit(engine, challenge, token))
                    expected = {"secret": PROVIDER_SECRET, "response": token}
                    if name == "hcaptcha":
                        expected["sitekey"] = KEY
                    if send_ip:
                        expected["remoteip"] = "198.51.100.7"
                    self.assertEqual(self.fake.forms[-1], expected)

    def test_a_check_and_a_challenge_never_call_the_provider(self):
        engine = self.engine()
        engine.decide(self.client)
        engine.issue_challenge(self.client)
        self.assertEqual(self.fake.forms, [])

    def refused(self, name, **changes):
        settings = changes.pop("settings", {})
        engine = self.engine(name, **settings)
        challenge = engine.issue_challenge(self.client)
        self.fake.reply = self.good(name, challenge, **changes)
        calls = len(self.fake.forms)
        value = self.submit(engine, challenge)
        self.assertEqual(len(self.fake.forms), calls + 1)
        return value is None

    def test_any_failure_the_provider_reports_earns_nothing(self):
        for name in NAMES:
            for changes in ({"success": False, "error-codes": ["timeout-or-duplicate"]}, {"success": False},
                            {"success": "true"}, {"success": 1}, {"success": None}):
                with self.subTest(name=name, changes=changes):
                    self.assertTrue(self.refused(name, **changes))

    def test_the_host_header_never_widens_the_listed_hosts(self):
        for name in NAMES:
            with self.subTest(name=name):
                engine = self.engine(name)
                client = req("/", ip="198.51.100.7", host="evil.example")
                challenge = engine.issue_challenge(client)
                self.fake.reply = self.good(name, challenge, hostname="evil.example")
                self.assertIsNone(self.submit(engine, challenge, client=client))

    def test_the_hostname_must_be_a_listed_one(self):
        for name in NAMES:
            for hostname in ("evil.example", "", None, 7, "app.example.com.evil.example"):
                with self.subTest(name=name, hostname=hostname):
                    self.assertTrue(self.refused(name, hostname=hostname))
            for hosts, hostname, refused in ((["www.example.com"], "www.example.com", False),
                                             (["www.example.com"], HOST, True),
                                             (["*.example.com"], "shop.example.com", False),
                                             (["*.example.com"], "example.com", True)):
                with self.subTest(name=name, hosts=hosts, hostname=hostname):
                    self.assertEqual(self.refused(name, hostname=hostname, settings={"hosts": hosts}), refused)

    def test_hcaptcha_may_withhold_the_hostname_under_load(self):
        # Its docs say hostname can be "not-provided" when a site sees unusually many challenges, which is when a site
        # needs this most. The site key it's asked to check still ties the token to the site.
        self.assertFalse(self.refused("hcaptcha", hostname="not-provided"))
        self.assertTrue(self.refused("turnstile", hostname="not-provided"))

    def test_turnstile_must_return_the_action_and_this_challenges_cdata(self):
        for changes in ({"action": "login"}, {"action": None}, {"cdata": "0" * 32}, {"cdata": None}, {"cdata": ""}):
            with self.subTest(changes=changes):
                self.assertTrue(self.refused("turnstile", **changes))

    def test_turnstiles_action_and_cdata_fit_its_rules(self):
        first, second = (self.engine().issue_challenge(self.client)["provider"] for _ in range(2))
        self.assertRegex(first["action"], r"^[A-Za-z0-9_-]{1,32}$")
        self.assertRegex(first["cdata"], r"^[A-Za-z0-9_-]{1,255}$")
        self.assertNotEqual(first["cdata"], second["cdata"])

    def test_recaptcha_v3_must_return_the_action_and_a_high_enough_score(self):
        for changes in ({"action": "login"}, {"action": None}, {"score": 0.4}, {"score": None}, {"score": "0.9"},
                        {"score": True}, {"score": float("nan")}):
            with self.subTest(changes=changes):
                self.assertTrue(self.refused("recaptcha_v3", **changes))
        self.assertFalse(self.refused("recaptcha_v3", score=0.5))  # Google's own starting point
        self.assertTrue(self.refused("recaptcha_v3", score=0.6, settings={"min_score": 0.7}))
        self.assertFalse(self.refused("recaptcha_v3", score=0.2, settings={"min_score": 0.1}))

    def test_a_recaptcha_v3_key_set_up_as_v2_is_refused(self):
        # A v3 key verifies every token and leaves the judging to the score, so taken for v2 it would pass anyone.
        self.assertTrue(self.refused("recaptcha_v2", score=0.1))

    def test_a_timeout_or_a_response_that_isnt_an_answer_earns_nothing(self):
        good = self.good("hcaptcha", {"provider": {}})
        for reply, status in ((b"not json", 200), (b"", 200), (b"[]", 200), (b"null", 200), (b"\xff\xfe", 200),
                              (b"[" * 100_000, 200), (good, 500), (good, 400), (good, 302)):
            with self.subTest(reply=reply if len(reply) < 200 else "long", status=status):
                engine = self.engine("hcaptcha")
                self.fake.reply, self.fake.status = reply, status
                self.fake.headers = {"Location": self.fake.url} if status == 302 else {}
                calls = len(self.fake.forms)
                self.assertIsNone(self.submit(engine, engine.issue_challenge(self.client)))
                self.assertEqual(len(self.fake.forms), calls + 1)  # a redirect isn't followed with the secret
        self.fake.reply, self.fake.status, self.fake.headers, self.fake.delay = good, 200, {}, 3
        engine = self.engine("hcaptcha", timeout=1)
        started = time.monotonic()
        self.assertIsNone(self.submit(engine, engine.issue_challenge(self.client)))
        self.assertLess(time.monotonic() - started, 2.5)

    def test_a_provider_that_cant_be_reached_earns_nothing(self):
        down = Siteverify()
        down.close()
        engine = Engine(policy("hcaptcha"), rulepack(), clock=self.clock, challenge_secret=SECRET,
                        provider_secrets={"hcaptcha": PROVIDER_SECRET}, providers=down.providers())
        self.assertIsNone(self.submit(engine, engine.issue_challenge(self.client)))

    def test_neither_the_secret_nor_the_token_is_ever_logged(self):
        class Broken(HCaptcha):
            def verify(self, token, request, expected):
                raise RuntimeError(f"{token} {expected.secret} {expected}")

        for providers in (self.fake.providers(), [Broken()]):
            for reply in ({"success": False, "error-codes": ["invalid-input-secret", PROVIDER_SECRET, "a-token-1"]},
                          b"junk " + PROVIDER_SECRET.encode()):
                self.fake.reply = reply
                engine = Engine(policy("hcaptcha"), rulepack(), clock=self.clock, challenge_secret=SECRET,
                                provider_secrets={"hcaptcha": PROVIDER_SECRET}, providers=providers)
                with self.assertLogs("oluso", "INFO") as logs:
                    self.assertIsNone(self.submit(engine, engine.issue_challenge(self.client), "a-token-1"))
                text = "\n".join(logs.output)
                self.assertNotIn(PROVIDER_SECRET, text)
                self.assertNotIn("a-token-1", text)
        self.assertNotIn("sesame", repr(Expected(secret="sesame", site_key=KEY, hosts=(HOST,))))


class TokenTests(ProviderBase):
    def test_a_provider_token_is_accepted_once_on_every_store(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        stores = {"memory": MemoryStore(), "sqlite": SQLiteStore(os.path.join(folder, "state.db"))}
        for kind, store in stores.items():
            with self.subTest(store=kind):
                engine = self.engine("hcaptcha", store=store)
                first, second = (engine.issue_challenge(self.client) for _ in range(2))
                self.fake.reply = self.good("hcaptcha", first)
                self.assertIsNotNone(self.submit(engine, first, "one-token"))
                calls = len(self.fake.forms)
                self.assertIsNone(self.submit(engine, second, "one-token"))
                other = req("/", ip="203.0.113.50")
                self.assertIsNone(self.submit(engine, engine.issue_challenge(other), "one-token", other))
                self.assertEqual(len(self.fake.forms), calls)

    def test_the_store_never_holds_a_raw_token(self):
        keys = []

        class Spy(MemoryStore):
            def hit(self, key, window, now):
                keys.append(key)
                return super().hit(key, window, now)

        engine = self.engine("hcaptcha", store=Spy())
        challenge = engine.issue_challenge(self.client)
        self.fake.reply = self.good("hcaptcha", challenge)
        self.assertIsNotNone(self.submit(engine, challenge, "a-raw-token"))
        self.assertTrue(keys)
        self.assertFalse([k for k in keys if "a-raw-token" in k])

    def test_tokens_sent_at_the_same_moment_earn_one_pass(self):
        engine = self.engine("hcaptcha")
        challenges = [engine.issue_challenge(self.client) for _ in range(4)]
        self.fake.reply, self.fake.delay = self.good("hcaptcha", challenges[0]), 0.1
        passes = []
        threads = [threading.Thread(target=lambda c=c: passes.append(self.submit(engine, c, "same-token")))
                   for c in challenges]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(5)
        self.assertEqual(len([p for p in passes if p]), 1)

    def test_an_oluso_token_must_be_current_unspent_and_this_clients(self):
        engine = self.engine("hcaptcha")
        challenge = engine.issue_challenge(self.client)
        self.fake.reply = self.good("hcaptcha", challenge)
        self.assertIsNone(self.submit(engine, challenge, client=req("/", ip="203.0.113.50")))
        for junk in ("", "x" * 500, "v1.a.b.c.d.e.f", None, 42, challenge["token"][:-1] + "x"):
            self.assertIsNone(engine.submit_challenge(self.client, junk, provider_token="t"))
        self.clock.now += engine.policy.challenge.token_ttl + 10
        self.assertIsNone(self.submit(engine, challenge))
        self.assertEqual(self.fake.forms, [])  # none of these is worth a call
        challenge = engine.issue_challenge(self.client)
        self.assertIsNotNone(self.submit(engine, challenge))
        self.assertIsNone(self.submit(engine, challenge))

    def test_a_turnstile_token_cant_move_to_another_client_or_challenge(self):
        engine = self.engine("turnstile")
        mine, other = engine.issue_challenge(self.client), req("/", ip="203.0.113.50")
        self.fake.reply = self.good("turnstile", mine)
        self.assertIsNone(self.submit(engine, engine.issue_challenge(other), "moved-1", other))
        self.assertIsNone(self.submit(engine, engine.issue_challenge(self.client), "moved-2"))
        self.assertIsNotNone(self.submit(engine, mine, "stayed"))

    def test_a_provider_token_must_look_like_one(self):
        engine = self.engine("hcaptcha")
        self.fake.reply = self.good("hcaptcha", engine.issue_challenge(self.client))
        for junk in ("", "a b", "a\nb", "é", "x" * 20_000, 7, ["x"], {"a": 1}):
            with self.subTest(junk=str(junk)[:10]):
                challenge = engine.issue_challenge(self.client)
                self.assertIsNone(engine.submit_challenge(self.client, challenge["token"], provider_token=junk))
        self.assertEqual(self.fake.forms, [])

    def test_one_challenge_buys_a_few_calls_to_the_provider(self):
        engine = self.engine("hcaptcha")
        challenge = engine.issue_challenge(self.client)
        self.fake.reply = {"success": False}
        for _ in range(MAX_WRONG_ANSWERS + 3):
            self.assertIsNone(self.submit(engine, challenge))
        self.assertEqual(len(self.fake.forms), MAX_WRONG_ANSWERS)


class CapTests(ProviderBase):
    """Oluso's tokens are free, so what one client, one network, and one process can make it ask the provider is
    capped."""
    ELSEWHERE = "203.0.113.50"

    def capped(self, **provider):
        engine = self.engine("hcaptcha", **provider)
        self.fake.reply = self.verified = self.good("hcaptcha", engine.issue_challenge(self.client))
        return engine

    def person(self, browser="", ip="198.51.100.7"):
        """Someone behind the shared address, with a browser of their own when it's named."""
        return req("/", ip=ip, headers=dict(chrome_headers(), **{"User-Agent": browser} if browser else {}))

    def ask(self, engine, ip="198.51.100.7", browser=""):
        client = self.person(browser, ip)
        return self.submit(engine, engine.issue_challenge(client), client=client)

    def test_the_defaults(self):
        plain = load_policy({"version": "v", "challenge": {"provider": {
            "name": "hcaptcha", "site_key": KEY, "hosts": [HOST]}}}).challenge.provider
        self.assertEqual((plain.max_checks_per_client_minute, plain.max_checks_per_minute, plain.max_concurrent_checks),
                         (10, 60, 8))

    def test_one_client_using_up_its_checks_leaves_others_on_its_network_alone(self):
        engine = self.capped(max_checks_per_client_minute=3, max_checks_per_minute=60)
        self.fake.reply = {"success": False}
        for _ in range(20):
            self.assertIsNone(self.ask(engine, browser="junk sender"))
        self.assertEqual(len(self.fake.forms), 3)
        self.fake.reply = self.verified
        self.assertIsNone(self.ask(engine, browser="junk sender"))
        self.assertIsNotNone(self.ask(engine, browser="somebody else"))
        self.clock.now += 61
        self.assertIsNotNone(self.ask(engine, browser="junk sender"))

    def test_people_with_the_same_browser_on_one_network_share_the_client_cap(self):
        # A client is its network and its program, and nothing else Oluso can check tells two people apart.
        engine = self.capped(max_checks_per_client_minute=1)
        self.assertIsNotNone(self.ask(engine))
        self.assertIsNone(self.ask(engine))
        self.assertIsNotNone(self.ask(engine, self.ELSEWHERE))

    def test_the_network_ceiling_holds_against_many_client_identities(self):
        engine = self.capped(max_checks_per_client_minute=3, max_checks_per_minute=10)
        self.fake.reply = {"success": False}
        for n in range(25):
            self.assertIsNone(self.ask(engine, browser="made up " + "x" * n))
        self.assertEqual(len(self.fake.forms), 10)
        self.fake.reply = self.verified
        self.assertIsNone(self.ask(engine, browser="somebody else"))  # what such a flood still costs the others
        self.assertIsNotNone(self.ask(engine, self.ELSEWHERE, "made up"))
        self.clock.now += 61
        self.assertIsNotNone(self.ask(engine, browser="somebody else"))

    def test_what_never_reaches_the_provider_spends_nothing(self):
        engine = self.capped(max_checks_per_client_minute=2, max_checks_per_minute=2)
        solved = engine.issue_challenge(self.client)
        self.assertIsNotNone(self.submit(engine, solved, "used"))
        theirs = engine.issue_challenge(req("/", ip=self.ELSEWHERE))
        for _ in range(5):
            self.assertIsNone(self.submit(engine, engine.issue_challenge(self.client), "used"))  # a replay
            self.assertIsNone(self.submit(engine, solved))  # an Oluso token that already earned its pass
            self.assertIsNone(self.submit(engine, theirs))  # another client's
            self.assertIsNone(self.submit(engine, engine.issue_challenge(self.client), "two words"))
            for junk in ("junk", "v1.a.b.c.d.e.f", solved["token"][:-1] + "x"):
                self.assertIsNone(self.submit(engine, {"token": junk}))
        self.assertEqual(len(self.fake.forms), 1)
        self.assertIsNotNone(self.ask(engine))

    def test_replays_sent_together_spend_one_check(self):
        engine = self.capped(max_checks_per_client_minute=2)
        challenges = [engine.issue_challenge(self.client) for _ in range(4)]
        self.fake.delay = 0.1
        threads = [threading.Thread(target=self.submit, args=(engine, c, "same")) for c in challenges]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(5)
        self.assertEqual(len(self.fake.forms), 1)
        self.assertIsNotNone(self.ask(engine))

    def test_a_token_out_of_attempts_spends_nothing_more(self):
        engine = self.capped(max_checks_per_client_minute=MAX_WRONG_ANSWERS + 1)
        self.fake.reply = {"success": False}
        challenge = engine.issue_challenge(self.client)
        for _ in range(MAX_WRONG_ANSWERS + 5):
            self.assertIsNone(self.submit(engine, challenge))
        self.fake.reply = self.verified
        self.assertIsNotNone(self.ask(engine))

    def test_refused_checks_count_too_and_an_ipv6_network_counts_as_one(self):
        engine = self.capped(max_checks_per_minute=2)
        self.fake.reply = {"success": False}
        for n in range(5):
            self.assertIsNone(self.ask(engine, f"2001:db8:0:1::{n + 1}"))
        self.assertEqual(len(self.fake.forms), 2)
        self.ask(engine, "2001:db8:0:2::1")
        self.assertEqual(len(self.fake.forms), 3)

    def test_an_answer_over_either_cap_isnt_spent(self):
        for cap in ("max_checks_per_client_minute", "max_checks_per_minute"):
            with self.subTest(cap=cap):
                engine = self.capped(**{cap: 1})
                self.assertIsNotNone(self.ask(engine))
                challenge = engine.issue_challenge(self.client)
                self.assertIsNone(self.submit(engine, challenge, f"kept-{cap}"))
                self.clock.now += 61
                self.assertIsNotNone(self.submit(engine, challenge, f"kept-{cap}"))
                self.clock.now += 61

    def test_clients_with_no_address_arent_counted_as_one(self):
        engine = self.capped(max_checks_per_minute=1, max_checks_per_client_minute=1)
        self.assertTrue(all(self.ask(engine, "") for _ in range(3)))

    def test_the_log_says_which_cap_and_holds_no_address_token_or_secret(self):
        for cap in ("max_checks_per_client_minute", "max_checks_per_minute"):
            engine = self.capped(**{cap: 1})
            self.ask(engine)
            challenge = engine.issue_challenge(self.client)
            with self.assertLogs("oluso", "WARNING") as logs:
                self.assertIsNone(self.submit(engine, challenge, "a-token-1"))
            text = "\n".join(logs.output)
            self.assertIn(cap, text)
            for private in ("198.51.100.7", "a-token-1", challenge["token"], PROVIDER_SECRET):
                self.assertNotIn(private, text)
            self.clock.now += 61

    def hold(self, engine, *ips):
        """Checks from these addresses that stay at the provider until the returned function lets them finish."""
        gate, passes = threading.Event(), []
        self.fake.reply = lambda form: (gate.wait(5), self.verified)[1]
        before = len(self.fake.forms)
        threads = [threading.Thread(target=lambda ip=ip: passes.append(self.ask(engine, ip))) for ip in ips]
        for thread in threads:
            thread.start()
        until = time.monotonic() + 5
        while len(self.fake.forms) < before + len(ips) and time.monotonic() < until:
            time.sleep(0.005)
        self.assertEqual(len(self.fake.forms), before + len(ips))

        def finish():
            gate.set()
            for thread in threads:
                thread.join(5)
            return passes
        self.addCleanup(finish)
        return finish

    def test_a_check_past_the_concurrent_cap_is_refused_at_once(self):
        engine = self.capped(max_concurrent_checks=2, max_checks_per_minute=1, max_checks_per_client_minute=1)
        finish = self.hold(engine, "192.0.2.1", "192.0.2.2")
        started = time.monotonic()
        with self.assertLogs("oluso", "WARNING") as logs:
            self.assertIsNone(self.ask(engine, self.ELSEWHERE))
        self.assertLess(time.monotonic() - started, 1)
        self.assertEqual(len(self.fake.forms), 2)
        self.assertIn("max_concurrent_checks", logs.output[0])
        self.assertNotIn(self.ELSEWHERE, logs.output[0])
        self.assertTrue(all(finish()))
        self.assertIsNotNone(self.ask(engine, self.ELSEWHERE))  # the refusal didn't use up its one check a minute

    def test_one_network_cant_hold_every_place(self):
        engine = self.capped(max_concurrent_checks=4)
        finish = self.hold(engine, "192.0.2.1", "192.0.2.1")
        self.assertIsNone(self.ask(engine, "192.0.2.1"))  # half of the four
        self.assertEqual(len(self.fake.forms), 2)
        other = self.hold(engine, self.ELSEWHERE)
        self.assertTrue(all(other() + finish()))

    def test_a_failed_check_gives_its_place_back(self):
        class Broken(HCaptcha):
            def verify(self, token, request, expected):
                raise RuntimeError("no")

        for provider in (Broken(), self.fake.providers()[1]):
            engine = Engine(policy("hcaptcha", max_concurrent_checks=1), rulepack(), clock=self.clock,
                            challenge_secret=SECRET, provider_secrets={"hcaptcha": PROVIDER_SECRET},
                            providers=[provider])
            self.fake.reply = {"success": False}
            for _ in range(3):
                with self.assertLogs("oluso", "WARNING") as logs:
                    self.assertIsNone(self.ask(engine))
                self.assertNotIn("max_concurrent_checks", logs.output[0])

    def test_a_new_policy_can_change_the_concurrent_cap(self):
        engine = self.capped(max_concurrent_checks=1)
        finish = self.hold(engine, "192.0.2.1")
        self.assertIsNone(self.ask(engine, "192.0.2.2"))
        engine.swap(policy=policy("hcaptcha", max_concurrent_checks=2))
        more = self.hold(engine, "192.0.2.2")
        self.assertTrue(all(more() + finish()))
        self.assertIsNotNone(self.ask(engine, "192.0.2.3"))


class PuzzleTests(ProviderBase):
    def test_with_a_provider_the_puzzle_is_off(self):
        engine = self.engine("turnstile")
        challenge = engine.issue_challenge(self.client)
        self.assertEqual(set(challenge), {"token", "algorithm", "expires_in", "provider"})
        self.assertEqual(challenge["algorithm"], "provider")
        self.assertIsNone(engine.submit_challenge(self.client, challenge["token"], solve(challenge["token"], 8)))

    def test_a_puzzle_handed_out_before_the_provider_was_set_opens_nothing(self):
        plain = Engine(load_policy({"version": "v", "mode": "enforce", "challenge": {"difficulty": 8}}), rulepack(),
                       store=self.store, clock=self.clock, challenge_secret=SECRET,
                       provider_secrets={"turnstile": PROVIDER_SECRET})
        puzzle = plain.issue_challenge(self.client)
        answer = solve(puzzle["token"], puzzle["difficulty"])
        plain.swap(policy=policy("turnstile"))
        self.assertIsNone(plain.submit_challenge(self.client, puzzle["token"], answer))

    def test_allow_puzzle_brings_it_back_beside_the_provider(self):
        engine = self.engine("turnstile", allow_puzzle=True)
        challenge = engine.issue_challenge(self.client)
        self.assertEqual((challenge["algorithm"], challenge["difficulty"]), ("sha256-leading-zero-bits", 8))
        self.assertEqual(challenge["provider"]["name"], "turnstile")
        self.assertIsNotNone(engine.submit_challenge(self.client, challenge["token"], solve(challenge["token"], 8)))
        challenge = engine.issue_challenge(self.client)
        self.fake.reply = self.good("turnstile", challenge)
        self.assertIsNotNone(self.submit(engine, challenge))

    def test_without_a_provider_nothing_changes(self):
        engine = Engine(load_policy({"version": "v", "mode": "enforce", "challenge": {"difficulty": 8}}), rulepack(),
                        clock=self.clock, challenge_secret=SECRET)
        puzzle = engine.issue_challenge(self.client)
        self.assertEqual(set(puzzle), {"token", "difficulty", "algorithm", "expires_in"})
        self.assertIsNone(engine.submit_challenge(self.client, puzzle["token"], provider_token="anything"))
        self.assertIsNotNone(engine.submit_challenge(self.client, puzzle["token"], solve(puzzle["token"], 8)))
        self.assertEqual(page_policy("n"), "default-src 'none'; script-src 'nonce-n'; style-src 'nonce-n'; "
                         "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")

    def test_a_providers_pass_never_lifts_a_block_or_a_firm_limit(self):
        pol = load_policy({"version": "v", "mode": "enforce", "challenge": config("hcaptcha"), "actions": {
            "default": {"block_at": 60, "limits": [
                {"name": "burst", "by": "ip", "max": 1, "window": 60, "verdict": "challenge"}]}}})
        engine = Engine(pol, rulepack(), clock=self.clock, challenge_secret=SECRET,
                        provider_secrets={"hcaptcha": PROVIDER_SECRET}, providers=self.fake.providers())
        challenge = engine.issue_challenge(self.client)
        self.fake.reply = self.good("hcaptcha", challenge)
        cookie = f"{PASS_COOKIE}={self.submit(engine, challenge)}"
        holder = req("/", ip="198.51.100.7", headers=dict(chrome_headers(), Cookie=cookie))
        engine.decide(holder)
        self.assertEqual(engine.decide(holder).verdict, "challenge")
        scanner = req("/.env", ip="198.51.100.7", headers=dict(chrome_headers(), Cookie=cookie))
        self.assertEqual(engine.decide(scanner).verdict, "block")


class SettingsTests(ProviderBase):
    def test_the_policy_refuses_what_it_cant_use(self):
        good = {"name": "turnstile", "site_key": KEY, "hosts": [HOST]}
        load_policy({"version": "v", "challenge": {"provider": good}})
        missing = [{k: v for k, v in good.items() if k != field} for field in good]
        for bad in ("turnstile", [], *missing, *(dict(good, **extra) for extra in (
                {"name": "Turnstile!"}, {"name": "challenge"}, {"site_key": "a b"}, {"site_key": '"><script>'},
                {"color": 1}, {"min_score": 0.5}, {"size": "invisible"}, {"send_ip": "yes"}, {"allow_puzzle": 1},
                {"timeout": 0}, {"timeout": 60}, {"timeout": True}, {"hosts": "a.b"}, {"hosts": ["*"]}, {"hosts": []},
                {"hosts": [""]}, {"hosts": None}, {"test_keys": 1}, {"test_keys": "true"},
                {"max_checks_per_minute": 0}, {"max_checks_per_minute": True}, {"max_checks_per_minute": 1.5},
                {"max_checks_per_client_minute": 0}, {"max_checks_per_client_minute": "3"},
                {"max_concurrent_checks": 0}, {"max_concurrent_checks": 65}, {"max_concurrent_checks": True},
                {"name": "recaptcha_v3", "min_score": 2}, {"name": "recaptcha_v3", "min_score": True},
                {"name": "recaptcha_v3", "size": "normal"}))):
            with self.subTest(bad=bad), self.assertRaises(PolicyError):
                load_policy({"version": "v", "challenge": {"provider": bad}})

    def test_a_secret_in_the_policy_is_refused_without_repeating_it(self):
        with self.assertRaises(PolicyError) as caught:
            policy("turnstile", secret="0xhunter2")
        self.assertIn("OLUSO_TURNSTILE_SECRET", str(caught.exception))
        self.assertNotIn("hunter2", str(caught.exception))

    def test_a_provider_without_its_secret_or_that_oluso_doesnt_know_stops_the_engine(self):
        for name, secrets in (("turnstile", {}), ("turnstile", {"turnstile": " "}), ("turnstile", {"hcaptcha": "x"}),
                              ("acme", {"acme": "x"})):
            with self.subTest(name=name, secrets=secrets), self.assertRaises(PolicyError):
                Engine(policy(name), rulepack(), challenge_secret=SECRET, provider_secrets=secrets)
        Engine(policy("turnstile"), rulepack())  # no challenge secret, so no challenge can be passed at all

    def test_a_reloaded_policy_with_a_provider_it_cant_use_is_skipped(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        path = os.path.join(folder, "policy.json")

        def write(data, when):
            with open(path, "w") as fh:
                json.dump(data, fh)
            os.utime(path, (when, when))

        write({"version": "one"}, 1000)
        engine, watcher = build_engine(path, DEFAULT_RULEPACK, clock=self.clock, check_every=0,
                                       challenge_secret=SECRET, provider_secrets={"turnstile": PROVIDER_SECRET})
        with self.assertLogs("oluso", "ERROR"):
            write({"version": "two", "challenge": config("hcaptcha")}, 2000)
            self.assertFalse(watcher.maybe_reload())
        self.assertEqual(engine.policy.version, "one")
        write({"version": "three", "challenge": config("turnstile")}, 3000)
        self.assertTrue(watcher.maybe_reload())
        self.assertIn("provider", engine.issue_challenge(self.client))

    def test_check_warns_about_a_provider_that_doesnt_ship_with_oluso(self):
        self.assertTrue([w for w in policy("acme").warnings() if "CHALLENGE_PROVIDERS" in w])
        self.assertFalse(policy("turnstile").warnings())
        self.assertTrue([w for w in policy("turnstile", test_keys=True).warnings() if "test_keys" in w])

    def test_the_published_test_keys_need_test_keys_in_the_policy_and_say_so(self):
        # Their answers leave out the action and cdata, name another host, and reuse one token.
        for name, secret in (("turnstile", "1x0000000000000000000000000000000AA"),
                             ("hcaptcha", "0x0000000000000000000000000000000000000000"),
                             ("recaptcha_v2", "6LeIxAcTAAAAAGG-vFI1TnRWxMZNFuojJ4WifJWe")):
            with self.subTest(name=name):
                for refused in ({}, {"test_keys": False}):
                    with self.assertRaises(PolicyError) as caught:
                        self.engine(name, secret=secret, **refused)
                    self.assertIn("test_keys", str(caught.exception))
                    self.assertNotIn(secret, str(caught.exception))
                with self.assertLogs("oluso", "WARNING") as logs:
                    engine = self.engine(name, secret=secret, test_keys=True)
                self.assertIn("test", "\n".join(logs.output))
                self.fake.reply = {"success": True, "hostname": "example.com"}
                for _ in range(2):
                    self.assertIsNotNone(self.submit(engine, engine.issue_challenge(self.client), "dummy"))
                self.fake.reply = {"success": False}
                self.assertIsNone(self.submit(engine, engine.issue_challenge(self.client), "dummy"))


class Acme(Provider):
    """A provider a business wrote: its answers are the site key and the challenge's binding."""
    name = "acme"
    script = "https://acme.example/widget.js"
    csp = {"script-src": ("https://acme.example",)}
    widget = "function (box, options, pass, fail) { acme.show(box, options.proof, pass, fail); }"

    def options(self, config, binding):
        return {"proof": binding}

    def verify(self, token, request, expected):
        return Result(token == f"{expected.site_key}:{expected.binding}", "wrong proof")


class CustomTests(ProviderBase):
    def test_a_business_can_add_a_provider(self):
        engine = Engine(policy("acme"), rulepack(), challenge_secret=SECRET, provider_secrets={"acme": "x"},
                        providers=[Acme()])
        challenge = engine.issue_challenge(self.client)
        self.assertEqual(challenge["provider"]["name"], "acme")
        self.assertIsNone(self.submit(engine, challenge, "wrong"))
        self.assertIsNotNone(self.submit(engine, challenge, f"{KEY}:{challenge['provider']['proof']}"))
        self.assertIn("script-src 'nonce-n' https://acme.example;", page_policy("n", engine.challenges.provider(
            engine.policy.challenge)))

    def test_the_example_in_the_docs_works(self):
        with open(os.path.join(ROOT, "docs", "adapters.md"), encoding="utf-8") as fh:
            text = fh.read()
        code = re.search(r"```python\n(from oluso\.providers import.*?)```", text, re.S).group(1)
        names = {}
        exec(code, names)
        engine = Engine(policy("acme"), rulepack(), challenge_secret=SECRET, provider_secrets={"acme": "x"},
                        providers=[names["Acme"](siteverify=self.fake.url)])
        challenge = engine.issue_challenge(self.client)
        self.fake.reply = {"success": True, "hostname": HOST, "data": challenge["provider"]["data"]}
        self.assertIsNotNone(self.submit(engine, challenge))
        self.assertIsNone(self.submit(engine, engine.issue_challenge(self.client)))
        examples = [json.loads(e) for e in re.findall(r'^\{"name": .*"site_key".*\}$', text, re.M)]
        self.assertEqual([load_policy({"version": "v", "challenge": {"provider": e}}).challenge.provider.name
                          for e in examples], list(NAMES))

    def test_providers_load_from_dotted_paths_classes_and_instances(self):
        for given in (f"{__name__}.Acme", Acme, Acme()):
            self.assertIsInstance(load_providers([given])["acme"], Acme)
        for bad in (object(), dict, "tests.helpers.ROOT"):
            with self.assertRaises(ValueError):
                load_providers([bad])
        self.assertEqual(set(load_providers(())), set(NAMES))

    def test_anything_but_a_true_result_is_a_refusal(self):
        for answer in (True, None, "ok", Result(False), Result("yes")):
            class Odd(Acme):
                def verify(self, token, request, expected):
                    return answer
            engine = Engine(policy("acme"), rulepack(), challenge_secret=SECRET, provider_secrets={"acme": "x"},
                            providers=[Odd()])
            self.assertIsNone(self.submit(engine, engine.issue_challenge(self.client)))


def page_data(html):
    return json.loads(re.search(r'id="oluso-challenge" type="application/json">(.*?)</script>', html, re.S).group(1))


NAVIGATE = {"Sec-Fetch-Mode": "navigate", "Accept": "text/html"}
CSP = {
    "turnstile": {"script-src": "'nonce-{n}' https://challenges.cloudflare.com",
                  "frame-src": "https://challenges.cloudflare.com"},
    "hcaptcha": {"script-src": "'nonce-{n}' https://hcaptcha.com https://*.hcaptcha.com",
                 "frame-src": "https://hcaptcha.com https://*.hcaptcha.com",
                 "style-src": "'nonce-{n}' https://hcaptcha.com https://*.hcaptcha.com",
                 "connect-src": "'self' https://hcaptcha.com https://*.hcaptcha.com"},
    **dict.fromkeys(("recaptcha_v2", "recaptcha_v3"), {
        "script-src": "'nonce-{n}' https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/",
        "frame-src": "https://www.google.com/recaptcha/ https://recaptcha.google.com/recaptcha/",
        "connect-src": "'self' https://www.google.com/recaptcha/"}),
}
STRICT = {"default-src": "'none'", "script-src": "'nonce-{n}'", "style-src": "'nonce-{n}'", "connect-src": "'self'",
          "base-uri": "'none'", "form-action": "'none'", "frame-ancestors": "'none'"}


class AdapterBase(Base):
    """Every adapter against the fake provider, with a route that challenges the second request."""

    def setUp(self):
        super().setUp()
        self.fake = Siteverify()
        self.addCleanup(self.fake.close)
        self.use("turnstile")

    def use(self, name, **provider):
        with open(self.policy_path, "w") as fh:
            json.dump(dict(POLICY, challenge=config(name, **provider)), fh)
        self.name = name
        self.settings.update(PROVIDER_SECRETS={name: PROVIDER_SECRET}, CHALLENGE_PROVIDERS=self.fake.providers())

    def answer_for(self, challenge, host=HOST):
        """The body a browser posts once the provider has verified it, and the provider's word for it."""
        reply = {"success": True, "hostname": host}
        reply.update({k: challenge["provider"][k] for k in ("action", "cdata") if k in challenge["provider"]})
        self.fake.reply = dict(reply, score=0.9) if self.name == "recaptcha_v3" else reply
        return json.dumps({"token": challenge["token"], "provider_token": f"token-{time.monotonic_ns()}"}).encode()


class WSGIProviderTests(AdapterBase):
    def through(self, app, headers):
        call_wsgi(app, wsgi_environ("/busy"))
        return call_wsgi(app, wsgi_environ("/busy", headers=headers))

    def test_the_json_challenge_describes_the_provider(self):
        widget = {"turnstile": {"action", "cdata", "size"}, "hcaptcha": {"size"}, "recaptcha_v2": {"size"},
                  "recaptcha_v3": {"action"}}
        for name in NAMES:
            with self.subTest(name=name):
                self.use(name, hosts=[HOST])
                status, _, body = self.through(OlusoWSGI(echo_app, self.settings), chrome_headers())
                data = json.loads(body)
                self.assertEqual((status, data["error"]), (429, "Challenge"))
                challenge = data["challenge"]
                self.assertEqual(set(challenge), {"token", "algorithm", "expires_in", "submit", "provider"})
                self.assertEqual((challenge["algorithm"], challenge["submit"]), ("provider", "/.oluso/challenge"))
                self.assertEqual(set(challenge["provider"]), {"name", "site_key", "script"} | widget[name])
                self.assertEqual((challenge["provider"]["name"], challenge["provider"]["site_key"]), (name, KEY))
                self.assertNotIn(PROVIDER_SECRET, body.decode())

    def test_the_page_shows_the_widget_and_its_policy_allows_only_that_provider(self):
        for name in NAMES:
            with self.subTest(name=name):
                self.use(name)
                status, headers, body = self.through(OlusoWSGI(echo_app, self.settings),
                                                     dict(chrome_headers(), **NAVIGATE))
                html = body.decode()
                self.assertEqual((status, headers["Content-Type"]), (429, "text/html; charset=utf-8"))
                nonce = re.search(r'<script nonce="([^"]+)"', html).group(1)
                sent = dict(part.strip().split(" ", 1) for part in headers["Content-Security-Policy"].split(";"))
                self.assertEqual(sent, {k: v.format(n=nonce) for k, v in dict(STRICT, **CSP[name]).items()})
                data = page_data(html)
                self.assertEqual((data["provider"]["name"], data["reload"]), (name, True))
                self.assertNotIn(PROVIDER_SECRET, html)
                self.assertNotIn("function compress", html)  # no puzzle solver on this page

    def test_a_person_answers_the_widget_and_gets_through(self):
        for name in NAMES:
            with self.subTest(name=name):
                self.use(name)
                app = OlusoWSGI(echo_app, self.settings)
                _, _, body = self.through(app, dict(chrome_headers(), **NAVIGATE))
                data = page_data(body.decode())
                self.fake.reply = {"success": False}
                status, headers, body = call_wsgi(app, wsgi_environ(data["submit"], "POST", body=json.dumps(
                    {"token": data["token"], "provider_token": "refused"}).encode()))
                self.assertEqual((status, "Set-Cookie" in headers), (403, False))
                fresh = json.loads(body)["challenge"]
                status, headers, _ = call_wsgi(app, wsgi_environ(data["submit"], "POST", body=self.answer_for(fresh)))
                self.assertEqual(status, 200)
                self.assertIn("; Secure", headers["Set-Cookie"])
                cookie = headers["Set-Cookie"].split(";")[0]
                status, _, _ = call_wsgi(app, wsgi_environ("/busy", headers=dict(chrome_headers(), Cookie=cookie)))
                self.assertEqual(status, 200)

    def test_a_long_provider_token_fits(self):
        self.use("hcaptcha")
        app = OlusoWSGI(echo_app, self.settings)
        _, _, body = self.through(app, chrome_headers())
        sent = json.loads(self.answer_for(json.loads(body)["challenge"]))
        sent["provider_token"] = "x" * 6000
        self.assertGreater(6000, MAX_SUBMIT)
        status, _, _ = call_wsgi(app, wsgi_environ("/.oluso/challenge", "POST", body=json.dumps(sent).encode()))
        self.assertEqual(status, 200)

    def test_secrets_come_from_the_environment_and_a_misspelled_one_is_refused(self):
        self.settings.pop("PROVIDER_SECRETS")
        with self.assertRaises(ValueError):
            Runtime(self.settings)
        with mock.patch.dict(os.environ, {"OLUSO_TURNSTILE_SECRET": "from-the-environment\n"}):
            app = OlusoWSGI(echo_app, self.settings)
        _, _, body = self.through(app, chrome_headers())
        call_wsgi(app, wsgi_environ("/.oluso/challenge", "POST", body=self.answer_for(json.loads(body)["challenge"])))
        self.assertEqual(self.fake.forms[-1]["secret"], "from-the-environment")
        for bad in ({"turnstyle": "x"}, {"turnstile": 7}, "x"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                Runtime(dict(self.settings, PROVIDER_SECRETS=bad))


class ASGIProviderTests(AdapterBase):
    def drive(self, guarded, bodies, during=None):
        """Post each body from an address of its own, all at once on one loop. Returns the statuses in order of
        arrival, how often the loop ran meanwhile, and what `during` returned."""
        async def run():
            done, ticks = [], []

            async def post(n, body):
                async def receive():
                    return {"type": "http.request", "body": body, "more_body": False}

                async def send(message):
                    if message["type"] == "http.response.start":
                        done.append(message["status"])
                await guarded(asgi_scope("/.oluso/challenge", "POST", client=(f"192.0.2.{n + 1}", 5000)), receive, send)

            async def tick():
                while len(done) < len(bodies):
                    ticks.append(1)
                    await asyncio.sleep(0.01)
            work = [post(n, body) for n, body in enumerate(bodies)]
            extra = during() if during else asyncio.sleep(0)
            return done, ticks, (await asyncio.gather(extra, tick(), *work))[0]
        return asyncio.run(run())

    def bodies(self, guarded, count):
        found = []
        for n in range(count):
            _, _, body = call_asgi(guarded, asgi_scope("/.oluso/challenge", client=(f"192.0.2.{n + 1}", 5000)))
            found.append(self.answer_for(json.loads(body)["challenge"]))
        return found

    def test_the_concurrent_cap_refuses_at_once_and_never_stalls_the_loop(self):
        self.use("hcaptcha", max_concurrent_checks=2)
        guarded = OlusoASGI(None, self.settings)
        bodies = self.bodies(guarded, 5)
        self.fake.delay = 0.5
        done, ticks, _ = self.drive(guarded, bodies)
        self.assertEqual(done, [403, 403, 403, 200, 200])  # the refusals didn't wait for the calls
        self.assertEqual(len(self.fake.forms), 2)
        self.assertGreater(len(ticks), 10)

    def test_slow_checks_leave_the_threads_that_other_requests_use_alone(self):
        self.use("hcaptcha")
        self.settings["STORE"] = "sqlite:///" + os.path.join(tempfile.mkdtemp(dir=os.path.dirname(self.policy_path)),
                                                               "state.db")

        async def app(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        guarded = OlusoASGI(app, self.settings)
        bodies = self.bodies(guarded, 3)
        self.fake.delay = 1.0

        async def during():
            asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(1))
            await asyncio.sleep(0.2)  # the three calls are at the provider now
            started, sent = time.monotonic(), []

            async def receive():
                return {"type": "http.request", "body": b"", "more_body": False}

            async def send(message):
                sent.append(message)
            await guarded(asgi_scope("/", client=("192.0.2.99", 5000)), receive, send)
            return time.monotonic() - started

        done, _, took = self.drive(guarded, bodies, during)
        self.assertEqual(done, [200, 200, 200])
        self.assertLess(took, 0.5)

    def test_a_person_gets_through_and_the_loop_keeps_running_meanwhile(self):
        async def app(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        guarded = OlusoASGI(app, self.settings)  # a memory store, which otherwise runs on the loop
        call_asgi(guarded, asgi_scope("/busy"))
        status, _, body = call_asgi(guarded, asgi_scope("/busy"))
        self.assertEqual(status, 429)
        answer = self.answer_for(json.loads(body)["challenge"])
        self.fake.delay = 0.3
        ticks = []

        async def both():
            sent = []

            async def receive():
                return {"type": "http.request", "body": answer, "more_body": False}

            async def send(message):
                sent.append(message)

            async def tick():
                while not sent:
                    ticks.append(1)
                    await asyncio.sleep(0.01)

            await asyncio.gather(guarded(asgi_scope("/.oluso/challenge", "POST"), receive, send), tick())
            return sent[0]["status"]

        self.assertEqual(asyncio.run(both()), 200)
        self.assertGreater(len(ticks), 5)


class SidecarProviderTests(AdapterBase):
    def sidecar(self, proxy):
        return Sidecar(dict(self.settings, PROXY=proxy, TRUSTED_PROXIES=["127.0.0.0/8"]))

    def test_the_proxies_pass_the_page_and_take_the_answer(self):
        browser = dict(chrome_headers(), **NAVIGATE, **{"X-Forwarded-For": "198.51.100.7", "Host": HOST,
                                                        "X-Forwarded-Proto": "https"})
        for proxy in ("caddy", "traefik", "nginx", "envoy"):
            with self.subTest(proxy=proxy):
                sidecar = self.sidecar(proxy)
                named = {"nginx": {"X-Original-URI": "/busy", "X-Original-Method": "GET"}, "envoy": {}}.get(
                    proxy, {"X-Forwarded-Uri": "/busy", "X-Forwarded-Method": "GET", "X-Forwarded-Host": HOST})
                target = "/.oluso/envoy/busy" if proxy == "envoy" else "/auth"
                sent = list(dict(browser, **named).items())
                sidecar.answer("GET", target, sent, "127.0.0.1")
                answer = sidecar.answer("GET", target, sent, "127.0.0.1")
                self.assertEqual(answer.status, 401 if proxy == "nginx" else 429)
                if proxy == "nginx":  # which drops that body and asks for the page
                    answer = sidecar.answer("GET", "/.oluso/challenge/page", sent, "127.0.0.1")
                headers = dict(answer.headers)
                self.assertIn("frame-src https://challenges.cloudflare.com", headers["Content-Security-Policy"])
                data = page_data(answer.body.decode())
                answer = sidecar.answer("POST", data["submit"], list(browser.items()), "127.0.0.1",
                                        self.answer_for(data).decode())
                self.assertEqual(answer.status, 200)
                self.assertIn(PASS_COOKIE, dict(answer.headers)["Set-Cookie"])

    def test_the_api_carries_the_page_with_its_headers_and_the_pass(self):
        sidecar = self.sidecar("caddy")

        def check(url, method="GET", body=None, **headers):
            call = {"method": method, "url": url, "host": HOST, "client_ip": "198.51.100.7", "scheme": "https",
                    "headers": [list(p) for p in dict(chrome_headers(), **headers).items()]}
            answer = sidecar.api("check", json.dumps(dict(call, **({"body": body} if body else {}))).encode())
            return json.loads(answer.body)

        check("/busy")
        answer = check("/busy", **NAVIGATE)["answer"]
        self.assertIn("frame-src https://challenges.cloudflare.com",
                      dict(map(tuple, answer["headers"]))["Content-Security-Policy"])
        data = page_data(answer["body"])
        answer = check(data["submit"], "POST", self.answer_for(data).decode())["answer"]
        self.assertEqual(answer["status"], 200)
        cookie = dict(map(tuple, answer["headers"]))["Set-Cookie"].split(";")[0]
        self.assertEqual(check("/busy", Cookie=cookie)["verdict"], "allow")


# The page's script, run in Node with a stand-in for the browser and for the provider's script.

BROWSER = r"""
var made = {}, posts = [], shows = [], outcome = null, answers = %(answers)s;
function Node(tag) { this.tag = tag; this.children = []; this.hidden = false; this.textContent = ""; }
Node.prototype.appendChild = function (child) {
  this.children.push(child);
  if (child.tag === "script") setTimeout(function () { load(child); }, 0);
};
Node.prototype.remove = function () {};
Node.prototype.addEventListener = function (name, run) { this["on" + name] = run; };
var ids = {"oluso-challenge": new Node(), "oluso-status": new Node(), "oluso-widget": new Node(),
  "oluso-again": new Node()};
ids["oluso-challenge"].textContent = %(data)s;
var window = globalThis, scripts = [];
var document = {getElementById: function (id) { return ids[id]; },
  createElement: function (tag) { return new Node(tag); }, currentScript: {nonce: "n0"},
  head: new Node(), body: new Node()};
var location = {reload: function () { end("reload"); }}, history = {back: function () { end("back"); }};
function end(how) { outcome = how; }
function load(script) {
  scripts.push([script.src, script.nonce]);
  if (%(blocked)s) return script.onerror && script.onerror();
  %(sdk)s
  if (/onload=olusoReady/.test(script.src)) window.olusoReady();
  if (script.onload) script.onload();
}
function fetch(url, options) {
  posts.push(options && options.body ? JSON.parse(options.body) : url);
  var answer = answers.shift();
  return Promise.resolve({ok: answer.ok, json: function () { return Promise.resolve(answer.body); }});
}
setTimeout(function () { console.log(JSON.stringify({outcome: outcome, posts: posts, shows: shows, scripts: scripts,
  status: ids["oluso-status"].textContent, again: !ids["oluso-again"].hidden})); process.exit(0); }, 300);
"""
SDK = {
    "turnstile": """globalThis.turnstile = {remove: function () {}, render: function (box, o) {
        shows.push([o.sitekey, o.action, o.cData]);
        setTimeout(function () { o.callback("t" + shows.length); }, 1); }};""",
    "hcaptcha": """globalThis.hcaptcha = {render: function (box, o) {
        shows.push([o.sitekey, o.size]);
        setTimeout(function () { o.callback("t" + shows.length); }, 1); return 0; }};""",
    "recaptcha_v2": """globalThis.grecaptcha = {execute: function (id) { shows.push(["execute", id]); },
      render: function (box, o) { shows.push([o.sitekey, o.size]);
        setTimeout(function () { o.callback("t" + shows.length); }, 1); return 7; }};""",
    "recaptcha_v3": """globalThis.grecaptcha = {ready: function (run) { run(); }, execute: function (key, o) {
        shows.push([key, o.action]); return Promise.resolve("t" + shows.length); }};""",
}


@unittest.skipUnless(shutil.which("node"), "node isn't installed")
class PageScriptTests(ProviderBase):
    def run_page(self, name, answers, reload=True, blocked=False, sdk=None, **provider):
        from oluso.challenge import page
        engine = self.engine(name, **provider)
        challenge = engine.issue_challenge(self.client)
        fresh = engine.issue_challenge(self.client)
        kinds = {"ok": {"ok": True}, "refused": {"ok": False, "body": {"error": "Not verified", "challenge": fresh}},
                 "broken": {"ok": False, "body": None}}
        html = page(challenge, "ol_1", "/.oluso/challenge", reload, "n0", engine.challenges.provider(
            engine.policy.challenge))
        script = re.search(r'<script nonce="n0">(.*)</script></body>', html, re.S).group(1)
        browser = BROWSER % {"answers": json.dumps([kinds[a] for a in answers]), "blocked": json.dumps(blocked),
                             "data": json.dumps(json.dumps(page_data(html))), "sdk": sdk or SDK[name]}
        out = subprocess.run(["node", "-e", browser + script], capture_output=True, text=True, timeout=60, cwd=ROOT)
        self.assertEqual(out.returncode, 0, out.stderr)
        return json.loads(out.stdout), challenge, fresh

    def test_each_widget_gets_its_settings_and_its_token_is_posted(self):
        for name in NAMES:
            with self.subTest(name=name):
                result, challenge, _ = self.run_page(name, ["ok"])
                self.assertEqual((result["outcome"], result["status"]), ("reload", "Verified"))
                self.assertEqual(result["posts"], [{"token": challenge["token"], "provider_token": "t1"}])
                provider = challenge["provider"]
                self.assertEqual(result["shows"], [{
                    "turnstile": [KEY, "oluso", provider.get("cdata")], "hcaptcha": [KEY, "normal"],
                    "recaptcha_v2": [KEY, "normal"], "recaptcha_v3": [KEY, "oluso"]}[name]])
                self.assertEqual(result["scripts"][0][1], "n0")
                self.assertTrue(result["scripts"][0][0].startswith(provider["script"]))

    def test_invisible_recaptcha_runs_by_itself(self):
        result, _, _ = self.run_page("recaptcha_v2", ["ok"], size="invisible")
        self.assertEqual(result["shows"], [[KEY, "invisible"], ["execute", 7]])

    def test_a_refused_answer_shows_the_widget_again_with_the_fresh_challenge(self):
        result, challenge, fresh = self.run_page("turnstile", ["refused", "ok"], reload=False)
        self.assertEqual(result["outcome"], "back")
        self.assertEqual([p["token"] for p in result["posts"]], [challenge["token"], fresh["token"]])
        self.assertEqual(result["shows"][1][2], fresh["provider"]["cdata"])

    def test_after_three_refusals_a_failure_or_a_blocked_script_the_page_offers_a_retry(self):
        silent = "globalThis.turnstile = {remove: function () {}, render: function (b, o) { o['error-callback'](); }};"
        for answers, more, posts in ((["refused"] * 4, {}, 3), (["broken"], {}, 1), ([], {"blocked": True}, 0),
                                     ([], {"sdk": silent}, 0)):
            with self.subTest(answers=answers, more=more):
                result, _, _ = self.run_page("turnstile", answers, **more)
                self.assertEqual((result["outcome"], result["status"], result["again"]),
                                 (None, "Couldn't verify", True))
                self.assertEqual(len(result["posts"]), posts)


class FactsTests(unittest.TestCase):
    def test_the_endpoints_are_the_documented_ones(self):
        self.assertEqual({name: p.siteverify for name, p in load_providers(()).items()}, SITEVERIFY)
        self.assertEqual({cls.name for cls in BUILT_IN}, set(NAMES))


@unittest.skipUnless(os.environ.get("OLUSO_LIVE_PROVIDER_TESTS") == "1", "set OLUSO_LIVE_PROVIDER_TESTS=1 to run")
class LiveTests(unittest.TestCase):
    """The real siteverify endpoints, with only the test keys each provider publishes. reCAPTCHA v3 has none."""
    KEYS = {
        "turnstile": ("1x00000000000000000000AA", "1x0000000000000000000000000000000AA", "XXXX.DUMMY.TOKEN.XXXX"),
        "hcaptcha": ("10000000-ffff-ffff-ffff-000000000001", "0x0000000000000000000000000000000000000000",
                     "10000000-aaaa-bbbb-cccc-000000000001"),
        "recaptcha_v2": ("6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI", "6LeIxAcTAAAAAGG-vFI1TnRWxMZNFuojJ4WifJWe",
                         "any-token"),
    }

    def submit(self, name, site_key, secret, token, **provider):
        pol = policy(name, site_key=site_key, **provider)
        engine = Engine(pol, rulepack(), challenge_secret=SECRET, provider_secrets={name: secret})
        client = req("/", ip="198.51.100.7")
        return engine.submit_challenge(client, engine.issue_challenge(client)["token"], provider_token=token)

    def test_the_test_keys_verify(self):
        for name, (site_key, secret, token) in self.KEYS.items():
            with self.subTest(name=name):
                self.assertIsNotNone(self.submit(name, site_key, secret, token, test_keys=True))

    def test_the_failing_keys_and_a_wrong_secret_dont(self):
        site_key, _, token = self.KEYS["turnstile"]
        for secret in ("2x0000000000000000000000000000000AA", "3x0000000000000000000000000000000AA"):
            self.assertIsNone(self.submit("turnstile", site_key, secret, token, test_keys=True))
        for name in NAMES:
            with self.subTest(name=name), self.assertLogs("oluso", "INFO") as logs:
                self.assertIsNone(self.submit(name, "a-site-key", "not-a-secret", "not-a-token"))
            print(f"\n{name}: {logs.output}")


if __name__ == "__main__":
    unittest.main()
