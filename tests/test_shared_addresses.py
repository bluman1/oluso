"""Many real people behind one address: which default limits stop them, and at what volume.

docs/shared-addresses.md explains the scenarios, where the volumes come from, and how a site fixes each limit. Three
kinds of tests live here:

- A test that ends in what happens pins today's threshold, on every starter policy that has the limit.
- An expectedFailure test states what real people need at a realistic volume, and names the default that gets in the
  way. When a default changes and the test starts to pass, drop the decorator.
- FixTests applies each fix from the doc, and checks that people get through and a single abuser still doesn't.

Volumes marked "assumed" have no published source. Everything runs in shadow mode unless a test says otherwise, so a
limit that trips early doesn't hide the ones behind it.
"""
import os
import random
import re
import unittest
from collections import namedtuple

from oluso import discover
from oluso.challenge import PASS_COOKIE, solve
from oluso.engine import Engine
from oluso.policy import load_policy
from oluso.templates import TEMPLATES, template
from tests.helpers import CHROME_159, ROOT, chrome_headers, req, rulepack

SHARED = "203.0.113.10"

# One address behind carrier-grade NAT can carry "hundreds or even thousands" of people. Assumed: 1,000 people, and 1
# in 20 of them opens your site in a given hour.
CARRIER_PEOPLE_PER_HOUR = 1000 // 20
# A published study of two universities saw 5% to 8% of sign-ins fail on an average day. One in 14 is 7%.
ONE_FAILS_IN = 14
# Assumed: 200 of an office's 300 people sign in during one half hour, and a class of 300 does in 15 minutes.
OFFICE_SIGN_INS, OFFICE_RUSH = 200, 1800
CLASS_SIGN_INS, CLASS_RUSH = 300, 900
# Assumed: 100 people at an event sign up in 10 minutes.
EVENT_PEOPLE, EVENT_RUSH = 100, 600

SAFARI = ("Mozilla/5.0 (iPhone; CPU iPhone OS {} like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) "
          "Version/{} Mobile/15E148 Safari/604.1")
ANDROID = ("Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{}.0.0.0 "
           "Mobile Safari/537.36")
MAC = CHROME_159.replace("Windows NT 10.0; Win64; x64", "Macintosh; Intel Mac OS X 10_15_7")


def _safari(system, version, language):
    headers = chrome_headers(SAFARI.format(system, version), **{"Accept-Language": language})
    return {name: value for name, value in headers.items() if not name.startswith("Sec-Ch-")}


def _android(major, language):
    return chrome_headers(ANDROID.format(major), '"Android"', **{"Accept-Language": language, "Sec-Ch-Ua-Mobile": "?1"})


# Eight ordinary browser setups. Assumed: people on a carrier's address spread evenly over them.
PHONES = [_android(159, "en-US,en;q=0.9"), _android(159, "fr-FR,fr;q=0.9"), _android(158, "en-US,en;q=0.9"),
          _android(159, "es-ES,es;q=0.9"), _safari("18_5", "18.5", "en-US,en;q=0.9"),
          _safari("18_6", "18.6", "en-US,en;q=0.9"), _safari("18_6", "18.6", "fr-FR,fr;q=0.9"),
          _safari("17_7", "17.7", "en-GB,en;q=0.9")]
OFFICE = [chrome_headers(), chrome_headers(MAC, '"macOS"')]  # two managed builds
PROXY = [chrome_headers()]  # a corporate proxy that shows one browser for everyone

POLICIES = {name: template(name) for name in TEMPLATES}
_APPS = os.path.join(ROOT, "tests", "discover", "apps")
POLICIES.update({f"init on {app}": discover.policy(discover.scan(os.path.join(_APPS, app)))
                 for app in ("django", "express", "nextjs")})

Trip = namedtuple("Trip", "step at decision")


def limits_of(data):
    yield from data["global_limits"]
    for action in data["actions"].values():
        yield from action.get("limits", [])


def with_limit(name):
    """Every starter policy that has a limit, so a pin covers them all."""
    found = {key: data for key, data in POLICIES.items() if any(limit["name"] == name for limit in limits_of(data))}
    assert found, name
    return found


def changed(data, **limits):
    """A copy of a policy with some limits changed: changed(data, signup_ip={"max": 200}). None removes a setting."""
    data = {**data, "global_limits": [dict(limit) for limit in data["global_limits"]],
            "actions": {name: {**action, **({"limits": [dict(limit) for limit in action["limits"]]}
                                            if "limits" in action else {})}
                        for name, action in data["actions"].items()}}
    left = {name.replace("_", "-"): change for name, change in limits.items()}
    for limit in limits_of(data):
        limit.update(left.pop(limit["name"], {}))
    assert not left, f"no such limit: {left}"
    return data


class Crowd:
    """People behind one address, on a site that runs a starter policy."""

    def __init__(self, data, setups=OFFICE, mode="shadow"):
        self.data, self.setups = {**data, "mode": mode}, setups
        self.start = self.now = 1_800_000_000.0
        self.engine = Engine(load_policy(self.data), rulepack(), clock=lambda: self.now, target_salt=b"salt",
                             challenge_secret=b"0123456789abcdef")

    def path(self, action):
        route = next(route for route in self.data["routes"] if route.get("action") == action)
        return re.sub(r"\{[^}]*\}", "42", route["path_prefix"])

    def request(self, person, path, method="POST", ip=SHARED, cookie="", headers=None, query=""):
        headers = dict(headers or self.setups[person % len(self.setups)])
        headers["Cookie"] = f"{self.data['session_keys'][0]}=session-{person}" + (f"; {cookie}" if cookie else "")
        return req(path, method, headers=headers, ip=ip, query=query, scheme="https")

    def visit(self, person=0, action=None, path=None, status=200, outcome=None, target=None, keys=None, learned=None,
              **kwargs):
        """One request from one person, and the app's answer to it."""
        r = self.request(person, path or self.path(action), **kwargs)
        d = self.engine.decide(r, target=target, keys=keys)
        self.engine.record_outcome(r, d, status, outcome, keys=learned)
        return d

    def home(self, person=9999, **kwargs):
        """Someone else at the address opens the front page."""
        return self.visit(person, path="/", method="GET", **kwargs)

    def first(self, limit, steps):
        """Send (seconds from the start, request) steps in order. The first one that trips the limit, or None."""
        for n, (at, step) in enumerate(steps, 1):
            self.now = self.start + at
            decision = self.visit(**step)
            if limit in decision.limits:
                return Trip(n, at, decision)
        return None


def spread(count, seconds, step):
    """count requests, evenly spaced over a time. step says what the nth person sends."""
    return [(i * seconds / count, step(i)) for i in range(count)]


def sign_in(i):
    """Each request is another person's sign-in, and one in 14 is mistyped."""
    fails = i % ONE_FAILS_IN == ONE_FAILS_IN - 1
    return dict(person=i, action="login", target=f"person{i}@example.com", status=401 if fails else 200)


def mistyped(i):
    return dict(person=i, action="login", target=f"person{i}@example.com", status=401)


def reset(i):
    return dict(person=i, action="reset", target=f"person{i}@example.com")


def sign_up(i):
    return dict(person=i, action="signup", target=f"person{i}@example.com")


def send_code(i):
    return dict(person=i, action="send_code", keys={"phone": f"1212555{i:04d}"})


def enter_code(i, outcome="code_verified"):
    return dict(person=i, action="verify_code", keys={"phone": f"1212555{i:04d}"}, outcome=outcome)


def missing(i):
    return dict(person=i, path=f"/old-page-{i}", method="GET", status=404)


def declined(i):
    return dict(person=i, action="checkout", status=402, outcome="card_declined", learned={"card": f"card-{i}"})


def pay(i):
    """Assumed: one card in 10 is declined."""
    return declined(i) if i % 10 == 9 else dict(person=i, action="checkout", learned={"card": f"card-{i}"})


def hold(i):
    return dict(person=i, action="reserve")


def codes(count, seconds, delay):
    """count people ask for a code, and each enters the right one delay seconds later."""
    sent = spread(count, seconds, send_code)
    return sorted(sent + [(at + delay, enter_code(step["person"])) for at, step in sent], key=lambda s: s[0])


class SharedAddressCase(unittest.TestCase):
    def pin(self, limit, steps, nth, verdict="challenge", passable=False, others="allow", setups=OFFICE):
        """The nth step is the first to trip the limit, on every starter policy that has it. others is what the
        front page then gives someone else at the address, and passable is whether a solved challenge helps."""
        for name, data in with_limit(limit).items():
            with self.subTest(policy=name):
                crowd = Crowd(data, setups)
                trip = crowd.first(limit, steps)
                self.assertIsNotNone(trip, "never tripped")
                self.assertEqual((trip.step, trip.decision.verdict, trip.decision.passable), (nth, verdict, passable))
                neighbor = crowd.home()
                self.assertEqual((neighbor.verdict, neighbor.passable), (others, passable and others == "challenge"))

    def assert_spared(self, limit, steps, setups=OFFICE, policies=None):
        """No one trips the limit, on any starter policy that has it."""
        for name, data in (policies or with_limit(limit)).items():
            trip = Crowd(data, setups).first(limit, steps)
            self.assertIsNone(trip, f"{name}: {limit} tripped at step {trip and trip.step}")


class BaselineTests(SharedAddressCase):
    def test_every_browser_setup_here_passes_the_request_checks(self):
        for name, data in POLICIES.items():
            for setup in PHONES + OFFICE:
                with self.subTest(policy=name, ua=setup["User-Agent"]):
                    d = Crowd(data, [setup]).home()
                    self.assertEqual((d.verdict, d.score), ("allow", 0))


class SignInTests(SharedAddressCase):
    def test_the_31st_sign_in_in_five_minutes_challenges_every_page_for_the_address(self):
        self.pin("login-ip-burst", spread(40, 299, sign_in), 31, passable=True, others="challenge")

    def test_the_sign_in_burst_flag_lasts_an_hour(self):
        crowd = Crowd(POLICIES["basic"])
        trip = crowd.first("login-ip-burst", spread(31, 299, sign_in))
        crowd.now = crowd.start + trip.at + 3599
        self.assertEqual(crowd.home().verdict, "challenge")
        crowd.now += 2
        self.assertEqual(crowd.home().verdict, "allow")

    def test_the_sixth_sign_in_in_ten_seconds_is_challenged_alone(self):
        self.pin("login-ip-pace", spread(10, 9.9, sign_in), 6, passable=True)

    def test_one_persons_fifth_try_in_ten_seconds_challenges_their_session_alone(self):
        self.pin("login-session-pace", spread(10, 9.9, lambda i: sign_in(0)), 5, passable=True)
        for name, data in with_limit("login-session-pace").items():
            crowd = Crowd(data)
            crowd.first("login-session-pace", spread(5, 9.9, lambda i: sign_in(0)))
            self.assertEqual((crowd.home(0).verdict, crowd.home(1).verdict), ("challenge", "allow"), name)

    def test_one_puzzle_takes_a_person_flagged_for_pace_through_three_pages_with_40_images_each(self):
        crowd = Crowd({**POLICIES["basic"], "challenge": {"difficulty": 8}}, mode="enforce")
        crowd.first("login-session-pace", spread(5, 9.9, lambda i: sign_in(0)))
        r = crowd.request(0, "/account", "GET")
        self.assertTrue(crowd.engine.decide(r).passable)
        puzzle = crowd.engine.issue_challenge(r)
        cookie = PASS_COOKIE + "=" + crowd.engine.submit_challenge(r, puzzle["token"], solve(
            puzzle["token"], puzzle["difficulty"]))
        for page in range(3):
            crowd.now += 20
            for path in ["/account"] + [f"/img/{page}-{n}.png" for n in range(40)]:
                self.assertEqual(crowd.visit(0, path=path, method="GET", cookie=cookie).verdict, "allow", path)

    def test_a_person_who_retypes_a_password_every_three_seconds_is_not_challenged_for_pace(self):
        for limit in ("login-ip-pace", "login-session-pace"):
            self.assert_spared(limit, [(3 * i, dict(sign_in(0), status=401)) for i in range(8)])

    def test_chance_alone_challenges_few_sign_ins_for_pace(self):
        # Real people don't arrive evenly spaced. These arrive at random, over 10 mornings with a fixed seed. A sign-in
        # that takes two requests, 5 seconds apart, brings an office over the limit far more often.
        for people, seconds, posts, least, most in (
                (CARRIER_PEOPLE_PER_HOUR, 3600, 1, 0, 0), (60, 1800, 1, 0, 0),
                (OFFICE_SIGN_INS, OFFICE_RUSH, 1, 0, OFFICE_SIGN_INS // 100),
                (OFFICE_SIGN_INS, OFFICE_RUSH, 2, OFFICE_SIGN_INS // 10, OFFICE_SIGN_INS // 2)):
            arrivals, stopped = random.Random(7), 0
            for _ in range(10):
                crowd = Crowd(POLICIES["basic"])
                starts = [arrivals.uniform(0, seconds) for _ in range(people)]
                for at, i in sorted((start + 5 * n, i) for i, start in enumerate(starts) for n in range(posts)):
                    crowd.now = crowd.start + at
                    stopped += "login-ip-pace" in crowd.visit(**sign_in(i)).limits
            self.assertTrue(least <= stopped / 10 <= most, f"{people} people, {posts} requests each: {stopped / 10}")

    def test_an_office_rush_earns_only_the_first_flag(self):
        # 200 sign-ins in half an hour trip login-ip-burst from the 5th minute to the last. A script that goes on for
        # longer than the flag it earned gets a longer one (repeat_flags). A rush doesn't.
        crowd = Crowd(POLICIES["basic"])
        crowd.first("nothing", spread(OFFICE_SIGN_INS, OFFICE_RUSH, sign_in))
        last = crowd.now
        crowd.now = last + 3599
        self.assertEqual(crowd.home().verdict, "challenge")
        crowd.now = last + 3601
        self.assertEqual(crowd.home().verdict, "allow")

    def test_a_crowd_over_the_burst_limit_for_hours_earns_one_longer_flag_and_can_pass_it(self):
        crowd = Crowd(POLICIES["basic"])
        crowd.first("nothing", spread(3 * 420, 3 * 3600, sign_in))
        last = crowd.now
        crowd.now = last + 4 * 3600 - 60
        d = crowd.home()
        self.assertEqual((d.verdict, d.passable), ("challenge", True))
        crowd.now = last + 4 * 3600
        self.assertEqual(crowd.home().verdict, "allow")

    def test_a_campus_that_signs_in_for_two_hours_every_day_is_clear_again_every_day(self):
        # 7 sign-ins a minute from 9:00 to 11:00, starting a few minutes later each day. The flag is no longer on the
        # last day than on the first.
        crowd = Crowd(POLICIES["basic"])
        for day in range(4):
            crowd.first("nothing", [(day * 86700 + at, step) for at, step in spread(840, 7200, sign_in)])
            last = crowd.now
            crowd.now = last + 4 * 3600 - 60
            self.assertEqual(crowd.home().verdict, "challenge", day)
            crowd.now = last + 4 * 3600
            self.assertEqual(crowd.home().verdict, "allow", day)

    def test_a_flag_nobody_can_pass_leaves_the_longer_one_people_can(self):
        crowd = Crowd(POLICIES["basic"])
        crowd.first("nothing", spread(2 * 420, 2 * 3600, sign_in))
        crowd.first("not-found-spray", [(crowd.now - crowd.start + i, missing(i)) for i in range(21)])
        self.assertFalse(crowd.home().passable)
        crowd.now += 3601  # the flag nobody can pass keeps its first length
        d = crowd.home()
        self.assertEqual((d.verdict, d.passable), ("challenge", True))

    def stuff(self, mode, gap, accounts=500):
        """70 minutes of one client's tries, each on the next account, that the app all refuses."""
        crowd = Crowd(POLICIES["basic"], mode=mode)
        tripped = set()
        for i in range(4200 // gap):
            crowd.now = crowd.start + i * gap
            tripped.update(crowd.visit(0, "login", target=f"user{i % accounts}@example.com", status=401).limits)
        return crowd, tripped

    def test_credential_stuffing_for_longer_than_its_flag_earns_a_longer_one(self):
        # login-accounts-per-ip sets a flag nobody can pass, which mustn't take the longer one from login-ip-burst
        # with it when it ends.
        for mode in ("shadow", "enforce"):
            for gap in (3, 6):
                with self.subTest(mode=mode, gap=gap):
                    crowd, tripped = self.stuff(mode, gap)
                    self.assertLessEqual({"login-accounts-per-ip", "login-ip-burst"}, tripped)
                    crowd.now += 2.5 * 3600
                    d = crowd.home()
                    self.assertEqual((d.verdict, d.passable), ("challenge", True))
                    crowd.now += 1.5 * 3600
                    self.assertEqual(crowd.home().verdict, "allow")

    def test_every_post_under_the_sign_in_path_counts_for_pace(self):
        # A password manager, a double click, and a wrong code: five requests in 9 seconds from one person, who meets a
        # challenge they can pass, for 10 minutes. The next person doesn't.
        crowd = Crowd(POLICIES["basic"])
        steps = [(0, "/login"), (1.5, "/login/password"), (1.7, "/login/password"), (5, "/login/otp"),
                 (9, "/login/otp")]
        trip = crowd.first("login-session-pace", [(at, dict(person=0, path=path)) for at, path in steps])
        self.assertEqual((trip.step, trip.decision.verdict, trip.decision.passable), (5, "challenge", True))
        self.assertEqual((crowd.home(0).verdict, crowd.home(1).verdict), ("challenge", "allow"))
        crowd.now += 600
        self.assertEqual(crowd.home(0).verdict, "allow")
        # Two ways to fix it, and a script that signs in every 1.25 seconds is still stopped under both.
        raised = changed(POLICIES["basic"], login_session_pace={"max": 7}, login_ip_pace={"max": 10})
        password = {**POLICIES["basic"], "routes": [
            {**route, "path_prefix": "/login/password"} if route.get("action") == "login" else route
            for route in POLICIES["basic"]["routes"]]}
        for data in (raised, password):
            self.assertIsNone(Crowd(data).first("login-session-pace", [(at, dict(person=0, path=path))
                                                                       for at, path in steps]))
            script = [(1.25 * i, dict(person=0, path="/login/password", status=401)) for i in range(20)]
            self.assertIsNotNone(Crowd(data).first("login-session-pace", script))

    def test_a_carrier_that_stays_over_a_firm_limit_all_day_gets_no_longer_flag(self):
        crowd = Crowd(POLICIES["wallet"], PHONES, mode="enforce")
        trip = crowd.first("code-numbers-per-ip", spread(10, 3600, send_code))
        self.assertFalse(trip.decision.passable)
        crowd.first("nothing", spread(80, 8 * 3600, send_code))
        crowd.now += 3601
        self.assertEqual(crowd.home().verdict, "allow")

    def test_an_office_that_signs_in_steadily_stays_under_the_burst_limit_up_to_six_a_minute(self):
        self.assert_spared("login-ip-burst", spread(360, 3600, sign_in))
        self.pin("login-ip-burst", spread(420, 3600, sign_in), 31, passable=True, others="challenge")

    def test_after_ten_mistyped_passwords_in_fifteen_minutes_nobody_there_can_sign_in(self):
        # Every other person mistypes, so the ratio on login-accounts-per-ip keeps that limit out of it.
        steps = spread(24, 899, lambda i: dict(sign_in(i), status=200 if i % 2 else 401))
        self.pin("login-ip-failures", steps, 20)

    def test_with_seven_percent_mistyped_the_141st_sign_in_in_fifteen_minutes_is_stopped(self):
        for name, data in with_limit("login-ip-failures").items():
            with self.subTest(policy=name):
                trip = Crowd(data).first("login-ip-failures", spread(CLASS_SIGN_INS, CLASS_RUSH, sign_in))
                self.assertEqual((trip.step, trip.decision.passable), (141, False))

    def test_a_class_of_300_does_not_look_like_credential_stuffing(self):
        steps = spread(CLASS_SIGN_INS, CLASS_RUSH, sign_in)
        self.assert_spared("login-accounts-per-ip", steps)
        self.assert_spared("login-surge", steps)

    def test_fifty_sign_ins_an_hour_behind_a_carrier_stop_nobody(self):
        for name in with_limit("login-ip-failures"):
            crowd = Crowd(POLICIES[name], PHONES)
            for at, step in spread(CARRIER_PEOPLE_PER_HOUR, 3600, sign_in):
                crowd.now = crowd.start + at
                self.assertEqual(crowd.visit(**step).verdict, "allow", name)

    @unittest.expectedFailure
    def test_an_office_of_300_signs_in_within_half_an_hour_unchallenged(self):
        # login-ip-burst: 30 in 5 minutes. 200 sign-ins in 30 minutes are 33 in 5.
        self.assert_spared("login-ip-burst", spread(OFFICE_SIGN_INS, OFFICE_RUSH, sign_in))

    @unittest.expectedFailure
    def test_a_class_of_300_signs_in_despite_the_usual_typos(self):
        # login-ip-failures: 10 in 15 minutes, with no min_failure_ratio. 7% of 300 is 21.
        self.assert_spared("login-ip-failures", spread(CLASS_SIGN_INS, CLASS_RUSH, sign_in))


def branches(count, people, one_fails_in=ONE_FAILS_IN):
    """count office addresses, each with this many people on one managed browser signing in within an hour. Typos fall
    at random, with a fixed seed."""
    typo = random.Random(7)
    steps = []
    for i in range(count * people):
        step = dict(mistyped(i), ip=f"198.51.100.{i % count + 1}")
        steps.append((i * 3600 / (count * people), dict(step, status=401 if typo.random() < 1 / one_fails_in else 200)))
    return steps


class ManyBusyAddressTests(SharedAddressCase):
    """login-client-spread compares addresses with a failure to all addresses, so its ratio climbs with the number of
    people behind each one: at 7% typos, an address with 23 sign-ins has an 81% chance of a failure (1 - 0.93 ** 23)."""

    def test_twelve_branches_on_one_browser_build_get_blocked_as_a_password_spray(self):
        for name, data in with_limit("login-client-spread").items():
            with self.subTest(policy=name):
                trip = Crowd(data, PROXY).first("login-client-spread", branches(12, 30))
                self.assertIsNotNone(trip)
                self.assertEqual((trip.decision.verdict, trip.decision.passable), ("block", False))

    def test_twelve_addresses_with_three_sign_ins_each_do_not(self):
        self.assert_spared("login-client-spread", branches(12, 3), PROXY)

    def test_ten_homes_on_the_same_browser_build_are_enough_to_keep_the_branches_from_tripping_it(self):
        homes = [(i * 360 + 1, dict(sign_in(i), person=1000 + i, ip=f"192.0.2.{i + 1}")) for i in range(10)]
        self.assert_spared("login-client-spread", sorted(branches(12, 30) + homes, key=lambda s: s[0]), PROXY)

    @unittest.expectedFailure
    def test_twelve_branches_on_one_browser_build_sign_in(self):
        # login-client-spread: 10 addresses with a failure, and min_failure_ratio 0.8 of addresses, not of attempts.
        self.assert_spared("login-client-spread", branches(12, 30), PROXY)


class ResetAndSignUpTests(SharedAddressCase):
    def test_the_sixth_reset_request_in_an_hour_is_stopped_whoever_asks(self):
        self.pin("reset-ip", spread(10, 3599, reset), 6)

    def test_the_sixth_sign_up_in_an_hour_is_stopped(self):
        self.pin("signup-ip", spread(10, 3599, sign_up), 6)

    def test_on_a_site_with_no_history_the_31st_sign_up_in_an_hour_stops_sign_ups_everywhere(self):
        for name, data in with_limit("signup-surge").items():
            with self.subTest(policy=name):
                crowd = Crowd(data)
                trip = crowd.first("signup-surge", spread(EVENT_PEOPLE, EVENT_RUSH, sign_up))
                self.assertEqual((trip.step, trip.decision.passable), (31, False))
                elsewhere = crowd.visit(500, "signup", ip="198.51.100.77", target="far@example.com")
                self.assertEqual((elsewhere.verdict, elsewhere.limits), ("challenge", ["signup-surge"]))

    def test_the_other_surge_limits_start_at_31_resets_101_codes_and_51_newsletter_sign_ups_an_hour(self):
        subscribe = lambda i: dict(person=i, action="subscribe")  # noqa: E731
        for limit, step, nth in (("reset-surge", reset, 31), ("code-surge", send_code, 101),
                                 ("subscribe-surge", subscribe, 51)):
            for name, data in with_limit(limit).items():
                with self.subTest(limit=limit, policy=name):
                    self.assertEqual(Crowd(data).first(limit, spread(120, 3599, step)).step, nth)

    def test_the_fourth_sign_up_in_a_day_with_no_link_opened_is_stopped(self):
        self.pin("signup-unverified", spread(5, 86000, sign_up), 4)

    def test_two_sign_ups_and_two_resets_an_hour_behind_a_carrier_stop_nobody(self):
        self.assert_spared("signup-ip", spread(CARRIER_PEOPLE_PER_HOUR // 20, 3600, sign_up), PHONES)
        self.assert_spared("reset-ip", spread(CARRIER_PEOPLE_PER_HOUR // 20, 3600, reset), PHONES)

    @unittest.expectedFailure
    def test_ten_people_in_an_office_reset_their_passwords_in_an_hour(self):
        # reset-ip: 5 an hour. The same study saw 2% to 5% of sign-in sessions given up; 5% of 200 people is 10.
        self.assert_spared("reset-ip", spread(OFFICE_SIGN_INS // 20, 3600, reset))

    @unittest.expectedFailure
    def test_a_hundred_people_at_an_event_sign_up(self):
        # signup-ip: 5 an hour.
        self.assert_spared("signup-ip", spread(EVENT_PEOPLE, EVENT_RUSH, sign_up), PHONES)

    @unittest.expectedFailure
    def test_an_event_does_not_stop_sign_ups_for_everyone_else(self):
        # signup-surge: 30 an hour for the whole site, until past weeks average more than 6 an hour.
        self.assert_spared("signup-surge", spread(EVENT_PEOPLE, EVENT_RUSH, sign_up), PHONES)

    @unittest.expectedFailure
    def test_an_event_signs_up_while_verification_links_wait_two_minutes(self):
        # signup-unverified: 3 a day from one address. At 10 a minute, 20 links are waiting at any time.
        sent = spread(EVENT_PEOPLE, EVENT_RUSH, sign_up)
        opened = [(at + 120, dict(person=step["person"], action="verify_email", method="GET", outcome="email_verified"))
                  for at, step in sent]
        self.assert_spared("signup-unverified", sorted(sent + opened, key=lambda s: s[0]), PHONES)


class CodeTests(SharedAddressCase):
    def test_the_fourth_phone_number_in_an_hour_locks_the_address_out_of_every_page(self):
        self.pin("code-numbers-per-ip", spread(6, 3599, send_code), 4, others="challenge")

    def test_the_fourth_code_still_waiting_locks_the_address_out_of_every_page(self):
        self.pin("code-unverified-ip", spread(6, 3599, send_code), 4, others="challenge")

    def test_eleven_codes_waiting_in_one_number_range_challenge_that_range_at_every_address(self):
        for name, data in with_limit("code-unverified-prefix").items():
            with self.subTest(policy=name):
                crowd = Crowd(data)
                trip = crowd.first("code-unverified-prefix", codes(EVENT_PEOPLE, EVENT_RUSH, 60))
                self.assertEqual(trip.decision.action, "send_code")
                self.assertLessEqual(trip.at, 72)  # a little over a minute into the event
                elsewhere = crowd.visit(**dict(send_code(500), ip="198.51.100.77"))
                self.assertEqual((elsewhere.limits, elsewhere.passable), (["code-unverified-prefix"], True))

    def test_the_sixth_code_in_an_hour_is_stopped_even_when_every_one_was_entered(self):
        # One number, so code-numbers-per-ip stays out of it. Each code is entered a minute later.
        steps = [(at, dict(step, keys={"phone": "12125550000"})) for at, step in codes(8, 3500, 60)]
        for name, data in with_limit("code-ip").items():
            with self.subTest(policy=name):
                trip = Crowd(data).first("code-ip", steps)
                self.assertEqual((trip.step, trip.decision.passable), (11, False))  # 5 pairs of steps, then the sixth

    def test_ten_wrong_codes_in_an_hour_lock_the_address_out_of_every_page(self):
        self.pin("verify-ip-failures", spread(12, 3599, lambda i: enter_code(i, "wrong_code")), 11, others="challenge")

    @unittest.expectedFailure
    def test_ten_people_an_hour_behind_a_carrier_get_codes(self):
        # code-numbers-per-ip: 3 numbers an hour. Assumed: 1 in 5 of the 50 people signs in with a code.
        self.assert_spared("code-numbers-per-ip", codes(CARRIER_PEOPLE_PER_HOUR // 5, 3600, 60), PHONES)

    @unittest.expectedFailure
    def test_ten_codes_an_hour_that_are_all_entered_are_sent(self):
        # code-ip: 5 codes an hour, entered or not.
        self.assert_spared("code-ip", codes(CARRIER_PEOPLE_PER_HOUR // 5, 3600, 60), PHONES)

    @unittest.expectedFailure
    def test_a_hundred_people_at_an_event_get_codes_that_each_take_a_minute_to_enter(self):
        # code-unverified-ip: 3 waiting codes. At 10 a minute, 10 are waiting at any time.
        self.assert_spared("code-unverified-ip", codes(EVENT_PEOPLE, EVENT_RUSH, 60), PHONES)

    @unittest.expectedFailure
    def test_an_event_where_everyone_has_a_local_number_gets_its_codes(self):
        # code-unverified-prefix: 10 waiting codes in one number range, when they are 80% of those sent there.
        self.assert_spared("code-unverified-prefix", codes(EVENT_PEOPLE, EVENT_RUSH, 60), PHONES)


class PageTests(SharedAddressCase):
    def test_four_browsers_that_each_miss_one_page_in_an_hour_lock_the_address_out(self):
        self.pin("many-tools", spread(8, 3599, missing), 5, others="challenge", setups=PHONES)

    def test_the_missing_page_lockout_lasts_a_day_and_no_pass_lifts_it(self):
        crowd = Crowd(POLICIES["basic"], PHONES)
        trip = crowd.first("many-tools", spread(8, 3599, missing))
        crowd.now = crowd.start + trip.at + 86399
        d = crowd.home()
        self.assertEqual((d.verdict, d.passable), ("challenge", False))
        crowd.now += 2
        self.assertEqual(crowd.home().verdict, "allow")

    def test_a_proxy_that_shows_one_browser_for_everyone_never_trips_the_many_tools_limit(self):
        self.assert_spared("many-tools", spread(19, 3599, missing), PROXY)

    def test_twenty_missing_pages_in_ten_minutes_lock_the_address_out_for_an_hour(self):
        self.pin("not-found-spray", spread(25, 599, missing), 21, others="challenge", setups=PROXY)

    def test_the_121st_request_in_a_minute_is_challenged_and_a_pass_lifts_it(self):
        steps = spread(150, 59, lambda i: dict(person=i, path="/", method="GET"))
        self.pin("ip-rate", steps, 121, passable=True, others="challenge")

    def test_a_browser_that_loads_130_images_in_a_minute_is_left_alone(self):
        # An image host of its own, as a news site has: 130 images a minute count as 26 requests. So do four such
        # browsers on one address, at 104, with room for 16 pages.
        for people in (1, 4):
            self.assert_spared("ip-rate", spread(130 * people, 59, lambda i: dict(
                person=i % people, path=f"/photos/{i}.jpg", method="GET")), policies={"basic": POLICIES["basic"]})

    def test_the_601st_page_asset_in_a_minute_is_challenged_and_a_pass_lifts_it(self):
        steps = spread(700, 59, lambda i: dict(person=i, path=f"/static/{i}.png", method="GET"))
        self.pin("ip-rate", steps, 601, passable=True, others="challenge")

    def test_an_address_can_open_thirteen_pages_a_minute_that_load_40_assets_each(self):
        def load(i):
            return dict(person=i // 41, path=f"/static/{i % 41}.js" if i % 41 else "/", method="GET")
        # The 14th page is the 14 + 520 / 5 = 118th request, and its 11th asset the first over 120.
        self.assertEqual(Crowd(POLICIES["basic"]).first("ip-rate", spread(14 * 41, 59, load)).step, 13 * 41 + 12)

    def test_a_flood_of_pages_dressed_as_assets_gets_no_discount(self):
        for path in ("/login.php/{}.png", "/{}.json", "/login;{}.png", "/login%3f{}.png", "/cgi-bin/search/{}.png",
                     "/login%00{}.png", "/a.png/..%2flogin{}", "/login/..%2f{}.png"):
            with self.subTest(path=path):
                steps = spread(150, 59, lambda i: dict(person=0, path=path.format(i), method="GET"))
                self.assertEqual(Crowd(POLICIES["basic"]).first("ip-rate", steps).step, 121)

    def test_a_route_with_free_text_in_its_path_gives_the_asset_rate_until_it_has_a_limit_of_its_own(self):
        # The path can't tell a search for "1.png" from an image, so one sender gets 600 of these pages a minute.
        def flood(path):
            return spread(700, 59, lambda i: dict(person=0, path=path.format(i), method="GET"))
        for path, step in (("/find/{}", 121), ("/find/{}.png", 601), ("/users/{}/x.png", 601), ("/find.png", 601)):
            with self.subTest(path=path):
                self.assertEqual(Crowd(POLICIES["basic"]).first("ip-rate", flood(path)).step, step)
        # The store template names /search and limits it: 60 a minute, whatever the path ends in.
        for path in ("/search/{}", "/search/{}.png"):
            with self.subTest(path=path):
                self.assertEqual(Crowd(POLICIES["store"]).first("search-ip", flood(path)).step, 61)

    def test_pages_dressed_as_assets_that_the_app_does_not_have_trip_the_missing_page_limit(self):
        steps = spread(30, 59, lambda i: dict(person=0, path=f"/login{i}.png", method="GET", status=404))
        self.pin("not-found-spray", steps, 21, others="challenge")

    def test_an_outage_stops_the_address_once_half_its_answers_in_ten_minutes_are_errors(self):
        # 10 requests a minute: 10 good minutes, then errors. The errors reach half of the last 10 minutes after 5.
        steps = spread(200, 1200, lambda i: dict(person=i, path="/", method="GET", status=200 if i < 100 else 503))
        for name, data in with_limit("server-error-spray").items():
            with self.subTest(policy=name):
                trip = Crowd(data).first("server-error-spray", steps)
                self.assertEqual((trip.step, trip.decision.passable), (151, False))

    @unittest.expectedFailure
    def test_five_people_an_hour_behind_a_carrier_follow_an_old_link(self):
        # many-tools: 4 browser setups with a missing page in an hour. Assumed: 1 in 10 of the 50 people meets one.
        steps = spread(CARRIER_PEOPLE_PER_HOUR // 10, 3600, missing) + [(3599, dict(path="/", method="GET"))]
        self.assert_spared("many-tools", steps, PHONES)

    @unittest.expectedFailure
    def test_thirty_people_in_an_office_use_the_app_at_the_same_time(self):
        # ip-rate: 120 a minute. Assumed: 1 in 10 of 300 people is active in a given minute, with 6 requests each.
        self.assert_spared("ip-rate", spread(300 // 10 * 6, 60, lambda i: dict(person=i % 30, path="/", method="GET")))


class MoneyTests(SharedAddressCase):
    def test_after_four_declined_cards_in_an_hour_the_address_is_blocked_from_every_page(self):
        self.pin("checkout-cards-per-ip", spread(6, 3599, declined), 5, verdict="block", others="block")

    def test_after_five_declines_of_any_card_in_an_hour_the_address_is_locked_out(self):
        steps = [(at, dict(step, learned={"card": f"card-{i % 3}"}, person=i))
                 for i, (at, step) in enumerate(spread(8, 3599, declined))]
        self.pin("checkout-ip-declines", steps, 6, others="challenge")

    def test_with_one_card_in_ten_declined_the_41st_payment_in_an_hour_blocks_the_address(self):
        self.pin("checkout-cards-per-ip", spread(60, 3599, pay), 41, verdict="block", others="block")

    def test_the_sixteenth_unpaid_hold_in_an_hour_locks_the_address_out(self):
        self.pin("reserve-ip-unbought", spread(20, 3599, hold), 16, others="challenge")

    def test_ten_wrong_coupons_in_an_hour_lock_the_address_out(self):
        steps = spread(12, 3599, lambda i: dict(person=i, action="redeem", outcome="invalid_code",
                                                keys={"code": f"code-{i}"}))
        self.pin("redeem-ip-invalid", steps, 11, others="challenge")

    def test_four_transfers_in_two_seconds_lock_the_address_out(self):
        self.pin("transfer-race", spread(5, 1.9, lambda i: dict(person=i, action="transfer")), 4, others="challenge")

    def test_the_101st_record_in_ten_minutes_locks_the_address_out(self):
        steps = spread(120, 599, lambda i: dict(person=i // 4, path=f"/statements/{i + 1}", method="GET"))
        self.pin("record-harvest", steps, 101, others="challenge")

    @unittest.expectedFailure
    def test_sixty_people_on_a_campus_buy_tickets_in_an_hour(self):
        # checkout-cards-per-ip: 4 declined cards an hour, and a block. Assumed: 60 buyers, and 1 card in 10 declined.
        self.assert_spared("checkout-cards-per-ip", spread(60, 3600, pay))

    @unittest.expectedFailure
    def test_forty_people_on_a_campus_hold_a_seat_and_most_change_their_minds(self):
        # reserve-ip-unbought: 15 an hour. Online stores publish an average of 70% of carts abandoned.
        steps = []
        for at, step in spread(40, 3600, hold):
            steps.append((at, step))
            if step["person"] % 10 < 3:
                outcome = {"store": "purchased", "bookings": "booked"}
                steps.append((at + 60, dict(person=step["person"], action="checkout", outcome=outcome)))
        for name in with_limit("reserve-ip-unbought"):
            mine = [(at, dict(s, outcome=s["outcome"][name]) if "outcome" in s else s) for at, s in steps]
            self.assert_spared("reserve-ip-unbought", mine, policies={name: POLICIES[name]})


class OtherFormTests(SharedAddressCase):
    """Limits on forms and pages that people use less often. Each pins the first request that trips."""

    def form(self, action, **extra):
        return lambda i: {"person": i, "action": action, "target": f"person{i}@example.com", **extra}

    def test_the_fourth_contact_message_in_ten_minutes_is_challenged(self):
        self.pin("contact-ip", spread(5, 599, self.form("contact")), 4, passable=True)

    def test_the_eleventh_comment_or_listing_in_ten_minutes_is_challenged(self):
        self.pin("comment-ip", spread(12, 599, self.form("comment")), 11, passable=True)
        self.pin("listing-ip", spread(12, 599, self.form("listing")), 11, passable=True)

    def test_the_fourth_newsletter_sign_up_in_an_hour_is_stopped(self):
        self.pin("subscribe-ip", spread(5, 3599, self.form("subscribe")), 4)

    def test_the_eleventh_export_in_an_hour_is_stopped(self):
        self.pin("export-ip", spread(12, 3599, self.form("export")), 11)

    def test_the_61st_search_in_a_minute_is_challenged(self):
        self.pin("search-ip", spread(70, 59, self.form("search", method="GET")), 61, passable=True)

    def test_the_301st_page_of_a_catalog_in_ten_minutes_challenges_every_page_for_the_address(self):
        for name, data in with_limit("browse-pages-per-ip").items():
            with self.subTest(policy=name):
                crowd = Crowd(data)
                prefix = crowd.path("browse")
                steps = spread(310, 599, lambda i: dict(person=i, path=f"{prefix}item-{i}", method="GET"))
                trip = crowd.first("browse-pages-per-ip", steps)
                self.assertEqual((trip.step, trip.decision.passable), (301, True))
                self.assertEqual(crowd.home().verdict, "challenge")

    def test_the_21st_item_reviewed_in_a_day_is_stopped(self):
        for name, data in with_limit("review-items-per-ip").items():
            with self.subTest(policy=name):
                crowd = Crowd(data)
                prefix = crowd.path("review")
                steps = spread(25, 86000, lambda i: dict(person=i, path=f"{prefix}/{1000 + i}"))
                trip = crowd.first("review-items-per-ip", steps)
                self.assertEqual((trip.step, trip.decision.passable), (21, False))

    def test_the_41st_recipient_and_the_51st_invitation_in_an_hour_lock_the_address_out(self):
        message = lambda i: dict(person=i, action="message", keys={"recipient": f"user-{i}"})  # noqa: E731
        self.pin("message-recipients-per-ip", spread(45, 3599, message), 41, others="challenge")
        self.pin("invite-ip", spread(55, 3599, self.form("invite")), 51, others="challenge")


class OneBadNeighborTests(SharedAddressCase):
    """What the rest of the address gets when one or two devices behind it misbehave."""

    DECOY = dict(path="/admin-backup/", method="GET", status=404)

    def old_key(self, seconds):
        script = {"User-Agent": "acme-sync/1.0", "Accept": "*/*"}
        return spread(21, seconds, lambda i: dict(person=0, path="/api/v1/items", method="GET", status=401,
                                                  headers=script, keys={"api_key": "old-key"}))

    def test_a_script_with_an_old_key_gets_its_whole_office_blocked_after_twenty_tries(self):
        self.pin("api-bad-keys", self.old_key(599), 21, verdict="block", others="block")

    def test_one_caught_device_leaves_its_neighbors_a_challenge_they_can_pass(self):
        for name, data in POLICIES.items():
            with self.subTest(policy=name):
                crowd = Crowd(data, PHONES)
                crowd.visit(0, **self.DECOY)
                d = crowd.home(1)
                self.assertEqual((d.verdict, d.passable), ("challenge", True))

    def test_two_caught_devices_block_everyone_at_the_address_for_a_day(self):
        crowd = Crowd(POLICIES["basic"], PHONES)
        crowd.visit(0, **self.DECOY)
        crowd.visit(1, **self.DECOY)
        crowd.now += 86399
        self.assertEqual(crowd.home(2).verdict, "block")
        crowd.now += 2
        self.assertEqual(crowd.home(2).verdict, "allow")

    def test_attacks_from_two_devices_that_go_on_for_hours_dont_block_their_neighbors_for_longer(self):
        # Each device sends an attack a minute. The longer they go on, the longer their own block gets, and the longer
        # their neighbors meet a challenge, but the block that nobody at the address can pass ends within the hour.
        for name, data in POLICIES.items():
            with self.subTest(policy=name):
                crowd = Crowd(data, PHONES, mode="enforce")
                crowd.first("nothing", [(60 * minute + 20 * device, dict(
                    person=device, path="/items", method="GET", query="id=1%27+OR+1=1--")) for minute in range(180)
                    for device in (0, 1)])
                last = crowd.now
                seen = []
                for hours in (0, .99, 1.01, 3.9, 4.01):
                    crowd.now = last + hours * 3600
                    d = crowd.home(2)
                    seen.append((d.verdict, d.passable, crowd.home(1).verdict))
                self.assertEqual(seen, [("block", False, "block")] * 2 + [("challenge", True, "block")] * 2
                                 + [("allow", False, "allow")])

    def test_a_crowds_own_flags_lengthen_a_later_block_on_everyone(self):
        # As the doc says: an hour with no flag before, 4 after one early rush, 16 after two, and an hour with factor 1.
        for rushes, repeat, hours in ((0, {}, 1), (1, {}, 4), (2, {}, 16), (2, {"factor": 1}, 1)):
            with self.subTest(rushes=rushes, repeat=repeat):
                crowd = Crowd({**POLICIES["basic"], "repeat_flags": repeat}, PHONES, mode="enforce")
                for day in range(rushes):  # each starts 10 minutes earlier than the one before
                    crowd.first("nothing", [(day * 85800 + at, step) for at, step in spread(31, 299, sign_in)])
                crowd.now += 5 * 3600
                for device in (0, 1):
                    for _ in range(3):
                        crowd.visit(device, path="/items", method="GET", query="id=1%27+OR+1=1--")
                last = crowd.now
                crowd.now = last + hours * 3600 - 60
                self.assertEqual(crowd.home(2).verdict, "block")
                crowd.now = last + hours * 3600
                self.assertNotEqual(crowd.home(2).verdict, "block")

    def test_one_caught_device_behind_a_one_browser_proxy_blocks_everyone_there(self):
        crowd = Crowd(POLICIES["basic"], PROXY)
        crowd.visit(0, **self.DECOY)
        self.assertEqual(crowd.home(1).verdict, "block")

    @unittest.expectedFailure
    def test_an_office_keeps_working_while_one_script_retries_an_old_key(self):
        # api-bad-keys: 20 in 10 minutes blocks the address on every route, not only the API.
        crowd = Crowd(POLICIES["saas"])
        crowd.first("api-bad-keys", self.old_key(599))
        self.assertEqual(crowd.home().verdict, "allow")

    @unittest.expectedFailure
    def test_two_caught_devices_leave_a_carriers_other_customers_a_challenge_they_can_pass(self):
        # address_flag_verdict is challenge, but a second client caught on the address turns it into a block.
        crowd = Crowd(POLICIES["basic"], PHONES)
        crowd.visit(0, **self.DECOY)
        crowd.visit(1, **self.DECOY)
        self.assertEqual(crowd.home(2).verdict, "challenge")


class IPv6Tests(SharedAddressCase):
    """One person whose privacy addresses change inside one /64."""

    @staticmethod
    def address(i):
        return f"2001:db8:12:34:{i + 1:x}:{i + 7:x}:9:1"

    def test_a_person_with_a_new_address_on_every_request_is_never_stopped(self):
        for name, data in POLICIES.items():
            crowd = Crowd(data, PHONES[:1])
            for i in range(60):
                crowd.now += 60
                d = crowd.home(0, ip=self.address(i))
                self.assertEqual((d.verdict, d.limits), ("allow", []), name)

    def test_ten_mistyped_passwords_from_ten_addresses_in_one_64_count_as_one_address(self):
        for name, data in with_limit("login-client-spread").items():
            with self.subTest(policy=name):
                crowd = Crowd(data, PHONES[:1])
                for i in range(10):
                    crowd.now += 30
                    d = crowd.visit(0, "login", target="ada@example.com", status=401, ip=self.address(i))
                    self.assertEqual((d.verdict, d.limits), ("allow", []))
                # The eleventh trips the limit for one address. The two that count addresses still see one.
                self.assertEqual(crowd.visit(0, "login", target="ada@example.com", ip=self.address(10)).limits,
                                 ["login-ip-failures"])

    def test_a_pass_earned_on_one_address_works_on_the_next_one_in_the_64(self):
        crowd = Crowd({**POLICIES["basic"], "challenge": {"difficulty": 8}}, PHONES, mode="enforce")
        crowd.visit(0, path="/admin-backup/", method="GET", status=404, ip=self.address(0))
        r = crowd.request(1, "/", "GET", ip=self.address(1))
        self.assertTrue(crowd.engine.decide(r).passable)
        puzzle = crowd.engine.issue_challenge(r)
        passed = crowd.engine.submit_challenge(r, puzzle["token"], solve(puzzle["token"], puzzle["difficulty"]))
        self.assertEqual(crowd.home(1, ip=self.address(2), cookie=f"{PASS_COOKIE}={passed}").verdict, "allow")


class FixTests(SharedAddressCase):
    """The fixes in docs/shared-addresses.md."""

    def test_a_failure_ratio_lets_a_class_sign_in_and_still_stops_one_guesser(self):
        data = changed(POLICIES["basic"], login_ip_failures={"min_failure_ratio": 0.5}, login_ip_burst={"max": 200})
        crowd = Crowd(data)
        for at, step in spread(CLASS_SIGN_INS, CLASS_RUSH, sign_in):
            crowd.now = crowd.start + at
            self.assertEqual(crowd.visit(**step).verdict, "allow")
        self.assertEqual(Crowd(data).first("login-ip-failures", spread(20, 600, mistyped)).step, 11)

    def test_a_client_limit_that_counts_attempts_lets_branches_in_and_still_stops_a_spray(self):
        # With min_distinct, max and min_failure_ratio count attempts, and the addresses are a separate condition.
        data = changed(POLICIES["basic"], login_client_spread={"by": "fingerprint", "distinct": "ip",
                                                               "min_distinct": 10})
        self.assert_spared("login-client-spread", branches(12, 30), PROXY, {"basic": data})
        spray = spread(20, 600, lambda i: dict(mistyped(i), ip=f"198.51.100.{i + 1}"))
        self.assertEqual(Crowd(data, PROXY).first("login-client-spread", spray).step, 11)

    def test_a_ratio_on_declines_lets_a_campus_buy_and_still_stops_a_card_tester(self):
        ratio = {"min_failure_ratio": 0.5}
        data = changed(POLICIES["bookings"], checkout_cards_per_ip=ratio, checkout_ip_declines=ratio)
        for limit, nth in (("checkout-cards-per-ip", 5), ("checkout-ip-declines", 6)):
            self.assert_spared(limit, spread(60, 3600, pay), policies={"bookings": data})
            self.assertEqual(Crowd(data).first(limit, spread(8, 600, declined)).step, nth)

    def test_a_ratio_on_unpaid_holds_expects_most_people_to_leave_and_still_stops_a_hoarder(self):
        data = changed(POLICIES["bookings"], reserve_ip_unbought={"min_unconfirmed_ratio": 0.9})
        steps = [step for at, step in spread(40, 3600, hold)
                 for step in [(at, step)] + ([(at + 60, dict(person=step["person"], action="checkout",
                                                             outcome="booked"))] if step["person"] % 10 < 3 else [])]
        self.assert_spared("reserve-ip-unbought", steps, policies={"bookings": data})
        self.assertEqual(Crowd(data).first("reserve-ip-unbought", spread(20, 600, hold)).step, 16)

    def test_without_a_flag_an_old_key_is_stopped_on_the_api_only(self):
        crowd = Crowd(changed(POLICIES["saas"], api_bad_keys={"flag_ttl": 0}))
        steps = spread(21, 599, lambda i: dict(path="/api/v1/items", status=401, keys={"api_key": "old-key"}))
        self.assertEqual(crowd.first("api-bad-keys", steps).step, 21)
        self.assertEqual(crowd.home().verdict, "allow")

    def test_higher_code_limits_with_a_ratio_serve_an_event_and_still_stop_codes_nobody_enters(self):
        data = changed(POLICIES["store"], code_ip={"max": 200}, code_numbers_per_ip={"max": 200},
                       code_unverified_ip={"max": 20, "min_unconfirmed_ratio": 0.8},
                       code_unverified_prefix={"max": 20})
        crowd = Crowd(data, PHONES)
        for at, step in codes(EVENT_PEOPLE, EVENT_RUSH, 60):
            crowd.now = crowd.start + at
            self.assertEqual(crowd.visit(**step).verdict, "allow")
        self.assertEqual(Crowd(data).first("code-unverified-ip", spread(50, 600, send_code)).step, 21)

    def test_a_higher_reset_limit_still_protects_one_account(self):
        data = changed(POLICIES["basic"], reset_ip={"max": 30})
        self.assert_spared("reset-ip", spread(OFFICE_SIGN_INS // 20, 3600, reset), policies={"basic": data})
        trip = Crowd(data).first("reset-account", spread(6, 600, lambda i: reset(0)))
        self.assertEqual(trip.step, 4)

    def test_a_passable_limit_lets_people_through_once_they_solve_the_puzzle(self):
        data = {**changed(POLICIES["basic"], signup_ip={"passable": True}), "challenge": {"difficulty": 8}}
        crowd = Crowd(data, PHONES, mode="enforce")
        for i in range(5):
            crowd.visit(**sign_up(i))
        r = crowd.request(5, crowd.path("signup"))
        self.assertTrue(crowd.engine.decide(r).passable)
        puzzle = crowd.engine.issue_challenge(r)
        passed = crowd.engine.submit_challenge(r, puzzle["token"], solve(puzzle["token"], puzzle["difficulty"]))
        self.assertEqual(crowd.visit(**sign_up(5), cookie=f"{PASS_COOKIE}={passed}").verdict, "allow")

    def test_missing_pages_without_a_flag_stop_the_address_for_at_most_an_hour(self):
        data = changed(POLICIES["basic"], many_tools={"passable": True, "flag_ttl": 0})
        crowd = Crowd(data, PHONES)
        trip = crowd.first("many-tools", spread(8, 3599, missing))
        self.assertTrue(trip.decision.passable)
        crowd.now += 3601
        self.assertEqual(crowd.home().verdict, "allow")

    def test_trusted_networks_skip_every_check_attacks_included(self):
        crowd = Crowd({**POLICIES["basic"], "trusted_networks": ["203.0.113.0/28"]})
        self.assertIsNone(crowd.first("login-ip-burst", spread(CLASS_SIGN_INS, CLASS_RUSH, sign_in)))
        self.assertEqual(crowd.visit(path="/.env", method="GET", status=404).verdict, "allow")

    def test_allow_networks_on_a_persons_route_changes_nothing(self):
        data = dict(POLICIES["basic"])
        data["routes"] = [{**route, "allow_networks": ["203.0.113.0/28"]} if route.get("action") == "login" else route
                          for route in data["routes"]]
        self.assertEqual(Crowd(data).first("login-ip-burst", spread(40, 299, sign_in)).step, 31)

    def test_a_machine_route_skips_the_address_limits_every_page_has(self):
        crowd = Crowd(POLICIES["wallet"])
        calls = spread(300, 60, lambda i: dict(path="/webhooks/payments/", ip="192.0.2.20", status=404))
        self.assertIsNone(crowd.first("ip-rate", calls))
        self.assertEqual(crowd.visit(path="/webhooks/payments/", ip="192.0.2.20").verdict, "allow")

    def test_a_surge_limit_that_spares_recent_successes_leaves_known_addresses_alone(self):
        data = changed(POLICIES["basic"], signup_surge={"passable": True, "spare": {"within": 86400}},
                       signup_ip={"max": 200})
        crowd = Crowd(data, PHONES)
        crowd.home()  # someone at the address had a success on the site today
        for at, step in spread(EVENT_PEOPLE, EVENT_RUSH, sign_up):
            crowd.now = crowd.start + at
            self.assertEqual(crowd.visit(**step).verdict, "allow")
        self.assertEqual(crowd.visit(500, "signup", ip="198.51.100.77").limits, ["signup-surge"])


if __name__ == "__main__":
    unittest.main()
