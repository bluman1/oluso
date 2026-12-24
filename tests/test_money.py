import io
import json
import os
import random
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import date, datetime, timezone
from decimal import Decimal
from unittest import mock
from zoneinfo import ZoneInfo

from oluso import money

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLE_RULES = os.path.join(ROOT, "examples", "money.example.json")

MINUTE, HOUR, DAY = 60.0, 3600.0, 86400.0
NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc).timestamp()
FLOORS = {"dormant_floor": 50_000, "fast_out_floor": 20_000, "uncovered_slack": 1_000}


class RecordTests(unittest.TestCase):
    def test_a_movement_keeps_what_the_app_said(self):
        m = money.Movement("p1", "w1", "payout", 500, NOW, destination=" acct ", succeeded=False)
        self.assertEqual((m.id, m.wallet, m.kind, m.amount, m.time, m.succeeded),
                         ("p1", "w1", "payout", 500, NOW, False))
        self.assertEqual(m.destination, "acct")  # stray spaces don't make a second account

    def test_bad_movements_are_refused(self):
        good = {"id": "d1", "wallet": "w1", "kind": "deposit", "amount": 500, "time": NOW}
        money.Movement(**good)
        for field, bad in (("id", ""), ("id", None), ("id", 1.5), ("wallet", ""), ("wallet", True), ("kind", "refund"),
                           ("kind", []), ("amount", 0), ("amount", -5), ("amount", 5.0), ("amount", True),
                           ("amount", "5"), ("time", "today"), ("time", float("nan")), ("time", -1), ("time", True),
                           ("destination", 123), ("succeeded", "yes")):
            with self.subTest(field=field, bad=bad), self.assertRaisesRegex(ValueError, field):
                money.Movement(**{**good, field: bad})

    def test_a_time_in_milliseconds_is_refused(self):
        with self.assertRaisesRegex(ValueError, "seconds"):
            money.Movement("d1", "w1", "deposit", 500, NOW * 1000)

    def test_a_deposit_that_failed_is_refused(self):
        with self.assertRaisesRegex(ValueError, "succeeded"):
            money.Movement("d1", "w1", "deposit", 500, NOW, succeeded=False)

    def test_bad_balance_changes_are_refused(self):
        money.BalanceChange("w1", NOW, -500)
        for args in (("", NOW, -500), ("w1", None, -500), ("w1", NOW, -5.0), ("w1", NOW, True)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                money.BalanceChange(*args)


class RulesTests(unittest.TestCase):
    def refused(self, pattern, **fields):
        with self.assertRaisesRegex(money.MoneyRulesError, pattern):
            money.load_rules({**FLOORS, **fields})

    def test_defaults(self):
        rules = money.load_rules(FLOORS)
        self.assertEqual((rules.dormant_days, rules.fast_out_hours, rules.fast_out_share), (90, 24, 0.8))
        self.assertEqual((rules.shared_account_wallets, rules.shared_account_days), (5, 30))
        self.assertEqual((rules.uncovered_edge_minutes, rules.disabled), (15, ()))
        self.assertTrue(all(rules.enabled(rule) for rule in money.RULES))

    def test_amounts_have_no_default(self):
        for name in FLOORS:
            with self.subTest(name=name), self.assertRaisesRegex(money.MoneyRulesError, f"{name} is required"):
                money.load_rules({k: v for k, v in FLOORS.items() if k != name})

    def test_a_rule_that_is_off_needs_no_amount(self):
        rules = money.load_rules({"fast_out_floor": 5, "disabled": ["dormant_deposit", "uncovered_payout"]})
        self.assertFalse(rules.enabled("dormant_deposit"))
        self.assertTrue(rules.enabled("fast_cash_out"))

    def test_unknown_fields_and_rules_are_refused(self):
        self.refused("unknown field dormant_day", dormant_day=3)
        self.refused("disabled", disabled=["dormant"])
        self.refused("disabled", disabled="dormant_deposit")
        self.refused("disabled", disabled=[["dormant_deposit"]])

    def test_bad_values_are_refused(self):
        for name in ("dormant_floor", "fast_out_floor", "dormant_days", "fast_out_hours", "shared_account_wallets",
                     "shared_account_days"):
            for bad in (0, -1, 2.5, "5", True):
                with self.subTest(name=name, bad=bad):
                    self.refused(name, **{name: bad})
        for name in ("uncovered_slack", "uncovered_edge_minutes"):
            money.load_rules({**FLOORS, name: 0})
            for bad in (-1, 2.5, True):
                with self.subTest(name=name, bad=bad):
                    self.refused(name, **{name: bad})
        for bad in (0, 1.01, -0.5, "0.8", True, float("nan")):
            with self.subTest(share=bad):
                self.refused("fast_out_share", fast_out_share=bad)
        self.refused("description", description=5)

    def test_the_dataclass_checks_itself(self):
        with self.assertRaises(money.MoneyRulesError):
            money.MoneyRules(**{**FLOORS, "dormant_days": 0})

    def test_files(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "rules.json")
            with self.assertRaisesRegex(money.MoneyRulesError, "can't read"):
                money.load_rules(path)
            for text, pattern in (("{", "can't read"), ("[]", "JSON object")):
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text)
                with self.assertRaisesRegex(money.MoneyRulesError, pattern):
                    money.load_rules(path)
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({**FLOORS, "description": "ours", "dormant_days": 60}, fh)
            self.assertEqual(money.load_rules(path).dormant_days, 60)

    def test_the_shipped_example_loads(self):
        rules = money.load_rules(EXAMPLE_RULES)
        self.assertEqual(rules.disabled, ())


class PlainLedger:
    """The ledger protocol written the slow, obvious way, to check MemoryLedger against."""

    def __init__(self):
        self.rows, self.changes, self.opened_at = [], [], {}

    def add(self, movement):
        self.rows.append(movement)

    def add_balance_change(self, change):
        self.changes.append(change)

    def open_wallet(self, wallet, time):
        self.opened_at[wallet] = time

    def opened(self, wallet):
        return self.opened_at.get(wallet)

    def last_activity(self, wallet, before):
        return max((m.time for m in self.rows if m.wallet == wallet and m.time < before), default=None)

    def deposited(self, wallet, start, end):
        return sum(m.amount for m in self.rows
                   if m.wallet == wallet and m.kind == "deposit" and start <= m.time <= end)

    def _earlier(self, payout, start):
        own = next((i for i, m in enumerate(self.rows) if (m.kind, m.id) == (payout.kind, payout.id)), len(self.rows))
        return [m for i, m in enumerate(self.rows) if m.kind == "payout" and m.time >= start
                and (m.time, i) < (payout.time, own)]

    def paid_out_before(self, payout, start):
        return sum(m.amount for m in self._earlier(payout, start) if m.wallet == payout.wallet)

    def other_wallets(self, payout, start):
        return len({m.wallet for m in self._earlier(payout, start)
                    if m.destination == payout.destination and m.wallet != payout.wallet})

    def payouts_between(self, start, end):
        out = {}
        for m in self.rows:
            if m.kind == "payout" and m.succeeded and start <= m.time < end:
                total, count = out.get(m.wallet, (0, 0))
                out[m.wallet] = (total + m.amount, count + 1)
        return out

    def balance_falls(self, wallets, start, end):
        out = {}
        for c in self.changes:
            if c.wallet in wallets and c.change < 0 and start <= c.time < end:
                out[c.wallet] = out.get(c.wallet, 0) - c.change
        return out


class WatchTestCase(unittest.TestCase):
    def setUp(self):
        self.ids = 0
        self.use(FLOORS)

    def use(self, rules, **options):
        self.ledger = money.MemoryLedger()
        self.watcher = money.MoneyWatcher(money.load_rules(rules), self.ledger, **options)

    def move(self, kind, wallet, amount, when, **extra):
        self.ids += 1
        return money.Movement(self.ids, wallet, kind, amount, when, **extra)

    def deposit(self, wallet, amount, when):
        return self.watcher.record(self.move("deposit", wallet, amount, when))

    def payout(self, wallet, amount, when, destination="acct", **extra):
        return self.watcher.record(self.move("payout", wallet, amount, when, destination=destination, **extra))

    def other(self, wallet, amount, when):
        return self.watcher.record(self.move("other", wallet, amount, when))


class DormantDepositTests(WatchTestCase):
    def test_a_large_deposit_after_ninety_quiet_days_is_flagged(self):
        self.ledger.open_wallet("w", NOW - 400 * DAY)
        self.other("w", 100, NOW - 120 * DAY)
        [flag] = self.deposit("w", 50_000, NOW - HOUR)
        self.assertEqual((flag.rule, flag.wallet, flag.movement_id, flag.amount, flag.time),
                         ("dormant_deposit", "w", self.ids, 50_000, NOW - HOUR))
        self.assertEqual(flag.details, {"idle_days": 119, "earlier_activity": 1})

    def test_any_reported_movement_keeps_a_wallet_awake(self):
        self.ledger.open_wallet("w", NOW - 400 * DAY)
        self.payout("w", 500, NOW - 10 * DAY, succeeded=False)
        self.assertEqual(self.deposit("w", 80_000, NOW), [])

    def test_the_floor_and_the_day_count_are_inclusive(self):
        for wallet, amount, quiet, flags in (("a", 49_999, 200 * DAY, 0), ("b", 50_000, 90 * DAY, 1),
                                             ("c", 50_000, 90 * DAY - 1, 0)):
            self.ledger.open_wallet(wallet, NOW - quiet)
            self.assertEqual(len(self.deposit(wallet, amount, NOW)), flags, wallet)

    def test_a_wallet_with_no_movements_counts_from_the_day_it_opened(self):
        self.ledger.open_wallet("young", NOW - 20 * DAY)
        self.ledger.open_wallet("old", NOW - 200 * DAY)
        self.assertEqual(self.deposit("young", 70_000, NOW), [])
        [flag] = self.deposit("old", 70_000, NOW)
        self.assertEqual(flag.details, {"idle_days": 200, "earlier_activity": 0})

    def test_a_wallet_of_unknown_age_is_not_called_quiet(self):
        self.assertEqual(self.deposit("w", 70_000, NOW), [])
        [flag] = self.deposit("w", 70_000, NOW + 90 * DAY)
        self.assertEqual(flag.details["idle_days"], 90)

    def test_two_deposits_at_the_same_time_do_not_wake_the_wallet_for_each_other(self):
        self.ledger.open_wallet("w", NOW - 200 * DAY)
        self.assertEqual([len(self.deposit("w", 70_000, NOW)) for _ in range(2)], [1, 1])


class FastCashOutTests(WatchTestCase):
    def test_only_the_payout_that_crosses_the_line_is_flagged(self):
        self.deposit("w", 30_000, NOW - 5 * HOUR)
        self.assertEqual(self.payout("w", 10_000, NOW - 4 * HOUR), [])
        [flag] = self.payout("w", 15_000, NOW - 3 * HOUR)
        self.assertEqual((flag.rule, flag.movement_id, flag.amount), ("fast_cash_out", self.ids, 15_000))
        self.assertEqual(flag.details, {"deposited": 30_000, "paid_out": 25_000})
        self.assertEqual(self.payout("w", 4_000, NOW - 2 * HOUR), [])

    def test_the_share_is_exact(self):
        # In floating point, 0.07 of 20,000 is a hair above 1,400.
        self.assertGreater(20_000 * 0.07, 1_400)
        self.use({**FLOORS, "fast_out_share": 0.07})
        self.deposit("w", 20_000, NOW - HOUR)
        self.assertEqual(self.payout("w", 1_399, NOW - 2), [])
        self.assertEqual(len(self.payout("w", 1, NOW - 1)), 1)

        self.deposit("x", 20_000, NOW - HOUR)
        self.assertEqual(len(self.payout("x", 1_400, NOW)), 1)

    def test_failed_attempts_count(self):
        self.deposit("w", 20_000, NOW - 5 * HOUR)
        self.assertEqual(len(self.payout("w", 16_000, NOW - 4 * HOUR, succeeded=False)), 1)

    def test_the_window_includes_its_first_moment_and_nothing_older(self):
        self.deposit("old", 30_000, NOW - DAY - 1)
        self.assertEqual(self.payout("old", 30_000, NOW), [])
        self.deposit("edge", 30_000, NOW - DAY)
        self.assertEqual(len(self.payout("edge", 30_000, NOW)), 1)

    def test_payouts_older_than_the_window_do_not_count(self):
        self.deposit("w", 30_000, NOW - 2 * HOUR)
        self.payout("w", 20_000, NOW - DAY - 1)
        self.assertEqual(self.payout("w", 10_000, NOW), [])

    def test_deposits_under_the_floor_are_ignored(self):
        self.deposit("w", 19_999, NOW - 5 * HOUR)
        self.assertEqual(self.payout("w", 19_999, NOW), [])

    def test_payouts_at_the_same_time_count_in_the_order_recorded(self):
        self.deposit("w", 30_000, NOW - HOUR)
        self.assertEqual([len(self.payout("w", 12_000, NOW)) for _ in range(3)], [0, 1, 0])

    def test_a_deposit_at_the_same_time_as_the_payout_counts(self):
        self.deposit("w", 30_000, NOW)
        self.assertEqual(len(self.payout("w", 30_000, NOW)), 1)

    def test_other_movements_are_not_deposits_or_payouts(self):
        self.other("w", 30_000, NOW - HOUR)
        self.assertEqual(self.payout("w", 30_000, NOW), [])


class SharedPayoutAccountTests(WatchTestCase):
    def test_the_payout_after_five_other_wallets_is_flagged(self):
        for i in range(5):
            self.assertEqual(self.payout(f"w{i}", 1_000, NOW - (25 - i) * DAY, destination=" acct "), [])
        [flag] = self.payout("w", 1_000, NOW)
        self.assertEqual((flag.rule, flag.wallet, flag.movement_id), ("shared_payout_account", "w", self.ids))
        self.assertEqual(flag.details, {"other_wallets": 5})

    def test_four_others_is_fine_however_often_they_pay(self):
        self.payout("old", 1_000, NOW - 30 * DAY - 1)
        for i in range(4):
            self.payout(f"w{i}", 1_000, NOW - 3 * DAY)
            self.payout(f"w{i}", 1_000, NOW - 2 * DAY)
        self.payout("w", 1_000, NOW - DAY)  # the wallet's own payouts don't count
        self.assertEqual(self.payout("w", 1_000, NOW), [])

    def test_the_window_includes_its_first_moment(self):
        for i in range(5):
            self.payout(f"w{i}", 1_000, NOW - 30 * DAY)
        self.assertEqual(len(self.payout("w", 1_000, NOW)), 1)

    def test_other_accounts_and_unknown_accounts_do_not_count(self):
        for i in range(6):
            self.payout(f"w{i}", 1_000, NOW - DAY, destination="acct" if i < 4 else "elsewhere")
            self.assertEqual(self.payout(f"n{i}", 1_000, NOW - DAY, destination=None), [])
        self.assertEqual(self.payout("w", 1_000, NOW), [])


class WatcherTests(WatchTestCase):
    def test_one_payout_can_trip_two_rules(self):
        for i in range(5):
            self.payout(f"w{i}", 1_000, NOW - DAY)
        self.deposit("w", 30_000, NOW - HOUR)
        self.assertEqual([f.rule for f in self.payout("w", 30_000, NOW)], ["fast_cash_out", "shared_payout_account"])

    def test_a_disabled_rule_stays_quiet(self):
        self.use({**FLOORS, "disabled": ["dormant_deposit"]})
        self.ledger.open_wallet("w", NOW - 400 * DAY)
        self.assertEqual(self.deposit("w", 90_000, NOW), [])

    def test_recording_the_same_movement_again_returns_nothing_and_counts_once(self):
        self.ledger.open_wallet("w", NOW - 400 * DAY)
        first = self.move("deposit", "w", 50_000, NOW - HOUR)
        self.assertEqual([len(self.watcher.record(first)) for _ in range(2)], [1, 0])
        self.assertEqual(self.ledger.deposited("w", 0, NOW), 50_000)

    def test_an_id_used_for_another_movement_is_refused(self):
        self.watcher.record(money.Movement("1", "w", "payout", 500, NOW))
        with self.assertRaisesRegex(ValueError, "id"):
            self.watcher.record(money.Movement("1", "w", "payout", 90_000, NOW))
        self.watcher.record(money.Movement("1", "w", "deposit", 500, NOW))  # ids are unique within a kind

    def test_flags_already_stored_are_not_returned_after_a_restart(self):
        self.ledger.open_wallet("w", NOW - 400 * DAY)
        deposit = self.move("deposit", "w", 50_000, NOW)
        [flag] = self.watcher.record(deposit)
        again = money.MoneyWatcher(self.watcher.rules, self.ledger, already_flagged=[flag.key])
        self.assertEqual(again.record(deposit), [])

    def test_the_sink_gets_each_flag_once(self):
        got = []
        self.use(FLOORS, sink=got.append)
        self.ledger.open_wallet("w", NOW - 400 * DAY)
        deposit = self.move("deposit", "w", 50_000, NOW)
        flags = self.watcher.record(deposit)
        self.watcher.record(deposit)
        self.assertEqual((len(got), got), (1, flags))

    def test_a_flag_the_sink_could_not_take_comes_back_on_the_next_try(self):
        sink = mock.Mock(side_effect=[RuntimeError("down"), None])
        self.use(FLOORS, sink=sink)
        self.ledger.open_wallet("w", NOW - 400 * DAY)
        deposit = self.move("deposit", "w", 50_000, NOW)
        with self.assertRaises(RuntimeError):
            self.watcher.record(deposit)
        self.assertEqual(len(self.watcher.record(deposit)), 1)

    def test_a_late_movement_does_not_see_what_happened_after_it(self):
        self.deposit("w", 30_000, NOW)
        self.payout("w", 20_000, NOW + HOUR)
        self.assertEqual(self.payout("w", 24_000, NOW - HOUR), [])  # no deposits by then

    def test_a_ledger_that_already_holds_the_movement_gives_the_same_flags(self):
        # An app's own database usually has the row before the watcher sees it.
        for ledger in (money.MemoryLedger(), PlainLedger()):
            rows = [self.move("deposit", "w", 30_000, NOW - HOUR)]
            rows += [self.move("payout", "w", 12_000, NOW, destination="acct") for _ in range(3)]
            for row in rows:
                ledger.add(row)
            ledger.add = lambda movement: None
            watcher = money.MoneyWatcher(self.watcher.rules, ledger)
            self.assertEqual([len(watcher.record(row)) for row in rows], [0, 0, 1, 0])


class MemoryLedgerTests(unittest.TestCase):
    def test_it_answers_like_the_plain_ledger(self):
        # Coarse times make plenty of ties, and a shuffled part makes movements arrive late.
        for seed in range(30):
            rng = random.Random(seed)
            fast, plain = money.MemoryLedger(), PlainLedger()
            late = 20 if seed % 2 else 0
            rows = [money.Movement(i, rng.randrange(6), rng.choice(("deposit", "payout", "payout", "other")),
                                   rng.randrange(1, 100), float(50 + i // 3 - rng.randint(0, late)),
                                   destination=rng.choice("ab")) for i in range(150)]
            for m in rows:
                if rng.random() < 0.2 and m.kind == "payout":
                    m = money.Movement(m.id, m.wallet, m.kind, m.amount, m.time, m.destination, succeeded=False)
                before = rng.random() < 0.5
                if before:
                    self.compare(fast, plain, m, rng)
                for ledger in (fast, plain):
                    ledger.add(m)
                    ledger.add_balance_change(money.BalanceChange(m.wallet, m.time, 50 - m.amount))
                self.compare(fast, plain, m, rng)
                self.compare(fast, plain, rng.choice(plain.rows), rng)

    def compare(self, fast, plain, m, rng):
        start = m.time - rng.randrange(0, 40)
        asks = [("last_activity", m.wallet, m.time), ("deposited", m.wallet, start, m.time),
                ("payouts_between", start, m.time), ("balance_falls", [0, 1, 2], start, m.time)]
        if m.kind == "payout":
            asks += [("paid_out_before", m, start), ("other_wallets", m, start)]
        for name, *args in asks:
            self.assertEqual(getattr(fast, name)(*args), getattr(plain, name)(*args), (name, args))

    def test_a_payout_that_settles_later_is_updated_in_place(self):
        ledger = money.MemoryLedger()
        ledger.add(money.Movement("p", "w", "payout", 500, NOW, succeeded=False))
        self.assertEqual(ledger.payouts_between(0, NOW + 1), {})
        ledger.add(money.Movement("p", "w", "payout", 500, NOW, succeeded=True))
        self.assertEqual(ledger.payouts_between(0, NOW + 1), {"w": (500, 1)})


class UncoveredPayoutTests(WatchTestCase):
    DAY = date(2026, 12, 19)
    LONDON = ZoneInfo("Europe/London")
    MIDDAY = datetime(2026, 12, 19, 12, 0, tzinfo=LONDON).timestamp()
    START = datetime(2026, 12, 19, 0, 0, tzinfo=LONDON).timestamp()

    def fall(self, wallet, amount, when):
        self.ledger.add_balance_change(money.BalanceChange(wallet, when, -amount))

    def check(self, day=DAY, tz=LONDON):
        return self.watcher.check_day(day, tz)

    def test_a_payout_with_a_matching_fall_is_fine(self):
        self.fall("w", 10_000, self.MIDDAY - 2)
        self.payout("w", 10_000, self.MIDDAY)
        self.assertEqual(self.check(), [])

    def test_a_payout_the_balance_did_not_pay_for_is_flagged(self):
        self.fall("w", 2_000, self.MIDDAY - 2)
        self.payout("w", 2_000, self.MIDDAY)
        self.payout("w", 5_000, self.MIDDAY + 60)
        self.payout("w", 9_000, self.MIDDAY + 120, succeeded=False)
        [flag] = self.check()
        self.assertEqual((flag.rule, flag.wallet, flag.movement_id, flag.amount, flag.time),
                         ("uncovered_payout", "w", "2026-12-19", 5_000, self.START))
        self.assertEqual(flag.details, {"paid_out": 7_000, "balance_fell": 2_000, "payouts": 2})

    def test_a_rise_does_not_hide_a_fall(self):
        self.fall("w", 5_000, self.MIDDAY)
        self.fall("w", -5_000, self.MIDDAY + 60)
        self.payout("w", 5_000, self.MIDDAY)
        self.assertEqual(self.check(), [])

    def test_a_gap_up_to_the_slack_is_fine(self):
        self.payout("w", 1_000, self.MIDDAY)
        self.payout("x", 1_001, self.MIDDAY)
        self.assertEqual([f.wallet for f in self.check()], ["x"])

    def test_falls_just_across_midnight_count(self):
        end = self.START + DAY
        self.fall("w", 4_000, self.START - 15 * MINUTE)
        self.payout("w", 4_000, self.START)
        self.fall("w", 6_000, end + 15 * MINUTE - 1)
        self.payout("w", 6_000, end - 1)
        self.payout("x", 6_000, end)  # the next day's
        self.assertEqual(self.check(), [])

    def test_falls_past_the_edge_do_not_count(self):
        self.fall("w", 4_000, self.START - 15 * MINUTE - 1)
        self.fall("w", 4_000, self.START + DAY + 15 * MINUTE)
        self.payout("w", 4_000, self.MIDDAY)
        self.assertEqual(len(self.check()), 1)

    def test_the_day_follows_the_time_zone(self):
        late = datetime(2026, 12, 19, 23, 30, tzinfo=timezone.utc).timestamp()
        self.payout("w", 5_000, late)
        self.assertEqual(self.check(tz=ZoneInfo("Asia/Tokyo")), [])
        self.assertEqual(len(self.check(date(2026, 12, 20), ZoneInfo("Asia/Tokyo"))), 1)

    def test_a_day_when_the_clocks_change_has_its_real_length(self):
        # London's 25 October 2026 is 25 hours long.
        last_hour = datetime(2026, 10, 25, 23, 30, tzinfo=self.LONDON).timestamp()
        self.payout("w", 5_000, last_hour)
        self.assertEqual(self.check(date(2026, 10, 26)), [])
        self.assertEqual(len(self.check(date(2026, 10, 25))), 1)

    def test_each_day_is_flagged_once(self):
        self.payout("w", 5_000, self.MIDDAY)
        self.payout("w", 5_000, self.MIDDAY - DAY)
        self.assertEqual([len(self.check()) for _ in range(2)], [1, 0])
        self.assertEqual(len(self.check(date(2026, 12, 18))), 1)

    def test_the_rule_can_be_off(self):
        self.use({**FLOORS, "disabled": ["uncovered_payout"]})
        self.payout("w", 5_000, self.MIDDAY)
        self.assertEqual(self.check(), [])


class DatabaseTotalsTests(unittest.TestCase):
    def test_decimal_totals_from_a_database_work(self):
        # Postgres returns the sum of a bigint column as a Decimal.
        ledger = mock.Mock(**{
            "deposited.return_value": Decimal(30_000), "paid_out_before.return_value": Decimal(0),
            "other_wallets.return_value": 0, "payouts_between.return_value": {"w": (Decimal(30_000), 1)},
            "balance_falls.return_value": {"w": Decimal(5_000)}})
        watcher = money.MoneyWatcher(money.load_rules(FLOORS), ledger)
        flags = watcher.record(money.Movement(1, "w", "payout", 30_000, NOW)) + \
            watcher.check_day(date(2026, 12, 20), timezone.utc)
        self.assertEqual([json.loads(json.dumps(f.details)) for f in flags],
                         [{"deposited": 30_000, "paid_out": 30_000},
                          {"paid_out": 30_000, "balance_fell": 5_000, "payouts": 1}])


class CommandLineTests(unittest.TestCase):
    MIDDAY = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc).timestamp()

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name
        self.rules = self.write("rules.json", json.dumps(FLOORS))

    def write(self, name, text):
        path = os.path.join(self.folder, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def events(self, *rows, name="events.jsonl"):
        return self.write(name, "\n".join(r if isinstance(r, str) else json.dumps(r) for r in rows) + "\n")

    def run_main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = money.main([*args])
        return code, out.getvalue(), err.getvalue()

    def report(self, path, *args):
        code, out, err = self.run_main("--rules", self.rules, "--json", path, *args)
        self.assertEqual((code, err), (0, ""))
        return json.loads(out)

    def history(self):
        # Out of order on purpose: the replay sorts by time.
        return self.events(
            {"type": "payout", "id": 1, "wallet": "wallet-a", "amount": 60_000, "time": self.MIDDAY + 60,
             "destination": "hash-1", "succeeded": True},
            {"type": "deposit", "id": 1, "wallet": "wallet-a", "amount": 60_000, "time": self.MIDDAY},
            {"type": "wallet_opened", "wallet": "wallet-a", "time": self.MIDDAY - 200 * DAY},
            {"type": "balance_change", "wallet": "wallet-a", "time": self.MIDDAY + 59, "change": -10_000},
            {"type": "other", "id": "buy-1", "wallet": "wallet-b", "amount": 5, "time": self.MIDDAY - 40 * DAY},
        )

    def test_counts_by_rule_and_month(self):
        report = self.report(self.history())
        self.assertEqual(report["flags"], {"dormant_deposit": 1, "fast_cash_out": 1, "shared_payout_account": 0,
                                           "uncovered_payout": 1})
        self.assertEqual(report["flags_by_month"], {"2026-12": {"dormant_deposit": 1, "fast_cash_out": 1,
                                                                "uncovered_payout": 1}})
        self.assertEqual((report["records"], report["wallets_flagged"], report["skipped_lines"]), (5, 1, 0))

    def test_wallets_appear_only_when_asked(self):
        path = self.history()
        for extra in ([], ["--json"]):
            _, out, _ = self.run_main(path, "--rules", self.rules, *extra)
            for private in ("wallet-a", "wallet-b", "hash-1", "buy-1", "60000"):
                self.assertNotIn(private, out)
            _, out, _ = self.run_main(path, "--rules", self.rules, "--show-wallets", *extra)
            self.assertIn("wallet-a", out)
            self.assertNotIn("wallet-b", out)  # only flagged ones

    def test_the_text_report(self):
        code, out, _ = self.run_main(self.history(), "--rules", self.rules)
        self.assertEqual(code, 0)
        self.assertIn("Replayed 5 records", out)
        self.assertIn("  fast_cash_out: 1\n", out)
        self.assertIn("  2026-12: dormant_deposit 1, fast_cash_out 1, uncovered_payout 1\n", out)
        self.assertIn("Wallets flagged: 1\n", out)

    def test_lines_that_do_not_parse_are_counted_by_reason_without_their_contents(self):
        good = {"type": "deposit", "id": "d", "wallet": "w", "amount": 5, "time": self.MIDDAY}
        path = self.events(
            good, "", "secret-text", "[1]", "[" * 100_000, '{"type": "deposit", "time": NaN}',
            {**good, "type": "secret-type"}, {**good, "type": ["secret-type"]}, {**good, "amount": 1.5},
            {**good, "secret-field": 1}, {k: v for k, v in good.items() if k != "wallet"},
            {**good, "id": "d2", "time": 10 ** 400}, {**good, "amount": 6})
        report = self.report(path)
        self.assertEqual((report["records"], report["skipped_lines"]), (1, 11))
        self.assertEqual(sum(report["skipped_because"].values()), 11)
        self.assertEqual(report["skipped_because"]["id is already used by a different movement of this kind"], 1)
        code, out, _ = self.run_main(path, "--rules", self.rules)
        self.assertIn("Skipped 11 lines", out)
        self.assertNotIn("secret", out + json.dumps(report))

    def test_a_deposit_at_the_same_second_as_the_payout_comes_first(self):
        pay = {"type": "payout", "id": "p", "wallet": "w", "amount": 30_000, "time": self.MIDDAY}
        report = self.report(self.events(pay, {**pay, "type": "deposit"}))
        self.assertEqual(report["flags"]["fast_cash_out"], 1)

    def test_several_files_replay_as_one(self):
        pay = {"type": "payout", "id": "p", "wallet": "w", "amount": 30_000, "time": self.MIDDAY}
        report = self.report(self.events(pay), self.events({**pay, "type": "deposit"}, name="deposits.jsonl"))
        self.assertEqual(report["flags"]["fast_cash_out"], 1)

    def test_months_and_days_follow_the_time_zone(self):
        late = datetime(2026, 11, 30, 23, 30, tzinfo=timezone.utc).timestamp()
        path = self.events(
            {"type": "balance_change", "wallet": "w", "time": late - DAY, "change": -1},
            {"type": "payout", "id": "p", "wallet": "w", "amount": 30_000, "time": late})
        self.assertEqual(list(self.report(path)["flags_by_month"]), ["2026-11"])
        self.assertEqual(list(self.report(path, "--timezone", "Asia/Tokyo")["flags_by_month"]), ["2026-12"])

    def test_days_before_the_first_balance_change_are_not_checked(self):
        pays = [{"type": "payout", "id": i, "wallet": "w", "amount": 30_000, "time": self.MIDDAY + i * DAY}
                for i in range(3)]
        report = self.report(self.events(*pays))
        self.assertEqual((report["days_checked"], report["days_without_balances"]), (0, 3))
        self.assertEqual(report["flags"]["uncovered_payout"], 0)
        _, out, _ = self.run_main(self.events(*pays), "--rules", self.rules)
        self.assertIn("3 days", out)

        change = {"type": "balance_change", "wallet": "w", "time": self.MIDDAY + DAY, "change": -1}
        report = self.report(self.events(*pays, change))
        self.assertEqual((report["days_checked"], report["days_without_balances"]), (2, 1))
        self.assertEqual(report["flags"]["uncovered_payout"], 2)

    def test_a_disabled_rule_is_left_out_of_the_counts(self):
        rules = self.write("some.json", json.dumps({**FLOORS, "disabled": ["uncovered_payout"]}))
        _, out, _ = self.run_main(self.history(), "--rules", rules, "--json")
        report = json.loads(out)
        self.assertNotIn("uncovered_payout", report["flags"])
        self.assertEqual((report["days_checked"], report["days_without_balances"]), (0, 0))

    def test_an_empty_file(self):
        self.assertEqual(self.report(self.events())["wallets_flagged"], 0)
        self.assertEqual(self.run_main(self.events(), "--rules", self.rules)[0], 0)

    def test_mistakes_on_the_command_line_are_explained(self):
        path = self.history()
        for args, word in (((path, "--rules", self.write("bad.json", "{}")), "dormant_floor"),
                           ((path + ".gone", "--rules", self.rules), "events.jsonl.gone"),
                           ((path, "--rules", self.rules, "--timezone", "Mars/Base"), "Mars/Base"),
                           ((path, "--rules", self.rules, "--timezone", "../x"), "../x")):
            code, out, err = self.run_main(*args)
            self.assertEqual((code, out), (1, ""))
            self.assertIn(word, err)


if __name__ == "__main__":
    unittest.main()
