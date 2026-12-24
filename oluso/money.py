"""Check deposits, payouts, and balances against four rules for money abuse.

    python -m oluso.money events.jsonl --rules money.json [--timezone Europe/London] [--json] [--show-wallets]

It works on anything that holds a balance or pays money out: wallets, gift cards, store credit, loyalty points,
seller balances. Your app reports each movement and gets back flags. A flag is a record for a person to read.
Nothing here holds a payout or changes a balance. The command line replays past movements and prints counts only.
Wallet ids appear only with --show-wallets. See docs/money.md.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from bisect import bisect_left, insort
from collections import Counter, defaultdict
from dataclasses import dataclass, fields, replace
from datetime import date, datetime, time, timedelta, timezone, tzinfo
from fractions import Fraction
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Protocol, Sequence, Tuple, Union
from zoneinfo import ZoneInfo

KINDS = ("deposit", "payout", "other")
RULES = ("dormant_deposit", "fast_cash_out", "shared_payout_account", "uncovered_payout")

DAY = 86400
# Unix seconds stay below this until the year 5138. Milliseconds have been above it since 1973.
_MAX_TIME = 1e11

Id = Union[str, int]


class MoneyRulesError(ValueError):
    pass


# Records. The messages name the field and never its value, so they are safe to log.

def _whole(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_id(value, name: str) -> None:
    if not _whole(value) and not (isinstance(value, str) and value):
        raise ValueError(f"{name} must be text or a whole number")


def _check_time(value) -> None:
    if not isinstance(value, (int, float)) or isinstance(value, bool) or not 0 <= value < _MAX_TIME:
        raise ValueError("time must be unix seconds (not milliseconds)")


@dataclass(frozen=True)
class Movement:
    """One movement of money, as your app reports it.

    kind is deposit (money in from outside), payout (money out to outside), or other (anything else that shows the
    wallet is in use, such as a purchase). id is your own, unique within its kind. amount is in minor units, such as
    cents. destination says where a payout went: pass a salted hash of the account, and the same text every time for
    the same account. succeeded is for payouts. Report failed attempts too, with succeeded=False.
    """
    id: Id
    wallet: Id
    kind: str
    amount: int
    time: float
    destination: Optional[str] = None
    succeeded: bool = True

    def __post_init__(self):
        _check_id(self.id, "id")
        _check_id(self.wallet, "wallet")
        if self.kind not in KINDS:
            raise ValueError(f"kind must be one of {', '.join(KINDS)}")
        if not _whole(self.amount) or self.amount < 1:
            raise ValueError("amount must be a whole number of minor units above 0")
        _check_time(self.time)
        if self.destination is not None:
            if not isinstance(self.destination, str):
                raise ValueError("destination must be text")
            object.__setattr__(self, "destination", self.destination.strip() or None)
        if not isinstance(self.succeeded, bool):
            raise ValueError("succeeded must be true or false")
        if not self.succeeded and self.kind != "payout":
            raise ValueError("succeeded can be false only for a payout; leave out other movements that failed")


@dataclass(frozen=True)
class BalanceChange:
    """One change to a wallet's balance, in minor units: negative when it fell. Used only by the daily check."""
    wallet: Id
    time: float
    change: int

    def __post_init__(self):
        _check_id(self.wallet, "wallet")
        _check_time(self.time)
        if not _whole(self.change):
            raise ValueError("change must be a whole number of minor units")


# Rules

@dataclass(frozen=True)
class MoneyRules:
    """Every threshold. The amounts are in minor units and have no default, because currencies differ. Each is
    required unless its rule is in disabled."""
    dormant_floor: Optional[int] = None
    fast_out_floor: Optional[int] = None
    uncovered_slack: Optional[int] = None
    dormant_days: int = 90
    fast_out_hours: int = 24
    fast_out_share: float = 0.8
    shared_account_wallets: int = 5
    shared_account_days: int = 30
    uncovered_edge_minutes: int = 15
    disabled: Tuple[str, ...] = ()

    def __post_init__(self):
        if not isinstance(self.disabled, (list, tuple)) or not all(rule in RULES for rule in self.disabled):
            raise MoneyRulesError(f"disabled must be a list of rules from {', '.join(RULES)}")
        object.__setattr__(self, "disabled", tuple(self.disabled))
        for name, rule, low in (("dormant_floor", "dormant_deposit", 1), ("fast_out_floor", "fast_cash_out", 1),
                                ("uncovered_slack", "uncovered_payout", 0)):
            value = getattr(self, name)
            if value is None:
                if self.enabled(rule):
                    raise MoneyRulesError(f"{name} is required, in minor units such as cents, unless {rule} is in "
                                          "disabled")
            elif not _whole(value) or value < low:
                raise MoneyRulesError(f"{name} must be a whole number of minor units, {low} or more")
        for name, low in (("dormant_days", 1), ("fast_out_hours", 1), ("shared_account_wallets", 1),
                          ("shared_account_days", 1), ("uncovered_edge_minutes", 0)):
            value = getattr(self, name)
            if not _whole(value) or value < low:
                raise MoneyRulesError(f"{name} must be a whole number, {low} or more")
        share = self.fast_out_share
        if not isinstance(share, (int, float)) or isinstance(share, bool) or not 0 < share <= 1:
            raise MoneyRulesError("fast_out_share must be above 0 and at most 1")

    def enabled(self, rule: str) -> bool:
        return rule not in self.disabled


def load_rules(source: Union[str, os.PathLike, Mapping]) -> MoneyRules:
    """Rules from a dictionary or a JSON file. An unknown field or a bad value raises MoneyRulesError."""
    if isinstance(source, Mapping):
        data = dict(source)
    else:
        try:
            with open(source, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError) as exc:
            raise MoneyRulesError(f"can't read money rules {source}: {exc}") from exc
    if not isinstance(data, dict):
        raise MoneyRulesError("money rules are a JSON object")
    if not isinstance(data.pop("description", ""), str):
        raise MoneyRulesError("description must be text")
    unknown = sorted(str(name) for name in set(data) - {f.name for f in fields(MoneyRules)})
    if unknown:
        raise MoneyRulesError(f"money rules: unknown field {', '.join(unknown)}")
    return MoneyRules(**data)


# Ledger

class MoneyLedger(Protocol):
    """What the rules ask about the past. MemoryLedger answers from memory. To run on your own database, write a
    class with these methods.

    Times are unix seconds and amounts are whole minor units. Failed payout attempts count everywhere except in
    payouts_between. A total with nothing in it is 0, never None.
    """

    def add(self, movement: Movement) -> None:
        """Store a movement. The watcher calls this before it asks anything. Do nothing when the movement is already
        stored, which is usual when the ledger reads the tables your app writes."""

    def opened(self, wallet: Id) -> Optional[float]:
        """When the wallet opened, or None when you don't know."""

    def last_activity(self, wallet: Id, before: float) -> Optional[float]:
        """The time of the wallet's latest movement of any kind strictly before this time, or None."""

    def deposited(self, wallet: Id, start: float, end: float) -> int:
        """The wallet's deposits from start to end, both included."""

    def paid_out_before(self, payout: Movement, start: float) -> int:
        """The same wallet's payouts from start up to this payout, without this payout. Of payouts at the same
        time, count the ones recorded before it."""

    def other_wallets(self, payout: Movement, start: float) -> int:
        """How many different wallets, other than this payout's, paid out to its destination from start up to this
        payout. Payouts at the same time count as in paid_out_before."""

    def payouts_between(self, start: float, end: float) -> Mapping[Id, Tuple[int, int]]:
        """For each wallet with a successful payout from start up to but not including end: the total and the
        number of those payouts."""

    def balance_falls(self, wallets: Iterable[Id], start: float, end: float) -> Mapping[Id, int]:
        """For each of these wallets whose balance fell from start up to but not including end: the sum of the falls,
        as a number above 0. Leave rises out instead of netting them off."""


class _Series:
    """Amounts in time order with running totals, so the sum over any stretch takes two lookups."""

    def __init__(self):
        self.keys: List[tuple] = []
        self.totals = [0]

    def add(self, key: tuple, amount: int) -> None:
        at = bisect_left(self.keys, key)
        self.keys.insert(at, key)
        self.totals.insert(at + 1, self.totals[at] + amount)
        for i in range(at + 2, len(self.totals)):  # empty unless the movement came late
            self.totals[i] += amount

    def total(self, start: tuple, end: tuple) -> int:
        """From start up to but not including end."""
        low, high = bisect_left(self.keys, start), bisect_left(self.keys, end)
        return self.totals[high] - self.totals[low] if high > low else 0


class _Account:
    """Payouts to one destination, and each wallet's latest one."""

    def __init__(self):
        self.payouts: List[tuple] = []  # (time, sequence, wallet)
        self.latest: Dict[Id, float] = {}
        self.latest_times: List[float] = []

    def add(self, key: tuple, wallet: Id) -> None:
        insort(self.payouts, (*key, wallet))
        old = self.latest.get(wallet)
        if old is not None:
            if old >= key[0]:
                return
            del self.latest_times[bisect_left(self.latest_times, old)]
        self.latest[wallet] = key[0]
        insort(self.latest_times, key[0])

    def others(self, wallet: Id, start: float, key: tuple) -> int:
        end = bisect_left(self.payouts, key)
        after = self.payouts[end:end + 2]
        if not after or (len(after) == 1 and after[0][:2] == key):
            # Nothing came after this payout, so each wallet's latest one settles it. This keeps an account that
            # thousands of wallets pay out to, such as a processor's, from being read through on every payout.
            count = len(self.latest_times) - bisect_left(self.latest_times, start)
            return count - (self.latest.get(wallet, -1.0) >= start)
        low = bisect_left(self.payouts, (start,))
        return len({row[2] for row in self.payouts[low:end]} - {wallet})


class MemoryLedger:
    """A MoneyLedger in memory, for replays, tests, and small apps. It keeps everything it is given and forgets it
    when the process ends. Movements at the same time keep the order they were recorded in. A movement can arrive
    late: it takes its place by time. It has no lock, so use it from one thread."""

    def __init__(self):
        self._movements: List[Movement] = []  # a movement's place here is its sequence number
        self._sequence: Dict[tuple, int] = {}
        self._opened: Dict[Id, float] = {}
        self._activity: Dict[Id, List[float]] = defaultdict(list)
        self._deposits: Dict[Id, _Series] = defaultdict(_Series)
        self._wallet_payouts: Dict[Id, _Series] = defaultdict(_Series)
        self._accounts: Dict[str, _Account] = defaultdict(_Account)
        self._payouts: List[tuple] = []
        self._falls: Dict[Id, _Series] = defaultdict(_Series)
        self._fall_count = 0

    def add(self, movement: Movement) -> None:
        """Store a movement. Adding it again changes nothing, except that a payout takes its new succeeded value. A
        different movement with the same kind and id raises ValueError."""
        known = self._sequence.get((movement.kind, movement.id))
        if known is not None:
            if replace(self._movements[known], succeeded=movement.succeeded) != movement:
                raise ValueError("id is already used by a different movement of this kind")
            self._movements[known] = movement
            return
        sequence = len(self._movements)
        self._movements.append(movement)
        self._sequence[(movement.kind, movement.id)] = sequence
        key = (movement.time, sequence)
        insort(self._activity[movement.wallet], movement.time)
        if movement.kind == "deposit":
            self._deposits[movement.wallet].add(key, movement.amount)
        elif movement.kind == "payout":
            self._wallet_payouts[movement.wallet].add(key, movement.amount)
            insort(self._payouts, key)
            if movement.destination:
                self._accounts[movement.destination].add(key, movement.wallet)

    def add_balance_change(self, change: BalanceChange) -> None:
        """Store a balance change. It has no id, so add each one once."""
        if change.change < 0:
            self._fall_count += 1
            self._falls[change.wallet].add((change.time, self._fall_count), -change.change)

    def open_wallet(self, wallet: Id, time: float) -> None:
        _check_id(wallet, "wallet")
        _check_time(time)
        self._opened[wallet] = time

    def _key(self, movement: Movement) -> tuple:
        return movement.time, self._sequence.get((movement.kind, movement.id), len(self._movements))

    def opened(self, wallet: Id) -> Optional[float]:
        return self._opened.get(wallet)

    def last_activity(self, wallet: Id, before: float) -> Optional[float]:
        times = self._activity.get(wallet, ())
        at = bisect_left(times, before)
        return times[at - 1] if at else None

    def deposited(self, wallet: Id, start: float, end: float) -> int:
        series = self._deposits.get(wallet)
        return series.total((start,), (end, len(self._movements))) if series else 0

    def paid_out_before(self, payout: Movement, start: float) -> int:
        series = self._wallet_payouts.get(payout.wallet)
        return series.total((start,), self._key(payout)) if series else 0

    def other_wallets(self, payout: Movement, start: float) -> int:
        account = self._accounts.get(payout.destination) if payout.destination else None
        return account.others(payout.wallet, start, self._key(payout)) if account else 0

    def payouts_between(self, start: float, end: float) -> Mapping[Id, Tuple[int, int]]:
        out: Dict[Id, Tuple[int, int]] = {}
        for _, sequence in self._payouts[bisect_left(self._payouts, (start,)):bisect_left(self._payouts, (end,))]:
            payout = self._movements[sequence]
            if payout.succeeded:
                total, count = out.get(payout.wallet, (0, 0))
                out[payout.wallet] = (total + payout.amount, count + 1)
        return out

    def balance_falls(self, wallets: Iterable[Id], start: float, end: float) -> Mapping[Id, int]:
        falls = {w: self._falls[w].total((start,), (end,)) for w in wallets if w in self._falls}
        return {wallet: total for wallet, total in falls.items() if total}


# Watcher

@dataclass(frozen=True)
class MoneyFlag:
    """One match of one rule. movement_id is the id of the movement that matched. details holds numbers only."""
    rule: str
    wallet: Id
    movement_id: Id
    amount: int
    time: float
    details: Mapping[str, int]

    @property
    def key(self) -> tuple:
        """What makes a flag the same flag. Store it under a unique constraint to keep one row for each."""
        return self.rule, self.wallet, self.movement_id


class MoneyWatcher:
    """Checks each movement against the rules as your app records it.

    sink, when given, is called with each new flag. already_flagged takes the keys of flags you stored earlier, so a
    restarted process doesn't return them again. Like MemoryLedger, a watcher has no lock.
    """

    def __init__(self, rules: MoneyRules, ledger: Optional[MoneyLedger] = None,
                 sink: Optional[Callable[[MoneyFlag], None]] = None, already_flagged: Iterable[tuple] = ()):
        self.rules = rules
        self.ledger = MemoryLedger() if ledger is None else ledger
        self.sink = sink
        self._flagged = {tuple(key) for key in already_flagged}
        # The exact decimal the rules file says: 0.07 of 20,000 is 1,400, and floating point makes it a hair more.
        self._share = Fraction(str(rules.fast_out_share))

    def record(self, movement: Movement) -> List[MoneyFlag]:
        """Store a movement and return its new flags. Rules see what was recorded up to the movement's own time.
        Recording the same movement again is safe, and checks it again against anything that arrived late."""
        self.ledger.add(movement)
        if movement.kind == "deposit":
            checks = (("dormant_deposit", self._dormant_deposit),)
        elif movement.kind == "payout":
            checks = (("fast_cash_out", self._fast_cash_out), ("shared_payout_account", self._shared_payout_account))
        else:
            checks = ()
        flags = []
        for rule, check in checks:
            details = check(movement) if self.rules.enabled(rule) else None
            if details is not None:
                flags.append(MoneyFlag(rule, movement.wallet, movement.id, movement.amount, movement.time, details))
        return self._new(flags)

    def _new(self, flags: List[MoneyFlag]) -> List[MoneyFlag]:
        new = []
        for flag in flags:
            if flag.key in self._flagged:
                continue
            if self.sink is not None:
                self.sink(flag)
            self._flagged.add(flag.key)  # after the sink, so a flag it failed to take isn't lost
            new.append(flag)
        return new

    def _dormant_deposit(self, deposit: Movement) -> Optional[dict]:
        if deposit.amount < self.rules.dormant_floor:
            return None
        last = self.ledger.last_activity(deposit.wallet, deposit.time)
        since = self.ledger.opened(deposit.wallet) if last is None else last
        if since is None or deposit.time - since < self.rules.dormant_days * DAY:
            return None
        return {"idle_days": int((deposit.time - since) // DAY), "earlier_activity": int(last is not None)}

    def _fast_cash_out(self, payout: Movement) -> Optional[dict]:
        start = payout.time - self.rules.fast_out_hours * 3600
        deposited = int(self.ledger.deposited(payout.wallet, start, payout.time))  # a database may give a Decimal
        if deposited < self.rules.fast_out_floor:
            return None
        before = int(self.ledger.paid_out_before(payout, start))
        # Flag only the payout that crosses the line, not every one after it.
        if before < deposited * self._share <= before + payout.amount:
            return {"deposited": deposited, "paid_out": before + payout.amount}
        return None

    def _shared_payout_account(self, payout: Movement) -> Optional[dict]:
        if not payout.destination:
            return None
        others = self.ledger.other_wallets(payout, payout.time - self.rules.shared_account_days * DAY)
        return {"other_wallets": others} if others >= self.rules.shared_account_wallets else None

    def check_day(self, day: date, tz: tzinfo) -> List[MoneyFlag]:
        """Wallets whose successful payouts on this day in this time zone came to more than their balance fell by.
        Run it once the day and the edge after it are over. The flag's movement_id is the day, as YYYY-MM-DD, its
        time is the start of that day, and its amount is the gap."""
        if not self.rules.enabled("uncovered_payout"):
            return []
        start = datetime.combine(day, time.min, tzinfo=tz).timestamp()
        end = datetime.combine(day + timedelta(days=1), time.min, tzinfo=tz).timestamp()
        # A payout and its balance change can land a little apart, on either side of midnight.
        edge = self.rules.uncovered_edge_minutes * 60
        paid = self.ledger.payouts_between(start, end)
        fell = self.ledger.balance_falls(list(paid), start - edge, end + edge)
        flags = []
        for wallet, (total, count) in paid.items():
            out, down = int(total), int(fell.get(wallet, 0))
            if out - down > self.rules.uncovered_slack:
                flags.append(MoneyFlag("uncovered_payout", wallet, day.strftime("%Y-%m-%d"), out - down, start,
                                       {"paid_out": out, "balance_fell": down, "payouts": int(count)}))
        return self._new(flags)


# Replay

@dataclass(frozen=True)
class WalletOpened:
    """When a wallet opened. The dormant rule counts from here until the wallet's first movement."""
    wallet: Id
    time: float

    def __post_init__(self):
        _check_id(self.wallet, "wallet")
        _check_time(self.time)


Record = Union[Movement, BalanceChange, WalletOpened]
_LINE_FIELDS = {**{kind: ({"id", "wallet", "amount", "time"}, {"destination", "succeeded"}) for kind in KINDS},
                "balance_change": ({"wallet", "time", "change"}, set()), "wallet_opened": ({"wallet", "time"}, set())}


def parse_record(line: str) -> Record:
    """One JSON line. Raises ValueError with a reason that names no value from the line."""
    try:
        data = json.loads(line)
    except (ValueError, RecursionError):
        raise ValueError("not JSON") from None
    if not isinstance(data, dict):
        raise ValueError("not a JSON object")
    kind = data.pop("type", None)
    if not isinstance(kind, str) or kind not in _LINE_FIELDS:
        raise ValueError(f"type must be one of {', '.join(_LINE_FIELDS)}")
    required, optional = _LINE_FIELDS[kind]
    missing = sorted(required - set(data))
    if missing:
        raise ValueError(f"missing {', '.join(missing)}")
    if set(data) - required - optional:
        raise ValueError("a field this type doesn't have")
    for name in ("id", "wallet"):  # one export may write an id as a number and another as text
        if _whole(data.get(name)):
            data[name] = str(data[name])
    if kind == "balance_change":
        return BalanceChange(**data)
    if kind == "wallet_opened":
        return WalletOpened(**data)
    return Movement(kind=kind, **data)


def _replay_order(record: Record) -> tuple:
    # Many exports keep whole seconds. At the same time a deposit goes before the payout it paid for.
    first = isinstance(record, WalletOpened) or (isinstance(record, Movement) and record.kind == "deposit")
    return record.time, not first


def read_records(paths: Sequence[Union[str, os.PathLike]], skipped: Optional[Counter] = None) -> List[Record]:
    """Every record in the files, oldest first. Lines that don't parse are counted by reason in skipped."""
    records: List[Record] = []
    for path in paths:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    records.append(parse_record(line))
                except ValueError as exc:
                    if skipped is not None:
                        skipped[str(exc)] += 1
    records.sort(key=_replay_order)
    return records


def replay(paths: Sequence[Union[str, os.PathLike]], rules: Union[str, os.PathLike, Mapping, MoneyRules],
           tz: tzinfo = timezone.utc, show_wallets: bool = False) -> dict:
    """Run past movements through the rules in time order and count the flags."""
    rules = rules if isinstance(rules, MoneyRules) else load_rules(rules)
    ledger = MemoryLedger()
    watcher = MoneyWatcher(rules, ledger)
    skipped: Counter = Counter()
    flags: List[MoneyFlag] = []
    days = set()
    balances_from: Optional[date] = None
    count = 0
    for record in read_records(paths, skipped):
        day = datetime.fromtimestamp(record.time, tz).date()
        if isinstance(record, WalletOpened):
            ledger.open_wallet(record.wallet, record.time)
        elif isinstance(record, BalanceChange):
            ledger.add_balance_change(record)
            balances_from = balances_from or day
        else:
            try:
                flags += watcher.record(record)
            except ValueError as exc:  # its id belongs to a different movement
                skipped[str(exc)] += 1
                continue
            if record.kind == "payout":
                days.add(day)
        count += 1

    # Before the first balance change there is nothing to compare payouts with, and every one would look uncovered.
    if not rules.enabled("uncovered_payout"):
        days.clear()
    checked = sorted(day for day in days if balances_from and day >= balances_from)
    for day in checked:
        flags += watcher.check_day(day, tz)

    by_rule = Counter(flag.rule for flag in flags)
    by_month: Dict[str, Counter] = defaultdict(Counter)
    by_wallet: Dict[Id, Counter] = defaultdict(Counter)
    for flag in flags:
        by_month[datetime.fromtimestamp(flag.time, tz).strftime("%Y-%m")][flag.rule] += 1
        by_wallet[flag.wallet][flag.rule] += 1
    report = {
        "records": count,
        "skipped_lines": sum(skipped.values()),
        "skipped_because": dict(skipped.most_common()),
        "timezone": str(tz),
        "days_checked": len(checked),
        "days_without_balances": len(days) - len(checked),
        "flags": {rule: by_rule[rule] for rule in RULES if rules.enabled(rule)},
        "flags_by_month": {month: dict(sorted(c.items())) for month, c in sorted(by_month.items())},
        "wallets_flagged": len(by_wallet),
    }
    if show_wallets:
        ranked = sorted(by_wallet.items(), key=lambda item: (-sum(item[1].values()), str(item[0])))
        report["flagged_wallets"] = {str(wallet): dict(sorted(c.items())) for wallet, c in ranked}
    return report


def _counts(counts: Mapping[str, int]) -> str:
    return ", ".join(f"{name} {n}" for name, n in counts.items())


def _print_text(report: dict, out) -> None:
    w = out.write
    w(f"Replayed {report['records']} records. Days and months are in {report['timezone']}.\n")
    if report["skipped_lines"]:
        w(f"Skipped {report['skipped_lines']} lines:\n")
        for reason, n in report["skipped_because"].items():
            w(f"  {reason}: {n}\n")
    if report["days_without_balances"]:
        w(f"Skipped the uncovered_payout check on {report['days_without_balances']} days with payouts, because the "
          "file has no balance changes from then or earlier.\n")
    w("\nFlags by rule\n")
    for rule, n in report["flags"].items():
        w(f"  {rule}: {n}\n")
    if report["flags_by_month"]:
        w("\nFlags by month\n")
        for month, counts in report["flags_by_month"].items():
            w(f"  {month}: {_counts(counts)}\n")
    w(f"\nWallets flagged: {report['wallets_flagged']}\n")
    for wallet, counts in report.get("flagged_wallets", {}).items():
        w(f"  {wallet}: {_counts(counts)}\n")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m oluso.money", description=__doc__.split("\n\n")[0])
    parser.add_argument("events", nargs="+", help="files of JSON lines, one record on each line")
    parser.add_argument("--rules", required=True)
    parser.add_argument("--timezone", default="UTC", help="whose days and months to use, such as Europe/London")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--show-wallets", action="store_true")
    args = parser.parse_args(argv)
    try:
        # Python has UTC built in. Other zones need the system's time zone data or the tzdata package.
        tz = timezone.utc if args.timezone == "UTC" else ZoneInfo(args.timezone)
    except (KeyError, ValueError, OSError):
        print(f"money replay failed: no time zone named {args.timezone}", file=sys.stderr)
        return 1
    try:
        report = replay(args.events, args.rules, tz, show_wallets=args.show_wallets)
    except (MoneyRulesError, OSError) as exc:
        print(f"money replay failed: {exc}", file=sys.stderr)
        return 1
    if args.json:
        json.dump(report, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        _print_text(report, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
