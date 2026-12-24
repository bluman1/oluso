# Money rules

`oluso.money` checks deposits, payouts, and balances against four rules for money abuse. Use it if your business
holds a balance for people or pays money out: wallets, gift cards, store credit, loyalty points, or the balances of
marketplace sellers. It works on your own records and needs only the Python standard library.

Your app reports each movement of money and gets back flags. A flag is a record for a person to read. The module
never holds a payout or changes a balance. What you do about a flag is up to your app.

On a replay of real deposit and payout history, this module flagged exactly the events that a production
implementation of the same rules flagged.

## Start with a replay

A replay shows what the rules would have flagged in your own history, before you change any code.

1. Copy `examples/money.example.json` to `money.json` and set the three amounts for your currency. See
   [Settings](#settings).
2. Export your history as JSON lines, with one record on each line. See [The records](#the-records).
3. Run the replay:

   ```sh
   python -m oluso.money events.jsonl --rules money.json --timezone Europe/London
   ```

The report counts flags by rule and by month, and says how many wallets were flagged. It leaves out wallet ids and
amounts, so you can share it. To see which wallets were flagged, add `--show-wallets`. For output that a program can
read, add `--json`. You can pass several files, and the replay treats them as one.

Read some of the flagged wallets before you go further. If a rule flags too many ordinary customers, raise its amount
or count and run the replay again.

Export the whole history if you can. A file that starts last month makes an old, busy wallet look quiet before then.

## Report movements from your app

Create one watcher, and record each movement when it happens:

```python
import time

from oluso.money import MemoryLedger, MoneyWatcher, Movement, load_rules

ledger = MemoryLedger()
watcher = MoneyWatcher(load_rules("money.json"), ledger)

now = time.time()
ledger.open_wallet("wallet-17", now - 200 * 86400)
flags = watcher.record(Movement(id="dep-1", wallet="wallet-17", kind="deposit", amount=60_000, time=now))
flags += watcher.record(Movement(id="pay-1", wallet="wallet-17", kind="payout", amount=55_000, time=now + 60,
                                 destination="salted-hash-of-the-account"))
for flag in flags:
    print(flag.rule, flag.wallet, flag.movement_id, flag.details)
```

With the example rules, this prints a `dormant_deposit` flag and a `fast_cash_out` flag.

`MemoryLedger` keeps everything in one process and forgets it on restart. In production, use a
[ledger over your own database](#use-your-own-database).

To run code for each new flag, pass a function as `sink`. If the function raises an error, the error reaches your
app. Record the same movement again to retry that flag.

Store the flags and read them for a few weeks before your app acts on any of them. Then decide, rule by rule, what a
flag should do. Sending a payout to a person for review is a gentler first step than refusing it.

### Run the daily check

`uncovered_payout` compares a whole day of payouts with a whole day of balance changes, so it runs once a day:

```python
from datetime import date
from zoneinfo import ZoneInfo

flags = watcher.check_day(date(2026, 12, 19), ZoneInfo("Europe/London"))
```

Run it after the day has ended and the edge after midnight has passed (15 minutes by default). It needs balance
changes. With `MemoryLedger`, pass each one to `ledger.add_balance_change` once. With your own database, the ledger
reads them. If you don't keep a history of balance changes, add `uncovered_payout` to `disabled`.

### Report payouts that fail

Report every payout attempt, including those that fail, with `succeeded=False`. A failed attempt still shows that
someone tried to take the money out. `uncovered_payout` is the only rule that leaves failed payouts out.

If you learn the result later, report the attempt with `succeeded=False`. When the payout goes through, record it again
with the same id, amount, and time, and with `succeeded=True`.

### Avoid repeated flags

A watcher returns each flag once. Recording a movement twice is safe and counts it once, so you can retry after an
error. To keep this true across restarts, store `flag.key` with each flag and pass the stored keys to
`MoneyWatcher(..., already_flagged=keys)`. If several processes check movements, also put a unique constraint on the
rule, wallet, and movement id in your flags table.

## The records

Each line of a replay file is a JSON object with a `type`:

```json
{"type": "wallet_opened", "wallet": "w17", "time": 1750000000}
{"type": "deposit", "id": "d1", "wallet": "w17", "amount": 60000, "time": 1797681600}
{"type": "payout", "id": "p1", "wallet": "w17", "amount": 55000, "time": 1797681660, "destination": "9f2c", "succeeded": true}
{"type": "other", "id": "o1", "wallet": "w17", "amount": 1200, "time": 1797681700}
{"type": "balance_change", "wallet": "w17", "time": 1797681660, "change": -55000}
```

| Field | What to put in it |
|---|---|
| `id` | Your own id for the movement. Deposits, payouts, and other movements can each have their own numbering. |
| `wallet` | Your id for the wallet, card, or seller. |
| `amount` | A whole number above 0 in minor units, such as cents. For points, use points. |
| `time` | Unix time in seconds. Milliseconds are refused. |
| `destination` | For a payout, the account it went to. Optional. |
| `succeeded` | For a payout, `true` or `false`. It counts as `true` when left out. |
| `change` | For a balance change, a whole number in minor units. Use a negative number for a fall. |

The types mean:

- `deposit`: money in from outside. Leave out deposits that didn't complete.
- `payout`: money out to an outside account.
- `other`: anything else that shows the wallet is in use, such as a purchase or a transfer between wallets. Your app
  decides what counts. Leave out what happens without the owner, such as a monthly fee. If your ledger also writes a
  debit for each payout, leave out that debit.
- `wallet_opened`: when the wallet opened. Optional, but `dormant_deposit` can't judge a wallet's first movement
  without it.
- `balance_change`: a rise or fall in the wallet's balance. Only `uncovered_payout` uses it.

For `destination`, send a salted hash of the account number instead of the number itself. Use one secret salt for all
of them, and tidy the number first (spaces, letter case), so the same account always gives the same hash. Include
the bank or provider in what you hash if two of them can use the same number.

The replay counts lines it can't read, prints the reason for each kind, and moves on. A field it doesn't know makes a
line unreadable, so a misspelled `succeeded` shows up in the count. At the same second, the replay puts deposits before
payouts. Other ties keep the order of the file.

## The rules

Each rule sees only what was recorded up to the movement's own time, so a replay judges a payout on the same facts a
live check has.

### Dormant deposit

`dormant_deposit` flags a deposit of `dormant_floor` or more into a wallet with no movement for `dormant_days` days.
The quiet time counts from the last movement, or from the day the wallet opened if it has none. It catches old or
stockpiled accounts put to use to receive stolen money, often before any of it leaves.

The details are `idle_days`, and `earlier_activity`, which is 1 if the wallet had moved money before and 0 if not.

### Fast cash-out

`fast_cash_out` looks at the `fast_out_hours` hours that end at a payout. If deposits in that time reach
`fast_out_floor`, it flags the payout that takes the total paid out to `fast_out_share` of them. Later payouts aren't
flagged again unless new deposits raise the line and a payout crosses it once more. It catches wallets used to pass
money through.

The details are `deposited` and `paid_out` in that time.

### Shared payout account

`shared_payout_account` flags a payout to an account that `shared_account_wallets` or more other wallets paid out to in
the last `shared_account_days` days. It catches one person who runs many wallets. It also flags accounts that many
people have a good reason to pay, such as a payment processor's. Leave `destination` out for those.

The detail is `other_wallets`, the number of other wallets.

### Uncovered payout

`uncovered_payout` flags a wallet whose successful payouts in one day came to more than its balance fell by, with
`uncovered_slack` allowed for fees and rounding. It catches payouts sent twice from one balance, and payouts sent with
no debit at all. Balance changes count from `uncovered_edge_minutes` before the day to the same time after it, because
a payout and its debit can land on either side of midnight.

The flag's `movement_id` is the day, its `amount` is the gap, and its details are `paid_out`, `balance_fell`, and
`payouts`. Every fall in the balance counts, so a large purchase on the same day can hide a gap.

The replay runs this check on each day that has a payout, starting from the day of the first balance change in the
file. It prints how many earlier days it skipped.

## Settings

| Setting | Default | What it does |
|---|---|---|
| `dormant_floor` | required | The smallest deposit `dormant_deposit` flags. |
| `dormant_days` | 90 | Days without a movement before a wallet counts as dormant. |
| `fast_out_floor` | required | The smallest total of deposits `fast_cash_out` looks at. |
| `fast_out_hours` | 24 | The hours it adds up. |
| `fast_out_share` | 0.8 | The share of the deposits that has to leave, above 0 and up to 1. |
| `shared_account_wallets` | 5 | Other wallets that paid out to the same account. |
| `shared_account_days` | 30 | The days they are counted over. |
| `uncovered_slack` | required | The gap `uncovered_payout` allows. It can be 0. |
| `uncovered_edge_minutes` | 15 | Minutes either side of the day in which balance changes count. |
| `disabled` | none | A list of rules to switch off. |
| `description` | none | A note for whoever reads the file. |

The three amounts are in minor units and have no default, because a sum that is large in one currency is small in
another. An amount is optional when its rule is in `disabled`. A good first floor is a sum most of your customers
rarely move at once.

One rules file covers one currency. If you hold several, run a watcher for each, and use a separate wallet id for each
currency a customer holds.

A misspelled setting or a bad value raises `MoneyRulesError`, so a typo can't switch a rule off.

## Use your own database

A ledger answers the questions the rules ask about the past. To use your own tables, write a class with the methods of
`oluso.money.MoneyLedger` and pass it to `MoneyWatcher`. It doesn't have to inherit from anything.

This one runs on SQLite. It expects a `movements` table whose integer `id` grows with each row, a `balance_changes`
table, and a `wallets` table. Times are unix seconds.

```python
class DatabaseLedger:
    EARLIER = "kind = 'payout' AND time >= ? AND (time < ? OR (time = ? AND id < ?))"

    def __init__(self, db):
        self.db = db

    def one(self, sql, *values):
        row = self.db.execute(sql, values).fetchone()
        return row[0] if row else None

    def add(self, movement):
        pass  # the app has already saved the row

    def opened(self, wallet):
        return self.one("SELECT opened FROM wallets WHERE id = ?", wallet)

    def last_activity(self, wallet, before):
        return self.one("SELECT MAX(time) FROM movements WHERE wallet = ? AND time < ?", wallet, before)

    def deposited(self, wallet, start, end):
        return self.one("SELECT COALESCE(SUM(amount), 0) FROM movements WHERE wallet = ? AND kind = 'deposit' "
                        "AND time >= ? AND time <= ?", wallet, start, end)

    def paid_out_before(self, payout, start):
        return self.one(f"SELECT COALESCE(SUM(amount), 0) FROM movements WHERE wallet = ? AND {self.EARLIER}",
                        payout.wallet, start, payout.time, payout.time, payout.id)

    def other_wallets(self, payout, start):
        return self.one("SELECT COUNT(DISTINCT wallet) FROM movements WHERE destination = ? AND wallet <> ? "
                        f"AND {self.EARLIER}",
                        payout.destination, payout.wallet, start, payout.time, payout.time, payout.id)

    def payouts_between(self, start, end):
        rows = self.db.execute("SELECT wallet, SUM(amount), COUNT(*) FROM movements WHERE kind = 'payout' "
                               "AND succeeded AND time >= ? AND time < ? GROUP BY wallet", (start, end))
        return {wallet: (total, count) for wallet, total, count in rows}

    def balance_falls(self, wallets, start, end):
        rows = self.db.execute("SELECT wallet, -SUM(change) FROM balance_changes WHERE change < 0 "
                               "AND time >= ? AND time < ? GROUP BY wallet", (start, end))
        wanted = set(wallets)
        return {wallet: fell for wallet, fell in rows if wallet in wanted}
```

When you write your own:

- Save the movement before you call `watcher.record`, and call it after the transaction commits. Then a failed check
  can't undo a payment.
- Keep the edges as the example has them. `deposited` includes both ends. `payouts_between` and `balance_falls` leave
  out the end.
- Return 0 for a total of nothing. In SQL, `SUM` over no rows is `NULL`.
- Index `movements` on wallet and time, on destination and time, and on kind and time. Index `balance_changes` on
  time.
- If you check movements in a background job, check the last hour again on each run. A row whose transaction commits
  late can appear behind rows you have already checked. The repeat adds no second flag.

To test your ledger, replay a stretch of history from a file, run the same stretch through your ledger, and compare the
flags.
