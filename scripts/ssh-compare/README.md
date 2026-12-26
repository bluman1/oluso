# SSH sign-in logs: Oluso, Fail2ban, and CrowdSec

These scripts judge one server's SSH sign-in log with Oluso's `ssh` template, Fail2ban, and CrowdSec, and print the
same totals for each. [Effectiveness](../../docs/effectiveness.md#ssh-sign-in-logs) has the results for two servers.

Fail2ban and CrowdSec are other people's code, so both run in Docker with no network. The log is untrusted data: it
holds whatever usernames clients sent. The scripts print totals only, never an address or a username.

## 1. Join the log

Every tool reads the same file, the server's `auth.log` files joined oldest first:

```sh
mkdir logs
(zcat auth.log.4.gz auth.log.3.gz auth.log.2.gz; cat auth.log.1 auth.log) > logs/auth-all.log
```

Syslog lines carry no year, so `compare.py` takes the year of the first line with `--year`. Fail2ban assumes the
current year (its `fail2ban/server/strptime.py` says so), and CrowdSec gave this log's lines the current year too, so
run both in the year the log was written, on a log that doesn't cross into a new year. All three read times as UTC
here, which is right for a server that logs in UTC.

## 2. Fail2ban

Fail2ban 1.1.1, from its release tag
(`fail2ban-1.1.1.tar.gz`, SHA-256 `4be0ea0488e32de260058462a44a040f0542cd26a9fb6fa6d2514f9dd8ec1609`), runs its `sshd`
filter with `fail2ban-regex` and prints each failure it finds. A replay doesn't run Fail2ban's server, so `compare.py`
works out the bans from those failures with the `sshd` jail's defaults in `config/jail.conf`: 5 failures in 10
minutes, and a 10 minute ban.

```sh
curl -fsSL -o fail2ban-1.1.1.tar.gz https://github.com/fail2ban/fail2ban/archive/refs/tags/1.1.1.tar.gz
tar -xzf fail2ban-1.1.1.tar.gz
for mode in normal aggressive; do
  docker run --rm --network none --read-only -v "$PWD/fail2ban-1.1.1:/f2b:ro" -v "$PWD/logs:/logs:ro" -w /f2b \
    -e PYTHONPATH=/f2b -e PYTHONDONTWRITEBYTECODE=1 \
    python:3.10-slim@sha256:6ff506466f8b1e981719b468cc0023b8ef000b983cdec0eafe119d01f379e31d \
    python bin/fail2ban-regex --usedns=no --config /f2b/config -o row /logs/auth-all.log "sshd[mode=$mode]" \
    > "f2b-$mode.txt"
done
```

`normal` is the filter's default mode. `aggressive` also counts clients that time out, send nothing, or close the
connection before they sign in.

## 3. CrowdSec

CrowdSec 1.8.3 replays the log through the Linux collection in its image, with its SSH scenarios, and writes its
alerts to a database:

```sh
bash crowdsec.sh "$PWD/logs" auth-all.log crowdsec.db
```

Each alert that carries a ban counts as a 4 hour ban, which is what CrowdSec's default profile sets. A replay can't
include CrowdSec's community blocklist, so the numbers count only what the server's own log set off.

## 4. Compare

From this folder:

```sh
PYTHONPATH=../.. python3 compare.py logs/auth-all.log --year 2026 --fail2ban f2b-normal.txt \
    --fail2ban-aggressive f2b-aggressive.txt --crowdsec crowdsec.db
```

Each line is one tool:

| Field | What it means |
|---|---|
| `clear_caught` | Clearly unwanted addresses the tool banned at least once. Clearly unwanted means the address never signed in, and it sent something that isn't SSH, tried a username the server doesn't have, or tried 3 times or more. |
| `clear_by_probe_or_tries_caught` | The same, counting only addresses that sent something that isn't SSH or tried 3 times or more. One of Oluso's limits looks for unknown usernames, so this count leaves that mark out. |
| `weak_caught` | Other addresses that never signed in, banned at least once. Most connected once or twice and left. |
| `unwanted_events_stopped`, `unwanted_events_reaching_sshd` | Connections from addresses that never signed in, split by whether a ban stopped them. The connection that starts a ban reaches sshd. |
| `median_event_of_first_ban` | How many connections an address had made when its first ban began, the median over the unwanted addresses the tool banned. |
| `good_addresses_banned`, `good_sign_ins_stopped` | Addresses that signed in and were banned, and their sign-ins that a ban would have stopped. |
