# Alerts and blocklists

An alert matters most in shadow mode, where nothing is stopped and an attack can run for hours unseen. The app can
send alerts itself as it flags requests, to Slack, PagerDuty, a SIEM, a webhook of your own, or a file: see [Alerts
from the app](#alerts-from-the-app). Two commands read the same event lines as [the dashboard](dashboard.md), away
from the request path. `alert` counts what Oluso flagged in a window, for a scheduled job. `blocklist` turns the
networks Oluso blocked most into a list your edge firewall loads, so a sender that keeps trying is turned away before
it reaches the app at all.

## Alerts from the app

Set `ALERTS` and the app sends an alert as it flags requests, with nothing to schedule. Alerts are grouped by attack:
a password spray from a thousand addresses sends one alert at its start and then one every five minutes, each with how
many requests and addresses it saw.

```json
{"hooks": [
  {"name": "ops", "url": "${SLACK_WEBHOOK_URL}", "format": "slack"},
  {"name": "pager", "format": "pagerduty", "routing_key": "${PAGERDUTY_ROUTING_KEY}",
   "verdicts": ["block", "hold"], "shadow": false},
  {"name": "siem", "url": "https://siem.example.com/ingest", "format": "ocsf",
   "headers": {"Authorization": "Bearer ${SIEM_TOKEN}"}, "secret": "${OLUSO_ALERT_SECRET}"},
  {"name": "file", "type": "jsonl", "path": "/var/log/oluso/alerts.jsonl"}
]}
```

In the Python adapters and the sidecar, `ALERTS` is that object, its JSON text, or the path of a file that holds it.
In JavaScript it is the object or its JSON text. On Cloudflare Workers, put the JSON text in the `OLUSO_ALERTS`
variable. Each `${NAME}` is read when the app starts: from the environment, or on Workers from the Worker's variables
and secrets. A missing one stops the app, as a misspelled setting does, so keep webhook addresses and keys in secrets
rather than in the file.

Check that each hook reaches its receiver before you rely on it. The command sends a test alert, for the host
`test.oluso.invalid`, and prints whether each hook took it:

```sh
python -m oluso alert --test --hooks alerts.json
npx oluso-shield alert --test --hooks alerts.json   # with Node
```

| Field | Default | What it does |
|---|---|---|
| `name` | | Required, and different for each hook. |
| `type` | `webhook` | `webhook` sends each alert as a POST. `jsonl` writes it as one line to `path`. |
| `url` | | Where a webhook sends. A `pagerduty` hook sends to PagerDuty's Events API v2 when it's left out. A redirect fails the delivery, so the hook's headers never reach another address. |
| `path` | | The file a `jsonl` hook writes to, or `stdout` or `stderr`. Workers have no files, so only those two. |
| `format` | `event` | `event`, `slack`, `pagerduty`, or `ocsf`. See below. |
| `routing_key` | | The PagerDuty integration's key. Required for `pagerduty`. |
| `verdicts` | all three | Which of `block`, `hold`, and `challenge` raise an alert. |
| `shadow` | `true` | Also alert on what shadow mode would have done. `false` alerts only on enforced verdicts. |
| `hosts`, `routes` | all | Only these hosts, or these route names from the policy. |
| `headers` | none | Headers each webhook sends, such as `Authorization`. |
| `secret` | none | Signs each webhook. See [Check the signature](#check-the-signature). |
| `timeout_ms` | `3000` | How long to wait for the receiver. |
| `max_retries` | `2` | Tries after a network error, a 429, or a 5xx, half a second apart and doubling, up to 8 seconds. A 4xx isn't retried. |
| `cooldown_sec` | `300` | How long an attack's later requests are counted before its next alert. `0` sends one alert per request. |
| `max_per_minute` | `30` | The most alerts the hook sends in a minute, across all attacks. See [How requests become one alert](#how-requests-become-one-alert). |

The formats:

- `event` is Oluso's own alert: `site`, `host`, `route`, `reason`, `verdict`, `enforced`, `requests`, `addresses`,
  `first_seen`, `last_seen`, `held_back`, `also`, and the `event` line of the request that sent it.
- `slack` is `{"text": "..."}` for a Slack incoming webhook, with one sentence such as: Oluso blocked 37 requests to
  app.example.com on login (login-ip-pace) from 12 addresses since 2026-12-26 10:02:03 UTC.
- `pagerduty` is an Events API v2 trigger. Its `dedup_key` names the attack, so PagerDuty keeps one incident for it.
  An alert that names attacks held back opens an incident of its own.
  The severity is `error` for an enforced block or hold, and `warning` otherwise.
- `ocsf` is an OCSF 1.10.0 Detection Finding (class 2004) for a SIEM, with `count`, `start_time`, and `end_time`. The
  host and the client's address are its observables, and Oluso's alert is under `unmapped.oluso`.

### How requests become one alert

Requests are one attack when they share the site, the route, the first reason (the first limit that tripped, or the
first signal), the verdict, and whether it was enforced. The site is the one the policy counts the request under, as
for [limits](how-it-works.md#limits), so a sender who puts a new name in the Host header on each request is still one
attack. The alert's `host` is the request's own host, or `?` when it isn't a host name or an address. The first request
sends an alert at once. The ones after it are counted until `cooldown_sec` has passed, and the first one after that
sends the next alert, with how many requests there were since the last one and how many addresses they came from
(counted up to 1,000).

Many attacks at once, or one that keeps changing its route or reason, could still flood a channel, so each hook sends
at most `max_per_minute` alerts a minute. Alerts that aren't an enforced block or hold get at most half of that,
rounded down, so a flood of challenges or shadow-mode alerts can't crowd out a real block. An attack held back keeps
counting. Once the minute has room, the hook sends one alert for the most serious of them, with the most requests
first. Its `also` names up to 10 of the others, and `held_back` says how many there were in all. The ones it doesn't
name stay held for the next such alert. When all of them are cheap ones, that alert also comes out of their half, and
with `max_per_minute` at `1` they get one alert a minute that way. In Python that alert goes within about 10 seconds
of the minute having room. In JavaScript it goes with the next request Oluso flags, and a
long-running Node.js process can call `runtime.alerter.digests()` on a timer for quiet spells.

Two things follow from that. The requests counted after an attack's last alert are in no alert, so run `alert` over
the log for the full count. And each process counts on its own: an app with four workers can send four alerts for one
attack.

Sending never holds a request. In Python a background thread sends the alerts. In JavaScript the request doesn't wait
for them, and the Workers and Next.js adapters hand them to `waitUntil` or `after` so the platform keeps running until
they're done. When 1,024 alerts are waiting, because a receiver is slow or down, the next ones are dropped and the app
logs a warning.

### Check the signature

With `secret` set, each webhook carries `X-Oluso-Signature: t=1798300000,v1=...`: `t` is the time it was signed, in
Unix seconds, and `v1` is the hex HMAC-SHA256 of `t`, a dot, and the raw body, keyed with the secret. Each retry signs
again. A receiver recomputes it and refuses an old `t`, so a recorded alert can't be sent again:

```python
import hashlib, hmac, time

def verified(header: str, body: bytes, secret: str, tolerance: int = 300) -> bool:
    parts = dict(item.split("=", 1) for item in header.split(","))
    signed = hmac.new(secret.encode(), parts["t"].encode() + b"." + body, hashlib.sha256).hexdigest()
    return abs(time.time() - int(parts["t"])) <= tolerance and hmac.compare_digest(signed, parts["v1"])
```

## Alerts from the log

Both commands take log files, or `-` for standard input, and `--since` to read only recent events: `90s`, `15m`, `2h`,
or `1d`. [Get the log](dashboard.md#get-the-log) lists the command for each platform. The Python and npm packages both
have the two commands, with the same options and output.

```sh
docker compose logs --no-color --since 15m web | python -m oluso alert - --min 100
docker compose logs --no-color --since 15m web | npx oluso-shield alert - --min 100   # with Node
```

`alert` prints how many requests Oluso flagged, how many it blocked or would have blocked, and the networks, hosts,
and reasons with the most. It exits with status 3 when the blocks reach `--min` (100 by default), 0 below it, and 1
when it can't read a log. Run it on a schedule and send its output when the status is 3:

```sh
*/15 * * * * cd /srv/app && out=$(docker compose logs --no-color --since 15m web | python -m oluso alert - --min 100); [ $? -eq 3 ] && printf '%s\n' "$out" | mail -s "Oluso alert" ops@example.com
```

With `--hooks`, the command also sends its alert through the hooks in an `ALERTS` file when it exits with 3, in place
of the `mail` above. It sends one alert for the blocks it counted, in the hook's format:

```sh
docker compose logs --no-color --since 15m web | python -m oluso alert - --min 100 --hooks alerts.json
```

Pick `--min` from a normal day: run `alert` over a day of logs without `--min` and set the level well above what it
counts. `--top` sets how many networks, hosts, and reasons it lists (5 by default).

## Blocklists

```sh
python -m oluso blocklist app.log --since 1d --min-blocks 50 --format cloudflare
npx oluso-shield blocklist app.log --since 1d --min-blocks 50 --format cloudflare   # with Node
```

`blocklist` counts blocks by network: an IPv4 address, or the /64 an IPv6 address sits in, which is what Oluso
counts as one sender. Every network blocked at least `--min-blocks` times (50 by default) goes on the list, busiest
first, up to `--limit` (500). Shadow blocks count, so the list is ready before you switch to enforce. The formats:

| Format | What it writes | Where it goes |
|---|---|---|
| `plain` | One network a line. | A Cloudflare, AWS WAF, or Azure IP list, or any tool that reads one. |
| `cloudflare` | `(ip.src in {...})` | The expression of a Cloudflare custom rule that blocks. |
| `nginx` | `deny 203.0.113.9;` lines. | A file the server block includes. |
| `ipset` | `add oluso-block 203.0.113.9` lines, IPv6 in `oluso-block-v6`. | `ipset restore`, after the two sets exist. |

The list leaves out addresses no client on the internet has, such as `10.0.0.0/8`, `172.16.0.0/12`, and `::1`, and
says how many it skipped. A skipped address in a block usually means the app reads its proxy's address instead of the
client's; [Get the client's address right](../README.md#5-get-the-clients-address-right) fixes that.

An address changes hands, so a block at the edge shouldn't last forever. Rebuild the list on a schedule from the last
day or week of logs, and replace the old one each time.
