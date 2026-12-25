# Alerts and blocklists

Two commands read the same event lines as [the dashboard](dashboard.md), away from the request path. `alert` tells
you when Oluso flags a burst of requests, which matters most in shadow mode, where nothing is stopped and an attack can
run for hours unseen. `blocklist` turns the networks Oluso blocked most into a list your edge firewall loads, so a
sender that keeps trying is turned away before it reaches the app at all.

Both take log files, or `-` for standard input, and `--since` to read only recent events: `90s`, `15m`, `2h`, or `1d`.
[Get the log](dashboard.md#get-the-log) lists the command for each platform. The Python and npm packages both have the
two commands, with the same options and output.

## Alerts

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
