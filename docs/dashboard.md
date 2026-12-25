# The dashboard

`oluso-shield dashboard` turns Oluso's log lines into one HTML page. It shows flagged requests over time, by route, by
reason, and by network and country, along with the rules running in shadow, the policy and what changed in it, and
every decision. The page is a single file that loads nothing from the network, so it opens offline and sends nothing
anywhere. Its Content-Security-Policy lets only its own script run.

## Make the page

```sh
python -m oluso dashboard app.log --policy oluso-policy.json
npx oluso-shield dashboard app.log --policy oluso-policy.json
```

Both commands write `oluso-dashboard.html` and build the same page from the same log. Open it in a browser.

| Option | What it does |
|---|---|
| `LOG` | A log file, or `-` for standard input. Give several to see several apps on one page. Each is named after its file, or after `NAME` in `NAME=FILE`. |
| `--policy [NAME=]FILE` | The policy the app runs, which gives each route's action and mode. With several logs, name the app. |
| `--before [NAME=]FILE` | An earlier policy. The page lists each change, field by field, and names the file to deploy again to roll back. |
| `--out FILE` | The file to write. `oluso-dashboard.html` by default. |
| `--force` | Replace the file if it exists. |
| `--show-ips` | Keep addresses and fingerprints in the page. Leave it off for a page you share. |
| `--max-events N` | The newest events to keep, 50,000 by default. The footer says how many the log had. |

## Get the log

Oluso writes a line for each request it flags, and for each request on which a rule in shadow fired. The line is
`oluso` followed by the event as JSON, at warning level. Python writes it through its `logging` module, and the
JavaScript engine through `console.warn` unless you give it another log. Save the lines wherever the app runs:

| Where the app runs | Command |
|---|---|
| Docker Compose | `docker compose logs --no-color web > web.log` |
| Kubernetes | `kubectl logs deployment/web --since=24h > web.log` |
| systemd | `journalctl -u web --since yesterday --output cat > web.log` |
| AWS CloudWatch Logs | `aws logs tail /aws/lambda/web --since 1d > web.log` |
| Cloudflare Workers | `wrangler tail --format json > worker.json`, left running while traffic comes in |
| Anywhere else | Download or export the logs, as text or as JSON. |

A prefix before `oluso`, such as a time, a level, or Docker Compose's `web-1  |`, doesn't matter.

## What the page shows

| Section | What it shows |
|---|---|
| Tiles | Flagged requests, and how many of them were challenged, held, and blocked, and how many were in shadow, which means Oluso decided but didn't act. |
| Over time | Flagged requests in columns by verdict. A column covers an hour, 3 or 6 hours, a day, or a week or more, whichever fits the log in 60 columns or fewer. The Table button shows the numbers. |
| Routes | Each route's flagged requests by verdict, its mode, and its most common reason. The mode comes from `--policy` when you give it, and from the events otherwise. |
| Reasons | The checks and limits behind the flagged requests, most common first, each with what it means. Checks are described in [How Oluso decides](how-it-works.md), and limits by the policy's own `description`. |
| Where they came from | Networks (ASNs) and countries, and addresses with `--show-ips`. |
| Rules in shadow | Your rules that fired at weight 0, and how many of those requests were allowed. A rule that fires mostly on allowed requests needs another look before you enforce it. |
| Policy | The routes in `--policy`, and with `--before`, each change since the earlier file. |
| Decisions | Every event, newest first. Select one to see all of its fields. |

The filters at the top pick an app, a time span counted back from the newest event, a route, a mode, and text to look
for in the path, host, route, action, verdict, reference, checks, limits, and rules.

## What it reads

- An event is the rest of a line after its first `oluso {`. In a JSON log line it's the rest of a `message`, `msg`,
  `log`, `text`, `@message`, or `textPayload` field. Either way, the event has to end the line or the field.
- A log in which no line holds an event is read as JSON documents one after another, such as a JSON export or what
  `wrangler tail --format json` writes, when it's 64 MB or less.
- An event needs a time (`ts`, in seconds) and a verdict.
- A line longer than 1,000,000 bytes is skipped, and the footer counts it.
- Text fields keep their first 200 characters, and lists their first 64 entries.

## Sharing the page

The page holds the policy you pass, and with `--show-ips` the addresses and fingerprints from the log. Share it as
you would the log.

A line that ends with text a visitor chose, such as `login failed for <name>`, can hold an event the visitor made up,
and the page counts it. To rule this out, quote such values in your log format, or log them before the end of the
line. The page shows every value as text and runs none of it.
