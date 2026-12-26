# Oluso

Oluso (Yoruba for watchman) stops bots and abuse on web apps and APIs: credential stuffing, card testing, coupon and
gift card guessing, scraping, spam, fake sign-ups, SMS pumping, held stock, scanners, and injection. It decides with
plain rules, counters, and a policy file written for the app's own routes. Nothing in the request path calls a model
or an outside service, and the same request with the same state always gets the same verdict, with its reasons.

The same engine also reads the sign-in log on a Linux server, where it stops SSH password and key guessing: see
[Server sign-in logs](docs/server-logs.md).

It came out of a nine-day attack on five production services in December 2026. The tests replay what that attacker
did: rotating proxy networks, forged browser headers, password sprays spread across hundreds of addresses, webhooks
aimed at cloud metadata, and SQL injection probes. Licensed under Apache 2.0.

If you're a coding agent adding Oluso to an app, find the app in [Where it runs](#where-it-runs), then follow
[Set up Oluso](#set-up-oluso) in order. Each step ends with a check you can run. To change what Oluso checks once it
runs, follow [AGENTS.md](AGENTS.md).

- [Where it runs](#where-it-runs)
- [How Oluso decides](#how-oluso-decides)
- [Next to an edge firewall or a challenge service](#next-to-an-edge-firewall-or-a-challenge-service)
- [Set up Oluso](#set-up-oluso)
- [Before you call it done](#before-you-call-it-done)
- [Common mistakes](#common-mistakes)
- [Reference](#reference)
- [Results on the December 2026 attack](#results-on-the-december-2026-attack)
- [Results on SSH sign-in logs](#results-on-ssh-sign-in-logs)
- [What Oluso doesn't do](#what-oluso-doesnt-do)
- [Repository map](#repository-map)

## Where it runs

The engine runs inside the app's own process, in JavaScript or in Python. Both read the same policy file and give the
same verdicts: the JavaScript engine has to match more than 800 test cases recorded from the Python one. An app in any
other language asks the sidecar, a small Oluso server that runs beside it.

| Where the app runs | How Oluso runs | Use | Setup |
|---|---|---|---|
| Cloudflare Workers, Hono on Workers included | In the Worker, with counters in Durable Objects | `withOluso` from `oluso-shield/cloudflare` | [Workers](clients/js/docs/platforms.md#cloudflare-workers) |
| Vercel, or Next.js on any host | In `proxy.js` and the route handlers | `olusoProxy` and `olusoRoute` from `oluso-shield/next` | [Next.js](clients/js/docs/platforms.md#vercel-and-nextjs) |
| Netlify | In the function | `guard` from `oluso-shield/fetch` | [Netlify](clients/js/docs/platforms.md#netlify) |
| Deno, Bun, Hono, or another fetch handler | In the handler | `guard` from `oluso-shield/fetch` | [Fetch handlers](clients/js/docs/platforms.md#fetch-handlers) |
| Node.js servers on Heroku, Render, Fly.io, Railway, Azure App Service, Google Cloud Run, or AWS EC2 and ECS | In the app, as Express, Fastify, or `node:http` middleware | `oluso-shield/express`, `oluso-shield/fastify`, or `oluso-shield/http` | [Node.js servers](clients/js/docs/platforms.md#nodejs-servers) |
| Django | In the app, as middleware | `oluso.contrib.django.OlusoMiddleware` | [Django](docs/adapters.md#django) |
| Flask, Bottle, Pyramid, Falcon, or any WSGI app | In the app, around the WSGI callable | `oluso.contrib.wsgi.OlusoWSGI` | [WSGI](docs/adapters.md#wsgi) |
| FastAPI, Starlette, Litestar, Quart, or any ASGI app | In the app, around the ASGI app | `oluso.contrib.asgi.OlusoASGI` | [ASGI](docs/adapters.md#asgi) |
| PHP 8.1 or newer, or Laravel | Middleware that asks the sidecar | `clients/php` | [PHP](clients/php/README.md) |
| WordPress | A plugin that asks the sidecar | `clients/wordpress` | [WordPress](clients/wordpress/README.md) |
| Go with `net/http`, Go 1.22 or newer | Middleware that asks the sidecar | `clients/go` | [Go](clients/go/README.md) |
| Any other language | The app asks the sidecar's HTTP API before and after each request | The sidecar | [API](docs/adapters.md#check-and-record-api) |
| An app you can't change, behind nginx, Caddy, Traefik, or Envoy | The proxy asks the sidecar about each request | The sidecar | [Reverse proxy](docs/adapters.md#reverse-proxy) |
| A Linux server's SSH sign-ins | Reads the log sshd writes, and feeds a firewall list | `python -m oluso ssh` | [Server sign-in logs](docs/server-logs.md) |

Web pages and mobile apps that call a protected API add a client that answers challenges for them:
[`clients/browser`](clients/browser/README.md) wraps `fetch`, and [`clients/mobile`](clients/mobile/README.md) has
Swift for iOS and macOS, and Kotlin for Android and the JVM.

## How Oluso decides

Every request passes four layers, and each layer is data you can read.

1. Request checks look at one request: a forged or stale user agent, a known attack tool, a browser user agent
   without the headers that browser always sends, a scanner's path, a URL in the body aimed inside the network,
   SQL injection or a shell command in a parameter, a token that switches off its own signature check. Each check
   adds a named, weighted signal.
2. Limits count across requests in sliding windows: per address, network, client fingerprint, account, session, or
   any key the app names, such as a card, a phone number, a coupon code, or an API key. A limit can count every
   attempt or only the failures and outcomes the app reports.
3. Trust tiers let a risky action, such as a payout, a webhook, or an invite, require that the account proved
   something first, such as a verified phone number.
4. The policy sets thresholds for each action. The verdict is the strictest of the score, any limit that tripped,
   any trust shortfall, and any earlier flag on the client.

| Verdict | Meaning | What an adapter sends when it enforces |
|---|---|---|
| `allow` | Let it through. | The app's own response. |
| `challenge` | Ask the client to solve a puzzle, or to wait. | 429. A browser gets a proof-of-work page it solves on its own, or the policy's challenge provider. An API client gets the puzzle as JSON. A challenge a pass can't lift gets `Retry-After: 120`. |
| `hold` | Stop for now, usually because the account hasn't proven enough for this action. | 403, `{"error": "On hold", "reference": "ol_..."}` |
| `block` | Stop. | 403, `{"error": "Blocked", "reference": "ol_..."}` |

A policy runs in one of two modes. In `shadow`, Oluso decides and logs but never stops a request. In `enforce`, it
also stops them. Every policy starts in `shadow`, and a person decides when it moves to `enforce`.

Each route is either `human` (pages, sign-in, sign-up, checkout) or `machine` (payment webhooks, SMS gateway
callbacks, partner APIs). Machine routes skip the browser checks and the global per-address limits, because one
provider sends everyone's traffic from a few addresses, and they accept calls only from the networks they list.

## Next to an edge firewall or a challenge service

An edge firewall or bot service sees each request before the app does, and it is the cheap place to drop floods and
networks already known to be bad. It doesn't see whether a sign-in failed, which account or card a request named, or
what the account has proved. Oluso runs inside the app, so it counts those outcomes and keys against the app's own
routes. Keep the edge rules in place, and give Oluso the client address and country the edge forwards
([step 5](#5-get-the-clients-address-right)).

A challenge service such as Cloudflare Turnstile, hCaptcha, or Google reCAPTCHA judges whether a browser looks like a
person. Oluso decides when to ask. Name the service in the policy, and Oluso shows its widget in place of the
proof-of-work puzzle. A pass from it lifts only the challenges that could be a person's bad luck
([Challenge providers](docs/adapters.md#challenge-providers)).

## Set up Oluso

### 1. Find these in the app

Look these up in the codebase before you write anything. Later steps use each answer. Step 3's `init` finds the
framework, the hosting, and most of the routes and webhooks from the source; confirm what it finds, and look up the
rest.

| Find | Why | Used in |
|---|---|---|
| The language, the framework, and where the app runs | It picks the row in [Where it runs](#where-it-runs). | Step 2 |
| Routes for sign-in, sign-up, password reset, sending and checking one-time codes, checkout, and redeeming codes | They get limits. | Step 3 |
| Routes that other companies call, such as payment webhooks, SMS callbacks, and partner APIs, and the networks they call from | They become `machine` routes. | Step 3 |
| The app's own servers, health checks, and office networks | They go in `trusted_networks`, which skips every check. | Step 3 |
| How many processes, hosts, or edge locations serve requests | Counters must be shared between them. | Step 4 |
| What sits in front of the app: a CDN, a load balancer, or a reverse proxy | Oluso needs the client's real address. | Step 5 |
| How each limited route says it failed: a 401, a 200 that shows the form again, a declined card | Limits count failures. | Step 6 |

### 2. Install it

Install it from GitHub. The packages are named `oluso-shield`. The names `oluso` on npm and on PyPI belong to
unrelated packages, so `npm install oluso` and `pip install oluso` install someone else's code. The commands below take
the code on `main`. To pin a release, put its commit hash in place of `main`.

For JavaScript (Workers, Next.js, Netlify, Deno, Bun, Hono, and Node.js), install it from a copy of the repository. It
has no dependencies. Its Node.js adapters need Node.js 22 or newer.

```sh
git clone https://github.com/bluman1/oluso
npm install ./oluso/clients/js
```

For Python (Django, WSGI, and ASGI apps), install it with pip. It needs Python 3.10 or newer and has no runtime
dependencies. It installs as `oluso-shield` and imports as `oluso`. In a `requirements.txt`, write the line
`oluso-shield @ git+https://github.com/bluman1/oluso@main`.

```sh
pip install "oluso-shield @ git+https://github.com/bluman1/oluso@main"
pip install "oluso-shield[django,redis] @ git+https://github.com/bluman1/oluso@main"   # with the Django and Redis extras
```

For Go, run `go get github.com/bluman1/oluso/clients/go@main`. PHP, Laravel, and WordPress install from a copy of the
repository, as their READMEs show.

PHP, WordPress, Go, other languages, and reverse proxies also need the sidecar: the Python package, running beside
the app. It listens on `127.0.0.1:9180`. Its settings file takes the [settings](docs/adapters.md#settings) and
`PROXY`, which is required: the proxy in front of the app (`nginx`, `caddy`, `traefik`, or `envoy`), or any of them
when the app only calls the API.

```sh
echo '{"POLICY": "/etc/oluso/policy.json", "PROXY": "nginx"}' > /etc/oluso/sidecar.json
python -m oluso.contrib.forward_auth --settings /etc/oluso/sidecar.json
```

Step 3's `init` command comes with both packages: `npx oluso-shield init` runs the copy that npm installed, and `oluso-shield init` or
`python -m oluso init` with Python. The other command-line tools (`check`, `test`, `contribute`, `update`, `paths`,
and step 8's replay) come with the Python package. None of them has to run where the app runs: any machine with the
app's source or the policy file works, such as a laptop or a CI job.

Check: `python -m oluso --help` lists the commands `init`, `check`, `test`, `contribute`, `update`, and `paths`, and
`npx oluso-shield init --help` prints the options of `init`.

### 3. Write the policy

Run `init` in the app's folder. It reads the source, never runs it, and writes `oluso-policy.json` in shadow mode
with a route for each sign-in, sign-up, password reset, one-time code, checkout, coupon, payout, export, invite, and
form route it finds, and a `machine` route for each webhook:

```sh
npx oluso-shield init --rulepack rulepack.json      # with npm
python -m oluso init --rulepack rulepack.json       # with Python
```

It reads Next.js, Express, Fastify, Hono, Cloudflare Workers, Django (with Django REST framework), FastAPI, and Flask
routes, follows the prefixes they're mounted under, and finds the session cookie from the session library. It
recognizes a WordPress or WooCommerce site from its file names, and adds
[the paths WordPress serves](docs/templates.md#wordpress). It prints each route with the file and line it came from, the
routes whose prefix is only known when the app runs (listed under "To check"), and links to the wiring for the framework
it found. `--json` prints the same for an agent, `--dry-run` writes nothing, and `--dir` reads another folder.

To start from a template for the kind of business instead, or to fill in what `init` didn't find:

```sh
python -m oluso init --list
python -m oluso init --template store --out oluso-policy.json --rulepack rulepack.json
```

| Template | For |
|---|---|
| `basic` | Any small site: sign-in, sign-up, and a contact form. |
| `store` | Online stores: card testing, coupon guessing, scraping, and limited stock. |
| `saas` | Software and APIs: trial farming, API key abuse, bulk exports, and invite spam. |
| `marketplace` | Marketplaces: fake listings, message spam, review farms, and seller payouts. |
| `wallet` | Wallets, gift cards, and payouts: account takeover, races, and payout changes. |
| `bookings` | Tickets and bookings: held seats or slots, availability scraping, and card testing. |
| `content` | Publishers and communities: scraping, comment spam, and newsletter abuse. |
| `wordpress` | WordPress sites: sign-in guessing, comment spam, XML-RPC, and author lists. |
| `woocommerce` | WooCommerce stores: everything in wordpress, and card testing. |

Then edit `oluso-policy.json`:

1. Check each route's `path_prefix` against the app, or in a template, change it to the app's real path. A route
   matches a path that starts with its `path_prefix`, and `{name}` stands for one path segment, as in
   `/api/orders/{id}/pay`. Every route and action has a `description` that says what it's for. Delete the routes the
   app doesn't have, and add the ones `init` listed under "To check". A template also
   [guesses at sign-in forms](docs/templates.md#sign-in-forms-nobody-named) that no route names.
2. Give each `machine` route the networks its caller calls from, in `allow_networks`, and add one for each caller
   from step 1 that isn't there. Take the networks from the provider's published list. `allow_asns` lists AS numbers
   instead, and works only where Oluso learns a request's AS number: in a Cloudflare Worker, or from `ASN_HEADER`.
3. Put the app's own servers in `trusted_networks`.
4. Leave `"mode": "shadow"` as it is.

A small policy looks like this. [Starter policies](docs/templates.md) covers what each template holds, and
[How it works](docs/how-it-works.md) covers every field. The JSON Schema in `oluso/schema/policy.schema.json` lists
them all.

```json
{
  "version": "my-app-1",
  "mode": "shadow",
  "trusted_networks": ["192.0.2.10/32"],
  "routes": [
    {"name": "sign-in", "path_prefix": "/login", "methods": ["POST"], "action": "login"},
    {"name": "payment-webhook", "path_prefix": "/webhooks/payments", "methods": ["POST"], "kind": "machine",
     "action": "webhook", "allow_networks": ["198.51.100.0/24"]}
  ],
  "actions": {
    "default": {"challenge_at": 60, "block_at": 100},
    "login": {
      "challenge_at": 50,
      "block_at": 90,
      "limits": [
        {"name": "login-ip-failures", "by": "ip", "outcome": "failure", "max": 10, "window": 900,
         "verdict": "challenge"}
      ]
    },
    "webhook": {"challenge_at": 60, "block_at": 100}
  }
}
```

Check: `python -m oluso check --policy oluso-policy.json --rulepack rulepack.json` exits with 0. Fix every error and
read every warning. With `--json` it prints the same as JSON. The JavaScript `Runtime` also checks the policy when
it's built, and throws `PolicyError` on a mistake.

### 4. Wire it in

Use the setup page from [Where it runs](#where-it-runs). These are the smallest working setups. A JavaScript
`Runtime` takes the same settings as the Python adapters.

Cloudflare Workers:

```js
// src/worker.js
import { withOluso } from "oluso-shield/cloudflare";
import policy from "./oluso-policy.json";

export { OlusoCounters } from "oluso-shield/cloudflare/counters";

export default withOluso({
  async fetch(request, env, ctx) {
    return fetch(request); // the Worker's own handler
  },
}, { settings: { POLICY: policy } });
```

The Worker also needs the `OLUSO_COUNTERS` Durable Object binding in `wrangler.jsonc`, which
[Workers](clients/js/docs/platforms.md#cloudflare-workers) shows.

Express (Fastify and `node:http` take `runtime` the same way):

```js
// oluso.js
import { Runtime } from "oluso-shield/engine";
import policy from "./oluso-policy.json" with { type: "json" };

export const runtime = new Runtime({ POLICY: policy, TARGET_SALT: process.env.OLUSO_TARGET_SALT });
```

```js
import express from "express";
import oluso from "oluso-shield/express";
import { runtime } from "./oluso.js";

const app = express();
app.use(oluso({ runtime }));
```

Django:

```python
MIDDLEWARE = [
    # ...
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "oluso.contrib.django.OlusoMiddleware",
]

OLUSO = {
    "POLICY": "/etc/oluso/policy.json",
    "STORE": "sqlite:///var/lib/oluso/state.db",   # or redis://redis:6379/3
}
```

Flask, or any WSGI app (`OlusoASGI` takes the same settings for an ASGI app):

```python
import os

from oluso.contrib.wsgi import OlusoWSGI

app.wsgi_app = OlusoWSGI(app.wsgi_app, {
    "POLICY": "/etc/oluso/policy.json",
    "STORE": "sqlite:///var/lib/oluso/state.db",
    "TARGET_SALT": os.environ["OLUSO_TARGET_SALT"],
    "CHALLENGE_SECRET": os.environ["OLUSO_CHALLENGE_SECRET"],
})
```

Go, with the sidecar running beside the app:

```go
client, err := oluso.New(oluso.Config{
	OnError: func(err error) { log.Print(err) },
})
if err != nil {
	log.Fatal(err)
}
log.Fatal(http.ListenAndServe(":8000", client.Middleware(mux)))
```

Every setup also needs these settings. [Settings](docs/adapters.md#settings) lists the rest.

| Setting | Set it to | If you skip it |
|---|---|---|
| The store: `STORE`, or the `store` option of a JavaScript `Runtime` | Workers get Durable Objects from `withOluso`. Vercel and Netlify take Redis over REST, and Node.js servers take Redis over TCP, as [Stores](clients/js/docs/stores.md) shows. In Python, `sqlite:///path` for the processes of one host, or `redis://host:6379/0` across hosts. Every copy of the sidecar shares one store. | Each process or instance counts on its own, so a sender gets several times the limit. Oluso logs a warning at startup. |
| `TARGET_SALT` | A random secret from the environment, such as the output of `openssl rand -hex 32`. Keep it the same across deploys. A Worker reads it from its `OLUSO_TARGET_SALT` secret. | Account and key hashes use no salt. Django uses `SECRET_KEY` in its place. |
| `CHALLENGE_SECRET` | 16 bytes or more from the environment. Oluso also reads `OLUSO_CHALLENGE_SECRET`. | Every challenge gets a plain 429, with no puzzle a person can solve. Django uses `SECRET_KEY` in its place. |

Never write a secret into the policy or into any file that gets committed.

Check: the app starts. A misspelled setting name stops it at startup.

### 5. Get the client's address right

Oluso counts by address, so it must see the client's address, not a proxy's.

| In front of the app | Settings |
|---|---|
| The app is a Cloudflare Worker | None. `withOluso` reads `CF-Connecting-IP` and `request.cf`. |
| The app is on Vercel | `clientIp: forwardedFor(1)` from `oluso-shield/next`. Use `forwardedFor(2)` behind a proxy of your own. |
| The app is on Netlify | `clientIp: (request, context) => context.ip`, as [Netlify](clients/js/docs/platforms.md#netlify) shows. |
| Express or Fastify behind a load balancer | The framework's own setting, such as `app.set("trust proxy", 1)`. |
| Cloudflare, in front of a Python app | `CLIENT_IP_HEADER: "CF-Connecting-IP"`, `COUNTRY_HEADER: "CF-IPCountry"`, and Cloudflare's published address ranges in `TRUSTED_PROXIES`. |
| A reverse proxy or load balancer, in front of a Python app or the sidecar | `TRUSTED_PROXIES` lists the proxy's networks. Oluso reads `X-Forwarded-For` from those only, and takes the rightmost address that isn't a proxy. |
| A proxy on a Unix socket, such as nginx in front of gunicorn | `TRUST_SOCKET_PEER: True`, as well as the header setting. |
| An app that calls the sidecar's API | The app sends `client_ip` in each call, from its own proxy's header. |
| Nothing: the app takes connections from the internet itself | None. |

Check: in step 7, the event's `ip` field holds your own public address. A private address (`10.x`, `172.16.x` to
`172.31.x`, `192.168.x`, or `127.0.0.1`) means Oluso sees the proxy, and every visitor shares one counter.

### 6. Tell Oluso how each request went

Limits with `"outcome": "failure"` count responses with a status in `failure_statuses` (401, 403, and 429 by
default). Most sign-in routes need nothing more. For the rest:

- A route that shows a failure with a 200, such as a sign-in form that renders again, sets the response header
  `X-Oluso-Outcome: failure`. Every adapter reads it and removes it before the response leaves. In Express, Fastify,
  `node:http`, and Next.js route handlers, the handler can call `setOutcome("failure")` instead.
- A route with its own outcomes, such as a declined card or a wrong code, names them in the policy's `outcomes` and
  sends the name the same way, as in `X-Oluso-Outcome: card_declined`.
- Limits that count a card, a phone number, or a coupon code need that key. JavaScript adapters take a `keys`
  function, and handlers can call `addKeys`. Python reads the body fields in `KEY_FIELDS` and the headers in
  `KEY_HEADERS`. [Keys](docs/adapters.md#keys) shows each way to pass them.
- An action with `min_trust` needs the account. JavaScript adapters take an `account` function that returns what the
  app knows about it. In Python, `TRUST_PROVIDER` returns an `oluso.Account` for the request.

[Report how a request went](clients/js/README.md#report-how-a-request-went) and
[Telling Oluso how a request went](docs/adapters.md#telling-oluso-how-a-request-went) show where each adapter takes
these from.

Check: send `max` + 1 failed sign-ins from one address. With the policy above, that's 11. The last one logs an event
with `login-ip-failures` in its `limits`.

### 7. Deploy in shadow, and confirm it runs

Deploy with `"mode": "shadow"`. Then, from an address that isn't in `trusted_networks`, ask for a path that
scanners ask for:

```sh
curl -s -o /dev/null -w "%{http_code}\n" -A "curl/8.5.0" https://YOUR_HOST/.env
```

Check, all three:

- The response is the app's own, such as its usual 404. In shadow, Oluso changes no response.
- The app's log gets one warning line: `oluso` and a JSON event with `"verdict":"challenge"` and `"enforced":false`.
  JavaScript writes it with `console.warn`, so on Workers it's in the Worker's logs. Python writes it on the `oluso`
  logger. With the sidecar, the line is in the sidecar's output.
- A page load from a current browser logs nothing, because Oluso logs every verdict except `allow`.

The event looks like this, cut to its main fields:

```text
oluso {"reference":"ol_84ae4874fb02","host":"shop.example.com","method":"GET","path":"/.env","ip":"203.0.113.7",
"route":"default","action":"default","verdict":"challenge","enforced":false,"score":95,"signals":["ua_tool",
"scanner_path"],"limits":[],...}
```

The `reference` is the one a stopped client sees in its error, so support can find why any request stopped.
[Events](docs/how-it-works.md#events) lists every field. An event never holds the body, the query string, or an
account name.

### 8. Measure, then hand off to a person

1. Replay the app's access logs through the policy. Oluso reads Caddy JSON logs and nginx combined logs:

   ```sh
   python -m oluso.replay /var/log/nginx/access.log --policy oluso-policy.json --rulepack rulepack.json
   ```

   A labels file (`--labels`) marks known attacks and known good traffic, and the report then gives a catch rate for
   each attack and a false positive rate for each kind of good traffic. `examples/labels.example.json` shows the
   format. The report holds counts only, and shows addresses only with `--show-ips`.
2. Let shadow run for at least a day of real traffic. Count the events by verdict and signal, and look for real
   users among them. `dashboard` builds one page from those log lines that does the counting; see
   [The dashboard](docs/dashboard.md):

   ```sh
   python -m oluso dashboard app.log --policy oluso-policy.json
   ```

   While it runs, set `ALERTS` so a burst of blocks reaches a person within the minute, in Slack, PagerDuty, a SIEM,
   or a webhook, or schedule `alert` over the log; see [Alerts and blocklists](docs/alerts-and-blocklists.md).
3. Report both to a person. Don't switch to `enforce` yourself. After a person approves, set `"mode": "enforce"`
   for the whole policy, or on one route at a time with the route's own `mode`.

## Before you call it done

- [ ] `python -m oluso check` exits with 0, and every warning is read.
- [ ] The policy's `mode` is `shadow`.
- [ ] Every third-party caller has a `machine` route with `allow_networks` or `allow_asns`.
- [ ] The app's own servers and health checks are in `trusted_networks`.
- [ ] Every process, host, and edge location shares one store.
- [ ] `TARGET_SALT` and `CHALLENGE_SECRET` come from the environment, and no file in git holds them.
- [ ] An event from step 7 shows your real public address in `ip`.
- [ ] Sign-in, reset, code, and payment routes report failures (step 6).
- [ ] The replay and the shadow events are reported to a person, with the counts.

## Common mistakes

| What goes wrong | What you see | Fix |
|---|---|---|
| Oluso sees the proxy's address | Every event has the same private `ip`, and limits trip for everyone at once. | Step 5. |
| Several processes or instances with the memory store | Limits trip at several times their `max`. A warning at startup. | Give them a shared store. |
| A Next.js proxy is expected to count failures | Failure limits never trip. A proxy never sees the response. | Wrap those routes in `olusoRoute`. |
| A payment or SMS provider on a `human` route | Its webhooks get browser signals such as `no_accept_language`. | Make the route `machine`, with `allow_networks`. |
| Testing from a trusted network | Nothing is ever logged. `trusted_networks` skips every check. | Test from another address. |
| A large upload on sign-in or sign-up | The event has `unread_input`. Oluso reads at most `MAX_BODY` (1 MB). | Expected. The templates weight it to block on those actions. |
| `npm install oluso` or `pip install oluso` | An unrelated package in the app. | Install `oluso-shield` (step 2). |
| Enforcing before measuring | Real users get 403s and 429s. | Go back to shadow and step 8. |

## Reference

### Commands

| Command | What it does |
|---|---|
| `npx oluso-shield init` or `python -m oluso init` | Reads the app in the current folder and writes `oluso-policy.json`, in shadow. `--rulepack rulepack.json` also writes an empty rule pack; `--json`, `--dry-run`, and `--dir` as in step 3. |
| `python -m oluso init --list` | Lists the templates. |
| `python -m oluso init --template NAME --out oluso-policy.json --rulepack rulepack.json` | Writes a template's starter policy, in shadow, and an empty rule pack. |
| `python -m oluso check --policy oluso-policy.json --rulepack rulepack.json` | Validates both files. `--json` for JSON. |
| `python -m oluso test --policy oluso-policy.json --rulepack rulepack.json` | Runs every custom rule's examples through the engine. |
| `python -m oluso update --rulepack rulepack.json` | Shows what changed in the shipped rules after an upgrade. `--accept` takes it, after a person approves. |
| `python -m oluso paths` | Works on the policy's `known_paths`. See [Attacks spread over many addresses](docs/spread-attacks.md). |
| `python -m oluso contribute` | Writes one of your rules to a folder, ready to share. |
| `npx oluso-shield dashboard LOG` or `python -m oluso dashboard LOG` | Writes `oluso-dashboard.html`, one page that shows the log's events by time, route, reason, and source. `--policy` adds each route's mode, and `--before` what changed since an earlier policy. See [The dashboard](docs/dashboard.md). |
| `npx oluso-shield alert LOG --since 15m --min 100` or `python -m oluso alert ...` | Counts what Oluso flagged and exits with 3 when the blocks reach `--min`, for a scheduled alert in shadow mode. `--hooks` sends it through `ALERTS` hooks, and `--test --hooks FILE` checks them. See [Alerts and blocklists](docs/alerts-and-blocklists.md). |
| `npx oluso-shield blocklist LOG --min-blocks 50 --format cloudflare` or `python -m oluso blocklist ...` | Lists the networks Oluso blocked most, for an edge firewall: `plain`, `cloudflare`, `nginx`, or `ipset`. |
| `python -m oluso ssh /var/log/auth.log --policy ssh-policy.json` | Judges a server's SSH sign-in log and writes an event line for each flagged try. `--follow` keeps reading, and `--hooks` sends alerts. See [Server sign-in logs](docs/server-logs.md). |
| `python -m oluso.replay LOGS --policy oluso-policy.json` | Replays access logs through the policy. `--format sshd` replays SSH sign-in logs. |
| `python -m oluso.money EVENTS --rules money.json` | Replays deposits and payouts through the money rules. See [Money rules](docs/money.md). |
| `python -m oluso.contrib.forward_auth --settings sidecar.json` | Runs the sidecar on `127.0.0.1:9180`. `--port` and `--host` change it. |

### The engine without an adapter

In JavaScript, a `Runtime` checks a standard `Request` and records the app's answer:

```js
import { Runtime } from "oluso-shield/engine";
import policy from "./oluso-policy.json" with { type: "json" };

const runtime = new Runtime({ POLICY: policy, TARGET_SALT: process.env.OLUSO_TARGET_SALT });

async function handle(request, ip, waitUntil) {
  const { req, decision, response } = await runtime.check(request, { ip });
  if (response) return response; // a block, a hold, or a challenge, when enforcing
  const [outcome, answer] = runtime.takeOutcome(await app(request));
  waitUntil(runtime.record(req, decision, answer.status, { outcome }));
  return answer;
}
```

`takeOutcome` reads and removes the `X-Oluso-Outcome` header.
[Run the engine without a sidecar](clients/js/README.md#run-the-engine-without-a-sidecar) covers the rest.

In Python, build the engine once, then decide and record around each request:

```python
from oluso import Request, build_engine

engine, watcher = build_engine("oluso-policy.json")  # with the rule pack that ships with Oluso

def handle(method, host, path, query, headers, ip, body):
    watcher.maybe_reload()  # picks up a changed policy or rule pack
    req = Request.build(method, host, path, headers, query=query, ip=ip, body=body, scheme="https")
    decision = engine.decide(req, target=username_from(body))
    if decision.blocked:  # true only when enforcing, for any verdict but allow
        status, error = {"challenge": (429, "Too many attempts"), "hold": (403, "On hold")}.get(
            decision.verdict, (403, "Blocked"))
        return status, {"error": error, "reference": decision.reference}
    status, response = app(method, path, body)
    engine.record_outcome(req, decision, status)
    return status, response
```

`body` can be text or bytes. Bytes are read as UTF-8. `decision.verdict`, `decision.signals`, `decision.limits`,
and `decision.reference` say what Oluso found. `record_outcome` takes an outcome name and keys too, as in
`engine.record_outcome(req, decision, 402, "card_declined", keys={"card": fingerprint})`. Oluso never counts a
response it produced itself. The adapters and the JavaScript `Runtime` also serve the challenge page and the pass
cookie, so use one of them where you can.

### Other reading

| Page | Covers |
|---|---|
| [Platforms](clients/js/docs/platforms.md) | The JavaScript setups for Workers, Next.js, Netlify, Deno, Bun, Hono, and Node.js. |
| [Oluso for JavaScript](clients/js/README.md) | The JavaScript package: adapters, settings, stores, and the engine. |
| [Adapters](docs/adapters.md) | The Python adapters, settings, responses, challenge providers, the sidecar's API, and proxy configurations. |
| [How it works](docs/how-it-works.md) | Every signal, limit, setting, and event field. |
| [The dashboard](docs/dashboard.md) | The page `dashboard` builds from the event log, and how to get the log from each platform. |
| [Alerts and blocklists](docs/alerts-and-blocklists.md) | Alerts the app sends to Slack, PagerDuty, a SIEM, a webhook, or a file; a scheduled alert over the log; and a firewall list of the networks Oluso blocked most. |
| [Starter policies](docs/templates.md) | What each template covers, and what the app reports to it. |
| [Server sign-in logs](docs/server-logs.md) | SSH sign-in guessing on Linux servers, read from the log sshd writes, and the firewall list that stops it. |
| [Customizing](docs/customizing.md) | Your own rules, overrides, and how shared rule updates wait for review. |
| [Attacks spread over many addresses](docs/spread-attacks.md) | Five opt-in rules for attacks that no single address gives away. |
| [Money rules](docs/money.md) | Flags on deposits and payouts, for apps that hold balances. |
| [Coverage](docs/coverage.md) | Oluso against the OWASP list of 21 automated threats. |
| [AI pentest agents](docs/ai-agents.md) | What an autonomous attack harness sends, and the settings that answer it. |
| [Effectiveness](docs/effectiveness.md) | The method behind the results below. |
| [Benchmarks](docs/benchmarks.md) | How much time Oluso adds to a request with each store, and how to rerun the timing. |
| [Updating](docs/updating.md) | Rule pack versions, incident packs, and release steps. |

Rule packs and policies are versioned JSON. Where Oluso reads them from files, it checks both every 30 seconds and
loads a new version without a restart. A file that fails validation is skipped, and the running version stays.

## Results on the December 2026 attack

Replayed against the access logs of the five attacked services, 122,907 requests through 26 December, with the engine
as of commit `a5c858f`. "Full browser headers" reruns each attack as a careful attacker would send it, with a current
browser's whole set of headers, so only the counters have anything to go on. The last column adds the five opt-in rules
from [Attacks spread over many addresses](docs/spread-attacks.md).

| Attack | Requests | Caught as logged | Full browser headers, one setup | A setup per address | A setup per address, with the spread rules |
|---|---|---|---|---|---|
| Brute force from one address | 13,228 | 100% | 99.9% | 99.9% | 99.96% |
| Forged Chrome/120 over proxies | 2,284 | 100% | 75.3% | 74.0% | 94.8% |
| Chrome/121 password spray over proxies | 812 | 100% | 64.4% | 54.7% | 90.0% |
| Forged Chrome/131 sign-in spray | 199 | 100% | 95.0% | 84.9% | 97.5% |
| Rotating-address data scraper | 1,721 | 100% | 85.6% | 57.6% | 94.8% |

Oluso flagged no request from known good traffic in any run: 12,188 requests from USSD gateway callbacks, signed-in
customers, the operator's own servers, a payroll job, a payment provider's webhooks, and the mobile app. The policy
lists in `trusted_networks` the one address that had also sent test attacks, which the spread rules otherwise follow
from site to site. A later scan from one rented server sent 56,930 requests to five APIs, and Oluso caught 99.93% of
them as logged and 99.90% with full browser headers. [Effectiveness](docs/effectiveness.md) has the method and every
run.

The two other detectors in the lab comparison below judged the same traffic. Alderson scored the copy of the logs from
25 December.

| Real traffic | Oluso | Alderson | Core Rule Set |
|---|---|---|---|
| Known good requests flagged, 6 groups | 0% | 82.1% | 0.5% |
| Attack requests caught as logged, 5 attacks | 100% | 91.9% to 100% | 0% to 1.6% |
| Attack requests caught, a setup per address | 90.0% to 99.96% | 94.9% to 100% | 0% to 1.6% |

At its default settings, acting on Alderson's flags would have stopped most real customers along with the attackers. Set
after the fact to flag no more than 1% of the good requests, it caught at most 15.7% of any attack. The Core Rule Set
looks for attack payloads in each request on its own, so ordinary sign-in tries and API calls sent too often, or from
too many addresses, pass it.
[Effectiveness](docs/effectiveness.md#other-detectors-on-the-real-traffic) has every group.

## Results on SSH sign-in logs

Replayed against 34.8 days of SSH sign-in logs from two production Linux servers that accept only keys, with Oluso's
`ssh` template, Fail2ban 1.1.1, and CrowdSec 1.8.3 at their default settings. An address that signed in is good. One
that never did is clearly unwanted when it sent something that isn't SSH, tried a username the server doesn't have,
or tried 3 times or more.

| Two servers | Oluso | Fail2ban, default mode | Fail2ban, aggressive mode | CrowdSec |
|---|---|---|---|---|
| Clearly unwanted addresses banned, Server A (166) | 115 | 21 | 37 | 21 |
| Clearly unwanted addresses banned, Server B (184) | 122 | 23 | 31 | 26 |
| Good addresses banned, Server A (213) and Server B (3) | 0 and 0 | 0 and 0 | 212 and 2 | 0 and 0 |
| Connections before an address's first ban, median | 2 and 2 | 82 and 6 | 5 and 5 | 7 and 6 |

In its default mode, Fail2ban doesn't count a refused key or a connection closed before sign-in as a failure, and on
a server that takes only keys most tries of real usernames end one of those two ways. Its aggressive mode counts
connections closed before sign-in, and the clients that sign in leave some of those too. CrowdSec ran without its
community blocklist, which a replay can't include. [Effectiveness](docs/effectiveness.md#ssh-sign-in-logs) has both
servers in full, and [scripts/ssh-compare](scripts/ssh-compare/README.md) reruns the comparison on any server's log.

## Results on public lab datasets

Replayed against [CSE-CIC-IDS2018](https://registry.opendata.aws/cse-cic-ids2018/), a public dataset of lab attacks
with full packet captures. Everything ran against the basic template untouched, with no sign-in path or session cookie
set.

| Attack | Requests | Caught |
|---|---|---|
| Brute force on a sign-in form | 13,144 | 99.2% |
| Cross-site scripting | 11,174 | 100% |
| SQL injection | 61 | 100% |
| HTTP floods (GoldenEye, Hulk, HOIC) | 2,913,225 | 99.94% |

The dataset's scripted users browsed 340 sites, each judged as if it ran the untouched template. Of their browsers'
7,699 page requests, 14 (0.18%) were challenged and none were blocked, and none of their 14,819 certificate status
checks was flagged. On the same lab's earlier [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html), the
untouched template caught 98.0% of a brute force, all of the cross-site scripting and SQL injection, and 92 of the 96
requests of a web scan from an infected machine, and it flagged 102 of 26,597 browser page requests (0.38%).

Two other open-source detectors judged the same requests at their defaults:
[Alderson](https://github.com/divergentlabsxyz/alderson), which scores requests with learned models, and the
[OWASP Core Rule Set](https://coreruleset.org/), the rule set that ModSecurity and Coraza run.

| Lab traffic | Oluso | Alderson | Core Rule Set |
|---|---|---|---|
| Brute force on a sign-in form, 3 attacks | 98.0% to 99.4% | 99.9% to 99.98% | 0% |
| Cross-site scripting, 2 years | 100% | 100% | 49.1% to 49.8% |
| SQL injection, 2 years | 100% | 100% | 52.4% to 65.6% |
| Floods, first 5,000 requests of each of 3 | 76.0% to 98.0% | 0% to 75.1% | 0% to 24.3% |
| Normal page requests flagged, 2018 | 0.18% | 50.7% | 7.7% |
| Normal page requests flagged, 2017 | 0.38% | 51.9% | 5.4% |
| Certificate status checks flagged, both years | 0% | 100% | 100% |

Set to flag no more of the normal pages than Oluso does, Alderson catches only what its syntax rules catch: about half
of the cross-site scripting and SQL injection, and none of the brute force.
[Effectiveness](docs/effectiveness.md#a-public-lab-dataset) has every setup, the
[comparison](docs/effectiveness.md#other-detectors-on-the-same-lab-data), and how to rerun it.

## What Oluso doesn't do

- It doesn't fix authorization bugs. A scraper that reads records through an endpoint that skips its permission
  check looks like a user until it trips a counter. An `ip_objects` limit caps how many different records one
  address can open, which slows the leak, but the fix belongs in the endpoint.
- It doesn't prove a person is human. The default challenge is a proof of work: each pass costs CPU time and slows
  a flood, but a script with a solver passes it too. A challenge provider looks at more, and it can be wrong as well.
  So a pass lifts only challenges that could be bad luck, never a block, a hold, a trust shortfall, or a limit the
  policy doesn't mark `passable`.
- It reads only what reaches it. Behind a CDN, it needs the CDN's client address and country headers, with the
  CDN's addresses in `TRUSTED_PROXIES`.

## Repository map

| Path | Holds |
|---|---|
| `clients/js/` | The JavaScript engine and its adapters for Workers, Next.js, Netlify, fetch handlers, and Node.js. |
| `clients/php/`, `clients/wordpress/`, `clients/go/` | Clients that ask the sidecar, for PHP and Laravel, WordPress, and Go. |
| `clients/browser/`, `clients/mobile/` | Clients that answer challenges in web pages, and in iOS, macOS, Android, and JVM apps. |
| `oluso/` | The Python engine and the command-line tools. |
| `oluso/contrib/` | The Django, WSGI, and ASGI adapters, and the sidecar (`forward_auth.py`). |
| `oluso/rulepacks/` | The shipped rule packs: `default.json`, `crawlers.json`, `community.json`, and incident packs. |
| `oluso/schema/` | JSON Schema for the policy and the rule pack. |
| `docs/` | The reference pages listed above. |
| `examples/` | An example policy, rule pack, labels file, and money rules. |
| `scripts/` | The proxy check that runs nginx, Caddy, Traefik, and Envoy in Docker, the crawler list update, the public dataset replays, and the SSH comparison with Fail2ban and CrowdSec. |
| `tests/` | The Python tests, the conformance vectors that the JavaScript engine must match, and the sample apps that both `init` commands are tested on. |

## Tests

```sh
cd clients/js && npm test
python -m unittest discover -s tests -t .
```

Maintained by Michael Ogundare.
