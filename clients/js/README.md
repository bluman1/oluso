# Oluso for JavaScript

This package is Oluso's engine in JavaScript, and adapters that put it in front of an app: Cloudflare Workers, Next.js
on Vercel or anywhere else, Netlify, Deno, Bun, Hono, Express, Fastify, and `node:http`. Each adapter runs the engine in
the app's own process when you give it `runtime`, or asks an Oluso sidecar when you give it `url`.
[Platforms](docs/platforms.md) shows the setup for each one.

It has no dependencies and includes type declarations. The engine uses only Web-standard APIs. The Node.js adapters
need Node.js 22 or newer.

The engine keeps its counters in a store that every instance of the app shares. [Stores](docs/stores.md) covers Redis
and Cloudflare Durable Objects.

## Install

```sh
git clone https://github.com/bluman1/oluso
npm install ./oluso/clients/js
```

The package is `oluso-shield`. The name `oluso` on the npm registry belongs to an unrelated package, so
`npm install oluso` installs someone else's code. The `npx oluso-shield` commands below run the copy installed here.

To write a starter policy from the app's routes, run `npx oluso-shield init` in the app's folder. It writes
`oluso-policy.json` in shadow mode and lists each route it found. Step 3 of the
[main README](../../README.md#3-write-the-policy) covers it.

To see what Oluso decided, save the app's log and run `npx oluso-shield dashboard app.log`. It writes one HTML page
from the events in the log. [The dashboard](../../docs/dashboard.md) describes it.

To hear about a burst of blocks while the policy is in shadow mode, set the `ALERTS` setting, and the runtime sends an
alert per attack to Slack, PagerDuty, a SIEM, or a webhook. Or schedule `npx oluso-shield alert app.log --since 15m`,
which exits with 3 when the blocks reach `--min`. `npx oluso-shield blocklist app.log --format cloudflare` lists
the networks Oluso blocked most, for an edge firewall. [Alerts and blocklists](../../docs/alerts-and-blocklists.md)
covers both.

To run the engine in the app, make a `Runtime` and pass it to the adapter as `runtime`.
[Platforms](docs/platforms.md) starts there. The examples below use a sidecar instead.

To use a sidecar, start it next to the app. [Adapters](../../docs/adapters.md#reverse-proxy) describes its settings.
The client looks for it at `http://127.0.0.1:9180`. If the sidecar wants a token, set `OLUSO_API_TOKEN` in the app's
environment.

## Express

```js
import express from "express";
import oluso from "oluso-shield/express";

const app = express();
app.set("trust proxy", "loopback");       // the proxies in front of the app
app.use(oluso());                         // at the root, before the body parsers
app.use(express.json());

app.post("/login", async (req, res) => {
  const user = await signIn(req.body);
  if (!user) req.oluso.setOutcome("failure");
  res.render(user ? "home" : "login");
});
```

The client's address is `req.ip`, which follows Express's
[`trust proxy`](https://expressjs.com/en/guide/behind-proxies.html) setting. The middleware also works in other
frameworks that call `(req, res, next)`; without `req.ip`, it uses the socket's address.

Mount it at the root so it sees the challenge path, `/.oluso/challenge`. Mount it before the body parsers so it sees
the body as the client sent it. After a parser, it uses `req.rawBody` when that's set, or
the parsed JSON. Any other parsed body counts as unread.

## Fastify

```js
import Fastify from "fastify";
import oluso from "oluso-shield/fastify";

const fastify = Fastify({ trustProxy: "127.0.0.1" });
await fastify.register(oluso, { timeout: 200 });

fastify.post("/login", async (request, reply) => {
  const user = await signIn(request.body);
  if (!user) request.oluso.setOutcome("failure");
  return reply.view(user ? "home" : "login");
});
```

The client's address is `request.ip`, which follows Fastify's
[`trustProxy`](https://fastify.dev/docs/latest/Reference/Server/#trustproxy) option. Register the plugin before your
routes and before hooks that answer requests themselves. It covers the whole app, not one scope.

## Next.js

`olusoProxy` checks requests in `proxy.js`, called `middleware.js` before Next.js 16. `olusoRoute` wraps a route
handler, and also reports how the request went.

```js
// proxy.js
import { NextResponse } from "next/server";
import { forwardedFor, olusoProxy } from "oluso-shield/next";

const oluso = olusoProxy({ clientIp: forwardedFor(1) });
const COUNTED = ["/api/login"]; // the routes wrapped in olusoRoute, which check themselves

export async function proxy(request) {
  if (COUNTED.some((path) => request.nextUrl.pathname.startsWith(path))) return NextResponse.next();
  return (await oluso(request)) ?? NextResponse.next();
}

export const config = { matcher: ["/.oluso/challenge", "/((?!_next/static|_next/image).*)"] };
```

```js
// app/api/login/route.js
import { after } from "next/server";
import { forwardedFor, olusoRoute } from "oluso-shield/next";

const guard = olusoRoute({ clientIp: forwardedFor(1), after });

export const POST = guard(async (request, context, oluso) => {
  const user = await signIn(await request.json());
  if (!user) oluso.setOutcome("failure");
  return Response.json({ ok: Boolean(user) });
});
```

- Give each path to the proxy or to the wrapper, not both. A request that both check counts twice. List the wrapped
  routes in `COUNTED`, and keep every other path in the `matcher`, `/api` included: a path neither one checks goes
  through unchecked.
- Keep `/.oluso/challenge` in the proxy's `matcher`, even when only route handlers are wrapped. That's where a
  browser sends its answer to a challenge.
- `clientIp` is required, because Next.js doesn't name the client. `forwardedFor(1)` takes the entry that the one
  proxy in front of the app added to `X-Forwarded-For`. Use `forwardedFor(2)` behind two proxies, and
  `clientIpFromHeader("X-Real-IP")` for a header your proxy or host always sets itself. An app that clients can reach
  without the proxy can't trust either one.
- `after` comes from Next.js 15.1 or newer. Without it, the report is sent without waiting, which is enough on a
  long-running server and can be cut short on a serverless platform.
- `olusoProxy` also takes `onDecision(decision, request)`, to read the verdict there.

The proxy has to reach the sidecar. When Next.js runs the proxy somewhere other than the app's own host, set `url` to
an address it can reach, and use a token.

## node:http

```js
import http from "node:http";
import { withOluso } from "oluso-shield/http";

const listener = (req, res) => { res.end("Hello"); };
http.createServer(withOluso(listener, { clientIp: (req) => req.socket.remoteAddress })).listen(8000);
```

`clientIp` names the client, and the socket's address is the default. Behind a proxy, read the header your proxy sets.
The wrapper also takes listeners for the `node:http2` compatibility API.

## Settings

Every adapter takes the same options. A misspelled one throws at startup.

| Option | Default | What it does |
|---|---|---|
| `runtime` | none | A `Runtime` from `oluso-shield/engine`, run in this process in place of a sidecar. `url`, `token`, and `timeout` then do nothing, and `failOpen` and `outcomeHeader` come from the runtime. |
| `url` | `http://127.0.0.1:9180` | The sidecar's address. |
| `token` | `OLUSO_API_TOKEN` | The bearer token the sidecar expects. |
| `timeout` | `300` | Milliseconds to wait for a check. A `POST` to `/.oluso/challenge` gets at least 15 seconds, since the sidecar may ask a [challenge provider](../../docs/adapters.md#challenge-providers) about it. |
| `failOpen` | `true` | Let a request through when the check fails. |
| `maxBody` | `1048576` | Bytes of body to send. A bigger body reaches the app whole, and the sidecar gets an empty one. |
| `outcomeHeader` | `X-Oluso-Outcome` | The response header the app can name an outcome in. |
| `action` | none | Returns the policy action, for a request the URL alone doesn't identify. |
| `target` | none | Returns the account a sign-in or reset is for. |
| `keys` | none | Returns the policy's keys this request carries, such as `{ api_key: "..." }`. |
| `account` | none | Returns what the app knows about the signed-in account. |
| `edge` | none | Returns `{ country, asn, scheme }`, or some of them, as your own edge reports them. |
| `onError` | logs a line | Called with an `OlusoError` for each failure. Its `kind` says what failed. |

`action`, `target`, `keys`, `account`, and `edge` are functions. Each gets the framework's request and `{ body }`, the
raw bytes or `null`, and can return a promise. They run before the check on every request, and `timeout` doesn't cover
them, so keep lookups fast.

```js
app.use(oluso({
  keys: (req) => ({ api_key: req.get("X-API-Key") }),
  account: async (req) => accountFor(req),
}));
```

`account` returns an object with any of `email`, `email_verified`, `phone_verified`, `identity_verified`,
`payment_verified`, `approved`, and `age_days`. The sidecar refuses a check with any other field, and the request then
goes through as a failed check does.

The sidecar doesn't trust the country, network, and scheme headers it gets with a request, because a client can write
them too. When your proxy or CDN always sets them itself, and clients can't reach the app around it, pass them with
`edge`. `country` is text, `asn` is a whole number, and `scheme` is `http` or `https`. With `https`, the pass cookie is
marked `Secure`.

```js
app.use(oluso({
  edge: (req) => ({ country: req.get("CF-IPCountry"), scheme: req.protocol }),
}));
```

## Report how a request went

After each response, the client sends the sidecar its status. The response never waits for that. When the status
doesn't tell the whole story, such as a sign-in form that comes back with 200, name the outcome in the handler:

| | Outcome | Keys the app learned |
|---|---|---|
| Express, `node:http` | `req.oluso.setOutcome("card_declined")` | `req.oluso.addKeys({ card: fingerprint })` |
| Fastify | `request.oluso.setOutcome("card_declined")` | `request.oluso.addKeys({ card: fingerprint })` |
| Next.js route handler | `oluso.setOutcome("card_declined")` | `oluso.addKeys({ card: fingerprint })` |

An outcome is `failure`, `success`, `not_found`, or one the policy declares. The app can set the `X-Oluso-Outcome`
response header instead. The client removes it before the response leaves. When both are set, `setOutcome` wins.

If a client hangs up early, the report waits for the app's own answer, so hanging up doesn't hide a failed sign-in.

`reference` and `verdict` are on the same object, and `decision` holds the rest. All of them are `null` or `false` when
the check failed. In shadow mode, `verdict` says what would have happened, and the request goes on.

## Check inside a handler

`Oluso` is the client the adapters use. Its `check` and `record` never throw.

```js
import { Oluso } from "oluso-shield";

const oluso = new Oluso();
const decision = await oluso.check({
  method: "POST", url: "/transfer", host: "app.example.com", clientIp: "203.0.113.7",
  headers: [["User-Agent", "..."]], action: "transfer",
});
if (decision.stop) return send(decision.answer);
await oluso.record(decision.reference, { status: 200, outcome: "success" });
```

## When the sidecar can't answer

A network error, a timeout, a status other than 200, an answer the client can't read, or a hook that throws lets the
request through. Set `failOpen` to `false` to answer 503 instead. The default log line says what kind of failure it was,
at most once every ten seconds, and holds nothing from the request.

## Limits

- `olusoProxy` can't report, because a Next.js proxy never sees the final response. Limits that count failures or
  not-found responses need `olusoRoute`, or another adapter.
- Next.js parses the URL before the app sees it, so an odd path such as `/a/../b` reaches the sidecar cleaned up.
  The other adapters send the path as received.
- The body is read for `POST`, `PUT`, `PATCH`, and `DELETE`, and the check waits until it has arrived or passes
  `maxBody`.
- For a body over `maxBody`, or one it can't read whole, the client sends `body_complete: false`, and the sidecar adds
  the `unread_input` signal. A policy can weigh that signal enough to stop the request.
- WebSocket upgrades don't pass through these adapters.

## Run the engine without a sidecar

`oluso-shield/engine` is the Python engine in JavaScript. With the same policy, rule pack, and store, it gives the same
verdicts, keeps the same counters, and accepts the same challenge tokens and passes. The adapters take a `Runtime` as
`runtime`, as [Platforms](docs/platforms.md) shows. To call it yourself:

```js
import { Runtime } from "oluso-shield/engine";
import policy from "./policy.json" with { type: "json" };

const runtime = new Runtime({ POLICY: policy, TARGET_SALT: process.env.OLUSO_TARGET_SALT });

async function handle(request, ip, waitUntil) {
  const { req, decision, response } = await runtime.check(request, { ip });
  if (response) return response;
  const [outcome, answer] = runtime.takeOutcome(await app(request));
  waitUntil(runtime.record(req, decision, answer.status, { outcome }));
  return answer;
}
```

Make one `Runtime` and keep it: building one checks the whole policy and rule pack.

- `check(request, options)` takes a standard `Request`. `response` is the `Response` to send, or `null` when the
  request goes on to the app. It also answers the challenge path. It reads a copy of the body, so the app can still
  read the original.
- `options` holds what the platform knows: `ip`, `country`, `asn`, and `scheme`. Take them from a place the client
  can't write to. `account` and `keys` are what the app knows, and `action` and `target` name what the URL doesn't.
- `record(req, decision, status, { outcome, keys })` counts the app's answer. It never throws. Wrap it in `waitUntil`,
  because these platforms stop work when the response ends.
- `takeOutcome(response)` returns the outcome from the `X-Oluso-Outcome` header, and the response without it.

The settings have the same names as the Python adapters' [settings](../../docs/adapters.md). The comment at the top of
`src/engine/runtime.js` lists them. These differ:

| Setting | Here |
|---|---|
| `POLICY`, `RULEPACK` | The object or its JSON, not a path, because the engine can't read files. `RULEPACK` also takes the name of a pack that ships with Oluso, such as `oluso:default`. |
| `STORE` | A store object. Without one, counters are in memory. |
| `TRUST_PROVIDER`, `KEY_PROVIDER` | Functions that take the `Request`. They can return a promise. In a client's `runtime`, they get the request the adapter got: the standard `Request` in `oluso-shield/fetch`, `oluso-shield/next`, and `oluso-shield/cloudflare`, and the framework's request in Express, Fastify, and `node:http`. |
| `CHALLENGE_PROVIDERS` | Classes or instances that extend `Provider`. |
| `REDIS_URL`, `REDIS_TIMEOUT`, `CHECK_EVERY` | Accepted, and do nothing. To change a policy while the app runs, call `runtime.engine.swap({ policy })`. |

To judge requests that don't come from the web, such as lines of a log, use `Engine`, `Request.build`, `loadPolicy`,
and `loadRulepack` directly.

### Stores

A store keeps the counters. `MemoryStore`, from `oluso-shield/stores/memory`, counts in one process or isolate. An edge
platform runs many of them, so limits need a store they share. Pass one as
`new Runtime(settings, { store })`.

A store is an object with one method, `async run(ops, now)`. `ops` is a list of operations to run in order, and `now` is
Unix time in seconds. It returns one result for each operation. Windows and lifetimes are in seconds.

| Operation | What it does | Result |
|---|---|---|
| `["hit", key, window]` | Adds a hit at `now`. | How many hits are in the window, this one included. |
| `["count", key, window]` | Counts hits without adding one. | How many hits are in the window. |
| `["add", key, member, window]` | Adds a member to a set, or renews it. | How many members the window holds. |
| `["members", key, window]` | Counts members. | How many members the window holds. |
| `["names", key, window]` | Lists members. | An array of members, in any order. |
| `["flag", key, ttl, reason]` | Sets a flag. A flag that's there is replaced only by a stronger one, or by one as strong that lasts longer. See `flagRank`. | `null` |
| `["reason", key]` | Reads a flag. | Its reason, or `null`. |

A hit exactly as old as the window is outside it. `run` throws when the store fails. With `FAIL_OPEN` on, Oluso then
judges the request on what it carries alone (`Engine.decideAlone`): a block on that stands, and any other request goes
through. After three failed checks in ten seconds Oluso leaves the store alone for five, judging requests the same
way. A failed
record doesn't count toward the three. With `FAIL_OPEN` off, every request tries the store.

Each call to `run` is a round trip, so the engine makes few of them:

| | Calls |
|---|---|
| `check` | 1. 2 when it sets a flag, spends a pass, or stops a request that leaves another mark. 3 at most. A request from a trusted network makes none. |
| `check` that answers with a puzzle | 1 more. |
| `record` | 1, or none when no limit counts the answer. 2 at most. |
| An answer to a puzzle | 2, or 3 when a provider checks it. A refused one makes 1 more for the fresh puzzle. |

### Where it differs from Python

- A pattern in a rule can't use `\N{...}`, the names of characters. Write the character, or `\u` and its number.
  `python -m oluso check` warns about these patterns.
- A `Request` resolves `/a/../b` to `/b` before the engine sees it, and drops a `#`. An adapter that has the raw request
  target can pass it as `url`.
- When requests from one sender arrive at the same moment, the engine can count a hit that Python would skip.
  It never lets through more than a limit or a pass allows.
- `\w`, `\d`, and case folding follow the runtime's version of Unicode, which can be newer than Python's.

### Rule packs

`rulepacks/` and `src/engine/rulepacks.js` are copies of `oluso/rulepacks/`, and `LICENSE` and `NOTICE` are copies of
the repository's. After you change a pack or a notice there, run `node scripts/sync-rulepacks.js`. A test fails when the
copies differ.

## Run the tests

```sh
npm test
```

The Express and Fastify tests run when `OLUSO_FRAMEWORKS` names a directory with both installed. The tests against a
real sidecar run when `OLUSO_SIDECAR_URL` is set. The Cloudflare tests run the Workers runtime on your machine when
`wrangler` is on the `PATH`, and need no account.

The engine's tests compare it with recorded answers from the Python engine. After you change the Python engine, record
them again from the root of the repository:

```sh
python clients/js/scripts/record-python-suite.py
python clients/js/scripts/make-parity-fixture.py
```
