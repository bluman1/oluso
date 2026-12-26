# Platforms

Every adapter in this package runs the engine inside your app. Give it `runtime`, a `Runtime` from
`oluso-shield/engine`, where you would give a sidecar's `url`. Nothing else runs beside the app, so Oluso goes wherever
the app goes.

| Where the app runs | Adapter | The client's address | Store |
|---|---|---|---|
| Cloudflare Workers | [`withOluso` from `oluso-shield/cloudflare`](#cloudflare-workers) | `CF-Connecting-IP`, read for you | Durable Objects, wired for you |
| Vercel, or any Next.js host | [`olusoProxy`, `olusoRoute` from `oluso-shield/next`](#vercel-and-nextjs) | `forwardedFor(1)` | Redis over REST |
| Netlify | [`guard` from `oluso-shield/fetch`](#netlify) | `context.ip` | Redis over REST |
| Deno, Bun, Hono, and other fetch handlers | [`guard` from `oluso-shield/fetch`](#fetch-handlers) | what the server gives | Redis over REST or TCP |
| Node.js servers: Heroku, Render, Fly.io, Railway, Azure App Service, Google Cloud Run, AWS EC2 and ECS | [Express, Fastify, `node:http`](#nodejs-servers) | the socket, or your proxy's header | Redis over TCP |

Each instance of the app has to share one store, or each counts on its own. [Stores](stores.md) covers them.

## Make the runtime once

Make one `Runtime` in a module of its own, and import it wherever an adapter needs it. Building one checks the whole
policy and rule pack, so it belongs outside the request handler.

```js
// oluso.js
import { Runtime } from "oluso-shield/engine";
import { RedisRestStore } from "oluso-shield/stores/redis-rest";
import policy from "./oluso-policy.json" with { type: "json" };

export const runtime = new Runtime(
  { POLICY: policy, TARGET_SALT: process.env.OLUSO_TARGET_SALT },
  { store: new RedisRestStore({
      url: process.env.UPSTASH_REDIS_REST_URL, token: process.env.UPSTASH_REDIS_REST_TOKEN }) },
);
```

The runtime reads `OLUSO_CHALLENGE_SECRET` and the challenge providers' secrets from the environment when it has
`process.env`. The [README](../README.md#run-the-engine-without-a-sidecar) lists its settings.

## Cloudflare Workers

`withOluso` wraps the Worker's default export. It makes the runtime at the first request, from the Worker's own
variables and secrets, and keeps the counters in a Durable Object that every location shares.

```js
// src/worker.js
import { withOluso } from "oluso-shield/cloudflare";
import policy from "./oluso-policy.json";

export { OlusoCounters } from "oluso-shield/cloudflare/counters";

export default withOluso({
  async fetch(request, env, ctx) {
    return fetch(request); // your Worker: an app, env.ASSETS, or the origin behind it
  },
}, { settings: { POLICY: policy } });
```

```jsonc
// wrangler.jsonc
{
  "name": "shop",
  "main": "src/worker.js",
  "compatibility_date": "2026-06-01",
  "durable_objects": { "bindings": [{ "name": "OLUSO_COUNTERS", "class_name": "OlusoCounters" }] },
  "exports": { "OlusoCounters": { "type": "durable-object", "storage": "sqlite" } }
}
```

A Worker that already lists `migrations` adds one for the class instead, as
[Stores](stores.md#cloudflare-durable-objects) shows.

```sh
npx wrangler secret put OLUSO_TARGET_SALT
npx wrangler secret put OLUSO_CHALLENGE_SECRET
```

- The client's address comes from `CF-Connecting-IP`, and the country and network from `request.cf`. Cloudflare sets
  both. Under `wrangler dev`, a client can send `CF-Connecting-IP` itself, so test limits locally with that in mind.
- The runtime takes `OLUSO_TARGET_SALT`, `OLUSO_CHALLENGE_SECRET`, `OLUSO_TURNSTILE_SECRET`, `OLUSO_HCAPTCHA_SECRET`,
  `OLUSO_RECAPTCHA_V2_SECRET`, and `OLUSO_RECAPTCHA_V3_SECRET` from `env`. `OLUSO_POLICY` can hold the policy's JSON in
  place of the `POLICY` setting, and `OLUSO_ALERTS` the `ALERTS` hooks' JSON. A `${NAME}` in the hooks is read from
  `env`, so webhook addresses and keys can be secrets.
- `settings` can be a function of `env`, for settings that come from bindings: `settings: (env) => ({ ... })`.
  Settings given as an object are checked when the Worker loads, so a misspelled name or a bad policy stops
  `wrangler dev` and the deploy. Settings from a function are checked at the first request.
- The count of each response waits on `ctx.waitUntil`, so the Worker answers first and counts after.
- Every other handler on the export, such as `scheduled` or `queue`, stays as it was.
- `counters` names another binding, and `shards` spreads the counters over more objects (16).
  [Stores](stores.md#cloudflare-durable-objects) covers capacity and where the objects live.
- The client's options work here too. Their hooks get `env` and `ctx` after their own arguments:
  `keys: (request, { body }, env) => ({ api_key: request.headers.get("X-API-Key") })`.
- A handler names its outcome with the `X-Oluso-Outcome` response header, or with `stateOf(request).setOutcome()`.

With Hono, wrap its `fetch`: `export default withOluso({ fetch: (request, env, ctx) => app.fetch(request, env, ctx) },
{ settings })`.

## Vercel and Next.js

`olusoProxy` checks requests in `proxy.js`, and `olusoRoute` wraps a route handler. Both take the same `runtime`.

```js
// proxy.js
import { NextResponse } from "next/server";
import { forwardedFor, olusoProxy } from "oluso-shield/next";
import { runtime } from "./oluso.js";

const oluso = olusoProxy({ runtime, clientIp: forwardedFor(1) });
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
import { runtime } from "../../../oluso.js";

const guard = olusoRoute({ runtime, clientIp: forwardedFor(1), after });

export const POST = guard(async (request, context, oluso) => {
  const user = await signIn(await request.json());
  if (!user) oluso.setOutcome("failure");
  return Response.json({ ok: Boolean(user) });
});
```

- Vercel overwrites `X-Forwarded-For` with the client's address, so `forwardedFor(1)` reads it there. Behind a proxy
  of your own in front of Vercel, use `forwardedFor(2)`.
- A proxy never sees the response, so it can't count failures. Put sign-in, password reset, and payment routes in
  `olusoRoute`, and list them in `COUNTED` so the proxy skips them. A path that both check counts twice.
- Keep every other path in the `matcher`, `/api` included. A route the proxy skips and `olusoRoute` doesn't wrap
  goes unchecked, even for a client the proxy has already blocked.
- `after` sends the count once the response has gone, on Vercel and under `next start` alike.
- Give the runtime a store that the proxy and the routes share, such as [Redis over REST](stores.md#redis-over-rest)
  from Upstash. Next.js loads `proxy.js` and each route as separate copies of `oluso.js`, and on Vercel they run in
  separate instances, so with the memory store a client the proxy blocked still reaches a route in `olusoRoute`. On
  one server under `next start`, `export const runtime = globalThis.olusoRuntime ??= new Runtime(...)` also makes
  them share one.
- Next.js redirects `/admin-old/` to `/admin-old` before the proxy runs, unless `trailingSlash` is on. Write decoy
  paths the way requests reach the proxy.

## Netlify

An edge function in front of the site. Edge functions read variables with `Netlify.env.get`, so this one makes its own
runtime:

```js
// netlify/edge-functions/oluso.js
import { Runtime } from "oluso-shield/engine";
import { guard } from "oluso-shield/fetch";
import { RedisRestStore } from "oluso-shield/stores/redis-rest";
import policy from "../../oluso-policy.json" with { type: "json" };

const env = (name) => Netlify.env.get(name);
const runtime = new Runtime(
  { POLICY: policy, TARGET_SALT: env("OLUSO_TARGET_SALT"), CHALLENGE_SECRET: env("OLUSO_CHALLENGE_SECRET") },
  { store: new RedisRestStore({ url: env("UPSTASH_REDIS_REST_URL"), token: env("UPSTASH_REDIS_REST_TOKEN") }) },
);

export default guard((request, context) => context.next(), {
  runtime,
  clientIp: (request, context) => context.ip,
  waitUntil: (promise, context) => context.waitUntil(promise),
  edge: (request, details, context) => ({ country: context.geo?.country?.code ?? null }),
});

export const config = { path: "/*", excludedPath: ["/*.css", "/*.js"] };
```

- Give the variables the Functions scope in Netlify. Edge functions don't see variables set in `netlify.toml`.
- Install the package with `npm install`. Netlify calls npm packages in edge functions a beta feature.
- A Netlify Function that answers requests itself takes the same options, with its own handler in place of
  `context.next()`, and can import the shared `oluso.js`, since functions have `process.env`.

## Fetch handlers

`guard(handler, options)` wraps any function that takes a `Request` and returns a `Response`. The handler's other
arguments pass through to it, and to `clientIp`, `waitUntil`, and the hooks.

```js
import { guard } from "oluso-shield/fetch";
import { runtime } from "./oluso.js";

// Deno
Deno.serve(guard(handler, { runtime, clientIp: (request, info) => info.remoteAddr.hostname }));

// Bun
Bun.serve({
  fetch: guard(handler, { runtime, clientIp: (request, server) => server.requestIP(request)?.address ?? "" }),
});
```

| Option | What it does |
|---|---|
| `clientIp(request, ...rest)` | The client's address, from a place the client can't write to. Required. |
| `waitUntil(promise, ...rest)` | Keeps the platform running until the count is stored. Leave it out on a server that keeps running. |
| `onDecision(decision, request)` | Called with each decision. |
| `client` | An `Oluso` client to share between handlers, in place of the client's options. |

The handler names an outcome with the `X-Oluso-Outcome` response header, which never leaves, or with
`stateOf(request).setOutcome("failure")`. `stateOf` comes from `oluso-shield/fetch`. In Hono, pass it `c.req.raw`.

Behind a proxy of your own, read the address from the header it sets, as `forwardedFor` does in `oluso-shield/next`.

## Node.js servers

Express, Fastify, and `node:http` take `runtime` the same way:

```js
import express from "express";
import oluso from "oluso-shield/express";
import { runtime } from "./oluso.js";

const app = express();
app.use(oluso({ runtime }));
```

```js
import olusoFastify from "oluso-shield/fastify";
app.register(olusoFastify, { runtime });
```

```js
import { withOluso } from "oluso-shield/http";
http.createServer(withOluso(listener, { runtime })).listen(8000);
```

Use [Redis over TCP](stores.md#redis-over-tcp) when the app runs on more than one machine or process.

Behind a load balancer, the socket's address is the balancer's. Express reads the client's from `X-Forwarded-For` once
you tell it how many proxies are in front, as in `app.set("trust proxy", 1)`. Fastify has its own `trustProxy`
option. For `node:http`, pass `clientIp`.

## Sidecar or runtime

Both give the same verdicts, since the vectors in `tests/conformance` hold the JavaScript engine to the Python one.
Run the sidecar when one policy should guard apps in several languages, or when a reverse proxy should check requests
before they reach the app. Run the engine in the app everywhere else.

With `runtime`:

- `record` takes the decision that `check` returned, not its reference.
- `url`, `token`, and `timeout` do nothing. `maxBody` follows the runtime's `MAX_BODY` unless you set it.
- The runtime's `FAIL_OPEN` and `OUTCOME_HEADER` stand for the client's `failOpen` and `outcomeHeader`. Set them in
  the runtime's settings. A client option that says otherwise throws, so a setting is never ignored.
- The runtime's `KEY_PROVIDER` and `TRUST_PROVIDER` get the request the adapter got: the standard `Request` in
  `oluso-shield/fetch`, `oluso-shield/next`, and `oluso-shield/cloudflare`, and the framework's own request in
  Express, Fastify, and `node:http`. The client's `keys` and `account` options work too, and an account one gives
  stands.
