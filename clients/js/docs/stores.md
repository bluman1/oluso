# Stores

A store keeps the counters and flags the engine decides with. Every instance of your app has to share one store, or
each instance counts on its own and a sender gets several times the limit. Pick the one your platform can reach.

| Where the app runs | Store | Import |
|---|---|---|
| Cloudflare Workers | [Durable Objects](#cloudflare-durable-objects) | `oluso-shield/stores/durable-object`, `oluso-shield/cloudflare/counters` |
| Vercel, Deno, Bun, other edge platforms | [Redis over REST](#redis-over-rest) | `oluso-shield/stores/redis-rest` |
| Node.js servers, AWS Lambda, Heroku, Render, Azure | [Redis over TCP](#redis-over-tcp) | `oluso-shield/stores/redis-tcp` |
| One process | Memory | |

Every store gives the same answers as the Python package's `MemoryStore`, apart from the differences under
[Limits](#limits). None of them has a dependency.

## Redis over REST

`RedisRestStore` speaks the [Upstash Redis REST API](https://upstash.com/docs/redis/features/restapi), which Upstash
and Vercel's marketplace Redis from Upstash both offer. It uses only `fetch`.

```js
import { RedisRestStore } from "oluso-shield/stores/redis-rest";

const store = new RedisRestStore({
  url: process.env.UPSTASH_REDIS_REST_URL,
  token: process.env.UPSTASH_REDIS_REST_TOKEN,
});
```

Vercel's integration names these variables `KV_REST_API_URL` and `KV_REST_API_TOKEN`. Use the token that can write.
The read-only one can't count.

| Option | Default | What it does |
|---|---|---|
| `url` | | The database's REST address. |
| `token` | | The database's REST token. |
| `prefix` | `oluso:` | Goes before every key. |
| `timeout` | `500` | Milliseconds to wait for Redis. |
| `fetch` | the global one | The function that sends the request. |
| `random` | the platform's crypto | Returns a number from 0 up to 1. It tells apart hits at the same moment. |

Each run is one HTTP request that holds one script call. When Redis doesn't have the script yet, such as after a
restart, a second request sends it.

Put the database in the region where your functions run. A global Upstash database takes every write in its primary
region, so read regions elsewhere don't make runs faster.

## Redis over TCP

`RedisStore` needs Node.js. It works with a Redis server, Amazon ElastiCache, Azure Cache for Redis, Heroku, and
anything else that speaks the Redis protocol.

```js
import { RedisStore } from "oluso-shield/stores/redis-tcp";

const store = new RedisStore({ url: process.env.REDIS_URL });
```

| Option | Default | What it does |
|---|---|---|
| `url` | | `redis://[user][:password]@host[:port][/db]`, or `rediss://` for TLS. |
| `prefix` | `oluso:` | Goes before every key. |
| `timeout` | `500` | Milliseconds a run can take, including the time to connect. |
| `tls` | none | More options for Node's `tls.connect`, used with `rediss://`. |
| `random` | the platform's crypto | Returns a number from 0 up to 1. |

- Percent-encode a password with characters such as `/`, `@`, or `%`.
- With `rediss://`, the server's certificate must be valid. If your provider signs its own, pass its authority as
  `tls: { ca }`.
- Create the store once, outside the request handler. It keeps one connection and sends overlapping runs down it.
- When the connection drops between runs, as it can while a Lambda function is frozen, the next run opens a new one and
  tries once more. A run that is sent twice still counts once.
- A run that times out drops the connection.
- An idle store doesn't keep the process alive. `store.close()` closes the connection at once.

## Cloudflare Durable Objects

Export the class from your Worker's main module, and pass its binding to the store.

```js
import { DurableObjectStore } from "oluso-shield/stores/durable-object";
export { OlusoCounters } from "oluso-shield/cloudflare/counters";

export default {
  async fetch(request, env) {
    const store = new DurableObjectStore(env.OLUSO_COUNTERS);
    // ...
  },
};
```

```jsonc
// wrangler.jsonc
{
  "name": "shop",
  "main": "src/index.js",
  "compatibility_date": "2026-06-01",
  "durable_objects": { "bindings": [{ "name": "OLUSO_COUNTERS", "class_name": "OlusoCounters" }] },
  "exports": { "OlusoCounters": { "type": "durable-object", "storage": "sqlite" } }
}
```

A Worker that already lists `migrations` can't use `exports`. Add a migration there instead:

```jsonc
"migrations": [{ "tag": "v1", "new_sqlite_classes": ["OlusoCounters"] }]
```

The compatibility date must be `2024-04-03` or later.

| Option | Default | What it does |
|---|---|---|
| `shards` | `16` | How many objects share the keys. |
| `name` | `oluso` | The start of each object's name. Sites with different names share nothing. |
| `locationHint` | none | [Where Cloudflare should create the objects](https://developers.cloudflare.com/durable-objects/reference/data-location/), such as `weur` or `enam`. |
| `timeout` | `1000` | Milliseconds to wait for the objects. |

A run calls every object its keys belong to at the same time, so it takes as long as the slowest one.

**Where the objects live.** Cloudflare creates each object near the first request that reaches it, and it stays there.
A Worker elsewhere waits for the trip to that place and back. For visitors on one continent, that's short. For a
worldwide audience, a visitor on the far side of the world waits for a long trip on every run, and the engine makes up
to about three runs for each decision. The 16 objects can also land in different places if their first requests come
from different ones. Set `locationHint` to the region most of your visitors are in before the first deployment. If each
region can count on its own, use one `name` for each region.

**Capacity.** Cloudflare gives one object a soft limit of 1,000 requests a second, and queues or refuses calls past it.
All the operations on one key go to one object, so a very busy key, such as one endpoint's total, is bound by that.
More shards help the rest.

**Changing `shards` or `name` forgets every count and flag**, because keys move to other objects. Choose them once.

**Cost.** Each hit writes one row, and one more when it's deleted. An alarm sweeps expired rows every ten minutes, and
stops when nothing is left. See
[Durable Objects pricing](https://developers.cloudflare.com/durable-objects/platform/pricing/).

### Share one store between Workers

Several Workers, each in front of its own site with its own policy, can keep their counters in one Worker's Durable
Objects. An address caught on one site then counts as
[caught on the others](../../../docs/spread-attacks.md#caught-on-another-site), and each site still counts its own
requests. Choose one Worker to hold the objects, leave its config as above, and name it in the others' `script_name`:

```jsonc
// wrangler.jsonc of each other Worker
"durable_objects": { "bindings": [
  { "name": "OLUSO_COUNTERS", "class_name": "OlusoCounters", "script_name": "shop" }] }
```

- List each site in its policy's `hosts`, and set `caught_elsewhere`. Every key names its site, so counters stay apart.
  Two policies that list no hosts share one name, and their counters mix.
- Give every Worker the same `shards` and `name`. With different ones, they look for an address in different objects.
- Deploy the Worker that holds the objects first, and again before the others when you upgrade Oluso. Its code is what
  runs in the objects.
- Don't delete that Worker. Its counters go with it, and the other Workers' stores fail until they bind another.
- When a Worker already has objects of its own, keep its `export { OlusoCounters }` and its migration. Removing the
  class takes a migration that deletes it. The old objects empty themselves as their rows expire.
- The Workers share the objects' capacity. With about ten limits in a policy, one request calls most of the 16 objects,
  and the busiest of them twice, or up to three times when Oluso stops the request. Plan for about 330 requests a
  second over all the sites together, so that a scan fits too.

## Share a Redis with Python

Both Redis stores write the same keys, members, scores, expiry times, and flags as `RedisStore` in the Python package.
A Python sidecar and a JavaScript app that share a Redis see each other's counts and flags. Give both the same
database and prefix. The default prefix is the same.

## When a store fails

`run` throws a `StoreError`. Its `kind` is `timeout`, `network`, `status`, `redis`, `response`, or `request`. The
message never holds a key or a password. `cause` can, so take care where you log it. The caller decides whether to
let the request through. A `Runtime` lets it through when `FAIL_OPEN` is on, its default, and after three failed
checks within ten seconds it leaves the store alone for five seconds. A failed record doesn't count toward the three.

A run that fails may have done some of its work. Redis keeps what the script did before the failing operation. With
Durable Objects, each object does all of its part or none, but one object can finish while another fails.

## Limits

- Redis Cluster refuses a script whose keys sit in different slots. Use a database without cluster mode, or a prefix
  with a hash tag, such as `{oluso}:`, in every app that shares it. A hash tag puts every key on one node.
- Redis expires flags by its own clock and in whole seconds. A flag's `ttl` is rounded down, to at least one second.
  Durable Objects use the time the caller passes.
- Redis uses one name for one kind of value. A key can't hold hits and a flag at once. In a Durable Object it can.
- In Redis, a count over a short window drops older hits from that key. Count each key over one window. `names` never
  drops anything.
- Keep the clocks of your servers in step. A server that runs fast expires other servers' hits early.
- Upstash refuses keys over 32 KB and, on its smaller plans, requests over 10 MB.

## Test a store

`test/store-contract.js` runs a store through 33 recorded sequences and compares it with what Python's `MemoryStore`
answered. After a change to `oluso/store.py`, record them again from the repository's root:

```sh
python clients/js/test/fixtures/build_store_traces.py
```

`npm test` runs the Redis tests when `redis-server` is on the `PATH`, the Python interop tests when `OLUSO_PYTHON` names
a Python with `redis` installed, and the Durable Object tests when `wrangler` is on the `PATH`. It skips the rest. The
Durable Object tests run on your machine and need no Cloudflare account.
