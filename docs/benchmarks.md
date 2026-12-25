# Benchmarks

These numbers say how much time Oluso adds to one request with each store. They come from one machine and one policy,
so run the [benchmark](#run-it-yourself) on your own machine before you plan capacity.

All times are in milliseconds (ms). p50 is the time half of the requests stayed under. p95 and p99 are the times that 95
and 99 in 100 stayed under.

## Python

| Store | Request | Before the app, p50 | p50 | p95 | p99 | Requests per second |
|---|---|---|---|---|---|---|
| `MemoryStore` | Sign-in POST | 0.99 ms | 1.16 ms | 1.20 ms | 1.22 ms | 860 |
| `MemoryStore` | Search GET | 0.59 ms | 0.68 ms | 0.71 ms | 0.72 ms | 1,457 |
| `MemoryStore` | 100 KB JSON POST | 60.66 ms | 60.88 ms | 62.91 ms | 63.90 ms | 16 |
| `SQLiteStore` | Sign-in POST | 1.08 ms | 1.63 ms | 1.85 ms | 10.18 ms | 528 |
| `SQLiteStore` | Search GET | 0.76 ms | 0.94 ms | 1.00 ms | 10.63 ms | 857 |
| `SQLiteStore` | 100 KB JSON POST | 61.03 ms | 61.36 ms | 63.31 ms | 75.04 ms | 16 |
| `RedisStore` | Sign-in POST | 1.73 ms | 2.24 ms | 2.72 ms | 2.80 ms | 428 |
| `RedisStore` | Search GET | 1.33 ms | 1.58 ms | 1.66 ms | 1.91 ms | 629 |
| `RedisStore` | 100 KB JSON POST | 61.51 ms | 61.98 ms | 63.53 ms | 64.76 ms | 16 |

## JavaScript

| Store | Request | Before the app, p50 | p50 | p95 | p99 | Requests per second |
|---|---|---|---|---|---|---|
| `MemoryStore` | Sign-in POST | 0.52 ms | 0.60 ms | 0.90 ms | 0.99 ms | 1,596 |
| `MemoryStore` | Search GET | 0.32 ms | 0.37 ms | 0.41 ms | 0.80 ms | 2,611 |
| `MemoryStore` | 100 KB JSON POST | 27.96 ms | 28.03 ms | 28.60 ms | 30.56 ms | 36 |
| `RedisStore` | Sign-in POST | 0.57 ms | 0.73 ms | 0.82 ms | 1.33 ms | 1,334 |
| `RedisStore` | Search GET | 0.48 ms | 0.61 ms | 0.65 ms | 1.24 ms | 1,601 |
| `RedisStore` | 100 KB JSON POST | 28.06 ms | 28.24 ms | 28.85 ms | 30.77 ms | 35 |

## Durable Objects, run locally

These numbers come from `wrangler dev --local` on the same machine. They aren't measurements of Cloudflare's network,
where a call to a Durable Object also travels to the place the object lives. See
[Stores](../clients/js/docs/stores.md#cloudflare-durable-objects).

| Request | Oluso | p50 over HTTP | p95 over HTTP | p99 over HTTP | Mean inside the Worker | Requests per second |
|---|---|---|---|---|---|---|
| Sign-in POST | On | 12.36 ms | 15.36 ms | 19.13 ms | 9.30 ms | 108 |
| Sign-in POST | Off | 2.70 ms | 4.04 ms | 4.99 ms | | |
| Search GET | On | 9.62 ms | 11.92 ms | 16.17 ms | 6.95 ms | 144 |
| Search GET | Off | 2.67 ms | 3.99 ms | 4.95 ms | | |
| 100 KB JSON POST | On | 23.71 ms | 26.92 ms | 29.45 ms | 21.26 ms | 47 |
| 100 KB JSON POST | Off | 2.76 ms | 4.08 ms | 4.91 ms | | |

A Worker's clock counts whole milliseconds here, too coarse to time one request. So the percentiles are whole HTTP
round trips from Node.js to the Worker, one request each. The **Off** rows make the same trip with Oluso left out, so
the difference between two rows is about what Oluso adds. The last two columns time batches of 100 requests inside the
Worker, with no HTTP.

The objects kept their data in memory (`/dev/shm`) for this table. On the machine's network disk, a shorter run of 300
requests took 36 ms on average inside the Worker for a sign-in, 31 ms for a search, and 43 ms for the 100 KB body. The
trips with Oluso off were slower there too, at about 9 ms.

## What the numbers show

- The size of the body matters more than the store. The 100 KB body holds 700 values, and Oluso checks each piece of
  text in it. That work keeps the thread busy, so other requests on the thread wait for it.
- `SQLiteStore` is close to `MemoryStore` at p50, and about 1 request in 100 takes 10 ms or more.
- In Python, `RedisStore` makes one round trip for each store operation: 19 here for a sign-in, 25 for one that fails,
  and 12 for each of the others. The Python table was timed before `ip-rate` counted [page
  assets](how-it-works.md#page-assets) apart, with one trip fewer for each request. Redis ran on the same machine, so
  each trip was short. With Redis 1 ms away, add about 1 ms for each.
  In JavaScript, the engine sends its operations together: usually one or two round trips for a check, and one for a
  record. See [Stores](../clients/js/README.md#stores).

## What was timed

Each time covers everything the adapter does for one request:

- **Python:** a call to `OlusoWSGI` around an app that returns two bytes. It reads the body, builds the Oluso request,
  finds the account and keys, and decides (`Runtime.check`). Then it runs the app, and records the outcome
  (`Runtime.record`) when the response closes.
- **JavaScript:** a call to a handler wrapped in `guard`, with `runtime` set, around an app that does the same. It goes
  through the client's `inspect`, the app, and the client's `finish`. The clock stops when the promise given to
  `waitUntil` settles, so the record is included.

**Before the app** is the part that ends when the app starts. The visitor always waits for it. The record comes after
the app has answered, so it usually doesn't delay the response.

The time to build the request, the web server, and the network aren't included. Requests run one at a time on one
thread, and requests per second is the number of requests divided by the sum of their times. With a store on another
machine, a server that overlaps requests gets through more.

## Method

- **Machine:** c6i.2xlarge, 8 vCPUs, Ubuntu 24.04. Redis 7.0.15 ran on the same machine, on a loopback port, with
  saving to disk off.
- **Versions:** Python 3.12.3, redis-py 8.2.1, SQLite 3.45.1, Node.js 22.22.3, and wrangler 4.177.0.
- **Policy:** the `store` template in enforce mode, with the default rule pack.
- **Sign-in POST:** `POST /login` with an email address and a password in JSON. One in 19 gets a 401.
- **Search GET:** `GET /search` with two query parameters and a session cookie.
- **100 KB JSON POST:** 102,400 bytes of JSON with 100 products, sent to a path that no route names, with a session
  cookie.
- **Traffic:** 5,000 addresses take turns, with eight versions of one browser. Every request is ordinary, and the
  benchmark stops if Oluso stops one.
- **Clock:** the engine gets a clock that moves by 0.1 seconds for each request, or 1 second for the JSON body. The
  counters fill as they do on a site with 10 of those requests a second, or 1.
- **Warm-up:** each row starts with an empty store and runs ten minutes of traffic on that clock before the timing
  starts: 6,000 requests, or 600 for the JSON body.
- **Timed:** the next 10,000 requests, or 2,000 for the JSON body. The Durable Object rows time 2,000 of each.

## Run it yourself

You need `redis-server`, Node.js 22 or later, and a Python with the `redis` package. Install wrangler in a folder
outside this repository:

```sh
npm install --prefix /tmp/oluso-wrangler wrangler@4.177.0
```

Then, from the repository's root:

```sh
WRANGLER=/tmp/oluso-wrangler/node_modules/.bin/wrangler WORKER_TMPDIR=/dev/shm scripts/bench/run.sh
```

It takes about 20 minutes and prints the tables on this page. Set `PYTHON` or `NODE` to use another Python or Node.js.
Without `redis-server` or wrangler, the script leaves out the rows that need them. `WORKER_TMPDIR` is the folder for the
Durable Objects' data, and on macOS you leave it out.
