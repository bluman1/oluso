// Times Oluso's JavaScript adapter with each store. run.sh runs it, and docs/benchmarks.md explains the numbers.
//
//     node scripts/bench/bench.mjs FILE    FILE is what bench.py's workload command wrote
//
// It needs redis-server for the Redis rows, and wrangler on the PATH, or named by WRANGLER, for the Durable Object
// ones. It leaves out the rows it can't run.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { MemoryStore, setLogger } from "../../clients/js/src/engine/index.js";
import { RedisStore } from "../../clients/js/src/stores/redis-tcp.js";
import { hasRedis, startRedis } from "../../clients/js/test/redis-server.js";
import { noWrangler, startWorker } from "../../clients/js/test/wrangler.js";
import { makeDecide } from "./decide.mjs";

const work = JSON.parse(readFileSync(process.argv[2], "utf8"));
const kinds = Object.entries(work.kinds);
setLogger({ warning: console.error, error: console.error });

/** The nearest-rank percentile of a sorted list. */
const percentile = (times, share) => times[Math.ceil(share * times.length) - 1];
const ascending = (times) => Float64Array.from(times).sort();
const ms = (times, ...shares) => shares.map((share) => `${percentile(times, share).toFixed(2)} ms`);
const print = (...cells) => console.log(`| ${cells.join(" | ")} |`);
const header = (...cells) => { print(...cells); console.log(`|${"---|".repeat(cells.length)}`); };
const perSecond = (count, total) => Math.round(1000 * count / total).toLocaleString("en-US");

async function inProcess(label, openStore) {
  for (const [name, kind] of kinds) {
    const decide = makeDecide(work, kind, openStore(name)), before = [], whole = [];
    for (let i = 0; i < kind.warm_up + kind.measured; i++) {
      const { start, reached, end } = await decide(i);
      if (i < kind.warm_up) continue;
      before.push(reached - start);
      whole.push(end - start);
    }
    const total = whole.reduce((sum, time) => sum + time, 0);
    print(label, name, ...ms(ascending(before), 0.5), ...ms(ascending(whole), 0.5, 0.95, 0.99),
      perSecond(whole.length, total));
  }
}

async function durableObjects() {
  // wrangler keeps the objects' data in the system's temporary folder. WORKER_TMPDIR names another.
  if (process.env.WORKER_TMPDIR) process.env.TMPDIR = process.env.WORKER_TMPDIR;
  const worker = await startWorker(fileURLToPath(new URL("./worker/", import.meta.url)));
  const run = async (kind, first, count, oluso) => {
    const response = await fetch(`${worker.url}/run?${new URLSearchParams({ kind, first, count, oluso })}`);
    const text = await response.text();
    if (response.status !== 200) throw new Error(`the Worker answered ${response.status}: ${text}`);
    return Number(text);
  };
  try {
    await (await fetch(`${worker.url}/work`, { method: "POST", body: JSON.stringify(work) })).text();
    for (const [name, kind] of kinds) {
      const BATCH = 100, measured = Math.min(kind.measured, 2000);
      for (let i = 0; i < kind.warm_up; i += BATCH) await run(name, i, BATCH, "on");
      let next = kind.warm_up, inside = 0;
      for (const [label, oluso] of [["On", "on"], ["Off", "off"]]) {
        const times = [];
        for (let i = 0; i < measured; i++) {
          const start = performance.now();
          await run(name, next + i, 1, oluso);
          times.push(performance.now() - start);
        }
        if (oluso === "on") {
          next += measured;
          // The Worker's clock counts whole milliseconds, so time many requests together.
          for (let i = 0; i < measured; i += BATCH) inside += await run(name, next + i, BATCH, "on");
          next += measured;
        }
        print(name, label, ...ms(ascending(times), 0.5, 0.95, 0.99),
          oluso === "on" ? `${(inside / measured).toFixed(2)} ms` : "",
          oluso === "on" ? perSecond(measured, inside) : "");
      }
    }
  } finally {
    await worker.stop();
  }
}

header("Store", "Request", "Before the app, p50", "p50", "p95", "p99", "Requests per second");
await inProcess("`MemoryStore`", () => new MemoryStore());
if (hasRedis) {
  const redis = await startRedis(), stores = [];
  try {
    await inProcess("`RedisStore`", (name) => {
      stores.push(new RedisStore({ url: redis.url, prefix: `${name}:` }));
      return stores.at(-1);
    });
  } finally {
    for (const store of stores) store.close();
    await redis.stop();
  }
}
if (!noWrangler) {
  console.log();
  header("Request", "Oluso", "p50 over HTTP", "p95 over HTTP", "p99 over HTTP", "Mean inside the Worker",
    "Requests per second");
  await durableObjects();
}
