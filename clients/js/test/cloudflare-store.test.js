// The Durable Object store in Cloudflare's local runtime. It runs when wrangler is on the PATH, or WRANGLER names it,
// and uses no account.
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { after, before, test } from "node:test";
import { setTimeout as pause } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { storeContract } from "./store-contract.js";
import { noWrangler as skip, startWorker } from "./wrangler.js";

const NOW = 1_790_000_000;
const folder = fileURLToPath(new URL("../examples/cloudflare-store-test/", import.meta.url));

let worker, url;
before(async () => {
  if (skip) return;
  worker = await startWorker(folder);
  url = worker.url;
});
after(async () => { await worker?.stop(); });

async function post(path, data) {
  const response = await fetch(url + path, { method: "POST", body: JSON.stringify(data) });
  return response.json();
}

const storeFor = (name, shards, fast = false) => ({
  async run(ops, now) {
    const { results, ...failure } = await post("/run", { ops, now, name, shards, fast });
    if (!results) throw new Error(JSON.stringify(failure));
    return results;
  },
});

for (const shards of [1, 16]) {
  storeContract(`Durable Objects, ${shards} shards`, () => ({ store: storeFor(randomUUID(), shards) }), { skip });
}

test("Durable Objects: runs at once don't lose a hit", { skip }, async () => {
  const store = storeFor(randomUUID(), 16);
  const counts = await Promise.all(Array.from({ length: 40 }, () => store.run([["hit", "k", 60]], NOW)));
  assert.deepEqual(counts.flat().sort((a, b) => a - b), Array.from({ length: 40 }, (_, i) => i + 1));
});

test("Durable Objects: a run that fails leaves nothing behind", { skip }, async () => {
  const name = randomUUID();
  const store = storeFor(name, 1);
  await assert.rejects(store.run([["hit", "k", 60], ["drop", "k"]], NOW), /a counter shard failed.*unknown operation/);
  assert.deepEqual(await store.run([["count", "k", 60]], NOW), [0]);
});

test("Durable Objects: an alarm sweeps what has expired, and stops when nothing is left", { skip }, async () => {
  const name = randomUUID();
  const now = Date.now() / 1000;
  const store = storeFor(name, 1, true);
  const holds = () => post("/held", { name: `${name}:0`, fast: true });
  await store.run([["reason", "f"]], now);
  assert.equal((await holds()).alarm, false); // a read sets no alarm
  // Rows go a minute after they expire. One hit is due in about two seconds and the rest are long overdue.
  await store.run([["hit", "old", 60], ["add", "m", "a", 60], ["flag", "f", 60, "block|x"]], now - 1000);
  await store.run([["hit", "soon", 60]], now - 118);
  assert.deepEqual(await holds(), { hits: 2, members: 1, flags: 1, alarm: true });
  const states = [];
  for (let i = 0; i < 80; i++) {
    const held = await holds();
    states.push(held.hits + held.members + held.flags);
    if (states.at(-1) === 0 && !held.alarm) break;
    await pause(100);
  }
  assert.ok(states.includes(1), `the overdue rows went first: ${states}`);
  assert.equal(states.at(-1), 0, `everything went: ${states}`);
  assert.deepEqual(await store.run([["hit", "old", 60]], now), [1]);
  assert.equal((await holds()).alarm, true); // and a new write sets one again
});
