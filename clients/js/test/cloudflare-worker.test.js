// withOluso from oluso/cloudflare in Cloudflare's local runtime, with its counters in a Durable Object.
import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { setTimeout as pause } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { BROWSER } from "./engine-helpers.js";
import { noWrangler as skip, startWorker } from "./wrangler.js";

const folder = fileURLToPath(new URL("../examples/cloudflare-worker-test/", import.meta.url));
let worker;
before(async () => { if (!skip) worker = await startWorker(folder); });
after(async () => { await worker?.stop(); });

const get = (path, init = {}) => fetch(worker.url + path, { ...init, headers: { ...BROWSER, ...init.headers } });

test("Workers: a request goes on to the Worker's own handler", { skip }, async () => {
  const response = await get("/");
  assert.deepEqual([response.status, await response.text()], [200, "Hello"]);
  assert.doesNotMatch(worker.output(), /counters are in this process's memory/);
});

test("Workers: failures count in the Durable Object, after the response", { skip }, async () => {
  const statuses = [];
  for (let i = 0; i < 5; i++) {
    statuses.push((await get("/login", { method: "POST", body: "{}" })).status);
    await pause(100);
  }
  assert.deepEqual(statuses, [401, 401, 401, 429, 429]);
});

test("Workers: a decoy blocks its sender", { skip }, async () => {
  assert.equal((await get("/admin-old/")).status, 403);
  const after = await get("/");
  assert.equal(after.status, 403);
  assert.match(await after.text(), /Blocked/);
});
