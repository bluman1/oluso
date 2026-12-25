// Two Workers with a policy each and one set of counters, in Cloudflare's local runtime: the second binds the first
// one's Durable Objects by script_name. shared-sites.test.js covers more cases without wrangler.
import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { BROWSER } from "./engine-helpers.js";
import { noWrangler as skip, startWorker } from "./wrangler.js";

const folder = fileURLToPath(new URL("../examples/cloudflare-shared-test/", import.meta.url));
const SHOP = "shop.example.com", PAY = "pay.example.com";
let workers;
before(async () => {
  if (!skip) workers = await startWorker(folder, ["front", "shop", "pay"].map((name) => `${name}/wrangler.jsonc`));
});
after(async () => { await workers?.stop(); });

const get = async (site, path, ip) => {
  const response = await fetch(workers.url + path, { headers: { ...BROWSER, "X-Site": site, "CF-Connecting-IP": ip } });
  return [response.status, await response.text()];
};

test("shared Workers: an address caught on the shop is challenged on its first request to pay", { skip }, async () => {
  assert.deepEqual(await get(PAY, "/", "198.51.100.7"), [200, "Pay"]);
  assert.notEqual((await get(SHOP, "/.env", "198.51.100.66"))[0], 200);
  assert.equal((await get(PAY, "/", "198.51.100.66"))[0], 429);
  assert.deepEqual(await get(PAY, "/", "198.51.100.7"), [200, "Pay"]); // anyone else still gets in
});

test("shared Workers: a catch on pay, which borrows the counters, counts on the shop too", { skip }, async () => {
  assert.notEqual((await get(PAY, "/.env", "198.51.100.67"))[0], 200);
  assert.equal((await get(SHOP, "/", "198.51.100.67"))[0], 429);
});

test("shared Workers: each counts its own requests", { skip }, async () => {
  const statuses = [];
  for (const site of [SHOP, SHOP, SHOP, PAY, PAY, PAY]) statuses.push((await get(site, "/", "203.0.113.10"))[0]);
  assert.deepEqual(statuses, [200, 200, 200, 200, 200, 200]); // each site's limit is 3, and the address sent 6
  assert.equal((await get(PAY, "/", "203.0.113.10"))[0], 429);
});
