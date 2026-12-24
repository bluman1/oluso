// The tests every store must pass: it answers the operations in fixtures/store-traces.json the way Python's
// MemoryStore did.
//
//   storeContract("memory", () => ({ store: new MemoryStore() }));
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const { traces } = JSON.parse(readFileSync(new URL("./fixtures/store-traces.json", import.meta.url), "utf8"));

/** Adds one test for each trace. `create` is called with each and returns, or resolves to, { store, advance, close }
 * with a store that holds nothing yet. Only `store` is required.
 *
 * A store whose flags expire by its server's clock, as Redis's do, gives `advance(seconds)`, which moves that clock
 * along. It skips the traces that only a store going by the caller's clock can replay. */
export function storeContract(label, create, { skip = false } = {}) {
  test(`${label}: no operations, no results`, { skip }, async () => {
    await withStore(create, async ({ store }) => assert.deepEqual(await store.run([], 1_790_000_000), []));
  });
  for (const trace of traces) {
    test(`${label}: ${trace.name}`, { skip }, async (t) => {
      await withStore(() => create(trace), async ({ store, advance }) => {
        if (advance && trace.clock === "caller") return t.skip("Redis keeps time and keys its own way here");
        let last = trace.steps[0].now;
        for (const [i, { now, ops, results }] of trace.steps.entries()) {
          if (advance && trace.clock === "grid" && now > last) await advance(now - last);
          last = now;
          const got = await store.run(ops, now);
          assert.equal(got.length, ops.length, `step ${i} returned ${got.length} results for ${ops.length} operations`);
          ops.forEach((op, j) => assert.deepEqual(
            inOrder(op, got[j]), inOrder(op, results[j]),
            `step ${i}, operation ${j}: ${JSON.stringify(op)} at ${now}`));
        }
      });
    });
  }
}

const inOrder = ([op], result) => (op === "names" && Array.isArray(result) ? [...result].sort() : result);

async function withStore(create, body) {
  const made = await create();
  try {
    await body(made);
  } finally {
    await made.close?.();
  }
}
