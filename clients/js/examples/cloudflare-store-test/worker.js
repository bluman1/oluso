// For local tests only: it lets anyone who can reach it run store operations, so don't deploy it.
//
// POST /run with { ops, now, name, shards } answers { results }, and POST /held with { name } what one object holds.
// Add fast: true to either for objects that sweep every second. test/cloudflare-store.test.js sends it the store
// contract. An app calls the store inside its own Worker instead; see docs/stores.md.
import { OlusoCounters } from "../../src/cloudflare/counters.js";
import { DurableObjectStore } from "../../src/stores/durable-object.js";

/** Sweeps every ten minutes, as in production, and can say what it holds. The store contract runs here: its traces
 * keep times from 2026-09, which a sweep by the real clock finds long expired, so a trace still running when a sweep
 * came would lose rows it needs. */
export class TestCounters extends OlusoCounters {
  async held() {
    const size = (table) => this.sql.exec(`SELECT COUNT(*) AS n FROM ${table}`).one().n;
    return { hits: size("hits"), members: size("members"), flags: size("flags"),
             alarm: await this.ctx.storage.getAlarm() !== null };
  }
}

/** Sweeps every second in place of every ten minutes, for the test of the sweep itself. */
export class FastSweepCounters extends TestCounters {
  sweepEvery = 1;
}

export default {
  async fetch(request, env) {
    const { pathname } = new URL(request.url);
    if (request.method !== "POST") return Response.json({ error: "Not found" }, { status: 404 });
    const { ops, now, name, shards, fast } = await request.json();
    const namespace = fast ? env.OLUSO_FAST_SWEEP : env.OLUSO_COUNTERS;
    try {
      if (pathname === "/run") {
        const store = new DurableObjectStore(namespace, { name, shards, timeout: 10_000 });
        return Response.json({ results: await store.run(ops, now) });
      }
      if (pathname === "/held") return Response.json(await namespace.getByName(name).held());
      return Response.json({ error: "Not found" }, { status: 404 });
    } catch (error) {
      return Response.json({ error: error.message, kind: error.kind, cause: error.cause?.message }, { status: 500 });
    }
  },
};
