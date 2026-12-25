// The Worker that bench.mjs times, under wrangler dev. POST /work sends it the requests. GET /run sends some of them
// through Oluso, with its counters in Durable Objects, and answers with the milliseconds they took.
import { DurableObjectStore } from "../../../clients/js/src/stores/durable-object.js";
import { makeDecide } from "../decide.mjs";

export { OlusoCounters } from "../../../clients/js/src/cloudflare/counters.js";

let work = null;
const deciders = new Map();

export default {
  async fetch(request, env) {
    const { pathname, searchParams } = new URL(request.url);
    if (pathname === "/work") {
      work = await request.json();
      return new Response("ok");
    }
    if (pathname !== "/run") return new Response("ready");
    const name = searchParams.get("kind"), first = Number(searchParams.get("first"));
    if (!deciders.has(name)) {
      deciders.set(name, makeDecide(work, work.kinds[name], new DurableObjectStore(env.OLUSO_COUNTERS, { name })));
    }
    const decide = deciders.get(name), start = Date.now();
    for (let i = 0; i < Number(searchParams.get("count")); i++) {
      await decide(first + i, searchParams.get("oluso") === "on");
    }
    return new Response(String(Date.now() - start));
  },
};
