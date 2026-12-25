// One request through guard, the JavaScript adapter for fetch handlers. bench.mjs uses it in Node.js, and worker.mjs in
// a Worker, so both time the same thing.
import { Runtime } from "../../clients/js/src/engine/index.js";
import { guard } from "../../clients/js/src/fetch.js";

/** A function that builds request number index and sends it through Oluso and a small app, or with oluso false,
 * through the app alone. It resolves once the outcome is recorded, with the times it started, reached the app, and
 * ended. */
export function makeDecide(work, kind, store) {
  const started = Date.now() / 1000;
  let index = 0, status = 200, reached = 0, recorded = null, verdict = null;
  const runtime = new Runtime({ POLICY: work.policy, TARGET_SALT: "bench", FAIL_OPEN: false,
    CHALLENGE_SECRET: "a secret for benchmarks" }, { store, clock: () => started + index / kind.per_second });
  const app = () => {
    reached = performance.now();
    return new Response("ok", { status });
  };
  const guarded = guard(app, { runtime, clientIp: (request, ip) => ip,
    onDecision: (decision) => { verdict = decision.verdict; }, waitUntil: (promise) => { recorded = promise; } });

  return async function decide(number, oluso = true) {
    index = number;
    status = kind.fails && index % work.fail_every === 0 ? 401 : 200;
    const { method, path, query, headers, body, ip } = kind.requests[index % kind.requests.length];
    const request = new Request(`https://${headers.host}${path}${query && `?${query}`}`,
      { method, headers, body: body === null ? undefined : kind.bodies[body] });
    if (!oluso) return void app();
    recorded = verdict = null;
    const start = performance.now();
    const response = await guarded(request, ip);
    const counted = await recorded;
    const end = performance.now();
    if (response.status !== status || verdict !== "allow" || counted !== true) {
      throw new Error(`Oluso answered ${response.status}, with the verdict ${verdict}`);
    }
    return { start, reached, end };
  };
}
