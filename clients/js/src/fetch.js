// Oluso in front of a fetch handler: a function that takes a standard Request and returns a Response, as Deno, Bun,
// Hono, Netlify, SvelteKit, React Router, and Cloudflare Workers use. Given `runtime`, it runs the engine in the same
// process and needs no sidecar. Given `url`, or nothing, it asks a sidecar.
//
//     import { guard } from "oluso-shield/fetch";
//     Deno.serve(guard(handler, { runtime, clientIp: (request, info) => info.remoteAddr.hostname }));
import { Oluso } from "./client.js";
import { answerFrom, hooksWithRest, inspect, keep, withoutHeader } from "./web.js";

const states = new WeakMap();

/** What a handler behind guard reads and sets for its request: stateOf(request).setOutcome("failure"). Undefined
 * for a request guard didn't let through. */
export function stateOf(request) {
  return states.get(request);
}

/** Wraps handler(request, ...rest) so Oluso judges each request first, answers the ones it stops, and counts how
 * the others went. It takes the client's options, and its hooks get the handler's other arguments after their own,
 * as in edge(request, { body }, context). And:
 *
 *   clientIp(request, ...rest)   the client's address, from a place the client can't write to. Required.
 *   waitUntil(promise, ...rest)  keeps the platform running until the report is done. Without it the report runs
 *                                on its own, which is enough on a server that keeps running.
 *   onDecision(decision, request)
 *   client                       an Oluso client to share, in place of the client's options. A function of
 *                                (request, ...rest) that returns one is called once, at the first request. */
export function guard(handler, { clientIp, waitUntil, onDecision, client, ...options } = {}) {
  if (typeof handler !== "function") {
    throw new TypeError("guard wraps a fetch handler: a function that takes a Request and returns a Response");
  }
  if (typeof clientIp !== "function") throw new TypeError("the clientIp option says where the client's address is");
  for (const [name, value] of [["waitUntil", waitUntil], ["onDecision", onDecision]]) {
    if (value !== undefined && typeof value !== "function") throw new TypeError(`the ${name} option is a function`);
  }
  if (client !== undefined && Object.keys(options).length) {
    throw new TypeError("pass the client's options, or a client, not both");
  }
  let made = client instanceof Oluso || client === undefined ? client ?? new Oluso(hooksWithRest(options)) : null;
  if (made === null && typeof client !== "function") throw new TypeError("the client option is an Oluso client");

  return async function olusoGuard(request, ...rest) {
    made ??= client(request, ...rest);
    const oluso = made;
    keep(request, rest);
    const state = await inspect(oluso, request, () => clientIp(request, ...rest));
    onDecision?.(state.decision, request);
    const alerts = waitUntil ? oluso.alertsSent() : null;
    if (alerts) waitUntil(alerts, ...rest);
    if (state.decision.stop) return answerFrom(state.decision.answer);
    states.set(request, state);
    const report = (status, outcome = null) => {
      const done = oluso.finish(state, status, outcome);
      if (waitUntil) waitUntil(done, ...rest);
    };
    let response;
    try {
      response = await handler(request, ...rest);
    } catch (error) {
      report(500);
      throw error;
    }
    if (typeof response?.status !== "number" || typeof response.headers?.get !== "function") {
      report(500);
      return response;
    }
    const outcome = oluso.outcomeHeader ? response.headers.get(oluso.outcomeHeader) : null;
    report(response.status, outcome);
    return outcome === null ? response : withoutHeader(response, oluso.outcomeHeader);
  };
}

export { Oluso, OlusoError } from "./client.js";
