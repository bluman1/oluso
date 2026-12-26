// Next.js: a check for proxy.js (middleware.js before Next.js 16), and a wrapper for route handlers that also
// reports how the request went. Both use standard Request and Response objects. Each asks a sidecar, or, given
// `runtime`, the engine in the same process.
import { Oluso } from "./client.js";
import { answerFrom, inspect, withoutHeader } from "./web.js";

/** For proxy.js or middleware.js. Returns the Response to send, or undefined when the request goes on. */
export function olusoProxy({ onDecision, ...options } = {}) {
  const check = checker(options);
  return async function proxy(request, event) {
    const { client, state } = await check(request);
    onDecision?.(state.decision, request);
    const alerts = client.alertsSent();
    if (alerts) event?.waitUntil?.(alerts);
    return state.decision.stop ? answerFrom(state.decision.answer) : undefined;
  };
}

/** For route handlers: olusoRoute(options)(handler). The handler gets the RequestState as its third argument.
 * Pass `after` from next/server so a serverless platform waits for the report. */
export function olusoRoute({ after = (report) => { report(); }, ...options } = {}) {
  if (typeof after !== "function") throw new TypeError("the after option is Next.js's after function");
  const check = checker(options);
  return (handler) => async function olusoHandler(request, context) {
    const { client, state } = await check(request);
    const alerts = client.alertsSent();
    if (alerts) after(() => alerts);
    if (state.decision.stop) return answerFrom(state.decision.answer);
    let response;
    try {
      response = await handler(request, context, state);
    } catch (error) {
      after(() => client.finish(state, thrownStatus(error)));
      throw error;
    }
    const status = response?.status ?? 500;
    const outcome = client.outcomeHeader ? response?.headers.get(client.outcomeHeader) ?? null : null;
    after(() => client.finish(state, status, outcome));
    return outcome === null ? response : withoutHeader(response, client.outcomeHeader);
  };
}

/** The client's address from X-Forwarded-For, when `proxies` of your own proxies each add one entry. Entries to the
 * left of theirs are whatever the client wrote. */
export function forwardedFor(proxies) {
  if (!Number.isInteger(proxies) || proxies < 1) throw new TypeError("name how many proxies are in front, from 1");
  return (request) => (request.headers.get("x-forwarded-for") ?? "").split(",").at(-proxies)?.trim() ?? "";
}

/** The client's address from a header your proxy or host always sets itself, such as X-Real-IP. */
export function clientIpFromHeader(name) {
  return (request) => request.headers.get(name)?.trim() ?? "";
}

function checker({ clientIp, ...options }) {
  if (typeof clientIp !== "function") {
    throw new TypeError("the clientIp option says where the client's address is, as in forwardedFor(1)");
  }
  const client = new Oluso(options);
  return async (request) => ({ client, state: await inspect(client, request, () => clientIp(request)) });
}

/** The status Next.js sends for what a handler threw: redirect() and notFound() throw errors that carry it in
 * `digest`, and anything else is a 500. */
function thrownStatus(error) {
  const parts = typeof error?.digest === "string" ? error.digest.split(";") : [];
  const status = parts[0] === "NEXT_REDIRECT" ? Number(parts.at(-2))
    : parts[0] === "NEXT_HTTP_ERROR_FALLBACK" ? Number(parts[1]) : 500;
  return Number.isInteger(status) && status >= 200 && status <= 599 ? status : 500;
}

export { Oluso, OlusoError } from "./client.js";
