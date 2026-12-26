// Oluso in a Cloudflare Worker, with the engine in the Worker itself:
//
//     import { withOluso } from "oluso-shield/cloudflare";
//     import policy from "./oluso-policy.json";
//     export { OlusoCounters } from "oluso-shield/cloudflare/counters";
//
//     export default withOluso({ fetch: (request, env) => env.ASSETS.fetch(request) },
//                              { settings: { POLICY: policy } });
//
// The counters go to the Durable Object bound as OLUSO_COUNTERS, so every location counts together. Secrets come from
// the Worker's own variables and secrets: OLUSO_TARGET_SALT, OLUSO_CHALLENGE_SECRET, OLUSO_TURNSTILE_SECRET,
// OLUSO_HCAPTCHA_SECRET, OLUSO_RECAPTCHA_V2_SECRET, and OLUSO_RECAPTCHA_V3_SECRET. OLUSO_POLICY can hold the policy's
// JSON in place of the POLICY setting.
import { Oluso } from "../client.js";
import { loadPolicy, Policy } from "../engine/policy.js";
import { DEFAULTS, Runtime } from "../engine/runtime.js";
import { guard } from "../fetch.js";
import { hooksWithRest } from "../web.js";
import { DurableObjectStore } from "../stores/durable-object.js";

const SECRETS = [["TARGET_SALT", "OLUSO_TARGET_SALT"], ["CHALLENGE_SECRET", "OLUSO_CHALLENGE_SECRET"]];
const PROVIDERS = ["turnstile", "hcaptcha", "recaptcha_v2", "recaptcha_v3"];

/** What Cloudflare knows about where a request comes from. A client can't write to request.cf. */
export function cloudflareEdge(request) {
  return { country: request.cf?.country ?? null, asn: request.cf?.asn ?? null,
           scheme: new URL(request.url).protocol.slice(0, -1) };
}

/** The client's address, which Cloudflare puts in CF-Connecting-IP on every request that reaches a Worker. */
export function cloudflareClientIp(request) {
  return request.headers.get("cf-connecting-ip") ?? "";
}

/** A Worker with Oluso in front of its fetch handler. worker is the Worker's default export, or its fetch function.
 *
 * settings are the engine's settings (see oluso/engine), or a function of env that returns them. counters names the
 * Durable Object binding; without one, and without a STORE setting, each isolate counts on its own. shards spreads
 * the counters over that many objects (16). FAIL_OPEN and OUTCOME_HEADER go in settings. The client's other options,
 * such as action and keys, work too, and their hooks get env and ctx after their own arguments:
 * keys(request, { body }, env, ctx). */
export function withOluso(worker, { settings = {}, counters = "OLUSO_COUNTERS", shards, onDecision, ...options } = {}) {
  const handler = typeof worker === "function" ? worker : worker?.fetch;
  if (typeof handler !== "function") {
    throw new TypeError("withOluso wraps a Worker: its default export, with a fetch method, or that fetch function");
  }
  if (typeof settings !== "function" && (settings === null || typeof settings !== "object")) {
    throw new TypeError("the settings option is the engine's settings, or a function of env that returns them");
  }
  if ("runtime" in options || "url" in options) {
    throw new TypeError("withOluso makes its own runtime from settings; use guard from oluso/fetch for another");
  }
  if (typeof settings !== "function") checkSettings(settings);
  const fetch = guard((request, env, ctx) => handler.call(worker, request, env, ctx), {
    client: (request, env) => new Oluso(hooksWithRest({
      edge: cloudflareEdge, ...options, runtime: new Runtime(workerSettings(settings, env ?? {}, counters, shards), {
        lookup: (name) => (typeof env?.[name] === "string" ? env[name] : undefined) }) })),
    clientIp: cloudflareClientIp,
    waitUntil: (promise, env, ctx) => ctx?.waitUntil?.(promise),
    onDecision });
  return typeof worker === "function" ? { fetch } : { ...worker, fetch };
}

/**
 * Settings given as an object are checked when the Worker loads, so a typo or a bad policy stops `wrangler dev` and
 * the deploy instead of failing every request. Settings from a function of env are checked at the first request.
 */
function checkSettings(settings) {
  const unknown = Object.keys(settings).filter((name) => !Object.hasOwn(DEFAULTS, name)).sort();
  if (unknown.length) throw new Error(`unknown Oluso settings: ${unknown.join(", ")}`);
  if (settings.POLICY != null && !(settings.POLICY instanceof Policy)) loadPolicy(settings.POLICY);
}

/** The settings, with what the Worker's environment holds filled in where they leave it out. */
export function workerSettings(settings, env, counters = "OLUSO_COUNTERS", shards = undefined) {
  const values = { ...(typeof settings === "function" ? settings(env) : settings) };
  if (values.POLICY == null && env.OLUSO_POLICY) values.POLICY = env.OLUSO_POLICY;
  if (values.ALERTS == null && env.OLUSO_ALERTS) values.ALERTS = env.OLUSO_ALERTS;
  for (const [setting, variable] of SECRETS) {
    if (values[setting] == null && env[variable]) values[setting] = env[variable];
  }
  const secrets = { ...values.PROVIDER_SECRETS };
  for (const name of PROVIDERS) {
    const value = env[`OLUSO_${name.toUpperCase()}_SECRET`];
    if (value && !secrets[name]) secrets[name] = value;
  }
  if (Object.keys(secrets).length) values.PROVIDER_SECRETS = secrets;
  if (values.STORE == null && env[counters]) {
    values.STORE = new DurableObjectStore(env[counters], shards === undefined ? {} : { shards });
  }
  return values;
}

export { stateOf } from "../fetch.js";
