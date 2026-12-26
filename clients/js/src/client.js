// The client every adapter shares: it asks the sidecar for a decision and reports how the request went. Given a
// Runtime from oluso/engine as `runtime`, it asks the engine in this process instead, and needs no sidecar.
// It uses fetch and other web standards only, so it runs in Node.js and in edge runtimes.
import { LocalChecks, LocalError } from "./local.js";

const HOOKS = ["action", "target", "keys", "account", "edge"];
const DEFAULTS = {
  url: "http://127.0.0.1:9180", token: undefined, timeout: 300, failOpen: true, maxBody: 1024 * 1024,
  outcomeHeader: "X-Oluso-Outcome", onError: undefined, runtime: undefined,
  action: undefined, target: undefined, keys: undefined, account: undefined, edge: undefined,
};
const CHALLENGE_PATH = /^\/\.oluso\/challenge(?:\?|$)/;
const CHALLENGE_TIMEOUT = 15000; // the sidecar may ask a challenge provider about an answer sent there
const RECORD_TIMEOUT = 5000; // nothing waits for a record, so it can take longer than a check
const LOG_EVERY = 10_000; // ms between lines about a sidecar that keeps failing
// Options a runtime already sets: [option, setting, the runtime's value, whether a given option agrees with it].
const RUNTIME_OWNS = [
  ["failOpen", "FAIL_OPEN", (rt) => rt.conf.FAIL_OPEN, (given, own) => given === own],
  ["outcomeHeader", "OUTCOME_HEADER", (rt) => rt.outcome_header,
   (given, own) => typeof given === "string" && given.toLowerCase() === own],
];

/** What went wrong. `kind` is "timeout", "network", "status", "response", "hook", "request", or "engine". */
export class OlusoError extends Error {
  constructor(kind, message, cause) {
    super(message, cause === undefined ? undefined : { cause });
    this.name = "OlusoError";
    this.kind = kind;
  }
}

const LET_THROUGH = Object.freeze({
  reference: null, verdict: null, enforced: false, stop: false, record: false, answer: null });
const UNAVAILABLE = Object.freeze({
  ...LET_THROUGH, stop: true,
  answer: { status: 503, headers: [["Content-Type", "application/json"], ["Cache-Control", "no-store"]],
            body: '{"error":"Unavailable"}' } });

/** What an app reads and sets for one request. */
export class RequestState {
  #outcome = null;
  #keys = null;

  constructor(decision) {
    this.decision = decision;
  }

  get reference() { return this.decision.reference; }
  get verdict() { return this.decision.verdict; }
  get outcome() { return this.#outcome; }
  get keys() { return this.#keys; }

  /** How the request went: success, failure, not_found, or an outcome the policy declares. */
  setOutcome(outcome) { this.#outcome = outcome; }

  /** Keys the app learned while answering, such as a declined card's fingerprint. */
  addKeys(keys) { this.#keys = { ...this.#keys, ...keys }; }
}

export class Oluso {
  #loggedAt = -Infinity;
  #local = null;

  constructor(options = {}) {
    for (const name of Object.keys(options)) {
      if (!Object.hasOwn(DEFAULTS, name)) throw new TypeError(`unknown Oluso option: ${name}`);
    }
    const given = Object.entries(options).filter(([, value]) => value !== undefined);
    if (options.runtime !== undefined) {
      this.#local = new LocalChecks(options.runtime);
      given.push(...fromRuntime(options.runtime, options));
    }
    this.options = { ...DEFAULTS, ...Object.fromEntries(given) };
    const { url, timeout, failOpen, maxBody, outcomeHeader, onError } = this.options;
    if (typeof url !== "string" || !/^https?:\/\//.test(url) || !URL.canParse(url)) {
      throw new TypeError("the url option is the sidecar's address, as in http://127.0.0.1:9180");
    }
    if (!(Number.isFinite(timeout) && timeout > 0)) throw new TypeError("the timeout option is a number of ms");
    if (!(Number.isInteger(maxBody) && maxBody >= 0)) throw new TypeError("the maxBody option is a number of bytes");
    if (typeof failOpen !== "boolean") throw new TypeError("the failOpen option is true or false");
    if (typeof outcomeHeader !== "string") throw new TypeError("the outcomeHeader option is a header name");
    for (const [name, value] of [...HOOKS.map((h) => [h, this.options[h]]), ["onError", onError]]) {
      if (value !== undefined && typeof value !== "function") throw new TypeError(`the ${name} option is a function`);
    }
    this.base = url.replace(/\/+$/, "");
    this.outcomeHeader = outcomeHeader.toLowerCase();
    const token = this.options.token
      ?? (typeof process === "undefined" ? undefined : process.env.OLUSO_API_TOKEN);
    this.headers = { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) };
  }

  /** A promise for the alerts the runtime is sending, or null when there are none. An adapter on a platform that
   * ends work with the response hands it to waitUntil. */
  alertsSent() {
    return this.#local?.runtime.alerter?.pending() ?? null;
  }

  /** Asks the sidecar, or the runtime, about a request. Never throws: a failure lets the request through, or stops
   * it with a 503 when failOpen is false. With runtime, native is the request the app got, for the runtime's
   * KEY_PROVIDER and TRUST_PROVIDER. */
  async check(request, native = null) {
    if (this.#local) {
      try {
        return await this.#local.check(request, native);
      } catch (error) {
        return this.failed(error instanceof LocalError ? new OlusoError(error.kind, error.message, error.cause)
          : new OlusoError("engine", "the engine failed", error));
      }
    }
    try {
      const response = await this.#post("/.oluso/api/check", checkBody(request, this.options.maxBody),
                                        this.#timeoutFor(request), true);
      return decisionFrom(response.data);
    } catch (error) {
      return this.failed(error);
    }
  }

  /** Runs the hooks for one request, asks the sidecar, and returns the RequestState the app sees. Hooks get the
   * framework's request and { body }, the bytes read so far or null. */
  async inspect(native, request) {
    const extra = {};
    try {
      await Promise.all(HOOKS.map(async (name) => {
        const hook = this.options[name];
        if (hook) extra[name] = await hook(native, { body: request.body ?? null });
      }));
    } catch (error) {
      return new RequestState(this.failed(new OlusoError("hook", "a hook failed", error)));
    }
    const { edge, ...rest } = extra;
    return new RequestState(await this.check({
      ...request, ...rest, country: edge?.country, asn: edge?.asn, scheme: edge?.scheme }, native));
  }

  /** Reports the app's answer. Never throws; false means the sidecar didn't take it. With runtime, pass the decision
   * that check returned in place of its reference. */
  async record(reference, { status, outcome, keys } = {}) {
    if (!reference) return false;
    if (this.#local && typeof reference !== "object") {
      this.#report(new OlusoError("request", "with runtime, record takes the decision that check returned"));
      return false;
    }
    try {
      const name = outcome == null ? "" : String(outcome).trim().toLowerCase();
      if (this.#local) return await this.#local.record(reference, { status, outcome: name || null, keys });
      const body = encode({ reference, status, outcome: name || undefined, keys: keys ?? undefined });
      const response = await this.#post("/.oluso/api/record", body, RECORD_TIMEOUT, false);
      return response.status === 204;
    } catch (error) {
      this.#report(error instanceof OlusoError || !this.#local ? error
        : new OlusoError("engine", "the engine failed", error));
      return false;
    }
  }

  /** Records what a RequestState holds, once the app has answered. The app's setter wins over the header. */
  async finish(state, status, headerOutcome = null) {
    if (!state.decision.record) return false;
    return this.record(this.#local ? state.decision : state.reference,
                       { status, outcome: state.outcome ?? headerOutcome, keys: state.keys });
  }

  failed(error) {
    this.#report(error);
    return this.options.failOpen ? LET_THROUGH : UNAVAILABLE;
  }

  #timeoutFor({ method, url }) {
    const { timeout } = this.options;
    return method === "POST" && CHALLENGE_PATH.test(requestTarget(url)) ? Math.max(timeout, CHALLENGE_TIMEOUT) : timeout;
  }

  async #post(path, body, timeout, wantsJson) {
    try {
      const response = await fetch(this.base + path, {
        method: "POST", headers: this.headers, body, redirect: "manual", cache: "no-store",
        signal: AbortSignal.timeout(timeout) });
      if (!wantsJson) {
        await response.arrayBuffer(); // frees the connection
        return { status: response.status };
      }
      const text = await response.text();
      if (response.status !== 200) throw new OlusoError("status", `the sidecar answered ${response.status}`);
      return { status: 200, data: parse(text) };
    } catch (error) {
      if (error instanceof OlusoError) throw error;
      if (error?.name === "TimeoutError") throw new OlusoError("timeout", `no answer in ${timeout} ms`, error);
      throw new OlusoError("network", "couldn't reach the sidecar", error);
    }
  }

  #report(error) {
    try {
      if (this.options.onError) return void this.options.onError(error);
      const now = Date.now();
      if (now - this.#loggedAt < LOG_EVERY) return;
      this.#loggedAt = now;
      // Only this module's own words: a cause's message can quote the request.
      console.warn(`oluso: ${error.kind}: ${error.message}`);
    } catch {
      // A logger that fails mustn't fail the request.
    }
  }
}

function parse(text) {
  try {
    return JSON.parse(text);
  } catch {
    throw new OlusoError("response", "the sidecar's answer isn't JSON");
  }
}

function encode(data) {
  try {
    return JSON.stringify(data);
  } catch (error) {
    throw new OlusoError("request", "the request details can't be written as JSON", error);
  }
}

/** The options a runtime decides, taken from it. One given that says otherwise is refused, as it would be
 * ignored. maxBody follows the runtime's MAX_BODY unless given. */
function fromRuntime(runtime, options) {
  const out = options.maxBody === undefined ? [["maxBody", runtime.conf.MAX_BODY]] : [];
  for (const [name, setting, own, agrees] of RUNTIME_OWNS) {
    const value = own(runtime);
    if (options[name] === undefined) out.push([name, value]);
    else if (!agrees(options[name], value)) {
      throw new TypeError(`with runtime, set ${setting} in the runtime's settings in place of ${name}`);
    }
  }
  return out;
}

function checkBody(request, maxBody) {
  return encode({
    method: request.method, url: requestTarget(request.url), host: request.host ?? "",
    client_ip: clientAddress(request.clientIp), headers: request.headers, ...bodyFields(request, maxBody),
    action: request.action ?? undefined, target: request.target ?? undefined, keys: request.keys ?? undefined,
    account: request.account ?? undefined, country: request.country ?? undefined, asn: request.asn ?? undefined,
    scheme: request.scheme ?? undefined });
}

/** The path and query as received. An absolute request target ("GET http://host/path") loses its origin. */
function requestTarget(url) {
  const target = String(url || "/").replace(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i, "");
  return target.startsWith("/") || target === "*" ? target : `/${target}`;
}

/** A dual-stack server reports IPv4 clients as ::ffff:203.0.113.7. Left alone, they'd all share one IPv6 network. */
function clientAddress(ip) {
  return String(ip ?? "").replace(/^::ffff:(?=\d+\.\d+\.\d+\.\d+$)/i, "").replace(/%.*$/, "");
}

/** The body, or an empty one marked incomplete when it's over the limit or couldn't be read whole. */
function bodyFields({ body, bodyCut }, maxBody) {
  if (bodyCut) return { body: "", body_complete: false };
  if (body == null || body.length === 0) return {};
  const bytes = typeof body === "string" ? new TextEncoder().encode(body) : body;
  if (bytes.byteLength > maxBody) return { body: "", body_complete: false };
  try {
    return { body: new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes) };
  } catch {
    let binary = "";
    for (let i = 0; i < bytes.length; i += 0x8000) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    return { body_base64: btoa(binary) };
  }
}

function decisionFrom(data) {
  const text = (value) => (typeof value === "string" ? value : null);
  if (data === null || typeof data !== "object" || typeof data.stop !== "boolean") {
    throw new OlusoError("response", "the sidecar's answer isn't a decision");
  }
  if (data.stop && !isAnswer(data.answer)) throw new OlusoError("response", "the sidecar's answer can't be sent");
  return {
    reference: text(data.reference), verdict: text(data.verdict), enforced: data.enforced === true, stop: data.stop,
    record: data.record === true, answer: data.stop ? data.answer : null };
}

function isAnswer(answer) {
  return answer !== null && typeof answer === "object" && Number.isInteger(answer.status)
    && answer.status >= 200 && answer.status <= 599 && typeof answer.body === "string"
    && Array.isArray(answer.headers) && answer.headers.every((pair) => Array.isArray(pair) && pair.length === 2
      && pair.every((part) => typeof part === "string"));
}
