// Challenge providers: an outside service that judges the visitor, in place of Oluso's own puzzle.
//
// Cloudflare Turnstile, hCaptcha, and Google reCAPTCHA v2 and v3 ship here. The policy names one and its site key in
// challenge.provider. Its secret stays out of the policy: see PROVIDER_SECRETS in runtime.js.
//
// A provider is one class: the script and widget the page shows, the origins the page's Content-Security-Policy opens
// for them, and verify, which asks the service about a token from the server. To add another, subclass Provider and
// list it in CHALLENGE_PROVIDERS.
//
// The facts here come from each service's documentation. oluso/providers.py lists the pages.
import { parseJson, toPlain } from "./json.js";
import { hostMatches } from "./policy.js";
import { isDict, len, stripEnd } from "./py.js";

const ACTION = "oluso"; // what the widget is told it is for, where a provider takes that and returns it
export const MAX_TOKEN = 8192; // characters
const MAX_RESPONSE = 64 * 1024; // bytes
const CODE = /^[a-z]{2,20}(?:-[a-z]{1,20}){1,5}$/; // what a provider's error codes look like
const TOKEN = /^[\x21-\x7e]+$/;

const hide = (object, name, value) => Object.defineProperty(object, name, { value, enumerable: false });

/** What a token has to match: secret, site_key, hosts (names the widget may have been answered on; *.example.com covers
 * subdomains), binding (32 hex characters that stand for this one challenge), min_score, send_ip, timeout in seconds.
 * The secret and the fetch to call with aren't enumerable, so printing one of these shows neither. */
export class Expected {
  constructor({ secret, fetch, site_key, hosts, binding = "", min_score = 0.5, send_ip = false, timeout = 5 }) {
    hide(this, "secret", secret);
    hide(this, "fetch", fetch ?? ((...args) => globalThis.fetch(...args)));
    Object.assign(this, { site_key, hosts, binding, min_score, send_ip, timeout });
  }
}

/** ok is true when the visitor passes. reason is for the log, so never a secret or a token. */
export class Result {
  constructor(ok, reason = "") { Object.assign(this, { ok, reason }); }
}

const quote = (text) => encodeURIComponent(text)
  .replace(/[!'()*]/g, (char) => "%" + char.charCodeAt(0).toString(16).toUpperCase());

/** Up to limit bytes of a response, or null when it holds more. */
async function readUpTo(response, limit) {
  if (!response.body) return new Uint8Array();
  const reader = response.body.getReader(), chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > limit) {
      reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(value);
  }
  const out = new Uint8Array(size);
  let at = 0;
  for (const chunk of chunks) { out.set(chunk, at); at += chunk.byteLength; }
  return out;
}

/** One challenge service. Set the fields, and write verify. */
export class Provider {
  name = ""; // what the policy calls it: lowercase letters, digits, and _
  script = ""; // the address of the widget's script; {site_key} stands for the site key
  calls_ready = false; // the script calls the function that onload= names in its address, once it's ready
  csp = {}; // origins to add to the page's policy, by directive
  // JavaScript as text: function (box, options, pass, fail). It shows the widget in the element box and calls
  // pass(token) or fail(). options is what the JSON challenge holds in provider. It may return a function that removes
  // the widget.
  widget = "";
  siteverify = "";
  max_token = MAX_TOKEN;
  test_secrets = new Set(); // published for testing: they accept anyone, and name no real host

  /** What the widget needs besides the site key. Everyone can read it. */
  options(config, binding) { return {}; } // eslint-disable-line no-unused-vars

  /** The provider as the page and an API client get it. */
  describe(config, binding) {
    return { name: this.name, site_key: config.site_key,
      script: this.script.replaceAll("{site_key}", () => quote(config.site_key)), ...this.options(config, binding) };
  }

  /** Ask the service about a token. Only new Result(true) earns a pass; an exception counts as a refusal. */
  async verify(token, request, expected) { // eslint-disable-line no-unused-vars
    throw new Error("a provider needs a verify method");
  }

  // For services with a siteverify endpoint

  /** [answer, ""] when the service says success, or [null, reason]. */
  async ask(token, request, expected, fields = {}) {
    const form = new URLSearchParams({ secret: expected.secret, response: token, ...fields });
    if (expected.send_ip && request.ip) form.set("remoteip", request.ip);
    let status, bytes;
    try {
      const response = await expected.fetch(this.siteverify, {
        method: "POST", body: form.toString(),
        headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json",
          "User-Agent": "oluso" },
        redirect: "manual", // so the secret stays with the address it was meant for
        signal: AbortSignal.timeout(Math.ceil(expected.timeout * 1000)) });
      status = response.status;
      bytes = await readUpTo(response, MAX_RESPONSE);
    } catch (error) { // an exception's text can quote the call, so only its kind is kept
      const kind = error?.cause?.code ?? error?.name ?? "Error";
      return [null, `couldn't reach the provider (${String(kind).slice(0, 40)})`];
    }
    let data = null;
    try {
      if (bytes) data = toPlain(parseJson(new TextDecoder("utf-8", { fatal: true }).decode(bytes)));
    } catch { /* not an answer */ }
    if (!isDict(data)) return [null, `HTTP ${status} with a body that isn't an answer`];
    if (status !== 200 || data.success !== true) {
      const codes = Array.isArray(data["error-codes"]) ? data["error-codes"] : [];
      const known = codes.filter((c) => typeof c === "string" && CODE.test(c) && c !== token && c !== expected.secret);
      return [null, known.slice(0, 5).join(", ") || (status !== 200 ? `HTTP ${status}` : "not a success")];
    }
    return [data, ""];
  }

  testing(expected) { return this.test_secrets.has(expected.secret); }

  hostAllowed(data, expected) {
    const { hostname } = data;
    if (typeof hostname !== "string" || !hostname) return false;
    const name = stripEnd(hostname.toLowerCase(), ".");
    return expected.hosts.some((pattern) => pattern && hostMatches(pattern, name));
  }
}

const refused = (reason) => new Result(false, reason);

/** Cloudflare Turnstile. The widget's type (managed, non-interactive, invisible) is set in Cloudflare's dashboard. A
 * token lives 300 seconds. cdata ties it to one Oluso challenge, and so to one client. */
export class Turnstile extends Provider {
  name = "turnstile";
  script = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
  calls_ready = true;
  csp = { "script-src": ["https://challenges.cloudflare.com"], "frame-src": ["https://challenges.cloudflare.com"] };
  widget = `function (box, options, pass, fail) {
  function failed() { fail(); return true; }
  var id = turnstile.render(box, {sitekey: options.site_key, action: options.action, cData: options.cdata,
    size: options.size, "response-field": false, callback: pass, "error-callback": failed,
    "unsupported-callback": failed});
  return function () { turnstile.remove(id); };
}`;
  siteverify = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
  max_token = 2048;
  test_secrets = new Set(["1x0000000000000000000000000000000AA", "2x0000000000000000000000000000000AA",
    "3x0000000000000000000000000000000AA"]);

  // Both take letters, digits, _ and -, up to 32 characters for action and 255 for cData.
  options(config, binding) { return { action: ACTION, cdata: binding, size: config.size }; }

  async verify(token, request, expected) {
    const [data, reason] = await this.ask(token, request, expected);
    if (!data) return refused(reason);
    if (this.testing(expected)) return new Result(true); // test keys answer for example.com, with no action or cdata
    if (!this.hostAllowed(data, expected)) return refused("answered on another host");
    if (data.action !== ACTION) return refused("answered for another action");
    if (!expected.binding || data.cdata !== expected.binding) return refused("answered for another challenge");
    return new Result(true);
  }
}

const HCAPTCHA = ["https://hcaptcha.com", "https://*.hcaptcha.com"];

/** hCaptcha. A token lives 120 seconds by default. Nothing in its answer ties a token to one Oluso challenge. */
export class HCaptcha extends Provider {
  name = "hcaptcha";
  script = "https://js.hcaptcha.com/1/api.js?render=explicit&recaptchacompat=off";
  calls_ready = true;
  csp = { "script-src": HCAPTCHA, "frame-src": HCAPTCHA, "style-src": HCAPTCHA, "connect-src": HCAPTCHA };
  widget = `function (box, options, pass, fail) {
  hcaptcha.render(box, {sitekey: options.site_key, size: options.size, callback: pass, "error-callback": fail});
}`;
  siteverify = "https://api.hcaptcha.com/siteverify";
  test_secrets = new Set(["0x0000000000000000000000000000000000000000"]);

  options(config) { return { size: config.size }; }

  async verify(token, request, expected) {
    // The site key makes hCaptcha refuse a token issued for another one.
    const [data, reason] = await this.ask(token, request, expected, { sitekey: expected.site_key });
    if (!data) return refused(reason);
    // Under unusually high challenge traffic, hCaptcha sends "not-provided" instead of the host.
    return this.testing(expected) || data.hostname === "not-provided" || this.hostAllowed(data, expected)
      ? new Result(true) : refused("answered on another host");
  }
}

const RECAPTCHA_CSP = {
  "script-src": ["https://www.google.com/recaptcha/", "https://www.gstatic.com/recaptcha/"],
  "frame-src": ["https://www.google.com/recaptcha/", "https://recaptcha.google.com/recaptcha/"],
  "connect-src": ["https://www.google.com/recaptcha/"] };

/** Google reCAPTCHA v2: the checkbox, or invisible with size. A token lives two minutes. Nothing in the answer ties a
 * token to one Oluso challenge. */
export class RecaptchaV2 extends Provider {
  name = "recaptcha_v2";
  script = "https://www.google.com/recaptcha/api.js?render=explicit";
  calls_ready = true;
  csp = RECAPTCHA_CSP;
  widget = `function (box, options, pass, fail) {
  var id = grecaptcha.render(box, {sitekey: options.site_key, size: options.size, callback: pass,
    "error-callback": fail});
  if (options.size === "invisible") grecaptcha.execute(id);
}`;
  siteverify = "https://www.google.com/recaptcha/api/siteverify";
  test_secrets = new Set(["6LeIxAcTAAAAAGG-vFI1TnRWxMZNFuojJ4WifJWe"]);

  options(config) { return { size: config.size }; }

  async verify(token, request, expected) {
    const [data, reason] = await this.ask(token, request, expected);
    if (!data) return refused(reason);
    if (this.testing(expected)) return new Result(true);
    // v3 calls every valid token a success and leaves the judging to the score
    if ("score" in data) return refused("the keys are for reCAPTCHA v3; name recaptcha_v3 in the policy");
    return this.hostAllowed(data, expected) ? new Result(true) : refused("answered on another host");
  }
}

/** Google reCAPTCHA v3, which shows nothing and returns a score from 0.0 (likely a bot) to 1.0. A token lives two
 * minutes. Google says an action must not be user-specific, so it names Oluso and can't name one challenge. */
export class RecaptchaV3 extends Provider {
  name = "recaptcha_v3";
  script = "https://www.google.com/recaptcha/api.js?render={site_key}";
  csp = RECAPTCHA_CSP;
  widget = `function (box, options, pass, fail) {
  grecaptcha.ready(function () {
    grecaptcha.execute(options.site_key, {action: options.action}).then(pass, fail);
  });
}`;
  siteverify = "https://www.google.com/recaptcha/api/siteverify";

  options() { return { action: ACTION }; }

  async verify(token, request, expected) {
    const [data, reason] = await this.ask(token, request, expected);
    if (!data) return refused(reason);
    if (!this.hostAllowed(data, expected)) return refused("answered on another host");
    if (data.action !== ACTION) return refused("answered for another action");
    const score = typeof data.score === "boolean" || typeof data.score === "string" ? NaN : Number(data.score ?? NaN);
    return score >= expected.min_score ? new Result(true) : refused("the score is too low, or missing");
  }
}

const BUILT_IN = [Turnstile, HCaptcha, RecaptchaV2, RecaptchaV3];

export function validToken(token, provider) {
  return typeof token === "string" && len(token) <= provider.max_token && TOKEN.test(token);
}

/** The providers by name, in a Map: the ones that ship with Oluso, then extra, which can replace them. Each of extra is
 * a Provider or a class that extends it. */
export function loadProviders(extra = []) {
  const found = new Map(BUILT_IN.map((Kind) => new Kind()).map((provider) => [provider.name, provider]));
  for (const given of extra) {
    const provider = typeof given === "function" && given.prototype instanceof Provider ? new given() : given;
    if (!(provider instanceof Provider) || !provider.name) {
      throw new Error(`${typeof given === "function" ? given.name : JSON.stringify(given)} isn't a challenge provider: `
        + "extend Provider and name it");
    }
    found.set(provider.name, provider);
  }
  return found;
}
