// Alerts sent from inside the app when Oluso flags requests, without slowing a request. The same hooks, grouping, and
// bodies as oluso/alerts.py, checked against tests/alerts/vectors.json, which the Python code builds.
//
// The ALERTS setting lists hooks. A hook gets one alert per attack, not one per request: the first flagged request for
// a site, route, reason, and verdict sends an alert at once, and the matching requests after it are counted until the
// hook's cooldown_sec has passed. The next one after that sends an alert that carries the count and how many addresses
// the requests came from. A site is what the policy scopes counters to, so a sender that changes the Host header on
// each request is still one attack. A hook sends at most max_per_minute alerts a minute, and alerts that aren't an
// enforced block or hold get at most half of that, so a flood of cheap ones can't crowd out a real block. Once the
// minute has room, the next flagged request brings one alert that names the attacks held back, most serious first.
// The request doesn't wait for the sending; on a platform that ends work with the response, the adapters hand it to
// waitUntil.
import { hexOf } from "./py.js";
import { log } from "./log.js";
import { hmacSha256 } from "./sha256.js";

export const VERSION = 1;
export const FORMATS = ["event", "ocsf", "slack", "pagerduty"];
export const VERDICTS = ["block", "hold", "challenge"];
export const PAGERDUTY_URL = "https://events.pagerduty.com/v2/enqueue";
export const OCSF_VERSION = "1.10.0";
export const SIGNATURE_HEADER = "X-Oluso-Signature";
const MAX_KEYS = 10_000; // attacks a hook keeps a count for; the oldest is dropped past this
const MAX_ADDRESSES = 1_000; // distinct addresses counted per alert
const MAX_HELD = 1_000; // held-back attacks a hook remembers by name; past this it counts them
const MAX_NAMED = 10; // held-back attacks one alert names besides its own
const SERIOUS = ["block", "hold"];
const serious = (key) => key[4] === true && SERIOUS.includes(key[3]);
const BRIEF = ["site", "host", "route", "reason", "verdict", "enforced", "requests", "addresses", "first_seen",
  "last_seen"];
const HOOK_FIELDS = new Set(["name", "type", "url", "path", "format", "routing_key", "verdicts", "shadow", "hosts",
  "routes", "headers", "secret", "timeout_ms", "max_retries", "cooldown_sec", "max_per_minute"]);
const PLACEHOLDER = /\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g;
const CONTROL = /[\x00-\x1f\x7f]/;
const HOST = /^[a-z0-9.:[\]-]{1,253}$/;
const VERBS = { block: "blocked", hold: "held", challenge: "challenged" };
const isDict = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const isNumber = (value) => typeof value === "number" && Number.isFinite(value);
// The file system, where the runtime has one (Node.js 22, and Bun and Deno where they offer it), without importing it.
const fileSystem = () => (typeof process === "undefined" ? null : process.getBuiltinModule?.("fs") ?? null);

function fill(value, lookup, where) {
  const filled = value.replace(PLACEHOLDER, (_, name) => {
    const found = lookup(name);
    if (!found) throw new Error(`${where} names \${${name}}, which isn't set in the environment`);
    return found;
  });
  // A header or URL can't carry one, and the error would print the value.
  if (CONTROL.test(filled)) throw new Error(`${where} has a control character`);
  return filled;
}

/** The host as a hostname or address, or ? when the client sent something else in the Host header. */
export const cleanHost = (host) => (typeof host === "string" && HOST.test(host) ? host : "?");

function names(spec, field, name) {
  const value = spec[field];
  if (value === undefined || value === null) return null;
  if (!Array.isArray(value) || !value.every((v) => typeof v === "string" && v)) {
    throw new Error(`ALERTS hook ${name}: ${field} is a list of names`);
  }
  return [...value];
}

function number(spec, field, fallback, name, { minimum = 0, integer = false } = {}) {
  const value = Object.hasOwn(spec, field) ? spec[field] : fallback;
  if (!isNumber(value) || value < minimum || (integer && !Number.isInteger(value))) {
    throw new Error(`ALERTS hook ${name}: ${field} is ${integer ? "a whole number" : "a number"} of ${minimum} or more`);
  }
  return value;
}

/** What makes requests one attack for an alert: the site, route, first reason, verdict, and whether enforced. */
export function attackKey(event, site = null) {
  const limits = (Array.isArray(event.limits) ? event.limits : []).filter((x) => typeof x === "string");
  const signals = (Array.isArray(event.signals) ? event.signals : []).filter((x) => typeof x === "string");
  const verdict = event.verdict;
  const reason = limits.length ? limits[0] : signals.length ? signals[0] : verdict;
  const route = typeof event.route === "string" ? event.route : null;
  const scope = typeof site === "string" ? site : cleanHost(event.host);
  return [scope, route, reason, verdict, event.enforced === true];
}

/** One place alerts go, checked when the app starts. */
export class Hook {
  constructor(spec, lookup) {
    if (!isDict(spec)) throw new Error('each ALERTS hook is an object, as in {"name": "ops", "type": "webhook", ...}');
    const name = spec.name;
    if (typeof name !== "string" || !name) throw new Error("each ALERTS hook needs a name");
    this.name = name;
    const unknown = Object.keys(spec).filter((field) => !HOOK_FIELDS.has(field)).sort();
    if (unknown.length) throw new Error(`ALERTS hook ${name}: unknown fields ${unknown.join(", ")}`);
    this.type = spec.type ?? "webhook";
    if (!["webhook", "jsonl"].includes(this.type)) throw new Error(`ALERTS hook ${name}: type is webhook or jsonl`);
    this.format = spec.format ?? "event";
    if (!FORMATS.includes(this.format)) throw new Error(`ALERTS hook ${name}: format is one of ${FORMATS.join(", ")}`);
    const text = (field, required = false) => {
      const value = spec[field];
      if (value === undefined || value === null) {
        if (required) throw new Error(`ALERTS hook ${name}: ${field} is required`);
        return null;
      }
      if (typeof value !== "string" || !value) throw new Error(`ALERTS hook ${name}: ${field} is text`);
      return fill(value, lookup, `ALERTS hook ${name}: ${field}`);
    };
    this.routing_key = text("routing_key", this.format === "pagerduty");
    if (this.type === "webhook") {
      this.url = text("url") || (this.format === "pagerduty" ? PAGERDUTY_URL : null);
      if (!this.url) throw new Error(`ALERTS hook ${name}: url is required`);
      if (!/^https?:\/\//.test(this.url)) throw new Error(`ALERTS hook ${name}: url starts with https://`);
      this.path = null;
    } else {
      this.path = text("path", true);
      this.url = null;
      for (const field of ["url", "headers", "secret"]) {
        if (Object.hasOwn(spec, field)) throw new Error(`ALERTS hook ${name}: a jsonl hook has no ${field}`);
      }
      if (!["stdout", "stderr"].includes(this.path) && !fileSystem()) {
        throw new Error(`ALERTS hook ${name}: this runtime has no file system, so a jsonl hook's path is stdout or `
          + "stderr");
      }
    }
    this.secret = text("secret");
    const headers = spec.headers ?? {};
    if (!isDict(headers) || !Object.entries(headers).every(([k, v]) => k && typeof v === "string")) {
      throw new Error(`ALERTS hook ${name}: headers maps a header to its value`);
    }
    this.headers = Object.fromEntries(Object.entries(headers)
      .map(([k, v]) => [k, fill(v, lookup, `ALERTS hook ${name}: headers`)]));
    if (Object.keys(this.headers).some((k) => CONTROL.test(k))) {
      throw new Error(`ALERTS hook ${name}: headers has a control character in a header name`);
    }
    const verdicts = spec.verdicts ?? [...VERDICTS];
    if (!Array.isArray(verdicts) || !verdicts.length || !verdicts.every((v) => VERDICTS.includes(v))) {
      throw new Error(`ALERTS hook ${name}: verdicts lists some of ${VERDICTS.join(", ")}`);
    }
    this.verdicts = [...verdicts];
    this.shadow = spec.shadow ?? true;
    if (typeof this.shadow !== "boolean") throw new Error(`ALERTS hook ${name}: shadow is true or false`);
    this.hosts = names(spec, "hosts", name);
    this.routes = names(spec, "routes", name);
    this.timeout = number(spec, "timeout_ms", 3000, name, { minimum: 1 });
    this.max_retries = number(spec, "max_retries", 2, name, { integer: true });
    this.cooldown = number(spec, "cooldown_sec", 300, name);
    this.per_minute = number(spec, "max_per_minute", 30, name, { minimum: 1, integer: true });
    this.attacks = new Map();
    this.recent = []; // when this hook's last alerts went, for max_per_minute
    this.held = new Map(); // held-back attacks: their key and last event
    this.held_over = 0; // held-back attacks past MAX_HELD
  }

  wants(event) {
    if (!this.verdicts.includes(event.verdict)) return false;
    if (event.enforced !== true && !this.shadow) return false;
    if (this.hosts !== null && !this.hosts.includes(event.host)) return false;
    return this.routes === null || this.routes.includes(event.route);
  }

  /** The alert this event sends, or null while its attack is within the cooldown and only counted. site is the
   * policy's site for the event's host; without it, the host stands in. */
  take(event, site = null) {
    if (!this.wants(event)) return null;
    const key = attackKey(event, site);
    const id = JSON.stringify(key);
    const ts = Number(event.ts) || 0;
    let state = this.attacks.get(id);
    if (state === undefined) {
      state = { last: null, requests: 0, first: null, addresses: new Set() };
      this.attacks.set(id, state);
      if (this.attacks.size > MAX_KEYS) this.attacks.delete(this.attacks.keys().next().value);
    } else {
      this.attacks.delete(id);
      this.attacks.set(id, state);
    }
    state.requests += 1;
    if (state.first === null) state.first = ts;
    if (typeof event.ip === "string" && state.addresses.size < MAX_ADDRESSES) state.addresses.add(event.ip);
    if (state.last !== null && ts - state.last < this.cooldown) return null;
    if (!this.#room(ts, serious(key))) {
      if (!this.held.has(id) && this.held.size >= MAX_HELD) {
        this.held.delete(this.held.keys().next().value);
        this.held_over += 1;
      }
      this.held.set(id, { key, event: { ...event } }); // the attack keeps counting, and a later alert names it
      return null;
    }
    this.recent.push(ts);
    this.held.delete(id);
    const alert = this.#alert(key, state, event);
    this.attacks.set(id, { last: ts, requests: 0, first: null, addresses: new Set() });
    return alert;
  }

  /** Once the minute has room, one alert for the most serious attack held back, naming up to MAX_NAMED of the
   * others. held_back counts every other one; those it doesn't name stay held for the next. null when nothing is
   * held or the minute is full. Attacks that aren't an enforced block or hold get only their half of the minute here
   * too, and at least one alert a minute. */
  digest(now) {
    const anySerious = [...this.held.values()].some((item) => serious(item.key));
    if (!this.held.size || !this.#room(now, anySerious, true)) return null;
    this.recent.push(now);
    const ranked = [...this.held.keys()].sort((a, b) => {
      const ka = this.held.get(a).key, kb = this.held.get(b).key;
      return (serious(kb) - serious(ka)) || (this.#state(b).requests - this.#state(a).requests);
    });
    const named = ranked.slice(0, 1 + MAX_NAMED);
    const top = this.held.get(named[0]);
    const alert = this.#alert(top.key, this.#state(named[0]), top.event);
    alert.held_back = ranked.length - 1 + this.held_over;
    alert.also = named.slice(1).map((id) => {
      const { key, event } = this.held.get(id);
      const full = this.#alert(key, this.#state(id), event);
      return Object.fromEntries(BRIEF.map((field) => [field, full[field]]));
    });
    for (const id of named) {
      if (this.attacks.has(id)) this.attacks.set(id, { last: now, requests: 0, first: null, addresses: new Set() });
      this.held.delete(id);
    }
    this.held_over = 0;
    return alert;
  }

  #room(ts, isSerious, atLeastOne = false) {
    while (this.recent.length && ts - this.recent[0] >= 60) this.recent.shift();
    const limit = isSerious ? this.per_minute : Math.floor(this.per_minute / 2);
    return this.recent.length < (atLeastOne ? Math.max(1, limit) : limit);
  }

  #state(id) {
    return this.attacks.get(id) ?? { last: null, requests: 0, first: null, addresses: new Set() };
  }

  #alert(key, state, event) {
    const ts = Number(event.ts) || 0;
    return {
      type: "oluso.alert", version: VERSION, hook: this.name, site: key[0], host: cleanHost(event.host),
      route: key[1], reason: key[2], verdict: key[3], enforced: key[4], requests: state.requests,
      addresses: state.addresses.size, first_seen: state.first === null ? ts : state.first, last_seen: ts,
      held_back: 0, also: [], event: { ...event },
    };
  }
}

/** The hooks an ALERTS setting names: an object with hooks, or JSON text of one. */
export function loadAlerts(value, lookup = () => undefined) {
  if (value === undefined || value === null || value === "") return [];
  if (typeof value === "string") {
    if (!value.trimStart().startsWith("{")) {
      throw new Error("ALERTS is the hooks themselves, as an object or as JSON text: this engine has no file system "
        + "to read a path from");
    }
    try {
      value = JSON.parse(value);
    } catch (error) {
      throw new Error(`ALERTS isn't valid JSON: ${error.message}`);
    }
  }
  if (!isDict(value) || Object.keys(value).some((k) => k !== "hooks") || !Array.isArray(value.hooks)) {
    throw new Error('ALERTS is an object with a list of hooks, as in {"hooks": [{"name": "ops", ...}]}');
  }
  const hooks = value.hooks.map((spec) => new Hook(spec, lookup));
  const all = hooks.map((hook) => hook.name);
  const twice = [...new Set(all.filter((n, i) => all.indexOf(n) !== i))].sort();
  if (twice.length) throw new Error(`ALERTS names the hook ${twice.join(", ")} more than once`);
  return hooks;
}

const clockText = (ts) => `${new Date(Math.trunc(ts) * 1000).toISOString().slice(0, 19).replace("T", " ")} UTC`;
const iso = (ts) => new Date(Math.round(ts * 1000)).toISOString();
const count = (n) => n.toLocaleString("en-US");
const cut = (text, n) => Array.from(text).slice(0, n).join("");

/** One sentence a person reads in a chat or a pager. */
function what(attack) {
  const verb = VERBS[attack.verdict] ?? "flagged";
  const did = attack.enforced ? verb : `would have ${verb}`;
  const n = attack.requests, addresses = attack.addresses;
  const where = attack.host + (attack.route ? ` on ${attack.route}` : "");
  return `${did} ${count(n)} request${n === 1 ? "" : "s"} to ${where} (${attack.reason}) from ${count(addresses)} `
    + `address${addresses === 1 ? "" : "es"}`;
}

export function summary(alert) {
  let text = `Oluso ${what(alert)} since ${clockText(alert.first_seen)}.`;
  const held = alert.held_back || 0;
  if (held) {
    const named = (alert.also || []).map(what);
    if (held > named.length) {
      named.push(named.length ? `and ${count(held - named.length)} more` : `${count(held)} other attacks`);
    }
    text += ` Also held back by max_per_minute: ${named.join("; ")}.`;
  }
  return text;
}

/** Slack reads <...> as a link or a mention, so the three characters it names are escaped. */
const slackText = (text) => text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");

/** One PagerDuty incident per attack. An alert that names attacks held back opens its own, so they aren't folded into
 * an incident already open for the first one. */
function dedupKey(alert) {
  let key = `oluso:${alert.site}:${alert.route || "-"}:${alert.reason}:${alert.verdict}`;
  if (alert.held_back) key = `oluso:held:${Math.trunc(Number(alert.last_seen) * 1000)}:${key.slice(6)}`;
  return cut(key, 255);
}

/** The body the hook sends, as an object. */
export function render(hook, alert) {
  if (hook.format === "event") return { ...alert };
  const text = summary(alert);
  if (hook.format === "slack") return { text: slackText(text) };
  const serious = alert.enforced && ["block", "hold"].includes(alert.verdict);
  if (hook.format === "pagerduty") {
    return {
      routing_key: hook.routing_key, event_action: "trigger",
      dedup_key: dedupKey(alert),
      payload: {
        summary: cut(text, 1024), source: alert.host, severity: serious ? "error" : "warning",
        timestamp: iso(alert.last_seen), component: alert.route || "", group: String(alert.reason),
        class: alert.verdict, custom_details: { ...alert },
      },
    };
  }
  const event = alert.event ?? {};
  const observables = [{ name: "unmapped.oluso.host", type_id: 1, value: alert.host }];
  if (typeof event.ip === "string") observables.push({ name: "unmapped.oluso.event.ip", type_id: 2, value: event.ip });
  const first = Math.round(alert.first_seen * 1000), last = Math.round(alert.last_seen * 1000);
  return {
    class_uid: 2004, category_uid: 2, activity_id: 1, type_uid: 200401,
    severity_id: serious ? 4 : alert.enforced ? 3 : 2,
    status_id: 1, is_alert: true, time: last, start_time: first, end_time: last,
    count: alert.requests, message: text,
    finding_info: {
      uid: String(event.reference || `${alert.hook}:${last}`),
      title: `Oluso ${alert.verdict} on ${alert.host}`, types: [String(alert.reason)],
      first_seen_time: first, last_seen_time: last,
      analytic: { type_id: 1, type: "Rule", name: String(alert.reason) },
    },
    observables,
    metadata: { version: OCSF_VERSION, product: { name: "Oluso", vendor_name: "Oluso" } },
    unmapped: { oluso: { ...alert } },
  };
}

/** t=<unix seconds>,v1=<hex HMAC-SHA256 of "<t>." followed by the body>, as oluso/alerts.py signs. */
export function signature(secret, ts, body) {
  const encode = (text) => new TextEncoder().encode(text);
  const message = typeof body === "string" ? encode(`${ts}.${body}`) : new Uint8Array([...encode(`${ts}.`), ...body]);
  return `t=${ts},v1=${hexOf(hmacSha256(encode(secret), message))}`;
}

/** An alert that says it's a test, for checking that a hook reaches its receiver. */
export function testAlert(hook, now) {
  return {
    type: "oluso.alert", version: VERSION, hook: hook.name, site: "test.oluso.invalid", host: "test.oluso.invalid",
    route: null, reason: "test", verdict: "block", enforced: false, requests: 1, addresses: 1, first_seen: now,
    last_seen: now, held_back: 0, also: [],
    event: { ts: now, reference: "test", host: "test.oluso.invalid", verdict: "block", enforced: false,
      ip: "192.0.2.1", signals: ["test"], limits: [] },
  };
}

/** The engine's sink for alerts. Counting happens in the request; sending runs beside it, at most queue at a time.
 * site, when given, maps an event's host to the policy's site. */
export class Alerter {
  #pending = new Set();
  #warnedDrop = -Infinity;

  constructor(hooks, { queue = 1024, clock = () => Date.now() / 1000, fetch, sleep, site = null } = {}) {
    this.hooks = hooks;
    this.site = site;
    this.queue = queue;
    this.clock = clock;
    this.fetch = fetch ?? ((...args) => globalThis.fetch(...args));
    this.sleep = sleep ?? ((seconds) => new Promise((resolve) => setTimeout(resolve, seconds * 1000)));
    this.dropped = 0;
    this.sent = Object.fromEntries(hooks.map((hook) => [hook.name, 0]));
    this.failed = Object.fromEntries(hooks.map((hook) => [hook.name, 0]));
    this.sink = (event) => this.take(event);
  }

  /** Counts the event, and starts sending any alert it raises. Never throws, and never waits. */
  take(event) {
    try {
      const site = this.site ? this.site(typeof event.host === "string" ? event.host : "") : null;
      const ts = Number(event.ts) || this.clock();
      for (const hook of this.hooks) {
        for (const alert of [hook.digest(ts), hook.take(event, site)]) {
          if (alert !== null) this.#send(hook, alert);
        }
      }
    } catch (error) {
      log.error("oluso: couldn't build an alert", error);
    }
  }

  /** Sends each hook's alert for the attacks it held back, if the minute has room. How many went. A long-running
   * process with quiet spells can call it on a timer; otherwise the next flagged request brings it. */
  digests(now = this.clock()) {
    let sent = 0;
    for (const hook of this.hooks) {
      const alert = hook.digest(now);
      if (alert !== null) {
        this.#send(hook, alert);
        sent += 1;
      }
    }
    return sent;
  }

  #send(hook, alert) {
    if (this.#pending.size >= this.queue) {
      this.dropped += 1;
      const now = this.clock();
      if (now - this.#warnedDrop >= 60) {
        this.#warnedDrop = now;
        log.warning(`oluso: dropped alerts because the queue is full (${this.dropped} so far); a receiver is `
          + "slow or down");
      }
      return;
    }
    const sending = this.deliver(hook, alert).finally(() => this.#pending.delete(sending));
    this.#pending.add(sending);
  }

  /** A promise for the alerts being sent now, or null when there are none. Hand it to waitUntil. */
  pending() {
    return this.#pending.size ? Promise.allSettled([...this.#pending]).then(() => undefined) : null;
  }

  /** Waits until every alert started so far has gone or failed. */
  async flush() {
    while (this.#pending.size) await Promise.allSettled([...this.#pending]);
  }

  /** Sends a test alert through each hook, or the one named, and waits. Whether each one arrived. */
  async test(name = null) {
    const hooks = this.hooks.filter((hook) => name === null || hook.name === name);
    if (!hooks.length) throw new Error(`ALERTS has no hook named ${name}`);
    const out = {};
    for (const hook of hooks) out[hook.name] = await this.deliver(hook, testAlert(hook, this.clock()));
    return out;
  }

  /** Sends one alert now, with retries. Resolves true when the receiver took it; never rejects. */
  async deliver(hook, alert) {
    const body = JSON.stringify(render(hook, alert));
    let ok = false;
    try {
      ok = hook.type === "jsonl" ? await this.#jsonl(hook, body) : await this.#post(hook, body);
    } catch (error) { // the message could quote the URL or a header
      log.warning(`oluso: alert hook ${hook.name} failed: ${error?.name ?? "Error"}`);
    }
    this[ok ? "sent" : "failed"][hook.name] += 1;
    return ok;
  }

  async #jsonl(hook, body) {
    const line = `${body}\n`;
    if (hook.path === "stdout" || hook.path === "stderr") {
      const stream = typeof process === "undefined" ? null : process[hook.path];
      if (stream?.write) stream.write(line);
      else (hook.path === "stdout" ? console.log : console.error)(body);
      return true;
    }
    await fileSystem().promises.appendFile(hook.path, line);
    return true;
  }

  async #post(hook, body) {
    for (let attempt = 0; attempt <= hook.max_retries; attempt++) {
      if (attempt) await this.sleep(Math.min(8, 0.5 * 2 ** (attempt - 1)));
      const headers = { "Content-Type": "application/json", "User-Agent": "oluso-alerts/1", ...hook.headers };
      if (hook.secret) headers[SIGNATURE_HEADER] = signature(hook.secret, Math.trunc(this.clock()), body);
      let reason;
      try {
        // A redirect would carry the hook's headers to another address, so it fails the delivery instead.
        const response = await this.fetch(hook.url, { method: "POST", headers, body, redirect: "manual",
          signal: AbortSignal.timeout(hook.timeout) });
        await response.body?.cancel?.();
        if (response.ok) return true;
        if (response.type === "opaqueredirect" || (response.status >= 300 && response.status < 400)) {
          log.warning(`oluso: alert hook ${hook.name} answered ${response.status}, a redirect, which alerts don't `
            + "follow");
          return false;
        }
        if (response.status !== 429 && response.status < 500) {
          log.warning(`oluso: alert hook ${hook.name} was refused with ${response.status}; not retrying`);
          return false;
        }
        reason = `HTTP ${response.status}`;
      } catch (error) {
        reason = error?.name === "TimeoutError" ? "TimeoutError" : error?.cause?.code ?? error?.name ?? "Error";
      }
      log.warning(`oluso: alert hook ${hook.name} failed (${reason}), attempt ${attempt + 1} of ${hook.max_retries + 1}`);
    }
    return false;
  }
}

/** One sink that calls each given one in turn, or null when none is given. */
export function chain(...sinks) {
  const present = sinks.filter(Boolean);
  if (!present.length) return null;
  if (present.length === 1) return present[0];
  return async (event) => {
    for (const sink of present) await sink(event);
  };
}
