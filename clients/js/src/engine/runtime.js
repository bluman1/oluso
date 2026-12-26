// What every adapter shares: settings, the store, the client's address, the Oluso request, and Oluso's own answers.
//
// An adapter hands the runtime a standard Request. check gives back the Response to send when the request stops there,
// or null when it goes on to the app; record then takes the app's status. Requests to the challenge path are answered
// by check too, or by challengeEndpoint for an adapter that routes them itself.
//
// Settings are the same for every adapter, and have the names the Python adapters use:
//
//     POLICY            the policy: an object, or its JSON as text (required)
//     RULEPACK          a rule pack, the same way, or the name of one that ships with Oluso; the default pack if unset
//     STORE             a store object (see the store protocol in the README), or "memory"; memory when unset
//     TRUSTED_PROXIES   networks of the proxies in front of the app, allowed to set the headers below
//     TRUST_SOCKET_PEER let a peer with no address set them too (false)
//     CLIENT_IP_HEADER  header holding the client's address, set by those proxies ("X-Forwarded-For")
//     COUNTRY_HEADER    header holding the client's country, such as "CF-IPCountry" (none)
//     ASN_HEADER        header holding the client network's AS number (none)
//     TARGET_FIELDS     body fields that name the account a sign-in or reset is for
//     TRUST_PROVIDER    called with the Request when a decision needs the account; returns what the app knows about it
//     KEY_FIELDS        body fields for each of the policy's keys, as in {"code": ["coupon", "promo_code"]}
//     KEY_HEADERS       a request header for each key, as in {"api_key": "X-API-Key"}
//     KEY_PROVIDER      called with the Request; returns more keys, such as {"card": fingerprint}
//     MAX_BODY          bytes of body Oluso reads (1 MB)
//     TARGET_SALT       salt for account and session hashes; set it, and keep it, in production
//     CHALLENGE_SECRET  16 bytes or more; lets a person pass a challenge. Also read from OLUSO_CHALLENGE_SECRET.
//     CHALLENGE_PATH    where the puzzle is fetched and answered ("/.oluso/challenge")
//     PROVIDER_SECRETS  the secret of the challenge provider the policy names, as in {"turnstile": "0x..."}. Also read
//                       from OLUSO_TURNSTILE_SECRET, OLUSO_HCAPTCHA_SECRET, OLUSO_RECAPTCHA_V2_SECRET, and
//                       OLUSO_RECAPTCHA_V3_SECRET.
//     CHALLENGE_PROVIDERS  challenge providers of your own: classes or instances (see providers.js)
//     OUTCOME_HEADER    response header the app sets to failure, success, not_found, or an outcome the policy declares
//                       ("X-Oluso-Outcome")
//     RETRY_AFTER       seconds a client is told to wait after a challenge it can't pass (120)
//     LOG_EVENTS        log every verdict other than allow as JSON (true)
//     ALERTS            hooks that get an alert per attack, as an object or JSON text (none); see alerts.js
//     FAIL_OPEN         let requests through when Oluso itself fails (true)
//
// REDIS_URL, REDIS_TIMEOUT, and CHECK_EVERY are the Python adapters'. They're accepted and do nothing here: the store
// object holds its own connection, and there's no file to watch. Replace a policy with runtime.engine.swap.
//
// Environment variables are read where the runtime has process.env. Elsewhere, pass the secrets as settings.
//
// Header names can be written as HTTP headers ("CF-Connecting-IP") or as Django and WSGI write them
// ("HTTP_CF_CONNECTING_IP").
import { Alerter, chain, loadAlerts } from "./alerts.js";
import { loadJson, multipartFields } from "./body.js";
import { page, pagePolicy, passCookie } from "./challenge.js";
import { Engine } from "./engine.js";
import { parseAddress, parseNetwork } from "./ipaddress.js";
import { dumpJson } from "./json.js";
import { log } from "./log.js";
import { loadPolicy, Policy } from "./policy.js";
import { loadProviders, MAX_TOKEN } from "./providers.js";
import {
  before, decodeUtf8, dict, head, isAsciiDigits, isDict, isInt, keysOf, len, parseQsl, PyFloat, repr, sortedText, str,
  strip, withoutSurrogates
} from "./py.js";
import { canonicalPath, normalizeHeaders, Request as OlusoRequest, splitTarget } from "./request.js";
import { loadRulepack, Rulepack } from "./rulepack.js";
import { randomBytes, tokenUrlSafe, unixTime } from "./runtime-env.js";
import { MemoryStore } from "../stores/memory.js";

export const DEFAULTS = {
  POLICY: null, RULEPACK: null, STORE: null, REDIS_URL: null, REDIS_TIMEOUT: 0.5,
  TRUSTED_PROXIES: [], TRUST_SOCKET_PEER: false, CLIENT_IP_HEADER: "X-Forwarded-For", COUNTRY_HEADER: null,
  ASN_HEADER: null,
  TARGET_FIELDS: ["username", "email", "phone", "phone_number"], TRUST_PROVIDER: null,
  KEY_FIELDS: {}, KEY_HEADERS: {}, KEY_PROVIDER: null,
  MAX_BODY: 1024 * 1024, CHECK_EVERY: 30, TARGET_SALT: null, LOG_EVENTS: true, FAIL_OPEN: true,
  RETRY_AFTER: 120, // above the 10 to 60 second retry cap of agent pentest harnesses, so they give up
  CHALLENGE_SECRET: null, CHALLENGE_PATH: "/.oluso/challenge", PROVIDER_SECRETS: {},
  CHALLENGE_PROVIDERS: [], OUTCOME_HEADER: "X-Oluso-Outcome", ALERTS: null,
};
const BODY_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const MAX_SUBMIT = 2048; // bytes; a token and an answer fit in a tenth of this
const MAX_PROVIDER_SUBMIT = MAX_TOKEN + MAX_SUBMIT; // providers' tokens run to thousands of characters
const DOWN_FOR = 5; // seconds to skip Oluso once its store keeps failing, so a dead store doesn't slow every request
const FAILURES_TO_REST = 3, FAILURE_WINDOW = 10; // store failures within this many seconds before that rest
let warnedMemory = false;

/** A header name as Oluso stores it: lowercase, with dashes. HTTP_CF_CONNECTING_IP becomes cf-connecting-ip. */
export function headerName(name) {
  if (!name) return "";
  return (name.toUpperCase().startsWith("HTTP_") ? name.slice(5).replaceAll("_", "-") : name).toLowerCase();
}

/** The adapter settings over the defaults. An unknown name is refused, so a typo can't switch a setting off. */
export function settingsFrom(values) {
  const unknown = sortedText(keysOf(values).filter((name) => !Object.hasOwn(DEFAULTS, name)));
  if (unknown.length) throw new Error(`unknown Oluso settings: ${unknown.join(", ")}`);
  const conf = { ...DEFAULTS };
  for (const name of keysOf(values)) conf[name] = values[name];
  if (!conf.POLICY) throw new Error("the POLICY setting holds the policy, and it is required");
  const names = (value) => typeof value === "string" && value !== "";
  if (!isDict(conf.KEY_FIELDS)
      || !Object.values(conf.KEY_FIELDS).every((list) => Array.isArray(list) && list.every(names))) {
    throw new Error('KEY_FIELDS maps each key to a list of body fields, as in {"code": ["coupon"]}');
  }
  if (!isDict(conf.KEY_HEADERS) || !Object.values(conf.KEY_HEADERS).every(names)) {
    throw new Error('KEY_HEADERS maps each key to a request header, as in {"api_key": "X-API-Key"}');
  }
  for (const name of ["TRUST_PROVIDER", "KEY_PROVIDER"]) {
    if (conf[name] !== null && typeof conf[name] !== "function") throw new Error(`${name} must be a function`);
  }
  if (!Array.isArray(conf.CHALLENGE_PROVIDERS)) {
    throw new Error("CHALLENGE_PROVIDERS is a list, as in [AcmeProvider]");
  }
  return conf;
}

function openStore(given) {
  if (!given && !warnedMemory) {
    warnedMemory = true;
    log.warning("oluso: counters are in this process's memory. With several workers or edge locations each counts on "
      + "its own; set STORE to a store they share.");
  }
  if (!given || given === "memory") return new MemoryStore();
  if (typeof given.run === "function") return given;
  throw new Error("STORE must be memory, or a store object with a run method; this engine can't open a store by its "
    + "address");
}

const inNetworks = (networks, address) => networks.some((network) => address.in(network));

/** True when the peer may set the client's address and country: one of our proxies, or, with socketTrusted, a peer with
 * no address. A server listening on a Unix socket reports no address, or a path, and only a process on the same host
 * can connect to it. */
export function peerTrusted(remote, proxies, socketTrusted = false) {
  const address = parseAddress(remote);
  return address ? inNetworks(proxies, address) : socketTrusted;
}

/** The client's address. The header counts only when the peer is one of our proxies, and then its rightmost address
 * that isn't ours: a client can write anything at the left of X-Forwarded-For. */
export function pickClientIp(remote, headerValue, proxies, socketTrusted = false) {
  if (!headerValue || !peerTrusted(remote, proxies, socketTrusted)) return parseAddress(remote) ? remote : "";
  for (const part of headerValue.split(",").reverse()) {
    const entry = strip(part), address = parseAddress(entry);
    if (!address) return remote;
    if (!inNetworks(proxies, address)) return entry;
  }
  return remote;
}

/** A body's top-level fields in a Map, read the way frameworks read them: the content type in any case, and the last
 * value of a repeated form field. Null when it has none. */
function bodyFields(body, contentType) {
  const sentType = contentType || "";
  contentType = sentType.toLowerCase();
  let data = null;
  if (contentType.includes("json")) data = loadJson(body);
  else if (contentType.includes("x-www-form-urlencoded")) data = new Map(parseQsl(body, true));
  else if (contentType.startsWith("multipart/")) { // split on the boundary as sent, since it's case-sensitive
    data = new Map(multipartFields(body, sentType).filter(([, , isFile]) => !isFile));
  }
  return data instanceof Map ? data : null;
}

/** The account a sign-in or reset names. */
export function targetFrom(body, contentType, fields) {
  const data = bodyFields(body, contentType);
  for (const name of data ? fields : []) {
    const value = data.get(name);
    if (typeof value === "string" && strip(value)) return value;
  }
  return null;
}

/** Text with any half of a surrogate pair replaced, and anything else as it is. JSON can carry \ud800 on its own, and
 * text holding it can't be hashed, so a client could make a check fail by putting it in a name or key. */
const cleanText = (value) => (typeof value === "string" ? withoutSurrogates(value) : value);

const cleanKeys = (keys) => (isDict(keys) ? dict(keysOf(keys).map((name) => [name, cleanText(keys[name])])) : keys);

function logEvent(event) {
  log.warning(`oluso ${dumpJson({ ...event, ts: new PyFloat(event.ts) }, { compact: true })}`);
}

/** The store failed: its service is down, or it answered with something else. */
export class StoreUnavailable extends Error {
  name = "StoreUnavailable";
}

/** The store, with every failure thrown as StoreUnavailable, so a store outage can be told apart from a request that
 * breaks a check. */
export class GuardedStore {
  constructor(inner) { this.inner = inner; }

  async run(ops, now) {
    try {
      const results = await this.inner.run(ops, now);
      if (Array.isArray(results) && results.length === ops.length) return results;
      throw new TypeError(`the store must answer ${ops.length} operations with as many results`);
    } catch (error) {
      throw new StoreUnavailable(`${error?.name ?? "Error"}: ${error?.message ?? error}`, { cause: error });
    }
  }
}

/** A response Oluso sends itself: headers are [name, value] pairs, and body is text. */
export class Answer {
  constructor(status, headers = [], body = "") { Object.assign(this, { status, headers, body }); }

  toResponse() { return new Response(this.body, { status: this.status, headers: this.headers }); }
}

function json(status, data, ...headers) {
  return new Answer(status, [["Content-Type", "application/json"], ["Cache-Control", "no-store"], ...headers],
    dumpJson(data, { compact: true }));
}

/** A browser loading a page, rather than a script or an API call. */
function wantsPage(req) {
  const mode = req.header("sec-fetch-mode");
  return mode ? mode === "navigate" : isRead(req) && req.header("accept").includes("text/html");
}

const isRead = (req) => req.method === "GET" || req.method === "HEAD";

const environment = (name) => (typeof process === "undefined" ? undefined : process.env?.[name]);

/** Up to limit bytes of a request's body, read from a copy so the app can still read the original, as text, and whether
 * that's all of it. A body over the limit, or one that can't be read whole, counts as unread. */
async function readBody(request, limit) {
  if (!BODY_METHODS.has(request.method) || !request.body) return ["", true];
  if (request.bodyUsed || Number(request.headers.get("content-length")) > limit) return ["", false];
  const chunks = [];
  let size = 0;
  try {
    const reader = request.clone().body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > limit) {
        reader.cancel().catch(() => {}); // settles only when the original is read too, so nothing waits for it
        return ["", false];
      }
      chunks.push(value);
    }
  } catch {
    return ["", false]; // the client left partway
  }
  const bytes = new Uint8Array(size);
  let at = 0;
  for (const chunk of chunks) { bytes.set(chunk, at); at += chunk.byteLength; }
  return [decodeUtf8(bytes), true];
}

/** The engine and everything around it that an adapter needs. One per app or isolate. */
export class Runtime {
  #downUntil = 0;
  #failures = [];
  #warnedNoAddress = false;
  #random;

  /** store, when given, takes the place of the STORE setting. clock, random, and fetch are the engine's. lookup
   * reads the ${NAME} values in ALERTS: the environment by default. */
  constructor(settings, { store = null, clock = unixTime, random = randomBytes, fetch, lookup = environment } = {}) {
    const conf = this.conf = settingsFrom(settings);
    const secret = conf.CHALLENGE_SECRET || environment("OLUSO_CHALLENGE_SECRET") || null;
    for (const name of ["POLICY", "RULEPACK"]) {
      if (typeof conf[name] === "string" && !/^\s*\{|^\s*oluso:/.test(conf[name])) {
        throw new Error(`${name} must be the ${name === "POLICY" ? "policy" : "rule pack"} itself, as an object or as `
          + "JSON text: this engine has no file system to read a path from");
      }
    }
    const policy = conf.POLICY instanceof Policy ? conf.POLICY : loadPolicy(conf.POLICY);
    const rulepack = conf.RULEPACK instanceof Rulepack ? conf.RULEPACK : loadRulepack(conf.RULEPACK || null);
    const hooks = loadAlerts(conf.ALERTS, lookup);
    this.alerter = hooks.length ? new Alerter(hooks, { clock, fetch,
      site: (host) => this.engine.policy.site({ host }) }) : null;
    this.engine = new Engine(policy, rulepack, {
      store: new GuardedStore(openStore(store ?? conf.STORE)),
      sink: chain(conf.LOG_EVENTS ? logEvent : null, this.alerter?.sink), clock,
      target_salt: conf.TARGET_SALT || "", challenge_secret: secret,
      provider_secrets: Runtime.#providerSecrets(conf), providers: conf.CHALLENGE_PROVIDERS, random, fetch });
    if (!secret && policy.challenge.provider) {
      log.warning("oluso: the policy names a challenge provider, but there's no CHALLENGE_SECRET, so nobody can pass a "
        + "challenge");
    }
    this.clock = clock;
    this.#random = random;
    this.proxies = conf.TRUSTED_PROXIES.map((network) => parseNetwork(network));
    this.ip_header = headerName(conf.CLIENT_IP_HEADER);
    this.country_header = headerName(conf.COUNTRY_HEADER);
    this.asn_header = headerName(conf.ASN_HEADER);
    this.outcome_header = headerName(conf.OUTCOME_HEADER);
    this.challenge_path = canonicalPath(conf.CHALLENGE_PATH);
  }

  /** Each known provider's secret, from the setting or the environment. All of them are read, so a policy that changes
   * provider while the app runs finds its secret. */
  static #providerSecrets({ PROVIDER_SECRETS: given, CHALLENGE_PROVIDERS: providers }) {
    const names = [...loadProviders(providers).keys()];
    if (!isDict(given) || !keysOf(given).every((name) => typeof given[name] === "string")) {
      throw new Error('PROVIDER_SECRETS maps a provider to its secret, as in {"turnstile": "0x..."}');
    }
    const unknown = sortedText(keysOf(given).filter((name) => !names.includes(name)));
    if (unknown.length) {
      throw new Error(`PROVIDER_SECRETS names ${unknown.join(", ")}, which isn't one of ${names.join(", ")}`);
    }
    return Object.fromEntries(names.map((name) => [name,
      (Object.hasOwn(given, name) && given[name]) || environment(`OLUSO_${name.toUpperCase()}_SECRET`)])
      .filter(([, value]) => value));
  }

  // The request

  /** The Oluso request, from a request's parts as the server got them. headers is a list of [name, value] pairs, or an
   * object. Address, country, ASN, and scheme headers count only from a trusted peer.
   *
   * named_client means remote is the client's address as a trusted caller names it, so no header replaces it. The
   * headers are still the client's own, so the country, ASN, and scheme ones count only with edge_headers, which says
   * that an edge in front of the caller sets them. fragment says the raw target held a # (see splitTarget). */
  request(method, host, path, query, headers, remote, { body = "", body_complete = true, scheme = "",
    named_client = false, edge_headers = false, fragment = false } = {}) {
    const values = normalizeHeaders(headers), header = (name) => (name && values[name]) || "";
    const proxied = Boolean(this.conf.TRUST_SOCKET_PEER);
    if (!parseAddress(remote) && !proxied && !this.#warnedNoAddress) {
      this.#warnedNoAddress = true;
      log.warning("oluso: a request came with no client address, so Oluso can't tell who sent it and skips its "
        + "per-address limits. Pass the address your platform gives, or, behind a proxy that connects over a Unix "
        + "socket, set TRUST_SOCKET_PEER.");
    }
    const trusted = named_client ? edge_headers : peerTrusted(remote, this.proxies, proxied);
    const ip = named_client ? remote : pickClientIp(remote, header(this.ip_header), this.proxies, proxied);
    const digits = trusted ? strip(header(this.asn_header)) : "";
    const forwarded = strip(before(header("x-forwarded-proto"), ",")).toLowerCase();
    if (trusted && (forwarded === "http" || forwarded === "https")) scheme = forwarded;
    return OlusoRequest.build(method, host, path, headers, { query, ip, body, body_complete, scheme, fragment,
      country: trusted ? head(header(this.country_header), 8) : "", asn: isAsciiDigits(digits) ? Number(digits) : null,
      ts: Date.now() / 1000 });
  }

  /** The Oluso request for a standard one.
   *
   * ip is the address that connected to the app, or the client's own when the platform names it (Cloudflare's
   * CF-Connecting-IP, Vercel's x-real-ip). The CLIENT_IP_HEADER replaces it only when it's one of TRUSTED_PROXIES.
   * country, asn, and scheme are what the platform says, and take the place of anything a header says. url is the
   * request target as the client sent it, for an adapter that has it: a Request's own url has its dot segments resolved
   * already. */
  async read(request, { ip = "", country = null, asn = null, scheme = null, url = request.url } = {}) {
    const given = new URL(request.url), [path, query, fragment] = splitTarget(url);
    const [body, complete] = await readBody(request, this.conf.MAX_BODY);
    const req = this.request(request.method, request.headers.get("host") || given.host, path, query,
      [...request.headers], String(ip ?? ""),
      { body, body_complete: complete, scheme: given.protocol.replace(":", ""), fragment });
    if (country !== null) req.country = head(String(country), 8);
    if (asn !== null && isAsciiDigits(String(asn))) req.asn = Number(asn);
    if (scheme !== null) req.scheme = scheme.toLowerCase();
    return req;
  }

  target(req) {
    return req.body ? targetFrom(req.body, req.header("content-type"), this.conf.TARGET_FIELDS) : null;
  }

  /** The policy's keys this request carries: from KEY_FIELDS in the body, KEY_HEADERS, and KEY_PROVIDER, which is
   * called with the standard Request. Nothing is read when the policy declares no keys. */
  async keys(req, request = null) {
    const declared = this.engine.policy.keys, found = dict(), { KEY_FIELDS, KEY_HEADERS, KEY_PROVIDER } = this.conf;
    if (!Object.keys(declared).length) return found;
    const fields = keysOf(KEY_FIELDS).filter((key) => key in declared);
    const data = fields.length && req.body ? bodyFields(req.body, req.header("content-type")) : null;
    for (const key of data ? fields : []) {
      const value = KEY_FIELDS[key].map((name) => data.get(name))
        .find((v) => (typeof v === "string" || isInt(v)) && strip(str(v)));
      if (value !== undefined) found[key] = value;
    }
    for (const key of keysOf(KEY_HEADERS)) {
      const value = key in declared ? req.header(headerName(KEY_HEADERS[key])) : "";
      if (value) found[key] = value;
    }
    const extra = KEY_PROVIDER && request ? await KEY_PROVIDER(request) : null;
    return isDict(extra) ? Object.assign(found, extra) : found;
  }

  /** True when the request's action has a trust floor, or a custom rule on trust could fire, so TRUST_PROVIDER is asked
   * about the account. */
  needsAccount(req) { return this.conf.TRUST_PROVIDER !== null && this.engine.needsAccount(req); }

  // The decision

  /** Judge a request.
   *
   * Given a standard Request, returns {req, decision, response}: response is the Response to send now, or null when the
   * request goes on to the app. Pass req and decision to record once the app has answered. A request to the challenge
   * path gets its answer in response, with no decision. When Oluso itself fails and FAIL_OPEN is on, both are null, and
   * so is req when the request couldn't be read. account and keys are what the app already knows; without them,
   * TRUST_PROVIDER and the KEY_ settings say. prefix goes in front of the challenge path when the app is mounted under
   * one. read's options work here too.
   *
   * Given an Oluso request, returns the decision alone, as Python's Runtime.check does, or null when Oluso failed and
   * FAIL_OPEN lets the request through. Nothing is looked up: target, account, and keys are the caller's to give. */
  async check(request, options = {}) {
    if (request instanceof OlusoRequest) return this.#decide(request, options);
    const { prefix = "", action = null, ip, country, asn, scheme, url } = options;
    let { account, keys } = options, req = null;
    try {
      req = await this.read(request, { ip, country, asn, scheme, url });
      if (this.isChallengePath(req)) {
        return { req, decision: null, response: (await this.challengeEndpoint(req, { prefix })).toResponse() };
      }
      if (account === undefined) account = this.needsAccount(req) ? await this.conf.TRUST_PROVIDER(request) : null;
      keys = { ...await this.keys(req, request), ...keys };
    } catch (error) {
      if (!this.conf.FAIL_OPEN) throw error;
      log.error("oluso: couldn't read the request; letting it through", error);
      return { req, decision: null, response: null };
    }
    const target = options.target ?? this.target(req);
    const decision = await this.#decide(req, { account, keys, action, target });
    const answer = decision?.blocked ? await this.answer(decision, req, { prefix }) : null;
    return { req, decision, response: answer && answer.toResponse() };
  }

  // A request that breaks a check passes on its own. Only a store that keeps failing makes Oluso rest for a few
  // seconds, so a crafted request can't switch it off for everyone. While the store can't answer, Oluso still judges
  // what each request carries (see Engine.decideAlone): one that earns a block on that alone is blocked, and every
  // other request goes through. So slowing the store down opens nothing a request's own content closes.
  async #decide(req, { target = null, account = null, action = null, keys = null } = {}) {
    const now = this.clock();
    const asked = { action, target: cleanText(target), account, keys: cleanKeys(keys) };
    if (this.conf.FAIL_OPEN && now < this.#downUntil) return this.#alone(req, asked);
    try {
      return await this.engine.decide(req, asked);
    } catch (error) {
      if (!this.conf.FAIL_OPEN) throw error;
      if (!(error instanceof StoreUnavailable)) {
        log.error("oluso: check failed; letting this request through", error);
        return null;
      }
      this.#failures = [...this.#failures.filter((time) => time > now - FAILURE_WINDOW), now];
      if (this.#failures.length >= FAILURES_TO_REST) {
        this.#failures = [];
        this.#downUntil = now + DOWN_FOR;
        log.error(`oluso: the store keeps failing; judging requests on what they carry alone for ${DOWN_FOR} seconds`,
          error);
      } else log.error("oluso: the store failed; judging this request on what it carries alone", error);
      return this.#alone(req, asked);
    }
  }

  /** The engine's decision on what the request carries alone, or null, which lets it through. */
  async #alone(req, asked) {
    if (typeof this.engine.decideAlone !== "function") return null; // an engine of the app's may not have it
    try {
      return await this.engine.decideAlone(req, asked);
    } catch (error) {
      log.error("oluso: check failed; letting this request through", error);
      return null;
    }
  }

  /** Count the app's answer. keys holds what the app learned while answering, such as a declined card. On a platform
   * that ends work with the response, wrap this in its waitUntil. It never throws. */
  async record(req, decision, status, { outcome = null, keys = null } = {}) {
    if (!decision) return;
    const names = this.engine.policy.outcome_names;
    if (outcome !== null && !names.includes(outcome)) {
      log.warning(`oluso: ignored the outcome ${repr(String(outcome).slice(0, 40))}; use one of ${names.join(", ")}`);
      outcome = null;
    }
    try {
      await this.engine.recordOutcome(req, decision, status, { outcome, keys: isDict(keys) ? cleanKeys(keys) : null });
    } catch (error) {
      log.error("oluso: couldn't record the outcome", error);
    }
  }

  /** [outcome, rest]: the outcome the app named in its response headers, or null, and the headers without it, so it
   * never leaves. Takes and gives back a Response, or a list of [name, value] pairs. */
  takeOutcome(from) {
    const own = this.outcome_header;
    if (Array.isArray(from)) {
      const named = from.findLast(([name]) => own && String(name).toLowerCase() === own);
      if (!named) return [null, from];
      return [strip(String(named[1])).toLowerCase(), from.filter(([name]) => String(name).toLowerCase() !== own)];
    }
    const value = own ? from.headers.get(own) : null;
    if (value === null) return [null, from];
    let response = from;
    try {
      response.headers.delete(own);
    } catch { // a response from fetch has locked headers
      response = new Response(from.body, from);
      response.headers.delete(own);
    }
    return [strip(value).toLowerCase(), response];
  }

  // Oluso's own responses

  /** Bytes an answer to a challenge may take. */
  get submit_limit() { return this.engine.policy.challenge.provider ? MAX_PROVIDER_SUBMIT : MAX_SUBMIT; }

  /** Whether an Oluso request, or a standard one, is for the challenge path. */
  isChallengePath(req) {
    const path = req instanceof OlusoRequest ? req.canonical_path : canonicalPath(splitTarget(req.url)[0]);
    return this.engine.challenges !== null && path === this.challenge_path;
  }

  async #puzzleFor(req, prefix) {
    return { ...await this.engine.issueChallenge(req), submit: prefix + this.conf.CHALLENGE_PATH };
  }

  /** What to send when a request stops at Oluso. A challenge solving can lift gets the puzzle, or the provider's
   * widget: a page for a browser, JSON for anything else. Any other challenge gets a 429, and a hold or a block a 403.
   * */
  async answer(decision, req, { prefix = "", status = null } = {}) {
    const { reference, verdict } = decision;
    if (verdict === "challenge" && decision.passable) {
      try {
        return await this.puzzle(req, reference, { prefix, status: status ?? 429 });
      } catch (error) {
        if (!(error instanceof StoreUnavailable)) throw error;
        log.error("oluso: couldn't issue a puzzle; answering with a plain 429", error);
      }
    }
    if (verdict === "challenge") {
      return json(status ?? 429, { error: "Too many attempts", reference },
        ["Retry-After", String(this.conf.RETRY_AFTER)]);
    }
    return json(status ?? 403, { error: verdict === "hold" ? "On hold" : "Blocked", reference });
  }

  /** A puzzle for the client: the page for a browser loading a page, JSON for anything else. */
  async puzzle(req, reference, { prefix = "", status = 429 } = {}) {
    const puzzle = await this.#puzzleFor(req, prefix);
    if (!wantsPage(req)) return json(status, { error: "Challenge", reference, challenge: puzzle });
    const nonce = tokenUrlSafe(this.#random, 16);
    const provider = puzzle.provider ? this.engine.challenges.providers.get(puzzle.provider.name) : null;
    return new Answer(status, [["Content-Type", "text/html; charset=utf-8"], ["Cache-Control", "no-store"],
      ["Content-Security-Policy", pagePolicy(nonce, provider)], ["X-Content-Type-Options", "nosniff"],
      ["Referrer-Policy", "no-referrer"]], page(puzzle, reference, puzzle.submit, isRead(req), nonce, provider));
  }

  /** GET: a puzzle as JSON. POST {"token", "answer"} as JSON: a pass cookie for a right answer, or a fresh puzzle to
   * solve instead. With a provider, POST {"token", "provider_token"}; this then waits for the provider.
   *
   * Given a standard Request, with read's options, returns the Response. Given an Oluso request, returns the Answer. */
  async challengeEndpoint(request, { prefix = "", ...from } = {}) {
    if (request instanceof OlusoRequest) return this.#challengeAnswer(request, prefix);
    return (await this.#challengeAnswer(await this.read(request, from), prefix)).toResponse();
  }

  async #challengeAnswer(req, prefix) {
    if (req.method === "GET") return json(200, { challenge: await this.#puzzleFor(req, prefix) });
    if (req.method !== "POST") return json(405, { error: "Method not allowed" }, ["Allow", "GET, POST"]);
    const read = req.body && len(req.body) <= this.submit_limit ? loadJson(req.body) : null;
    const data = read instanceof Map ? read : new Map(), token = data.get("token") ?? null;
    const value = token === null ? null : await this.engine.submitChallenge(req, token,
      { answer: data.get("answer") ?? null, provider_token: data.get("provider_token") ?? null });
    if (value === null) {
      return json(403, { error: "Not verified", challenge: await this.#puzzleFor(req, prefix) });
    }
    return json(200, { ok: true },
      ["Set-Cookie", passCookie(value, this.engine.policy.challenge, req.scheme === "https")]);
  }
}
