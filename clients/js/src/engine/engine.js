// The decision: request checks, counters across requests, trust, and the policy's thresholds, in that order.
//
// Every input is data (a rule pack and a policy) and every step is a plain rule, so the same request, state, and
// versions always give the same verdict, and each verdict lists the reasons behind it. This is a port of
// oluso/engine.py, which stays the specification: the two give one verdict and keep one set of counters.
//
// Store batches
// -------------
// Python calls its store once per counter. At the edge each call is a round trip, so the engine gathers operations and
// sends them with store.run. Operations in a batch run in order, so a read sees the writes before it, as in Python.
//
// decide makes up to three batches:
//
//   1. Every read, and every write that happens whatever the reads say: who else caught this address, the flags on the
//      request, and each limit's counters, in the policy's order. Also the uses left on a pass the request carries,
//      the attack count (added to when the request's own content earns a verdict, only read when a flag might), and the
//      client's place on a decoy visitor's address.
//   2. What the verdict calls for: flags, the attack count when only a flag nobody can pass made the verdict, the
//      pass's use, and the marks a stopped request leaves (its attempts, and the address for other sites).
//   3. Only when a write in 2 decides one more: the flag on an address, where the policy's address_flag_verdict is
//      milder than block and probe_limit was reached, because that flag says how many clients were caught there.
//
// A request makes one batch unless it leaves a flag, uses a pass, or leaves another of the marks above, and then it
// makes two. A request from a trusted network makes none.
//
// The second batch acts on counts the first one read, where Python acts on what each write returned. The two differ
// only when requests from one sender run at the same moment. Then the third batch adds what the second one missed, and
// a pass whose last use another request took is refused.
//
// recordOutcome makes one batch, or none when nothing counts the outcome, and a second only for that same address flag.
import { clientId, fingerprint } from "./fingerprint.js";
import { Challenges, PASS_COOKIE } from "./challenge.js";
import { log } from "./log.js";
import { CAUGHT_RETENTION, keyDigits, keyValue, severity, VERDICTS } from "./policy.js";
import {
  dict, get, greatest, has, head, isInt, nfkc, parseQsl, partition, round3, sortedText, str, strip, toInt,
  unquoteToBytes, utf8, withoutSurrogates
} from "./py.js";
import { regex } from "./regex.js";
import { networkBlock, networkKey } from "./request.js";
import { Facts, UNKNOWN } from "./rules.js";
import { bytesOf, randomBytes, runOps, tokenHex, unixTime } from "./runtime-env.js";
import { concat, sha256Hex } from "./sha256.js";
import {
  ATTACK_SIGNALS, cgiScript, CLIENT_SIGNALS, isPageAsset, PROBE_SIGNALS, requestSignals, Signal, SignalSet
} from "./signals.js";
import { MemoryStore, PASSABLE } from "../stores/memory.js";
import { trustTier } from "./trust.js";

const ELSEWHERE = "caught_elsewhere";
const SHADOW = "|shadow"; // after a site's name: caught there in shadow mode
const MAX_OBJECTS = 100;
const MAX_SESSION_NAMES = 8; // cookie names read for one session key; a browser holds one or two
const MAX_SESSIONS = 8; // sessions counted for a request, or every copy an app could read when those are more

const worst = (a, b) => (severity(a) >= severity(b) ? a : b);
// How hard a decision stops the request: an enforced stop first, then the worse verdict, then the higher score.
const effect = (d) => [d.enforced && d.verdict !== "allow", severity(d.verdict), d.score];

const OBJECT_ID = regex(
  String.raw`\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}`
  + String.raw`|[a-z]{2,5}_(?=[0-9a-z]*\d)[0-9a-z]{8,}`); // prefixed ids such as cus_n8f2klm9q, which carry a digit
const FORMAT_SUFFIX = regex(String.raw`\.[a-z]{2,5}$`); // /orders/5.json, which many frameworks serve as /orders/5

/** A cookie's name as PHP reads it: a space, a dot, and a [ become an underscore. */
const cookieName = (name) => name.toLowerCase().replace(/[ .[]/g, "_");

const isId = (text) => OBJECT_ID.fullmatch(text) !== null;

function isObjectIdKey(key) {
  const lower = key.toLowerCase();
  return lower === "id" || lower.endsWith("_id") || lower.endsWith("-id") || key.endsWith("Id");
}

function idSegment(segment) {
  if (isId(segment)) return segment;
  const bare = FORMAT_SUFFIX.sub(() => "", segment);
  return bare !== segment && isId(bare) ? bare : null;
}

/** Id fields in a JSON body: top-level ones, and GraphQL's variables. */
function bodyIdPairs(req) {
  const data = req.body ? req.parsed.data : null;
  if (!(data instanceof Map)) return [];
  const variables = data.get("variables");
  return [data, ...(variables instanceof Map ? [variables] : [])].flatMap((scope) => [...scope])
    .filter(([, value]) => typeof value === "string" || isInt(value)).map(([key, value]) => [key, str(value)]);
}

/** The records a request names, for object limits to count. The numeric, UUID, or hex segments of the path (5.json
 * counts as 5), and the values of id parameters (id, order_id, userId) in the query or a JSON body, form one record. A
 * list such as ?id=1,2,3 names one record per item. */
export function objectIds(req) {
  const parts = req.canonical_path.split("/").map(idSegment).filter(Boolean), listed = [];
  for (const [key, value] of [...parseQsl(req.query), ...bodyIdPairs(req)]) {
    if (!isObjectIdKey(key)) continue;
    const items = value.split(",").map((item) => strip(item).toLowerCase()).filter(isId);
    if (items.length > 1) listed.push(...items);
    else if (items.length) parts.push(items[0]);
  }
  const record = parts.join("/");
  if (!listed.length) return record ? [record] : [];
  return [...new Set(listed)].map((item) => (record ? `${record}/${item}` : item)).slice(0, MAX_OBJECTS);
}

/** objectIds joined into one string, or null when the request names no record. */
export function objectId(req) { return objectIds(req).join("/") || null; }

/** One request's verdict, and why.
 *
 * passable: a challenge that solving the proof of work would lift. When it's false, showing the puzzle only sends the
 * person round in a loop, so an adapter answers with a plain 429. key_hashes: salted hashes of the keys the request
 * named. shadow_rules: custom rules that fired in shadow, at weight 0. */
export class Decision {
  constructor(fields) {
    Object.assign(this, { reference: "", verdict: "allow", enforced: false, score: 0, signals: [], limits: [],
      trust: null, route: "", action: "", kind: "", policy: "", rulepack: "", rulepack_digest: "", fingerprint: "",
      target_hash: "", ts: 0, notes: [], passable: false, key_hashes: dict(), shadow_rules: [] }, fields);
  }

  /** True when the caller should stop the request now. */
  get blocked() { return this.enforced && this.verdict !== "allow"; }

  /** The decision as a log line's fields. */
  event(req) {
    const event = { ts: round3(this.ts), reference: this.reference, host: req.host, method: req.method,
      path: head(req.path, 200), ip: req.ip, country: req.country, asn: req.asn,
      route: this.route, action: this.action, verdict: this.verdict, enforced: this.enforced, score: this.score,
      signals: this.signals.map((s) => s.key), limits: [...this.limits], trust: this.trust,
      fingerprint: this.fingerprint, policy: this.policy, rulepack: this.rulepack,
      rulepack_digest: this.rulepack_digest.slice(0, 12), passable: this.passable };
    if (this.shadow_rules.length) event.shadow_rules = [...this.shadow_rules];
    return event;
  }
}

/** Operations for one store.run. add returns a function that gives the operation's result once the batch has run. */
class Batch {
  ops = [];
  results = null;

  add(...op) {
    const at = this.ops.push(op) - 1;
    return () => this.results[at];
  }

  async run(store, now) { this.results = await runOps(store, this.ops, now); }
}

// Keys. Both engines write these, so a store can serve both.

const counterKey = (site, scope, limit, subject) => `${site}|${scope}|${limit.name}|${subject}`;
const ipFlag = (site, ip) => `flag|${site}|ip|${networkKey(ip)}`;
// The flag on an address that a solved challenge lifts. It has its own key, because a store drops a milder flag for a
// stronger one, and a short flag nobody can pass mustn't end a long one early.
const ipPassableFlag = (site, ip) => `flag|${site}|ip_passable|${networkKey(ip)}`;
const networkFlag = (site, block) => `flag|${site}|ip_network|${block}`;
// With the network, so a block holds the networks a client was caught on, not every user of that browser.
const clientOnNetworkFlag = (site, action, fp, ip) => `flag|${site}|${action}|fp|${fp}|${networkKey(ip)}`;
// The client on every network, for that action. A fingerprint limit counts one client across addresses, so moving to a
// fresh one mustn't end its flag; this one carries at most a challenge, because many people share a browser setup.
const clientAnywhereFlag = (site, action, fp) => `flag|${site}|${action}|fp|${fp}`;
// One client on one address. A carrier or office address carries many people, so the address alone gets the policy's
// milder address_flag_verdict and this pair gets the block.
const clientFlag = (site, ip, fp) => `flag|${site}|client|${networkKey(ip)}|${fp}`;
const sessionFlag = (site, session) => `flag|${site}|session|${session}`;
const keyFlag = (site, name, hash) => `flag|${site}|key|${name}|${hash}`;
// Shared by every site on the store. A host name can't hold @, so this is never one site's own key.
const caughtElsewhereKey = (ip) => `@every-site|caught|${networkKey(ip)}`;
const caughtHereKey = (site, ip) => `${site}|caught|${networkKey(ip)}`;
const strikesKey = (site, ip) => `${site}|strikes|${networkKey(ip)}`;
// Engines from before the rest was kept may share the store. They write the strikes alone, and read them from the end.
const STRIKES = /^allow\|(?:since ([0-9]+) outlasted ([0-9]+) )?strikes ([0-9]+)$/;
/** An address's strikes, the times attacks outlasted a flag, and when either last happened: now, when the record
 * doesn't say, so nothing counts as having outlasted a flag. */
const strikesIn = (record, now) => {
  const found = STRIKES.exec(record ?? "");
  return found ? [Number(found[3]), Number(found[2] ?? 0), found[1] ? Number(found[1]) : now] : [0, 0, 0];
};

/** True for a limit that says no more than that many requests came at once, and holds nothing against the address
 * afterwards: one that counts every request and no distinct values (accounts, targets, and the like), that people
 * can pass, and that flags nobody else there. An office trips these by chance; it doesn't try many accounts. */
const onlyBusy = (limit) => limit.passable && limit.outcome === "any" && !limit.confirmed_by && !limit.member
  && (!limit.flag_ttl || limit.subject === "session");

/** Whether a page asset on this action uses only part of a pass: true when each of the action's own limits that
 * counts requests counts page assets at a discount too (assets_as_one). An action with a rate limit of its own and
 * no discount takes asset-looking paths as pages, as a search route takes /search/x.png. A limit that counts distinct
 * paths or values of every request is such a limit too. Limits that count only failures or missing files say nothing
 * about it, so files that WordPress plugins load keep the discount. */
const assetsAreCheap = (action) => action.limits.every((limit) => limit.assets_as_one || limit.outcome !== "any");

/** How long this decision's flags on an address last (the policy's repeat_flags).
 *
 * A flag set while none is on the address is a strike, and each strike makes the next flags factor times longer. A
 * sender that never lets up mustn't do better than one that waits its flag out, so abuse that goes on for longer than
 * its flag, on new requests alone, lengthens the flag too. How far depends on who else could be behind it:
 *
 * - Attacks go on lengthening the sender's own flag, and the one on its address that a solved challenge lifts: once
 *   more each time they outlast the length the last one gave.
 * - Real people who share an address can keep a limit tripped all day. So a limit lengthens only a flag they can pass,
 *   by one step, and that is no strike: it adds nothing to the next flag.
 * - A flag that stops everyone at an address, with no way past it, goes by the strikes alone. */
class Repeat {
  constructor(key, config, record, flagged, now) {
    const [strikes, outlasted, since] = strikesIn(record, now);
    const fresh = !flagged || !strikes; // the next flag is a strike
    const running = fresh ? 0 : now - since; // seconds since the last strike, while a flag is on
    Object.assign(this, { key, config, now, strikes, outlasted, fresh, running, wrote: false });
  }

  /** The length of the flag that a tripped limit sets. */
  limit(batch, { flag_ttl: base, window, passable }) {
    if (!this.key) return base;
    this.#strike(batch);
    if (!passable) return this.#length(base, this.strikes);
    return this.#length(base, Math.max(this.strikes + this.outlasted,
      this.running >= Math.max(base, window) ? 2 : 1));
  }

  /** The lengths of the flags on a sender caught doing what no visitor does: one that stops only the sender, or that
   * people can pass, and one that stops everyone at the address. window is how far back the count that set the flag
   * looks. */
  attack(batch, base, window) {
    if (!this.key || !base) return [base, base];
    this.#strike(batch);
    if (!this.wrote && this.running >= Math.max(this.#length(base, this.strikes + this.outlasted), window)) {
      this.outlasted++;
      this.#write(batch);
    }
    return [this.#length(base, this.strikes + this.outlasted), this.#length(base, this.strikes)];
  }

  #strike(batch) {
    if (!this.fresh || this.wrote) return;
    this.strikes++;
    this.#write(batch);
  }

  #write(batch) {
    this.wrote = true;
    batch.add("flag", this.key, this.config.window,
      `allow|since ${Math.trunc(this.now)} outlasted ${this.outlasted} strikes ${this.strikes}`);
  }

  #length(base, strikes) {
    return Math.min(base * this.config.factor ** Math.min(strikes - 1, 64), Math.max(this.config.max_ttl, base));
  }
}
const successKey = (site, outcome, ip) => `${site}|succeeded|${outcome}|${networkKey(ip)}`;

/** The score of a set of signals, and the verdict the action gives it. */
function judge(signals, config) {
  const score = Math.min(100, signals.reduce((sum, s) => sum + s.weight, 0));
  if (signals.some((s) => s.hard) || score >= config.block_at) return [score, "block"];
  return [score, score >= config.challenge_at ? "challenge" : "allow"];
}

/** [scope, limit] for each limit that counts this request. Global limits are for people. A machine route's caller (a
 * telco gateway, a payment processor) sends everyone's traffic from a few addresses, so only the route's own action
 * limits apply to it, and of those not the ones about what a person can do. */
function limitsFor(policy, action, kind) {
  return [...(kind === "machine" ? [] : policy.global_limits.map((limit) => ["*", limit])),
    ...action.limits.filter((limit) => kind !== "machine" || !limit.people_only).map((limit) => [action.name, limit])];
}

/** Every limit an outcome confirms, in each scope it counts in. */
function confirmedBy(policy, outcome) {
  return [...policy.global_limits.map((limit) => ["*", limit]),
    ...Object.entries(policy.actions).flatMap(([name, config]) => config.limits.map((limit) => [name, limit]))]
    .filter(([, limit]) => limit.confirmed_by === outcome);
}

/** Who a request comes from and what it names, as limits count it. */
class Who {
  constructor(fields) { Object.assign(this, fields); }

  /** The values of a subject or member for this request. Addresses count by networkKey, so IPv6 counts by /64. A client
   * is the user agent and client hints only. block is the address's network block. */
  values(name) {
    const { req } = this;
    switch (name) {
      case "all": return ["all"];
      case "ip": return req.ip ? [networkKey(req.ip)] : [];
      case "ip_network": return this.block ? [this.block] : [];
      case "fingerprint": return [this.fp];
      case "session": return this.sessions;
      case "target": return this.target_hash ? [this.target_hash] : [];
      case "object": return this.objects ??= objectIds(req);
      case "client": return [clientId(req)];
      case "path": return [req.canonical_path];
      default: return has(this.keys, name) ? [this.keys[name]] : [];
    }
  }

  /** Whom a limit counts. */
  subjects(limit) { return this.values(limit.subject); }

  /** The distinct values a limit counts, or needs min_distinct of. */
  members(limit) { return limit.member ? this.values(limit.member) : []; }
}

/** The flags on an address and on the client there, for a sender caught doing something no visitor does. caught is how
 * many clients have been caught on the address, this one included, when the policy's verdict for addresses is milder
 * than block. window is how far back the count that set the flag looks, 0 when one request is enough. An empty fp flags
 * the address alone, for what everyone there added up to. */
function addressFlags(policy, site, req, fp, reason, ttl, caught = 0, repeat = null, batch = null, window = 0) {
  const verdict = policy.address_flag_verdict, flags = [], add = (...flag) => flags.push(["flag", ...flag]);
  const [long, short] = repeat ? repeat.attack(batch, ttl, window) : [ttl, ttl];
  if (verdict !== "block" && caught >= 2) {
    // A second client caught on the same address is one sender that changed its user agent, or one box running several
    // tools, so the address itself is blocked. Neighbors can't pass that, so it stays short.
    add(ipFlag(site, req.ip), short, `block|${reason} (${caught} clients on one address)`);
  }
  if (verdict === "challenge") {
    // The address alone stands for everyone behind it, so a challenge on it is one a person there can pass.
    add(ipPassableFlag(site, req.ip), long, `challenge|${reason}${PASSABLE}`);
  } else if (caught < 2) {
    // A policy that blocks an address says that nobody shares it. A hold makes no such claim.
    add(ipFlag(site, req.ip), verdict === "block" ? long : short, `${verdict}|${reason}`);
  }
  if (fp) add(clientFlag(site, req.ip, fp), long, `block|${reason}`);
  return flags;
}

/** The note on a decision made while the store couldn't answer (see Engine.decideAlone). */
export const ALONE_NOTE = "the store didn't answer, so Oluso judged the request on what it carries alone";

export class Engine {
  /** With a challenge_secret, a challenge verdict can be passed (see challenge.js); without one, a challenge stops the
   * request like a block, with a 429 instead of a 403. When the policy names a challenge provider, provider_secrets
   * holds that provider's secret, as in {turnstile: "0x..."}. providers adds ones of your own (see providers.js).
   *
   * store has the one method run(ops, now); memory when unset. sink gets an event for each verdict other than allow.
   * clock gives a Unix time in seconds, random(n) gives n random bytes, and fetch reaches a challenge provider. */
  constructor(policy, rulepack, { store = null, sink = null, clock = unixTime, target_salt = "",
    challenge_secret = null, provider_secrets = {}, providers = [], random = randomBytes, fetch } = {}) {
    this.policy = policy;
    this.rulepack = rulepack;
    this.store = store ?? new MemoryStore();
    this.sink = sink;
    this.clock = clock;
    this.target_salt = bytesOf(target_salt ?? "");
    this.random = random;
    this.challenges = challenge_secret?.length
      ? new Challenges(challenge_secret, this.store, { clock, provider_secrets, providers, random, fetch }) : null;
    this.challenges?.ready(policy.challenge);
  }

  /** Replace the rule pack or policy. Requests already in decide finish on the versions they started with. Throws
   * PolicyError, and keeps what runs, when the policy names a challenge provider with no secret here. */
  swap({ rulepack = null, policy = null } = {}) {
    if (policy) this.challenges?.ready(policy.challenge);
    if (rulepack) this.rulepack = rulepack;
    if (policy) this.policy = policy;
  }

  #salted(text, bytes = new Uint8Array()) {
    return sha256Hex(concat(concat(this.target_salt, utf8(withoutSurrogates(text))), bytes)).slice(0, 20);
  }

  // NFKC first, as Django does for usernames, so a full-width ａ counts as a.
  #targetHash(site, target) { return this.#salted(`${site}\n${strip(nfkc(target)).toLowerCase()}`); }

  /** The keys the policy declares, from what the app named: their values as compared (for key_values), their salted
   * hashes (for counters and flags), and the names the app gave a value Oluso can't read, such as a list, or a number
   * too short for its prefix. Prefix keys come from their source key's digits. Values themselves are never stored. */
  #keys(policy, site, keys) {
    const values = dict(), hashes = dict(), unreadable = new Set();
    const given = keys instanceof Map ? Object.fromEntries(keys) : keys ?? {};
    for (const [name, spec] of Object.entries(policy.keys)) {
      const sent = get(given, name, null);
      if (spec.prefix_of || sent === null || sent === "") continue;
      const value = keyValue(sent, spec.normalize);
      if (value) values[name] = value; else unreadable.add(name);
    }
    for (const [name, spec] of Object.entries(policy.keys)) {
      if (spec.prefix_of && has(values, spec.prefix_of)) {
        const value = keyDigits(values[spec.prefix_of], spec.digits);
        if (value) values[name] = value; else unreadable.add(name);
      } else if (unreadable.has(spec.prefix_of)) unreadable.add(name);
    }
    for (const name of Object.keys(values)) hashes[name] = this.#salted(`${site}\nkey\n${name}\n${values[name]}`);
    return [values, hashes, unreadable];
  }

  /** Salted hashes of every session the request sends: each value of each of the policy's session_keys, as a cookie or
   * a header. A cookie sent twice, or a junk cookie beside a bearer token, can't hide the real one, because frameworks
   * disagree on which value wins. The values an app reads (the last copy of a cookie, as Django does, the first, as PHP
   * does, and the header) all count, and copies between them only up to MAX_SESSIONS. A key that ends in * is every
   * cookie whose name starts with the rest of it. A cookie counts under every spelling that PHP reads as the same one:
   * a dot for an underscore in its name, or %61 for an a in its value. Session values themselves are never stored.
   *
   * Second, the key that more than MAX_SESSION_NAMES cookie names match, or "": which one the app reads is then past
   * telling, so the request gets session_padding. */
  #sessionHashes(policy, req, site) {
    const cookies = req.cookies().map(([key, value]) => [key, cookieName(key), value]);
    const last = [], first = [], rest = []; // the key, the value, and whether it came in a cookie
    let padded = "";
    for (const name of policy.session_keys) {
      const start = name.endsWith("*") ? cookieName(name.slice(0, -1)) : "", wanted = cookieName(name);
      const copies = new Map(); // by the name as sent, since apps other than PHP read only one spelling
      for (const [sent, known, value] of cookies) {
        if (!value || !(start ? known.startsWith(start) : known === wanted)) continue;
        if (copies.has(sent)) copies.get(sent).push(value); else copies.set(sent, [value]);
      }
      if (copies.size > MAX_SESSION_NAMES) padded ||= name;
      const kept = [...copies.values()].slice(0, MAX_SESSION_NAMES);
      last.push(...kept.map((values) => [name, values.at(-1), true]), [name, req.header(name), false]);
      first.push(...kept.map((values) => [name, values[0], true]));
      rest.push(...kept.flatMap((values) => values.map((value) => [name, value, true])));
    }
    const read = [...last, ...first], hashes = new Set();
    for (const [number, [name, value, cookie]] of [...read, ...rest].entries()) {
      if (number >= read.length && hashes.size >= MAX_SESSIONS) break;
      // Caddy and others log a redacted Cookie or Authorization
      if (!value || value.toUpperCase() === "REDACTED") continue;
      const start = `${site}\nsession\n${name}\n`;
      hashes.add(cookie ? this.#salted(start, unquoteToBytes(value)) : this.#salted(start + value));
    }
    return [[...hashes], padded];
  }

  /** A signal for each of the rule pack's custom rules that fires. A shadow rule's weighs nothing, whatever the policy
   * says. failed collects [key, reason] for each rule that threw. */
  #custom(rp, config, facts, failed) {
    const found = [];
    for (const rule of rp.rules) {
      if (config.disabled.includes(rule.id)) continue;
      let fired;
      try {
        fired = rule.test(facts);
      } catch (error) { // as for a built-in check, one rule failing must not stop the others
        log.error(`oluso: the rule ${rule.id} failed on this request; the other rules still ran`, error);
        failed.push(["check_error", `the rule ${rule.id} failed on this input`]);
        continue;
      }
      if (fired) {
        const weight = rule.shadow ? 0 : toInt(get(config.weights, rule.id, rule.weight));
        found.push(new Signal(rule.id, weight, rule.description));
      }
    }
    return found;
  }

  /** True when the decision depends on who is signed in, on any route the request reaches: the action has a trust
   * floor or a limit that spares trusted accounts, or a custom rule on trust would fire or not depending on the
   * account. */
  needsAccount(req) {
    return this.policy.readings(req).some((route) => this.#needsAccountOn(req, route));
  }

  #needsAccountOn(req, route) {
    const { policy } = this, rules = this.rulepack.rules.filter((rule) => rule.fields.has("trust"));
    const config = policy.action(route.action);
    if (limitsFor(policy, config, route.kind).some(([, limit]) => limit.spare?.min_trust)) return true;
    if (config.min_trust || !rules.length) return Boolean(config.min_trust);
    // The keys aren't known here either, so a rule that needs both counts as one that needs the account.
    const facts = new Facts(req, route.name, route.action, { trust: UNKNOWN });
    return rules.some((rule) => !config.disabled.includes(rule.id) && rule.test(facts) === null);
  }

  // Decide

  /** keys holds what the app names for this request, by the names in the policy's keys: a card's fingerprint, a phone
   * number, an API key, a code. Names the policy doesn't declare are ignored.
   *
   * A POST whose X-HTTP-Method-Override names GET or HEAD can reach two routes (see Policy.readings). It's judged under
   * each, so each route's limits count and its checks apply, and the stricter decision is the one returned. Of equals,
   * the POST's own route's. */
  async decide(req, { action = null, target = null, account = null, keys = null } = {}) {
    const { policy, rulepack: rp } = this, site = policy.site(req), now = this.clock();
    if (policy.isTrusted(req.ip)) {
      return new Decision({ reference: this.#reference(), enforced: policy.mode === "enforce", route: "trusted",
        action: action || "default", kind: "trusted", policy: policy.version, rulepack: rp.label,
        rulepack_digest: rp.digest, ts: now, notes: ["trusted network"] });
    }
    const made = [];
    for (const route of policy.readings(req)) {
      made.push(await this.#decideOn(req, route, { action, target, account, keys }, site, now));
    }
    const decision = greatest(made, effect);
    if (made.length > 1) {
      decision.notes.push(`X-HTTP-Method-Override: ${req.method_override}, also judged on ${made[1].route}`);
    }
    if (this.sink && (decision.verdict !== "allow" || decision.shadow_rules.length)) {
      await this.sink(decision.event(req));
    }
    return decision;
  }

  /** What the request says on its own, for when the store can't answer: a block when what it carries is enough for
   * one, and otherwise null. It never touches the store.
   *
   * The request is judged as decide would judge it on an empty store, and the decision is kept only when it's a block
   * that no limit made. What a store holds only adds flags, strikes, and counts, and none of those lifts a block, so
   * this blocks nothing a working store would let through. A challenge goes through instead, since only the store
   * knows how often a pass was used. */
  async decideAlone(req, { action = null, target = null, account = null, keys = null } = {}) {
    const empty = new Engine(this.policy, this.rulepack, { store: new MemoryStore(), clock: this.clock,
      target_salt: this.target_salt, random: this.random });
    const decision = await empty.decide(req, { action, target, account, keys });
    if (decision.verdict !== "block" || (decision.limits.length && !this.#blocksAlone(decision))) return null;
    decision.notes.push(ALONE_NOTE);
    if (this.sink) await this.sink(decision.event(req));
    return decision;
  }

  /** Whether what the request carries, or the account's trust, blocks it whatever its limits say. */
  #blocksAlone(decision) {
    const config = this.policy.action(decision.action);
    const trustBlocks = config.below_trust === "block" && decision.trust !== null && decision.trust !== undefined
      && decision.trust < config.min_trust;
    return decision.signals.some((s) => s.hard) || decision.score >= config.block_at || trustBlocks;
  }

  async #decideOn(req, route, { action, target, account, keys }, site, now) {
    const { policy, rulepack: rp, store } = this;
    const actionName = action || route.action, config = policy.action(actionName);
    const enforced = (route.mode || policy.mode) === "enforce", human = route.kind !== "machine";
    const fp = fingerprint(req), block = req.ip ? networkBlock(req.ip, ...policy.network_prefixes) : "";
    const targetHash = target ? this.#targetHash(site, target) : "";
    const [sessions, padded] = this.#sessionHashes(policy, req, site);
    const [keyValues, keyHashes, unreadable] = this.#keys(policy, site, keys);
    const who = new Who({ req, fp, block, sessions, target_hash: targetHash, keys: keyHashes });
    const tier = account ? trustTier(account, rp) : null;

    // What the request alone says. The first two signals that need the store are added once it has answered, in the
    // places Python adds them, so the order of the reasons is the same.
    const own = requestSignals(req, rp, { weights: config.weights, disabled: config.disabled, kind: route.kind,
      forbidden_fields: config.forbidden_fields, route_prefix: route.declared(req),
      fetches_urls: config.fetches_urls });
    const notes = [], first = [], then = [], failed = [];
    if (human) {
      const [crawler, verified] = rp.crawlerClaim(req.ip, req.user_agent);
      if (verified) notes.push(`verified crawler ${crawler.name}`);
      // a crawler comes back to links that no longer work
      else if (!policy.knowsPath(req)) first.push(["unknown_path", "the policy's known_paths has no such path"]);
    }
    if (route.path_prefix && !route.matchesLiterally(req)) {
      then.push(["path_variant", `reached ${route.name} through another spelling of its path`]);
    }
    if (padded) {
      then.push(["session_padding", `more than ${MAX_SESSION_NAMES} cookies match the session key ${padded}`]);
    }
    if (route.decoy) then.push(["decoy", `requested the decoy route ${route.name}, which no real user visits`]);
    if (!human && !route.sourceAllowed(req.ip, req.asn)) {
      then.push(["source_not_allowed", `${route.name} accepts calls only from its listed networks`]);
    }
    for (const [name, allowed] of Object.entries(config.key_values)) {
      const value = keyValues[name];
      if (unreadable.has(name)) {
        // Fail closed: a value Oluso can't read may still be one the app reads and acts on.
        then.push(["key_not_listed", `${name} can't be read, so it can't be checked against the values ${actionName} `
          + "accepts"]);
      } else if (value && !(policy.keys[name].prefix_of ? [...allowed].some((p) => value.startsWith(p))
        : allowed.has(value))) {
        then.push(["key_not_listed", `${name} isn't one of the values ${actionName} accepts`]);
      }
    }
    const custom = rp.rules.length ? this.#custom(rp, config, new Facts(req, route.name, actionName,
      { keys: keys === null || keys === undefined ? null : keyValues, unreadable, declared: policy.keys, trust: tier }),
    failed) : [];
    const gather = (elsewhere, flagged) => {
      const extra = new SignalSet(config.weights, [...config.disabled, ...own.map((s) => s.key)]);
      for (const [key, reason] of [...first, ...elsewhere, ...then, ...flagged, ...failed]) extra.add(key, reason);
      return [...own, ...extra.items, ...custom];
    };

    // Batch 1: every read, and the writes that happen whatever they say.
    const one = new Batch();
    const shared = human && req.ip ? policy.caught_elsewhere : null;
    const caughtOn = shared && !config.disabled.includes(ELSEWHERE)
      ? one.add("names", caughtElsewhereKey(req.ip), shared.ttl) : null;
    const flagKeys = req.ip
      ? [ipFlag(site, req.ip), ipPassableFlag(site, req.ip), clientFlag(site, req.ip, fp)] : [];
    const onAddress = new Set(req.ip ? [...flagKeys, clientOnNetworkFlag(site, actionName, fp, req.ip)] : []);
    const blockFlag = block && human ? networkFlag(site, block) : null;
    if (blockFlag) flagKeys.push(blockFlag);
    flagKeys.push(clientOnNetworkFlag(site, actionName, fp, req.ip), clientAnywhereFlag(site, actionName, fp),
      ...sessions.map((session) => sessionFlag(site, session)),
      ...Object.entries(keyHashes).map(([name, hash]) => keyFlag(site, name, hash)));
    const flags = flagKeys.map((key) => [key, one.add("reason", key)]);
    // The strikes ride along with the flags, so knowing them costs no extra trip to the store.
    const strikes = req.ip && policy.repeat_flags.factor > 1 ? strikesKey(site, req.ip) : "";
    const strikesRead = strikes ? one.add("reason", strikes) : null;
    const attempts = []; // confirmed_by counters, marked stopped if Oluso stops the request
    const limits = this.#countLimits(one, policy, config, route.kind, who, site, tier, attempts);
    const mildAddress = policy.address_flag_verdict !== "block";
    const decoyCaught = route.decoy && req.ip && mildAddress
      ? one.add("add", caughtHereKey(site, req.ip), fp, policy.decoy_flag_ttl) : null;
    // A sender stopped for what its requests carry, again and again, is trying variants until one passes. After
    // probe_limit of them in probe_window, its address and sessions stay blocked for probe_flag_ttl, so the variant
    // that finally slips past the checks is blocked too. Test strings in a URL that each stay under the challenge line
    // add up the same way after url_probe_limit of them; bodies don't count there, because an editor saving a page
    // with HTML in it sends them. Machine routes are left out: their callers carry everyone's traffic.
    const carries = human && own.some((s) => ATTACK_SIGNALS.has(s.key));
    const attack = policy.probe_limit && carries;
    const urlProbes = policy.url_probe_limit && carries && (req.method === "GET" || req.method === "HEAD");
    const flagWeight = toInt(get(config.weights, "flagged_actor", 0));
    const stoppedAlone = attack && flagWeight >= 0 && judge(gather([], []), config)[1] !== "allow";
    const probes = !attack ? [] : [...who.values("ip").map((subject) => ["ip", subject]),
      ...sessions.map((session) => ["session", session])].map(([kind, subject]) => {
      const key = `${site}|probes|${kind}|${subject}`;
      return { kind, subject, key, count: one.add(stoppedAlone ? "hit" : "count", key, policy.probe_window) };
    });
    const passes = this.challenges ? this.challenges.passes(req, site, policy.challenge, now,
      isPageAsset(req) && assetsAreCheap(config))
      .map((pass) => ({ ...pass, spent: one.add("count", pass.key, pass.window),
        beside: one.add("count", pass.other, pass.window) })) : [];
    await one.run(store, now);
    const repeat = new Repeat(strikes, policy.repeat_flags, strikesRead?.(),
      flags.some(([key, reason]) => onAddress.has(key) && Boolean(reason())), now);

    // The other sites that caught this address lately. One in shadow mode only counts for others in shadow mode, so
    // trying a policy out on one site stops nobody on another.
    const elsewhere = sortedText(new Set((caughtOn?.() ?? []).map((name) => partition(name, SHADOW))
      .filter(([other, shadow]) => other !== site && !(shadow && enforced)).map(([other]) => other)));

    // firm is the part of the verdict a solved challenge can't lift: limits that aren't passable, flags they set, and
    // trust. What a request carries, the address flag, the network block's flag, and the client-wide flag stay
    // passable.
    let floor = "allow", firm = "allow", ownFloor = "allow";
    let ownFlagged = false; // a flag that counts toward what this site holds against the address: see here below
    const sessionFlags = new Set(sessions.map((session) => sessionFlag(site, session)));
    const flagged = [];
    for (const [key, reason] of flags) {
      const value = reason();
      if (!value) continue;
      let [verdict, , name] = partition(value, "|");
      const passable = name.endsWith(PASSABLE);
      if (passable) name = name.slice(0, -PASSABLE.length);
      flagged.push(["flagged_actor", `flagged earlier by ${name}`]);
      const holds = key !== blockFlag && !(passable && sessionFlags.has(key));
      ownFlagged ||= holds;
      if (!VERDICTS.includes(verdict)) continue;
      floor = worst(floor, verdict);
      if (holds) ownFloor = worst(ownFloor, verdict);
      if (!passable) firm = worst(firm, verdict);
    }
    const signals = gather(elsewhere.length
      ? [[ELSEWHERE, `caught earlier on ${elsewhere.slice(0, 3).join(", ")}`]] : [], flagged);

    const judged = judge(signals, config), score = judged[0];
    let verdict = judged[1];
    // What this site itself holds against the address. Only that marks it as caught here, so two sites can't keep an
    // address caught by pointing at each other. A limit with spare and a trust floor stay out of it too: they stop
    // people for being new, which is nothing for other sites to act on. So do the network block's limit and its flag,
    // which say the neighborhood looks bad when real people share it, a limit that only says the address is busy (see
    // onlyBusy) and the flag it leaves on a session, and signals about how the client looks, which every site checks
    // for itself.
    const local = signals.filter((s) => s.key !== ELSEWHERE);
    let here = worst(judge(local.filter((s) => !CLIENT_SIGNALS.has(s.key) && (ownFlagged || s.key !== "flagged_actor")),
      config)[1], ownFloor);
    // What the request says for itself, for the probe count below. A flag that a solved challenge lifts can be there
    // for what a neighbor did, so its weight mustn't turn an editor's allowed saves into probes. So far, firm holds
    // only the flags that none lifts.
    const contentVerdict = judge(local.filter((s) => firm !== "allow" || s.key !== "flagged_actor"), config)[1];
    verdict = worst(verdict, floor);
    if (elsewhere.length) {
      verdict = worst(verdict, shared.verdict);
      if (shared.verdict !== "challenge") firm = worst(firm, shared.verdict);
    }

    // Batch 2: what the verdict calls for.
    const two = new Batch(), three = new Batch(), tripped = [];
    for (const { limit, subject, over } of limits) {
      if (!over()) continue;
      if (!limit.spare && limit.subject !== "ip_network" && !onlyBusy(limit)) here = worst(here, limit.verdict);
      if (!tripped.includes(limit.name)) tripped.push(limit.name);
      verdict = worst(verdict, limit.verdict);
      if (!limit.passable) firm = worst(firm, limit.verdict);
      if (limit.flag_ttl) two.ops.push(...this.#limitFlags(policy, site, actionName, who, limit, subject, repeat, two));
    }
    if (route.decoy) {
      const reason = `decoy ${route.name}`, ttl = policy.decoy_flag_ttl;
      if (req.ip) two.ops.push(...addressFlags(policy, site, req, fp, reason, ttl, decoyCaught?.(), repeat, two));
      for (const session of sessions) two.add("flag", sessionFlag(site, session), ttl, `block|${reason}`);
    }

    const flagProbe = ({ kind, subject }, batch, caught) => {
      const ttl = policy.probe_flag_ttl;
      if (kind !== "ip") batch.add("flag", sessionFlag(site, subject), ttl, "block|probe-limit");
      else {
        batch.ops.push(...addressFlags(policy, site, req, fp, "probe-limit", ttl, caught, repeat, batch,
          policy.probe_window));
      }
    };
    const late = []; // what batch 3 adds once batch 2 has answered
    if (attack && contentVerdict !== "allow") {
      for (const probe of probes) {
        const made = stoppedAlone ? probe.count : two.add("hit", probe.key, policy.probe_window);
        const expected = stoppedAlone ? probe.count() : probe.count() + 1;
        const counts = probe.kind === "ip" && mildAddress; // this flag says how many clients were caught
        const ready = expected >= policy.probe_limit;
        const mark = () => { if (!tripped.includes("probe-limit")) tripped.push("probe-limit"); };
        if (ready) mark();
        if (ready && !counts) flagProbe(probe, two);
        else if (ready) {
          const caught = two.add("add", caughtHereKey(site, req.ip), fp, policy.probe_flag_ttl);
          late.push(() => flagProbe(probe, three, caught()));
        } else if (!stoppedAlone) { // another request may have counted since batch 1
          const names = counts ? two.add("names", caughtHereKey(site, req.ip), policy.probe_flag_ttl) : null;
          late.push(() => {
            if (made() < policy.probe_limit) return;
            mark();
            if (counts) three.add("add", caughtHereKey(site, req.ip), fp, policy.probe_flag_ttl);
            flagProbe(probe, three, counts ? new Set([...names(), fp]).size : 0);
          });
        }
      }
    }
    if (urlProbes && contentVerdict === "allow") {
      const subjects = [...who.values("ip").map((s) => ["ip", s]), ...sessions.map((s) => ["session", s])];
      for (const [kind, subject] of subjects) {
        const made = two.add("hit", `${site}|url-probes|${kind}|${subject}`, policy.probe_window);
        const counts = kind === "ip" && mildAddress; // this flag says how many clients were caught
        const names = counts ? two.add("names", caughtHereKey(site, req.ip), policy.probe_flag_ttl) : null;
        late.push(() => {
          if (made() < policy.url_probe_limit) return;
          if (!tripped.includes("probe-limit")) tripped.push("probe-limit");
          if (counts) three.add("add", caughtHereKey(site, req.ip), fp, policy.probe_flag_ttl);
          flagProbe({ kind, subject }, three, counts ? new Set([...names(), fp]).size : 0);
        });
      }
    }

    let trust = tier;
    if (account || config.min_trust) {
      trust = trustTier(account, rp);
      if (trust < config.min_trust) {
        verdict = worst(verdict, config.below_trust);
        firm = worst(firm, config.below_trust);
        notes.push(`${actionName} needs trust tier ${config.min_trust}; this account has ${trust}`);
      }
    }

    // A pass from a solved challenge lets a passable challenge through. A block, a hold, or a firm challenge never
    // takes one.
    let passable = verdict === "challenge" && firm === "allow" && this.challenges !== null, use = null;
    if (passable) {
      const most = policy.challenge.max_uses, used = new Map();
      for (const { key, other, window, uses, spent, beside } of passes) {
        used.set(key, (used.get(key) ?? spent()) + 1);
        const made = two.add("hit", key, window), others = two.add("count", other, window);
        if (uses(used.get(key), beside()) <= most) { use = () => uses(made(), others()) <= most; break; }
      }
    } else if (verdict === "challenge" && this.challenges && req.cookies(PASS_COOKIE).length) {
      notes.push("carries a pass, which this challenge doesn't take");
    }

    const markStopped = (batch) => {
      if (enforced && verdict !== "allow") {
        for (const { key, window } of attempts) batch.add("hit", `${key}|stopped`, window);
      }
      if (shared && verdict !== "allow" && here !== "allow") {
        batch.add("add", caughtElsewhereKey(req.ip), enforced ? site : site + SHADOW, CAUGHT_RETENTION);
      }
    };
    if (!use) markStopped(two);
    await two.run(store, now);

    // Batch 3: what batch 2's results decide.
    for (const add of late) add();
    if (use?.()) {
      [verdict, passable] = ["allow", false];
      notes.push("passed a challenge");
    } else if (use) markStopped(three); // another request took the pass's last use
    await three.run(store, now);

    const decision = new Decision({ reference: this.#reference(), verdict, enforced, score, signals, limits: tripped,
      trust, route: route.name, action: actionName, kind: route.kind, policy: policy.version, rulepack: rp.label,
      rulepack_digest: rp.digest, fingerprint: fp, target_hash: targetHash, ts: now, notes, passable,
      key_hashes: keyHashes,
      shadow_rules: rp.rules.filter((r) => r.shadow && custom.some((s) => s.key === r.id)).map((r) => r.id) });
    return decision;
  }

  #reference() { return "ol_" + tokenHex(this.random, 6); }

  /** Adds every limit's counting to a batch. Returns {limit, subject, over} for each count; over tells, once the batch
   * has run, whether this request is over the limit and not one it spares. */
  #countLimits(batch, policy, config, kind, who, site, tier, attempts) {
    const out = [];
    for (const [scope, limit] of limitsFor(policy, config, kind)) {
      const members = who.members(limit);
      // A distinct count of attempts needs something to count. A limit on an outcome checks what the subject has
      // already piled up, so a card the app names only once the processor declines it still counts.
      if (limit.distinct && !members.length && limit.outcome === "any") continue;
      const subjects = who.subjects(limit);
      if (!subjects.length) continue;
      const counts = subjects.map((subject) => {
        const key = counterKey(site, scope, limit, subject);
        const reached = limit.outcome === "any" ? this.#countAttempt(batch, limit, key, members, attempts, who.req)
          : this.#readOutcomes(batch, limit, key);
        const spread = limit.min_distinct ? batch.add("members", `${key}|spread`, limit.window) : null;
        return { subject, over: () => reached() && (!spread || spread() >= limit.min_distinct) };
      });
      const spared = this.#spared(batch, limit, site, who.req.ip, tier);
      for (const { subject, over } of counts) out.push({ limit, subject, over: () => over() && !spared() });
    }
    return out;
  }

  /** Counts this attempt. The function it returns says whether that put the count over the limit. */
  #countAttempt(batch, limit, key, members, attempts, req) {
    const { window, max } = limit;
    if (limit.min_distinct) for (const member of members) batch.add("add", `${key}|spread`, member, window);
    let count;
    if (limit.distinct) for (const member of members) count = batch.add("add", key, member, window);
    else if (limit.confirmed_by) {
      // Every attempt takes its count at once, so attempts sent together can't all slip under max. One that Oluso stops
      // is marked stopped once the verdict is known: it never reached the app, so it isn't one the app failed to
      // confirm, and counting it would let a block feed itself. A race can only count a stopped attempt a moment too
      // long, which stops more.
      const made = batch.add("hit", key, window), stopped = batch.add("count", `${key}|stopped`, window);
      attempts.push({ key, window });
      count = () => Math.max(1, made() - stopped());
    } else if (limit.assets_as_one) {
      // Every assets_as_one page assets, or part of that many, count as one request. Assets have a counter of their own
      // beside the limit's.
      const asset = isPageAsset(req), assetKey = `${key}|assets`;
      const others = batch.add(asset ? "count" : "hit", key, window);
      const assets = batch.add(asset ? "hit" : "count", assetKey, window);
      count = () => others() + Math.ceil(assets() / limit.assets_as_one);
    } else count = batch.add("hit", key, window);
    if (limit.confirmed_by) {
      const confirmed = batch.add("count", `${key}|confirmed`, window);
      return () => {
        // Attempts the app never confirmed: codes sent and never entered, holds never bought.
        const n = count(), unconfirmed = Math.max(0, n - confirmed());
        return unconfirmed > max && (!limit.min_unconfirmed_ratio || unconfirmed / n >= limit.min_unconfirmed_ratio);
      };
    }
    const usual = limit.surge_factor ? this.#baseline(batch, "hit", key, limit, count) : null;
    return () => count() > max && (!usual || count() > limit.surge_factor * usual());
  }

  /** Reads what the subject's earlier outcomes add up to. The function it returns says whether that's the limit. */
  #readOutcomes(batch, limit, key) {
    const kind = limit.distinct ? "members" : "count", { window, max } = limit;
    const count = batch.add(kind, key, window);
    const usual = limit.surge_factor ? this.#baseline(batch, "count", key, limit, count) : null;
    // Compare with every answered attempt, so a popular client with a few typos doesn't trip it.
    const seen = limit.min_failure_ratio ? batch.add(kind, `${key}|seen`, window) : null;
    return () => count() >= max && (!usual || count() >= limit.surge_factor * usual())
      && (!seen || count() / Math.max(seen(), 1) >= limit.min_failure_ratio);
  }

  /** The average count per window over the previous baseline_windows - 1 windows, from a second counter that spans them
   * all. With no history yet it is 0, so a surge limit starts as a plain cap at max. */
  #baseline(batch, op, key, limit, count) {
    const total = batch.add(op, `${key}|baseline`, limit.window * limit.baseline_windows);
    return () => Math.max(0, total() - count()) / (limit.baseline_windows - 1);
  }

  /** Whether an endpoint-wide limit leaves this client alone: a trusted account, or an address that lately had the
   * outcome the limit names. */
  #spared(batch, { spare }, site, ip, tier) {
    if (!spare) return () => false;
    if (spare.min_trust && tier !== null && tier >= spare.min_trust) return () => true;
    if (!spare.within || !ip) return () => false;
    // names only reads. members prunes in Redis, and another limit may look further back than this one.
    const names = batch.add("names", successKey(site, spare.outcome, ip), spare.within);
    return () => names().length > 0;
  }

  /** The flags a tripped limit sets on the subject it counted. */
  #limitFlags(policy, site, action, { req, fp }, limit, subject, repeat, batch) {
    const { name, verdict, passable, flag_ttl: ttl } = limit;
    const value = `${verdict}|${name}${passable ? PASSABLE : ""}`;
    switch (limit.subject) {
      case "ip":
        return [["flag", (passable ? ipPassableFlag : ipFlag)(site, req.ip), repeat.limit(batch, limit), value]];
      // Real people share a block with whoever tripped this, so its flag is one they can pass.
      case "ip_network": return [["flag", networkFlag(site, subject), ttl, `challenge|${name}${PASSABLE}`]];
      case "fingerprint": {
        const mild = severity(verdict) > severity("challenge") ? "challenge" : verdict;
        return [["flag", clientOnNetworkFlag(site, action, fp, req.ip), repeat.limit(batch, limit), value],
          ["flag", clientAnywhereFlag(site, action, fp), ttl,
            `${mild}|${name}${mild === "challenge" ? PASSABLE : ""}`]];
      }
      case "session": return [["flag", sessionFlag(site, subject), ttl, value]];
      default:
        return has(policy.keys, limit.subject) ? [["flag", keyFlag(site, limit.subject, subject), ttl, value]] : [];
    }
  }

  // Challenges

  /** A puzzle for the client to solve: token, difficulty, algorithm, and seconds until it expires. When the policy
   * names a provider, provider describes its widget in the puzzle's place. Null when the engine has no challenge
   * secret. */
  async issueChallenge(req) {
    return this.challenges ? this.challenges.issue(req, this.policy.site(req), this.policy.challenge) : null;
  }

  /** The pass cookie's value for a correct answer, or null. provider_token is what a provider's widget gave the client;
   * checking it calls the provider and waits. */
  async submitChallenge(req, token, { answer = null, provider_token = null } = {}) {
    if (!this.challenges) return null;
    const { policy } = this, site = policy.site(req);
    return provider_token !== null
      ? this.challenges.verify(req, site, policy.challenge, token, provider_token)
      : this.challenges.solve(req, site, policy.challenge, token, answer);
  }

  // Outcomes

  /** Count a failed, not-found, or server-error response, or an outcome the app names. A response Oluso produced itself
   * is not counted.
   *
   * An action's own failure_statuses, when it names them, replace the policy's. When the status can't tell (a sign-in
   * form that re-renders with 200), the app names the outcome: failure, success, not_found, or one the policy declares
   * in outcomes, such as declined. A declared outcome counts for the limits that name it and for the ones that count
   * what it counts as. keys adds keys the app learned while answering, such as the fingerprint of the card a payment
   * processor declined.
   *
   * An outcome that a limit's confirmed_by names confirms that limit's attempts by the same subject, on every action.
   *
   * An injection probe that the app answers with a server error found a weak spot, so its sender is flagged for the
   * policy's probe_flag_ttl. So is a sender that asks for more than probe_limit different scripts in /cgi-bin/ that the
   * app doesn't have (see #countGuess). */
  async recordOutcome(req, decision, status, { outcome = null, keys = null } = {}) {
    const { policy, store } = this;
    if (outcome !== null && !policy.outcome_names.includes(outcome)) {
      throw new Error(`outcome must be one of ${policy.outcome_names.join(", ")}`);
    }
    if (decision.blocked || decision.kind === "trusted") return;
    const site = policy.site(req), config = policy.action(decision.action), { fingerprint: fp } = decision;
    const keyHashes = dict(Object.entries(decision.key_hashes));
    if (keys) Object.assign(keyHashes, this.#keys(policy, site, keys)[1]);
    const failures = config.failure_statuses?.size ? config.failure_statuses : policy.failure_statuses;
    const named = outcome !== null && has(policy.outcomes, outcome) ? outcome : null;
    let succeeded = outcome === null && status >= 200 && status < 400 && !failures.has(status);
    if (outcome !== null) {
      const countsAs = get(policy.outcomes, outcome, outcome);
      succeeded = countsAs === "success";
      outcome = succeeded ? "other" : countsAs;
    } else if (failures.has(status)) outcome = "failure";
    else if (policy.not_found_statuses.has(status)) outcome = "not_found";
    else outcome = status >= 500 ? "error" : "other";
    const now = this.clock(), [sessions] = this.#sessionHashes(policy, req, site);
    const one = new Batch(), two = new Batch();

    let caught = null;
    const probed = outcome === "error" && policy.probe_flag_ttl
      && decision.signals.some((s) => PROBE_SIGNALS.has(s.key));
    if (probed) {
      const ttl = policy.probe_flag_ttl;
      if (req.ip && policy.address_flag_verdict !== "block") {
        caught = one.add("add", caughtHereKey(site, req.ip), fp, ttl);
      } else if (req.ip) one.ops.push(...addressFlags(policy, site, req, fp, "error-probe", ttl));
      for (const session of sessions) one.add("flag", sessionFlag(site, session), ttl, "block|error-probe");
    }
    // Some servers answer 403, and not 404, for a script they don't have.
    const flagGuess = policy.probe_limit && policy.probe_flag_ttl && decision.kind !== "machine"
      && (outcome === "not_found" || status === 403) && decision.signals.some((s) => s.key === "cgi_path")
      ? this.#countGuess(one, two, site, req, fp, sessions) : null;
    if (succeeded && req.ip && decision.kind !== "machine") {
      for (const [name, window] of Object.entries(policy.success_windows)) {
        if (name === "success" || name === named) one.add("add", successKey(site, name, req.ip), "1", window);
      }
    }
    const who = new Who({ req, fp, sessions, target_hash: decision.target_hash, keys: keyHashes,
      block: req.ip ? networkBlock(req.ip, ...policy.network_prefixes) : "" });
    for (const [scope, limit] of limitsFor(policy, config, decision.kind)) {
      const counted = limit.outcome === outcome || limit.outcome === named, { window } = limit;
      if (limit.outcome === "any" || (!counted && !limit.min_failure_ratio)) continue;
      const members = who.members(limit);
      if (limit.distinct && !members.length) continue;
      for (const subject of who.subjects(limit)) {
        const key = counterKey(site, scope, limit, subject), counters = [];
        if (limit.min_failure_ratio) counters.push([`${key}|seen`, window]);
        if (counted) {
          counters.push([key, window]);
          if (limit.min_distinct) for (const member of members) one.add("add", `${key}|spread`, member, window);
          if (limit.surge_factor) counters.push([`${key}|baseline`, window * limit.baseline_windows]);
        }
        for (const [counter, span] of counters) {
          if (limit.distinct) for (const member of members) one.add("add", counter, member, span);
          else one.add("hit", counter, span);
        }
      }
    }
    if (named !== null) {
      for (const [scope, limit] of confirmedBy(policy, named)) {
        for (const subject of who.subjects(limit)) {
          one.add("hit", `${counterKey(site, scope, limit, subject)}|confirmed`, limit.window);
        }
      }
    }
    await one.run(store, now);
    if (caught) two.ops.push(...addressFlags(policy, site, req, fp, "error-probe", policy.probe_flag_ttl, caught()));
    flagGuess?.();
    await two.run(store, now);
  }

  /** Counts a script in /cgi-bin/ that the app doesn't have, in the batch one. A sender that asks for more than
   * probe_limit of them in probe_window is guessing names. Scripts that answer never count, so an old site can have any
   * number, and one name counts once. A client is flagged for its own guesses. What everyone at its address asked for
   * flags the address alone, so a visitor who follows one dead link isn't taken for a neighbor who guesses. Returns
   * what adds the flags to the batch two, once one has run. */
  #countGuess(one, two, site, req, fp, sessions) {
    const { policy } = this, ttl = policy.probe_flag_ttl, name = this.#targetHash(site, cgiScript(req));
    const guessing = (kind, subject) => {
      const made = one.add("add", `${site}|cgi-names|${kind}|${subject}`, name, policy.probe_window);
      return () => made() > policy.probe_limit;
    };
    const network = req.ip ? networkKey(req.ip) : "";
    const everyone = network ? guessing("ip", network) : null;
    const alone = network ? guessing("client", `${network}|${fp}`) : null;
    const mild = network && policy.address_flag_verdict !== "block"; // this flag says how many clients were caught
    const names = mild ? one.add("names", caughtHereKey(site, req.ip), ttl) : null;
    const known = sessions.map((session) => [session, guessing("session", session)]);
    return () => {
      if (everyone?.()) {
        const own = alone(), caught = mild && own ? new Set([...names(), fp]).size : 0;
        if (caught) two.add("add", caughtHereKey(site, req.ip), fp, ttl);
        two.ops.push(...addressFlags(policy, site, req, own ? fp : "", "probe-limit", ttl, caught));
      }
      for (const [session, over] of known) {
        if (over()) two.add("flag", sessionFlag(site, session), ttl, "block|probe-limit");
      }
    };
  }
}
