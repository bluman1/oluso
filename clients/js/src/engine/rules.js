// Custom rules: named conditions on what a request carries, written as data in a rule pack.
//
// A rule holds no code. Its when is a tree of all, any, and not over leaves such as {"field": "body:amount", "op":
// "gt", "value": 5000}. Each leaf is true, false, or unknown. A comparison on something the request doesn't carry is
// unknown, not of unknown is unknown, and a rule fires only when its whole tree is true. So "not in these countries"
// never fires on a request whose country nobody knows, and "this header is missing" never fires on a log that didn't
// keep headers.
import { MAX_PARSE, multipartFields } from "./body.js";
import { parseAddress, parseNetwork } from "./ipaddress.js";
import { dumpJson } from "./json.js";
import { NAME, RESERVED_KEYS, canonicalPrefix, keyValue } from "./policy.js";
import {
  PyFloat, compareText, get, has, head, isDict, isInt, isNumberOrBool, isScalar, keysOf, len, parseQsl, partition, repr,
  sortedText, str, strip, tail, utf8Lenient } from "./py.js";
import { IGNORECASE, MULTILINE, parseRegex, regex } from "./regex.js";
import { canonicalPath, cleanIp } from "./request.js";
import { sha256Hex } from "./sha256.js";
import { DEFAULT_WEIGHTS } from "./signals.js";

const MAX_RULES = 500;
const MAX_CONDITIONS = 50; // leaves in one rule
const MAX_DEPTH = 8; // all, any, and not inside each other
const MAX_LIST = 1000; // values in one in or in_network list
const MAX_VALUE = 1024; // characters in one value a rule compares with
const MAX_EXAMPLES = 50; // stops or passes in one rule
const MAX_TEXT = 16 * 1024; // characters of a request's value that prefix, suffix, and contains look at
const MAX_PATTERN = 200; // characters in a matches pattern
const MAX_MATCHED = 512; // characters of a request's value that matches looks at
const MAX_STEPS = 1_000_000; // the most ways one pattern may have to try a value of MAX_MATCHED characters
const MAX_TOTAL_STEPS = 5_000_000; // the same, for every pattern in a rule pack together
const EDGE_VALUES = 5; // of a repeated parameter, the first and last this many are judged

const RULE = ["id", "version", "description", "weight", "when", "examples", "mode", "replaces", "origin"];
const EXAMPLES = ["stops", "passes"];
const EXAMPLE = ["note", "method", "host", "path", "query", "headers", "body", "ip", "country", "asn", "keys", "trust",
  "action", "route"];
const LEAF = ["field", "op", "value", "ignore_case"];
const UPSTREAM = ["pack", "version", "reviewed"];
const REVIEWED = ["fingerprint", "weight", "mode", "replaces", "origin"];
const OVERRIDE = ["weight", "mode", "enabled", "description"];
const MODES = ["active", "shadow"];
const JOINS = ["all", "any", "not"];

const FIELDS = ["method", "host", "path", "route", "action", "country", "asn", "ip", "user_agent", "trust"];
const NAMED_FIELDS = ["query", "header", "body", "key"]; // written query:<name>, header:<name>, and so on
const TEXT_OPS = ["equals", "in", "prefix", "suffix", "contains", "matches", "longer_than"];
const NUMBER_OPS = ["gt", "gte", "lt", "lte"];
const PRESENCE_OPS = ["exists", "missing"];
const OPS = [...TEXT_OPS, ...NUMBER_OPS, ...PRESENCE_OPS, "in_network"];
const FIELD_OPS = {
  asn: ["equals", "in"], trust: ["equals", "in", ...NUMBER_OPS], ip: ["equals", "in", "in_network"],
  ...Object.fromEntries(NAMED_FIELDS.map((kind) => [kind, [...TEXT_OPS, ...NUMBER_OPS]])) };
// Fields that have one spelling, so rules and requests are both put in it, and ignore_case has nothing to add.
const ONE_SPELLING = ["method", "host", "path", "country", "key", "ip"];

const ID = /^(?:[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?\/)?[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
const FINGERPRINT = /^[0-9a-f]{16}$/;
const HEADER_NAME = /^[a-z0-9!#$%&'*+.^_`|~-]{1,100}$/;
const NUMBER = /^[+-]?(?:[0-9]{1,300}(?:\.[0-9]{0,100})?|\.[0-9]{1,100})(?:[eE][+-]?[0-9]{1,3})?$/;

export class RuleError extends Error {}

const refuse = (message) => { throw new RuleError(message); };

function short(value) {
  const text = repr(value);
  return len(text) <= 60 ? text : head(text, 57) + "...";
}

function unknownFields(data, allowed, where) {
  const unknown = sortedText(keysOf(data).filter((key) => !allowed.includes(key)));
  if (unknown.length) refuse(`${where}: unknown field ${unknown.join(", ")}`);
}

const isNumber = (value) => isNumberOrBool(value) && typeof value !== "boolean" && (typeof value === "bigint"
  || Number.isFinite(Number(value)));

/** int(value) when that loses nothing, as a BigInt past what a number holds exactly. */
function wholeWhenWhole(value) {
  const number = value instanceof PyFloat ? value.value : value;
  if (typeof number !== "number" || !Number.isInteger(number)) return number;
  return Number.isSafeInteger(number) ? number + 0 : BigInt(number);
}

// What a request carries

export const UNKNOWN = Symbol("unknown"); // an account nobody has looked up yet

const text = (value) => (typeof value === "boolean" ? String(value) : str(value));

/** A value as a number or BigInt, which compare exactly with each other, or null. */
function number(value) {
  if (typeof value === "string") {
    const trimmed = strip(value);
    return len(value) <= 500 && NUMBER.test(trimmed) ? Number(trimmed) : null;
  }
  if (typeof value === "boolean" || !isNumberOrBool(value)) return null;
  const plain = value instanceof PyFloat ? value.value : value;
  return Number.isNaN(plain) ? null : plain;
}

/** One request's fields, read once each. get returns [present, values]: present is true, false, or null when nobody can
 * say, and values holds what a comparison can judge. */
export class Facts {
  #found = new Map();
  #form = null;
  #query = null;

  /** keys is null when the caller named none at all, as a log replay does. */
  constructor(req, route, action, { keys = null, unreadable = new Set(), declared = {}, trust = null } = {}) {
    Object.assign(this, { req, route, action, trust, keys, unreadable, declared });
  }

  get(name) {
    let found = this.#found.get(name);
    if (!found) this.#found.set(name, found = this.#read(name));
    return found;
  }

  #read(name) {
    const [kind, , rest] = partition(name, ":"), req = this.req;
    switch (kind) {
      case "query":
        this.#query ??= grouped(parseQsl(req.query, true));
        return present(this.#query.get(rest) ?? []);
      case "header":
        if (rest in req.headers) return present([req.headers[rest]]);
        // A log that kept only some headers can't say this one was missing.
        return [req.headers_complete || rest === "user-agent" ? false : null, []];
      case "body": return this.#body(rest);
      case "key":
        if (this.keys === null || !(rest in this.declared)) return [null, []];
        return this.unreadable.has(rest) ? [true, []] : present([this.keys[rest] ?? null]);
      case "method": return present([req.method, req.method_override]);
      case "country": {
        const country = strip(req.country).toUpperCase();
        return present([country === "XX" ? "" : country]); // XX is a CDN saying it doesn't know
      }
      case "trust": return this.trust === UNKNOWN ? [null, []] : present([this.trust]);
      case "path": return present([req.canonical_path]);
      case "route": return present([this.route]);
      case "action": return present([this.action]);
      default: return present([req[kind]]);
    }
  }

  /** A top-level field, read by content type as the app reads it. With no body at all Oluso can't tell a request that
   * had none from a log or a proxy's auth check that dropped it, so nothing counts as missing. */
  #body(name) {
    const req = this.req;
    if (!strip(req.body)) return [null, []];
    const { data, deep } = req.parsed, contentType = req.header("content-type").toLowerCase();
    let values = [];
    if (data instanceof Map && data.has(name)) {
      const value = data.get(name);
      values = Array.isArray(value) && value.length ? value : [value];
    }
    if (!(data instanceof Map || Array.isArray(data)) || contentType.includes("x-www-form-urlencoded")) {
      if (!this.#form) {
        const body = head(req.body, MAX_PARSE);
        // The boundary is case-sensitive, so it's read from the header as sent.
        this.#form = grouped(contentType.startsWith("multipart/")
          ? multipartFields(body, req.header("content-type")).filter(([, , isFile]) => !isFile)
          : parseQsl(strip(body), true));
      }
      values = [...values, ...(this.#form.get(name) ?? [])];
    }
    const [there, found] = present(values);
    return !there && (!req.body_complete || deep || len(req.body) > MAX_PARSE) ? [null, []] : [there, found];
  }
}

function grouped(pairs) {
  const out = new Map();
  for (const [name, value] of pairs) {
    if (out.has(name)) out.get(name).push(value); else out.set(name, [value]);
  }
  return out;
}

/** Blank text and null count as missing. An object is present, with nothing to compare. Of many values, the first and
 * last few are judged: those are the ones a framework reads. */
function present(values) {
  if (values.length > 2 * EDGE_VALUES) values = [...values.slice(0, EDGE_VALUES), ...values.slice(-EDGE_VALUES)];
  const kept = values.filter((v) => v !== null && !(typeof v === "string" && !strip(v)));
  return [kept.length > 0, kept.filter(isScalar)];
}

// Patterns

/** The compiled pattern, whether it's tied to the end of the value, and its worst-case steps.
 *
 * Both languages' engines backtrack, so a pattern such as (a+)+$ can take exponential time on a value the attacker
 * writes. Rather than look for known bad shapes, this counts the ways a pattern can split a value of MAX_MATCHED
 * characters: each repeat multiplies the count by the number of lengths it can take, each choice adds its branches, a
 * repeated group raises its own count to the number of repeats, and a pattern that can start anywhere multiplies by the
 * start positions. Nested repeats explode in that count and are refused, and so are several open repeats in a row.
 * Look-around and back-references, which the count doesn't cover, are refused. */
function readPattern(value, ignoreCase, where) {
  if (typeof value !== "string" || !value || len(value) > MAX_PATTERN) {
    refuse(`${where}: matches takes a pattern of 1 to ${MAX_PATTERN} characters`);
  }
  const flags = ignoreCase ? IGNORECASE : 0, bad = (error) => refuse(`${where}: matches has a bad pattern `
    + `(${error.message})`);
  let parsed, pattern;
  try {
    parsed = parseRegex(value, flags);
  } catch (error) {
    bad(error);
  }
  const ends = [], [first] = parsed.items;
  const anchored = first?.op === "at" && (first.where === "beginning_string"
    || (first.where === "beginning" && !(parsed.flags & MULTILINE)));
  const steps = countSteps(parsed.items, ends, where) * (anchored ? 1 : MAX_MATCHED + 1);
  if (steps > MAX_STEPS) {
    refuse(`${where}: matches can take too long on a crafted value: ${short(value)}. Start it with ^, give each repeat `
      + "a small upper bound such as {1,20}, and don't put a repeat inside a repeat");
  }
  try {
    pattern = regex(value, flags);
  } catch (error) {
    bad(error); // Python runs it and JavaScript can't
  }
  return { pattern, toEnd: ends.length > 0, steps };
}

function countSteps(items, ends, where) {
  let total = 1;
  for (const item of items) {
    let ways;
    if (["literal", "not_literal", "any", "in"].includes(item.op)) continue;
    if (item.op === "at") {
      if (item.where === "end" || item.where === "end_string") ends.push(true);
      continue;
    }
    if (item.op === "branch") ways = item.branches.reduce((sum, b) => sum + countSteps(b, ends, where), 0);
    else if (item.op === "group") ways = countSteps(item.items, ends, where);
    else if (item.op === "max_repeat" || item.op === "min_repeat") {
      const once = countSteps(item.items, ends, where);
      const low = Math.min(item.min, MAX_MATCHED), high = Math.min(item.max, MAX_MATCHED);
      ways = high - low + 1;
      if (once > 1) {
        ways = 0;
        for (let count = 0, power = 1; count <= high; count++, power *= once) {
          if (count >= low) ways += power;
          if (ways + power > MAX_STEPS) return MAX_STEPS + 1;
        }
      }
    } else refuse(`${where}: matches can't use look-around, back-references, or possessive groups`);
    total *= ways;
    if (total > MAX_STEPS) return MAX_STEPS + 1;
  }
  return total;
}

// Conditions

/** A field's kind and its full name, as compared. */
function readField(name, where) {
  if (typeof name === "string") {
    const [kind, colon, rest] = partition(name, ":");
    if (!colon && FIELDS.includes(kind)) return [kind, kind];
    if (NAMED_FIELDS.includes(kind) && rest) {
      if (kind === "header" && HEADER_NAME.test(rest.toLowerCase())) return [kind, `header:${rest.toLowerCase()}`];
      if (kind === "key" && NAME.test(rest) && !RESERVED_KEYS.has(rest)) return [kind, name];
      if ((kind === "query" || kind === "body") && len(rest) <= 128) return [kind, name];
    }
  }
  return refuse(`${where}: field must be one of ${FIELDS.join(", ")}, or ${NAMED_FIELDS.join(":<name>, ")}:<name>, not `
    + short(name));
}

/** A rule's value in the one spelling requests are compared in. */
function compared(kind, op, value, where, fold) {
  if (kind === "asn" || kind === "trust") {
    if (!isInt(value)) refuse(`${where}: ${kind} compares with a whole number, not ${short(value)}`);
    return wholeWhenWhole(value);
  }
  if (NAMED_FIELDS.includes(kind) && (op === "equals" || op === "in")) {
    if (typeof value === "boolean") return String(value);
    if (isNumber(value)) return wholeWhenWhole(value);
  }
  if (typeof value !== "string" || !strip(value) || len(value) > MAX_VALUE) {
    refuse(`${where}: ${op} needs a value of 1 to ${MAX_VALUE} characters, not ${short(value)}`);
  }
  if (kind === "method" || kind === "country") return strip(value).toUpperCase();
  if (kind === "path") {
    if (op !== "suffix" && op !== "contains" && !value.startsWith("/")) {
      refuse(`${where}: a path starts with /, not ${short(value)}`);
    }
    return op === "equals" || op === "in" ? canonicalPath(value) : op === "prefix" ? canonicalPrefix(value)
      : value.toLowerCase();
  }
  if (kind === "ip") {
    const address = parseAddress(strip(value));
    if (!address) refuse(`${where}: ${short(value)} isn't an address; use in_network for a network`);
    return cleanIp(String(address));
  }
  if (kind === "key") return keyValue(value);
  return kind === "host" || fold ? value.toLowerCase() : value;
}

function listOf(value, op, where) {
  if (!Array.isArray(value) || !value.length || value.length > MAX_LIST) {
    refuse(`${where}: ${op} needs a list of 1 to ${MAX_LIST} values`);
  }
  return value;
}

/** True when any value passes, false when none does, null when there is nothing to judge. */
function onValues(name, judge) {
  return (facts) => {
    let verdict = null;
    for (const value of facts.get(name)[1]) {
      const one = judge(value);
      if (one) return true;
      if (one === false) verdict = false;
    }
    return verdict;
  };
}

const COMPARE = { gt: (n, v) => n > v, gte: (n, v) => n >= v, lt: (n, v) => n < v, lte: (n, v) => n <= v };
const JUDGE = {
  prefix: (t, v) => t.startsWith(v), suffix: (t, v) => t.endsWith(v), contains: (t, v) => t.includes(v) };

/** Numbers first, in order, then text. */
function sortValues(values) {
  const numbers = values.filter((v) => typeof v !== "string"), texts = values.filter((v) => typeof v === "string");
  return [...numbers.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)), ...texts.sort(compareText)];
}

function readLeaf(data, where, info) {
  unknownFields(data, LEAF, where);
  const [kind, name] = readField(get(data, "field", null), where);
  const op = get(data, "op", null);
  if (!OPS.includes(op)) refuse(`${where}: op must be one of ${OPS.join(", ")}, not ${short(op)}`);
  const allowed = [...(FIELD_OPS[kind] ?? TEXT_OPS), ...PRESENCE_OPS];
  if (!allowed.includes(op)) refuse(`${where}: ${kind} takes ${allowed.join(", ")}, not ${op}`);
  let fold = get(data, "ignore_case", false);
  if (typeof fold !== "boolean") refuse(`${where}: ignore_case must be true or false`);
  if (fold && !["equals", "in", "prefix", "suffix", "contains", "matches"].includes(op)) {
    refuse(`${where}: ignore_case works with equals, in, prefix, suffix, contains, and matches`);
  }
  fold = fold && !ONE_SPELLING.includes(kind) && kind !== "asn" && kind !== "trust";
  info.conditions++;
  info.fields.add(name);
  const canonical = { field: name, op };
  if (fold) canonical.ignore_case = true;
  if (PRESENCE_OPS.includes(op)) {
    if (has(data, "value")) refuse(`${where}: ${op} takes no value`);
    const want = op === "exists";
    return [canonical, (facts) => {
      const [there] = facts.get(name);
      return there === null ? null : there === want;
    }];
  }
  if (!has(data, "value")) refuse(`${where}: ${op} needs a value`);
  let value = data.value;

  if (op === "in_network") {
    const given = listOf(value, op, where);
    let networks;
    try {
      networks = given.map((n) => parseNetwork(strip(str(n))));
    } catch (error) {
      refuse(`${where}: in_network has a bad network (${error.message})`);
    }
    canonical.value = sortedText(new Set(networks.map(String)));
    return [canonical, onValues(name, (ip) => {
      const address = parseAddress(ip);
      return address === null ? null : networks.some((network) => address.in(network));
    })];
  }
  if (NUMBER_OPS.includes(op)) {
    if (!isNumber(value)) refuse(`${where}: ${op} compares with a number, not ${short(value)}`);
    canonical.value = value = wholeWhenWhole(value);
    return [canonical, onValues(name, (raw) => {
      const n = number(raw);
      return n === null ? null : COMPARE[op](n, value);
    })];
  }
  if (op === "longer_than") {
    if (!isInt(value) || value < 0) refuse(`${where}: longer_than needs a whole number of characters`);
    canonical.value = value;
    return [canonical, onValues(name, (v) => len(text(v)) > value)];
  }
  if (op === "matches") {
    const { pattern, toEnd, steps } = readPattern(value, fold || ONE_SPELLING.includes(kind), where);
    info.steps += steps;
    canonical.value = value;
    return [canonical, onValues(name, (v) => {
      const found = text(v);
      if (toEnd && len(found) > MAX_MATCHED) return null; // the end of the value is past what's read
      return pattern.search(head(found, MAX_MATCHED)) !== null;
    })];
  }
  if (op === "equals" || op === "in") {
    const wanted = (op === "in" ? listOf(value, op, where) : [value]).map((v) => compared(kind, op, v, where, fold));
    canonical.value = op === "in" ? sortValues([...new Set(wanted)]) : wanted[0];
    const texts = new Set(wanted.filter((v) => typeof v === "string"));
    const numbers = wanted.filter((v) => typeof v !== "string");
    return [canonical, onValues(name, (raw) => {
      if (numbers.length) {
        const n = number(raw);
        if (n !== null && numbers.some((v) => v == n)) return true; // == compares a BigInt with a number exactly
      }
      const found = text(raw);
      return texts.has(fold && len(found) <= MAX_TEXT ? found.toLowerCase() : found);
    })];
  }
  canonical.value = value = compared(kind, op, value, where, fold);
  const cut = op === "suffix" ? tail : head;
  return [canonical, onValues(name, (v) => {
    const found = cut(text(v), MAX_TEXT);
    return JUDGE[op](fold ? found.toLowerCase() : found, value);
  })];
}

/** A condition's canonical form, for the fingerprint, and the function that judges it. */
function readCondition(data, where, info, depth = 0) {
  if (!isDict(data)) refuse(`${where}: a condition is an object`);
  if (depth > MAX_DEPTH) refuse(`${where}: conditions are nested more than ${MAX_DEPTH} deep`);
  const join = JOINS.find((key) => has(data, key));
  if (!join) return readLeaf(data, where, info);
  if (keysOf(data).length !== 1) {
    refuse(`${where}: a condition has one of all, any, not, or a field and an op, and nothing beside it`);
  }
  if (join === "not") {
    const [canonical, test] = readCondition(data.not, `${where}.not`, info, depth + 1);
    return [{ not: canonical }, (facts) => {
      const result = test(facts);
      return result === null ? null : !result;
    }];
  }
  if (!Array.isArray(data[join]) || !data[join].length) {
    refuse(`${where}.${join}: must be a list of one or more conditions`);
  }
  const parts = data[join].map((item, i) => readCondition(item, `${where}.${join}[${i}]`, info, depth + 1));
  if (info.conditions > MAX_CONDITIONS) refuse(`${where}: a rule has at most ${MAX_CONDITIONS} conditions`);
  const unique = new Map(parts.map(([canonical]) => [dumpJson(canonical, { sort: true }), canonical]));
  const canonical = sortedText(unique.keys()).map((key) => unique.get(key));
  const stop = join === "any"; // one true settles an any, and one false settles an all
  return [canonical.length === 1 ? canonical[0] : { [join]: canonical }, (facts) => {
    let verdict = !stop;
    for (const [, test] of parts) {
      const result = test(facts);
      if (result === stop) return stop;
      if (result === null) verdict = null;
    }
    return verdict;
  }];
}

// Rules

export class Rule {
  /** data is the rule as written, examples included. */
  constructor(fields) { Object.assign(this, fields); }

  get shadow() { return this.mode === "shadow"; }

  /** What ties this rule to others, and so decides which of them runs. The fingerprint doesn't cover it. */
  get links() {
    return { replaces: sortedText(new Set(this.replaces)),
      origin: this.origin_id ? { id: this.origin_id, fingerprint: this.origin_fingerprint } : null };
  }

  /** What a review of this rule covers: everything about it that can change a verdict. */
  get record() { return { fingerprint: this.fingerprint, weight: this.weight, mode: this.mode, ...this.links }; }

  examples(kind) { return get(this.data.examples, kind, []); }

  with(changes) { return new Rule({ ...this, ...changes }); }
}

const isRuleId = (value) => typeof value === "string" && ID.test(value);
const isWeight = (value) => isInt(value) && value >= 0 && value <= 100;
const isFingerprint = (value) => typeof value === "string" && FINGERPRINT.test(value);
const isOrigin = (value) => isDict(value) && sortedText(keysOf(value)).join() === "fingerprint,id" && isRuleId(value.id)
  && isFingerprint(value.fingerprint);

function checkExample(data, where) {
  if (!isDict(data)) refuse(`${where}: an example is an object that describes a request`);
  unknownFields(data, EXAMPLE, where);
  for (const name of ["note", "method", "host", "path", "ip", "country", "action", "route"]) {
    if (has(data, name) && typeof data[name] !== "string") refuse(`${where}: ${name} must be text`);
  }
  if (has(data, "path") && !data.path.startsWith("/")) refuse(`${where}: path starts with /`);
  if (has(data, "asn") && !isInt(data.asn)) refuse(`${where}: asn must be a whole number`);
  if (has(data, "trust") && (!isInt(data.trust) || data.trust < 1 || data.trust > 5)) {
    refuse(`${where}: trust must be a tier from 1 to 5; leave it out for a visitor with no account`);
  }
  for (const name of ["headers", "query", "keys"]) {
    const value = get(data, name, {});
    if (name === "query" && typeof value === "string") continue;
    if (!isDict(value) || !Object.values(value).every(isScalar)) {
      refuse(`${where}: ${name} must be an object of names and values`);
    }
  }
  if (has(data, "body") && typeof data.body !== "string" && !isDict(data.body)) {
    refuse(`${where}: body must be text, or an object to send as JSON`);
  }
}

export function loadRule(data, index, upstream = false) {
  if (!isDict(data)) refuse(`rules[${index}]: a rule is an object`);
  const id = get(data, "id", null);
  if (!isRuleId(id)) {
    refuse(`rules[${index}]: id must be lowercase letters, digits, and hyphens, with an optional namespace, such as `
      + `acme/large-transfer, not ${short(id)}`);
  }
  const where = `rule ${id}`;
  if (Object.hasOwn(DEFAULT_WEIGHTS, id) || id === "trust") {
    refuse(`${where}: that's the name of a built-in signal; add a namespace, such as acme/${id}`);
  }
  unknownFields(data, RULE, where);
  if (!isInt(get(data, "version")) || data.version < 1) refuse(`${where}: version must be a whole number, 1 or more`);
  if (typeof get(data, "description") !== "string" || !strip(data.description)) {
    refuse(`${where}: description is required`);
  }
  if (!isWeight(get(data, "weight"))) refuse(`${where}: weight must be a whole number from 0 to 100`);
  const mode = get(data, "mode", "active");
  if (!MODES.includes(mode)) refuse(`${where}: mode must be active or shadow`);
  const replaces = get(data, "replaces", []);
  if (!Array.isArray(replaces) || !replaces.every((r) => isRuleId(r) && r !== id)) {
    refuse(`${where}: replaces must be a list of other rules' ids`);
  }
  const origin = get(data, "origin", {});
  if (has(data, "origin") && !isOrigin(origin)) {
    refuse(`${where}: origin needs the contributed rule's id and fingerprint`);
  }
  const examples = get(data, "examples", null);
  if (!isDict(examples)) {
    refuse(`${where}: examples needs stops, a list of requests the rule fires on, and can have passes`);
  }
  unknownFields(examples, EXAMPLES, `${where}: examples`);
  for (const kind of EXAMPLES) {
    const listed = get(examples, kind, []);
    if (!Array.isArray(listed) || listed.length > MAX_EXAMPLES || (kind === "stops" && !listed.length)) {
      refuse(`${where}: examples.${kind} must be a list of ${kind === "stops" ? "1" : "0"} to `
        + `${MAX_EXAMPLES} requests`);
    }
    listed.forEach((example, i) => checkExample(example, `${where}: examples.${kind}[${i}]`));
  }
  if (!has(data, "when")) refuse(`${where}: when is required`);
  const info = { conditions: 0, fields: new Set(), steps: 0 };
  const [canonical, test] = readCondition(data.when, `${where}: when`, info);
  const written = dumpJson(canonical, { sort: true, compact: true, ascii: false });
  return new Rule({ id, version: Number(data.version), description: strip(data.description),
    weight: Number(data.weight), mode, fingerprint: sha256Hex(utf8Lenient(written)).slice(0, 16), fields: info.fields,
    test, replaces, origin_id: origin.id ?? "", origin_fingerprint: origin.fingerprint ?? "", upstream,
    steps: info.steps, data });
}

// Layers: the business's own rules over the ones that ship with Oluso

function checkUpstream(data) {
  if (data === null) return null;
  if (!isDict(data)) refuse("upstream must be an object with pack, version, and reviewed");
  unknownFields(data, UPSTREAM, "upstream");
  for (const name of ["pack", "version"]) {
    if (typeof get(data, name, "") !== "string") refuse(`upstream: ${name} must be text`);
  }
  const reviewed = get(data, "reviewed", null);
  if (!isDict(reviewed)) {
    refuse("upstream: reviewed maps each upstream rule's id to what was reviewed, {} for none");
  }
  for (const name of keysOf(reviewed)) {
    const where = `upstream.reviewed.${name}`, seen = reviewed[name];
    if (!isRuleId(name) || !isDict(seen)) {
      refuse(`${where}: must be a rule's id with its fingerprint, weight, and mode`);
    }
    unknownFields(seen, REVIEWED, where);
    if (!isFingerprint(get(seen, "fingerprint")) || !isWeight(get(seen, "weight")) || !MODES.includes(seen.mode)) {
      refuse(`${where}: needs a fingerprint, a weight from 0 to 100, and a mode, active or shadow`);
    }
    const replaces = get(seen, "replaces", []), origin = get(seen, "origin", null);
    if (!Array.isArray(replaces) || !replaces.every(isRuleId)) {
      refuse(`${where}: replaces must be a list of rules' ids`);
    }
    if (origin !== null && !isOrigin(origin)) {
      refuse(`${where}: origin must be null, or the contributed rule's id and fingerprint`);
    }
  }
  return reviewed;
}

function checkOverrides(data) {
  if (data === null) return {};
  if (!isDict(data)) refuse("overrides maps a rule's id to the settings that change");
  for (const name of keysOf(data)) {
    const where = `overrides.${name}`, change = data[name];
    if (!isRuleId(name) || !isDict(change)) refuse(`${where}: must be a rule's id with weight, mode, or enabled`);
    unknownFields(change, OVERRIDE, where);
    if (has(change, "weight") && !isWeight(change.weight)) {
      refuse(`${where}: weight must be a whole number from 0 to 100`);
    }
    if (has(change, "mode") && !MODES.includes(change.mode)) refuse(`${where}: mode must be active or shadow`);
    if (typeof get(change, "enabled", true) !== "boolean") refuse(`${where}: enabled must be true or false`);
    if (typeof get(change, "description", "") !== "string") refuse(`${where}: description must be text`);
  }
  return data;
}

function loadLayer(raw, upstream) {
  if (!Array.isArray(raw) || raw.length > MAX_RULES) refuse(`rules must be a list of at most ${MAX_RULES} rules`);
  const rules = raw.map((item, i) => loadRule(item, i, upstream)), seen = new Set();
  for (const { id } of rules) {
    if (seen.has(id)) refuse(`rule ${id} is listed twice`);
    seen.add(id);
  }
  return rules;
}

function checkCircles(rules) {
  for (const [start, rule] of rules) {
    const seen = new Set(), waiting = [...rule.replaces];
    while (waiting.length) {
      const name = waiting.pop();
      if (name === start) {
        refuse(`rule ${start}: replaces goes in a circle, which would drop every rule in it`);
      }
      if (rules.has(name) && !seen.has(name)) {
        seen.add(name);
        waiting.push(...rules.get(name).replaces);
      }
    }
  }
}

/** Every id and fingerprint a rule goes by: its own, its origin's, and those of the rules it replaces. */
function family(rule, side) {
  const names = new Set(), prints = new Set(), waiting = [rule], seen = new Set();
  while (waiting.length) {
    const r = waiting.pop();
    if (seen.has(r.id)) continue;
    seen.add(r.id);
    for (const name of [r.id, ...r.replaces, r.origin_id]) if (name) names.add(name);
    for (const print of [r.fingerprint, r.origin_fingerprint]) if (print) prints.add(print);
    waiting.push(...r.replaces.filter((n) => side.has(n)).map((n) => side.get(n)));
  }
  return [names, prints];
}

const asText = (value) => dumpJson(value, { sort: true });

/** True when a reviewed rule's replaces or origin isn't what was reviewed, or the record predates them. */
function linksChanged(up, seen) {
  return !has(seen, "replaces") || !has(seen, "origin")
    || asText(sortedText(new Set(seen.replaces))) !== asText(up.links.replaces)
    || asText(seen.origin) !== asText(up.links.origin);
}

/** Why an upstream rule and a local one are the same rule, or an empty string. */
function sameRule(up, local, ups, locals) {
  if (up.id === local.id) return "same id";
  if (up.replaces.includes(local.id)) return "the upstream rule replaces the local one";
  if (up.origin_id === local.id) return "the upstream rule came from the local one";
  if (up.fingerprint === local.fingerprint) return "same conditions";
  const [upNames, upPrints] = family(up, ups), [names, prints] = family(local, locals);
  const shared = [...upNames].some((n) => names.has(n)) || [...upPrints].some((p) => prints.has(p));
  return shared ? "linked by replaces or origin" : "";
}

export const NO_RULES = {
  active: [], // what runs, shadow rules included, with overrides applied
  local: [], // the business's own rules
  upstream: [], // every rule from a pack that ships with Oluso, as shipped
  duplicates: [], // upstream rules that are the same as one of the business's own, which runs
  pending: {}, // upstream rules held in shadow: new or changed
  held: [], // upstream rules whose new weight or mode waits for a review
  off: [], // rules an override switched off
  overrides: {},
  reviewed: null, // null: the pack has no upstream section
  upstream_pack: "", upstream_version: "" };

/** The rules that run. layers holds [shipped with Oluso, rules] for each pack, the innermost first. */
export function resolveRules(layers, upstream = null, overrides = null, pack = "", version = "") {
  const reviewed = checkUpstream(upstream);
  overrides = checkOverrides(overrides);
  const ups = new Map(), locals = new Map();
  for (const [shipped, raw] of layers) {
    const side = shipped ? ups : locals;
    for (const rule of loadLayer(raw, shipped)) {
      side.delete(rule.id); // an outer pack's rule replaces an inner pack's with the same id
      side.set(rule.id, rule);
    }
  }
  checkCircles(ups);
  checkCircles(locals);

  let gone = new Set([...locals.values()].flatMap((r) => r.replaces));
  let running = [...locals.values()].filter((r) => !gone.has(r.id));
  const duplicates = [], pending = Object.create(null), held = [], candidates = [], waiting = new Map();
  if (reviewed) {
    for (const up of ups.values()) {
      const seen = get(reviewed, up.id);
      if (!seen) waiting.set(up.id, "new");
      else if (seen.fingerprint !== up.fingerprint || linksChanged(up, seen)) waiting.set(up.id, "changed");
    }
  }
  // A rule still waiting for its review links nothing on another rule's behalf.
  const known = new Map([...ups].filter(([name]) => !waiting.has(name)));
  for (let up of ups.values()) {
    if (waiting.get(up.id) === "changed" && linksChanged(up, reviewed[up.id])) {
      // Links nobody reviewed don't make a rule that was running stand down for one of the business's own.
      up = up.with({ replaces: [], origin_id: "", origin_fingerprint: "" });
    }
    const twin = running.find((r) => sameRule(up, r, known, locals));
    if (twin) {
      duplicates.push({ upstream: up.id, local: twin.id, reason: sameRule(up, twin, known, locals) });
      continue;
    }
    if (waiting.has(up.id)) pending[up.id] = waiting.get(up.id); // runs in shadow, below
    else if (reviewed) {
      const { weight, mode } = reviewed[up.id];
      if (Number(weight) !== up.weight || mode !== up.mode) {
        held.push(up.id);
        up = up.with({ weight: Number(weight), mode });
      }
    }
    candidates.push(up);
  }
  // A replacement that is still waiting for its review doesn't switch off the rule it replaces.
  gone = new Set(candidates.filter((r) => !(r.id in pending)).flatMap((r) => r.replaces));
  running = [...candidates.filter((r) => !gone.has(r.id)), ...running];

  const active = [], off = [];
  for (const rule of running) {
    const change = get(overrides, rule.id, {});
    if (get(change, "enabled") === false) {
      off.push(rule.id);
      continue;
    }
    active.push(rule.with({ weight: Number(get(change, "weight", rule.weight)),
      mode: rule.id in pending ? "shadow" : get(change, "mode", rule.mode) }));
  }
  if (active.length > MAX_RULES) {
    refuse(`a rule pack runs at most ${MAX_RULES} rules, and this one has ${active.length}`);
  }
  if (active.reduce((sum, r) => sum + r.steps, 0) > MAX_TOTAL_STEPS) {
    refuse("the matches patterns in these rules can take too long together; start them with ^ or give their repeats "
      + "smaller bounds");
  }
  return { active, local: [...locals.values()], upstream: [...ups.values()], duplicates, pending, held, off, overrides,
    reviewed, upstream_pack: pack, upstream_version: version };
}
