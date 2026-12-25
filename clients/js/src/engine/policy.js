// Policies: one business's routes, the action each route performs, and the limits on each action.
//
// A rule pack says what attacks look like everywhere. A policy says what this business protects and how strictly. Both
// are data, and both are versioned.
import { outOfReach } from "./body.js";
import { parseAddress, parseNetwork } from "./ipaddress.js";
import { parseJson, toPlain } from "./json.js";
import {
  decimalDigits, dict, get, greatest, has, isDict, isInt, isIntOrBool, isNumberOrBool, iterate, keysOf, nfkc, head,
  repr, sortedText, str, strip, stripEnd, stripStart, toInt } from "./py.js";
import { DOTALL, IGNORECASE, escapeRegex, regex } from "./regex.js";
import { canonicalPath, hasDotSegments } from "./request.js";
import { FIELD_SPLIT, squash } from "./signals.js";

export const VERDICTS = ["allow", "challenge", "hold", "block"];
const SUBJECTS = ["ip", "ip_network", "fingerprint", "target", "session", "all"];
const MEMBERS = ["ip", "ip_network", "fingerprint", "client", "object", "target", "session", "path"];
// The older names for a distinct count: what each counts, and the distinct values it counts.
const COMPOUND = dict([["fingerprint_ips", ["fingerprint", "ip"]], ["target_ips", ["target", "ip"]],
  ["ip_objects", ["ip", "object"]], ["fingerprint_objects", ["fingerprint", "object"]],
  ["ip_fingerprints", ["ip", "fingerprint"]], ["session_clients", ["session", "client"]]]);
const LIMIT_BY = [...SUBJECTS.slice(0, -1), ...Object.keys(COMPOUND), "all"];
const OUTCOMES = ["any", "failure", "not_found", "error"];
// What an app can report itself, besides the outcomes a policy declares.
export const REPORTED = ["failure", "success", "not_found"];
export const NAME = /^[a-z][a-z0-9_]{0,31}$/;
export const RESERVED_KEYS = new Set([...SUBJECTS, ...MEMBERS, ...Object.keys(COMPOUND)]);
const RESERVED_OUTCOMES = new Set([...OUTCOMES, ...REPORTED, "other"]);
const MAX_KEY_VALUE = 1024;
const TOP = new Set(["version", "mode", "routes", "actions", "global_limits", "failure_statuses", "not_found_statuses",
  "decoy_flag_ttl", "description", "trusted_networks", "probe_flag_ttl", "session_keys", "probe_limit",
  "url_probe_limit", "probe_window", "hosts", "address_flag_verdict", "challenge", "outcomes", "keys",
  "caught_elsewhere", "known_paths", "network_prefixes", "repeat_flags"]);
const ROUTE = new Set(["name", "hosts", "path_prefix", "path_ends", "fields", "cookies", "unread", "methods",
  "action", "kind", "allow_asns", "allow_networks", "decoy", "mode", "description"]);
const ACTION = new Set(["challenge_at", "block_at", "limits", "min_trust", "below_trust", "weights", "disabled",
  "forbidden_fields", "failure_statuses", "fetches_urls", "key_values", "description"]);
const LIMIT = new Set(["name", "by", "outcome", "max", "window", "verdict", "flag_ttl", "min_failure_ratio",
  "surge_factor", "baseline_windows", "passable", "distinct", "confirmed_by", "min_unconfirmed_ratio", "min_distinct",
  "spare", "assets_as_one", "people_only", "description"]);
const SPARE = new Set(["within", "outcome", "min_trust"]);
const CAUGHT_ELSEWHERE = new Set(["verdict", "ttl"]);
const REPEAT_FLAGS = new Set(["factor", "window", "max_ttl", "description"]);
export const REPEAT_MAX = 7 * 86400;
// How long the store keeps a catch that sites share. Every site writes with this one window, so a site with a short ttl
// never prunes a mark that another still wants; each applies its own ttl when it reads.
export const CAUGHT_RETENTION = 7 * 86400;
const KNOWN_PATHS = new Set(["hosts", "paths", "description"]);
// The prefix lengths a network block may have: the narrowest is what counts as one sender anyway (see networkKey).
const NETWORK_PREFIXES = { ipv4: [8, 32], ipv6: [16, 64] };
const KEY = new Set(["prefix_of", "digits", "normalize", "description"]);
const NORMALIZE = ["text", "digits"];
const CHALLENGE = new Set(["difficulty", "token_ttl", "pass_ttl", "max_uses", "provider"]);
const PROVIDER = new Set(["name", "site_key", "hosts", "size", "min_score", "send_ip", "timeout", "allow_puzzle",
  "test_keys", "max_checks_per_client_minute", "max_checks_per_minute", "max_concurrent_checks"]);
// The sizes each provider that ships with Oluso can show its widget in. Another provider takes any of them.
const SIZES = dict([["turnstile", ["normal", "flexible", "compact"]], ["hcaptcha", ["normal", "compact"]],
  ["recaptcha_v2", ["normal", "compact", "invisible"]], ["recaptcha_v3", []]]);
const ANY_SIZE = ["normal", "flexible", "compact", "invisible"];
const MAX_CONCURRENT_CHECKS = 64; // the most a policy can ask for
const SITE_KEY = /^[A-Za-z0-9._-]{1,200}$/;
const PARAM = regex(String.raw`\{[a-z_][a-z0-9_]*\}`, IGNORECASE);

export class PolicyError extends Error {
  constructor(message) {
    super(message);
    this.name = "PolicyError";
  }
}

export function severity(verdict) { return VERDICTS.indexOf(verdict); }

/** Every decimal digit in a value, as ASCII and in order, without leading zeros: +1 (268) 555-0100 gives 12685550100,
 * and so do the same digits written in another script. Leading zeros go, so an international number written 0044 reads
 * like +44. */
function asciiDigits(value) { return stripStart(decimalDigits(value), "0"); }

/** A key's value as Oluso compares it: NFKC, trimmed, and lowercase, so SAVE10 and " save10 " are one code. A digits
 * key keeps only its digits, so +44 7700 900123 and 447700900123 are one number. An empty string for a value that isn't
 * text or a whole number. */
export function keyValue(value, normalize = "text") {
  if (typeof value !== "string" && !isInt(value)) return "";
  const text = strip(nfkc(head(str(value), MAX_KEY_VALUE))).toLowerCase();
  return normalize === "digits" ? asciiDigits(text) : text;
}

/** The first digits of a value, for a prefix key: +1 (268) 555-0100 starts 1268. Empty when the value has too few. */
export function keyDigits(value, digits) {
  const found = asciiDigits(value);
  return found.length >= digits ? found.slice(0, digits) : "";
}

/** One limit of an action, or of every action. */
export class Limit {
  constructor(fields) { Object.assign(this, fields); }

  /** Whom the limit counts: ip, fingerprint, target, session, all, or a key the policy declares. */
  get subject() { return COMPOUND[this.by]?.[0] ?? this.by; }

  /** The distinct values counted per subject, or an empty string when the limit counts only requests. */
  get member() { return this.distinct_of || (COMPOUND[this.by]?.[1] ?? ""); }

  /** Counts distinct values (addresses, records, fingerprints, clients, accounts, sessions, or a key's values), not
   * requests. With min_distinct it counts requests, and the values have a counter beside it. */
  get distinct() { return Boolean(this.member) && !this.min_distinct; }
}

const prefixes = new Map(), patterns = new Map();

function remembered(cache, key, make) {
  let value = cache.get(key);
  if (value === undefined) {
    if (cache.size >= 1024) cache.clear();
    cache.set(key, value = make());
  }
  return value;
}

export function canonicalPrefix(pathPrefix) {
  return pathPrefix ? remembered(prefixes, pathPrefix, () => stripEnd(canonicalPath(pathPrefix), "/")) : "";
}

// One path segment as a client wrote it, with no encoded or bare separator inside it.
const LITERAL_SEGMENT = String.raw`(?:(?!%(?:25)*(?i:2f|5c))[^/\\])+`;

/** The source of a pattern for a path prefix with {name} segments, each standing for one path segment. */
function paramSource(prefix, literal = false) {
  return PARAM.split(prefix).map(escapeRegex).join(literal ? LITERAL_SEGMENT : "[^/]+");
}

function paramPattern(prefix, literal = false) {
  return remembered(patterns, `${literal}${prefix}`, () => regex(paramSource(prefix, literal)));
}

const withoutParams = (path, stand) => PARAM.sub(() => stand, path);
const hasParams = (path) => PARAM.search(path) !== null;

// A folder that only names a version, so an ending can leave it out: api/token also finds /api/v1/token.
const VERSION_FOLDER = /\/v[0-9]{1,3}(?:\.[0-9]{1,3})?(?=\/)/g;
// A last segment with one extension, so login also finds /login.php. Any extension will do, because some frameworks
// take whatever follows the dot as a format: with a list, /login.xyz would reach the form and miss the route.
const EXTENSION = /(\/[^/.]+)\.[^/.]+$/;
// A script's file name, which can have more path after it.
const SCRIPT = /\.(?:php[0-9]?|phtml|aspx?|ashx|jspx?|jsf|cfm|cgi|pl|py|do|action|html?|json)(?=\/|$)/;
// What can follow the last segment without making it another path: whitespace, any other control character, and the
// slash. $ in a regular expression also matches before a final newline, so Django and WordPress's REST API take
// /login%0a for /login.
const AFTER_PATH = String.fromCharCode(...Array(0x21).keys()) + "\x7f/";

/** The ways to write a path that an ending in path_ends is compared with: as it is, without the characters of
 * AFTER_PATH at its end, each without version folders, and each of those without the file extension. A server runs a
 * script whatever follows its name, so /login.php/x is /login.php too.
 *
 * Only an ending needs the second. Every other route matches the start of a path, whatever follows. */
function pagesOf(path) {
  const out = [], spellings = [path, stripEnd(path, AFTER_PATH)];
  for (const whole of new Set([...spellings, ...spellings.map((spelling) => spelling.replace(VERSION_FOLDER, ""))])) {
    out.push(whole, whole.replace(EXTENSION, "$1"));
    const script = SCRIPT.exec(whole);
    if (script) out.push(whole.slice(0, script.index + script[0].length), whole.slice(0, script.index));
  }
  return out;
}

/** A host name, or *.example.com for every name under example.com (and not example.com itself). */
export function hostMatches(pattern, host) {
  if (pattern.startsWith("*.")) return host.endsWith(pattern.slice(1)) && host.length > pattern.length - 1;
  return host === pattern;
}

function inAny(ip, networks) {
  const address = networks.length ? parseAddress(ip) : null;
  return address !== null && networks.some((network) => address.in(network));
}

export class Route {
  constructor(fields) {
    Object.assign(this, { action: "default", hosts: [], path_prefix: "", path_ends: [], fields: [], cookies: [],
      unread: false, methods: [], kind: "human", allow_asns: [], allow_networks: [], decoy: false, mode: null },
    fields);
  }

  get canonical_prefix() { return canonicalPrefix(this.path_prefix); }

  /** path is the reading of the request's path to match: canonical_path unless another is given. */
  /** method, when given, is the one method to match, for reading a request as the method its override names. */
  matches(req, path = req.canonical_path, anyHost = false, method = null) {
    if (!anyHost && this.hosts.length && !this.hosts.some((h) => hostMatches(h, req.host))) return false;
    // Some frameworks run a GET as the POST that X-HTTP-Method-Override names, so either method matches. An override
    // to GET or HEAD doesn't make a POST a reader here, since a server that ignores the header runs the POST;
    // Policy.routeFor reads it as the override separately.
    const override = ["GET", "HEAD"].includes(req.method_override) ? "" : req.method_override;
    if (method !== null) {
      if (this.methods.length && !this.methods.includes(method)) return false;
    } else if (this.methods.length && !this.methods.includes(req.method)
      && !(override && this.methods.includes(override))) {
      return false;
    }
    if (this.path_ends.length && !this.ending(path)) return false;
    if (hasParams(this.path_prefix) ? paramPattern(this.canonical_prefix).match(path) === null
      : !path.startsWith(this.canonical_prefix)) return false;
    if (this.cookies.length && !this.#sendsACookie(req)) return false;
    return (!this.fields.length || this.#carriesAField(req)) && (!this.unread || outOfReach(req));
  }

  /** The name alone, since Oluso can't tell a real session from a made-up one. An empty value is no session. */
  #sendsACookie(req) {
    const sent = req.cookies().filter(([, value]) => value).map(([name]) => name.toLowerCase());
    return this.cookies.some((want) => sent.some(
      (name) => (want.endsWith("*") ? name.startsWith(want.slice(0, -1)) : name === want)));
  }

  /** However much padding is around the field. A body Oluso wasn't given, or can't read, carries none, because some
   * clients can't pass one on; a route with unread takes those. */
  #carriesAField(req) {
    // As fieldNames divides them, but all at once, because a padded body can hold 100,000 names.
    const sent = new Set(squash(req.every_name).split(FIELD_SPLIT));
    return this.fields.some((name) => sent.has(name));
  }

  /** Whether this route, which has path_ends, comes before one that has none. It does when its own path_prefix names
   * as much of the path or more, so a sign-in under /api/ can be told from the rest of a route for /api/. A decoy
   * always comes first. */
  goesBefore(named) {
    return !named.decoy && this.canonical_prefix !== ""
      && this.canonical_prefix.startsWith(named.canonical_prefix);
  }

  /** The first of path_ends that the path ends with, on whole segments, or an empty string. Without the /* of one that
   * has it, since what comes after the ending isn't a path the policy names. */
  ending(path) {
    const pages = pagesOf(path);
    for (const given of this.path_ends) {
      const under = given.endsWith("/*"), end = under ? given.slice(0, -2) : given, whole = end.startsWith("/");
      const found = under
        ? (page) => (whole ? `${page}/`.startsWith(`${end}/`) : `${page}/`.includes(`/${end}/`))
        : (page) => (whole ? page === end : page.endsWith(`/${end}`));
      if (pages.some(found)) return end;
    }
    return "";
  }

  /** The part of the request's path that the policy names, in canonical form: the path_prefix, and the ending that
   * matched. A scanner list's entry inside it is the site's own path. */
  declared(req) {
    if (!this.path_ends.length) return this.canonical_prefix;
    const ending = this.ending(req.canonical_path) || this.ending(req.segment_path);
    return `${this.canonical_prefix}/${stripStart(ending, "/")}`;
  }

  /** True when the raw path, give or take a trailing slash, starts with the prefix as the policy wrote it. False for a
   * request that matches only once canonical_path has respelled its path. */
  matchesLiterally(req) {
    if (hasParams(this.path_prefix)) {
      const literal = paramPattern(this.path_prefix, true);
      return literal.match(req.path) !== null || literal.match(req.path + "/") !== null;
    }
    return (req.path + "/").startsWith(this.path_prefix);
  }

  sourceAllowed(ip, asn) {
    if (!this.allow_asns.length && !this.allow_networks.length) return true;
    return asn !== null && this.allow_asns.includes(Number(asn)) || inAny(ip, this.allow_networks);
  }
}

const DEFAULT_ROUTE = new Route({ name: "default" });

/** The challenge a person's browser answers to pass a challenge verdict: a proof of work, or a provider's. */
const CHALLENGE_DEFAULTS = {
  difficulty: 16, // leading zero bits; each doubles the work
  token_ttl: 300,
  pass_ttl: 1800,
  max_uses: 30, // challenged requests one pass lets through, so a solved pass can't carry a long attack
  provider: null };

/** The outside service that judges a challenged visitor in place of the puzzle. See providers.js. */
const PROVIDER_DEFAULTS = {
  size: "normal",
  min_score: 0.5, // reCAPTCHA v3
  send_ip: false, // tell the provider the visitor's address
  timeout: 5, // seconds to wait for the provider
  allow_puzzle: false, // hand API clients the puzzle too, which makes it the way in for anyone
  test_keys: false, // accept the provider's published test secret, which lets anyone through
  max_checks_per_client_minute: 10, // answers from one client that Oluso asks the provider about
  max_checks_per_minute: 60, // the same for one network, against a sender that keeps changing its client
  max_concurrent_checks: 8 }; // calls to the provider at once, in one process

/** The paths some hosts have. A path is matched whole, with {name} for one segment, and one ending in /* also covers
 * everything under it. */
class KnownPaths {
  constructor(hosts, paths) {
    this.hosts = hosts;
    this.paths = paths.map(([path]) => path); // in canonical form
    this.exact = new Set(paths.filter(([path, under]) => !under && !hasParams(path)).map(([path]) => path));
    const sources = paths.filter(([path, under]) => under || hasParams(path))
      .map(([path, under]) => paramSource(path) + (under ? "(?:/.*)?" : ""));
    this.pattern = sources.length ? regex(sources.join("|"), DOTALL) : null;
  }

  covers(host) { return !this.hosts.length || this.hosts.some((h) => hostMatches(h, host)); }

  has(path) { return this.exact.has(path) || (this.pattern !== null && this.pattern.fullmatch(path) !== null); }

  /** True when the list has a path that a route with this prefix could match. */
  leadsTo(prefix) {
    const plain = withoutParams(prefix, "{}");
    return this.has(plain || "/") || this.paths.some((path) => withoutParams(path, "{}").startsWith(plain));
  }
}

export class Policy {
  #successWindows;

  constructor(fields) { Object.assign(this, fields); }

  /** The outcomes that a limit's spare looks for, and how long to remember each per address. */
  get success_windows() {
    if (!this.#successWindows) {
      this.#successWindows = dict();
      for (const { spare } of this.everyLimit()) {
        if (spare?.within) {
          this.#successWindows[spare.outcome] = Math.max(spare.within, this.#successWindows[spare.outcome] ?? 0);
        }
      }
    }
    return this.#successWindows;
  }

  everyLimit() {
    return [...this.global_limits, ...Object.values(this.actions).flatMap((config) => config.limits)];
  }

  /** False when the policy lists the paths of the request's site and this isn't one of them. Either reading of the path
   * will do (see routeFor): here the laxer one is right, because an app that splits before it decodes does have
   * /files/a%2fb. With a dot segment only the canonical reading counts, since /orders/..%2fadmin would pass for an
   * order while an app that decodes first serves /admin.
   *
   * Only a host the policy names in full can go without a list. The sender picks the Host header, so a name that fits
   * just a wildcard is held to the lists for hosts under it, and any other name to every list. */
  knowsPath(req) {
    if (!this.known_paths.length) return true;
    let lists = this.known_paths.filter((known) => known.covers(req.host));
    if (!lists.length) {
      if (this.known_hosts.has(req.host)) return true;
      const wildcards = this.#wildcardsFor(req.host);
      lists = this.known_paths.filter((known) => wildcards.some((w) => known.hosts.some((h) => hostMatches(w, h))));
      if (!lists.length) lists = this.known_paths;
    }
    const paths = hasDotSegments(req.path) ? [req.canonical_path] : [req.canonical_path, req.segment_path];
    return lists.some((known) => paths.some((path) => known.has(path)));
  }

  #wildcardsFor(host) { return [...this.known_hosts].filter((h) => h.startsWith("*.") && hostMatches(h, host)); }

  /** Every outcome an app can report: failure, success, not_found, and the ones the policy declares. */
  get outcome_names() { return [...REPORTED, ...Object.keys(this.outcomes)]; }

  /** What counters and flags are scoped to. A host the policy names (in hosts or a route's hosts) is its own site.
   * Every other host shares one, and so does every host when the policy names none, because an app that answers any
   * Host name would otherwise let a sender reset every counter by changing the header. */
  site(req) {
    if (!this.known_hosts.size) return "*";
    if (this.known_hosts.has(req.host)) return req.host;
    // A *.example.com pattern is one site, so inventing subdomains can't reset a counter.
    const covering = this.#wildcardsFor(req.host);
    return covering.length ? covering.reduce((best, h) => (h.length > best.length ? h : best)) : "*other";
  }

  /** Things that load but are often mistakes, as `python -m oluso check` prints them. ruleKeys names the keys that a
   * rule pack's custom rules read. */
  warnings(ruleKeys = []) {
    const out = [];
    for (const route of this.routes) {
      if (!(route.action in this.actions)) {
        out.push(`route ${route.name}: action ${route.action} has no settings of its own, so it uses default's; check `
          + "the spelling");
      }
      const lists = this.known_paths.filter((known) => !route.hosts.length || !known.hosts.length
        || route.hosts.some((h) => known.covers(h) || known.hosts.includes(h)));
      if (lists.length && route.kind === "human" && !route.decoy
          && !lists.some((known) => known.leadsTo(route.canonical_prefix))) {
        out.push(`route ${route.name}: known_paths has no path under ${route.path_prefix}, so requests to it get `
          + "unknown_path");
      }
    }
    for (const host of sortedText([...this.known_hosts].filter((h) => h.startsWith("*.")))) {
      if (this.known_paths.length
          && !this.known_paths.some((known) => known.covers(host) || known.hosts.includes(host))) {
        out.push(`known_paths: no list covers all of ${host}, so a name under it with no list of its own is held to `
          + "other sites' lists; add a list for it, or name in hosts each site that has none");
      }
    }
    const shared = this.caught_elsewhere;
    if (shared) {
      if (shared.verdict !== "challenge") {
        out.push(`caught_elsewhere: a ${shared.verdict} can't be passed, so one caught device shuts out everyone `
          + "behind its address on every other site; a challenge lets them through");
      }
      if (!this.known_hosts.size) {
        out.push("caught_elsewhere: the policy names no hosts, so everything is one site; list each site in hosts");
      }
    }
    const limits = this.everyLimit();
    const used = new Set([...limits.flatMap((limit) => [limit.subject, limit.member]),
      ...Object.values(this.actions).flatMap((config) => Object.keys(config.key_values)), ...ruleKeys]);
    for (const key of [...used]) if (this.keys[key]?.prefix_of) used.add(this.keys[key].prefix_of);
    for (const key of Object.keys(this.keys)) {
      if (!used.has(key)) out.push(`key ${key}: no limit or key_values uses it`);
    }
    for (const limit of limits) {
      const spec = this.keys[limit.subject], passable = limit.verdict === "challenge" && limit.passable;
      if (spec?.prefix_of && !passable) {
        out.push(`limit ${limit.name}: anyone can trip a limit on ${limit.subject} for everyone whose `
          + `${spec.prefix_of} shares those digits; make it a challenge with passable true`);
      }
      if ((limit.subject === "ip_network" || limit.spare) && !passable) {
        const whom = limit.subject === "ip_network" ? "everyone in a network block"
          : "every client it doesn't spare, new customers included";
        out.push(`limit ${limit.name}: it stops ${whom}; make it a challenge with passable true`);
      }
    }
    const counted = new Set(limits.flatMap((l) => [l.outcome, l.confirmed_by, l.spare?.outcome]));
    for (const outcome of Object.keys(this.outcomes)) {
      if (!counted.has(outcome)) out.push(`outcome ${outcome}: no limit counts it or is confirmed by it`);
    }
    const provider = this.challenge.provider;
    if (provider && !(provider.name in SIZES)) {
      out.push(`challenge.provider: ${provider.name} doesn't ship with Oluso, so list it in the CHALLENGE_PROVIDERS `
        + "setting; without it, Oluso won't start");
    }
    if (provider?.test_keys) {
      out.push("challenge.provider: test_keys accepts the provider's published test secret, which lets anyone through. "
        + "Use it for tests only");
    }
    return out;
  }

  knowsHost(host) { return [...this.known_hosts].some((h) => hostMatches(h, host)); }

  isTrusted(ip) { return Boolean(ip) && inAny(ip, this.trusted_networks); }

  /** The first route the request matches. A path with an encoded / or \ inside a segment reads two ways: decoded, as
   * most frameworks route it, and split first, as raw-path routers do (see segmentPath). When the two readings reach
   * different routes, the request gets the stricter, so the sender can't pick the laxer one. A route with path_ends
   * goes by what a path looks like, so one that names the path in either reading comes before it. With a dot segment
   * it has to be the stricter one or a decoy, since /checkout%2f..%2flogin would pass for a checkout while an app that
   * decodes first serves /login. */
  routeFor(req) {
    // A POST whose X-HTTP-Method-Override names GET or HEAD gets the POST's route here. readings has the read's too.
    return this.#pick(req);
  }

  /** The routes a request reaches: one, or two for a POST whose X-HTTP-Method-Override names GET or HEAD when the
   * read reaches another route. A server that ignores the header runs the POST, and one that honors it runs the read,
   * so the engine judges the request under both and the stricter decision stands. */
  readings(req) {
    const best = this.#pick(req);
    if (["GET", "HEAD"].includes(req.method_override) && !["GET", "HEAD"].includes(req.method)) {
      const read = this.#pick(req, req.method_override);
      if (read !== best) return [best, read];
    }
    return [best];
  }

  #pick(req, method = null) {
    let picks = [...new Set([req.canonical_path, req.segment_path])].map((path) => this.#routeOn(req, path, method));
    const named = picks.filter((route) => route !== DEFAULT_ROUTE && !route.path_ends.length);
    if (named.length && (named.some((route) => route.decoy) || !hasDotSegments(req.path))) {
      picks = picks.filter((route) => !route.path_ends.length || named.every((other) => route.goesBefore(other)));
    }
    // Of equals, a route a reading matched beats the default one, and then the first reading wins.
    return greatest(picks, (route) => [...this.#strictness(route), route !== DEFAULT_ROUTE]);
  }

  #routeOn(req, path, method = null) {
    const named = this.#first(this.routes.filter((route) => !route.path_ends.length), req, path, method);
    const guesses = this.routes.filter((route) => route.path_ends.length && (!named || route.goesBefore(named)));
    return this.#first(guesses, req, path, method) ?? named ?? DEFAULT_ROUTE;
  }

  #first(routes, req, path, method = null) {
    const found = routes.find((route) => route.matches(req, path, false, method));
    if (found) return found;
    // A host no route covers still gets a route its path matches, because one app often answers many names and the
    // sender picks the Host header: changing it mustn't dodge a sign-in limit or a machine route's network list. Of
    // several matches the sender gets the one that stops the most, and a route's own shadow mode stays on the hosts it
    // names. A decoy stays on its hosts when the policy names this host too, since a path one host doesn't serve can be
    // real on another.
    const known = this.knowsHost(req.host);
    const matches = routes.filter((route) => route.hosts.length && !(route.decoy && known)
      && route.matches(req, path, true, method));
    if (!matches.length) return null;
    const best = greatest(matches, (route) => this.#strictness(route));
    return best.mode === "shadow" ? new Route({ ...best, mode: null }) : best;
  }

  #strictness(route) {
    const config = this.action(route.action);
    return [(route.mode || this.mode) === "enforce", route.allow_asns.length + route.allow_networks.length > 0,
      route.kind !== "machine", -config.block_at, -config.challenge_at];
  }

  action(name) { return this.actions[name] ?? this.actions.default; }
}

// Reading a policy

const listed = (value) => value.join(", ");
const refuse = (message) => { throw new PolicyError(message); };

function hostsOf(data, where) {
  const value = get(data, "hosts", []);
  if (!Array.isArray(value) || !value.every((h) => typeof h === "string" && strip(h))) {
    refuse(`${where}: hosts must be a list of host names`);
  }
  const hosts = value.map((h) => stripEnd(strip(h).toLowerCase(), "."));
  for (const host of hosts) {
    if (host.includes("*") && !(host.startsWith("*.") && !host.slice(1).includes("*") && host.length > 2)) {
      refuse(`${where}: hosts can use * only as a whole first label, as in *.example.com: ${host}`);
    }
  }
  return hosts;
}

function checkKeys(data, allowed, where) {
  const unknown = sortedText(keysOf(data).filter((key) => !allowed.has(key)));
  if (unknown.length) refuse(`${where}: unknown field ${listed(unknown)}`);
}

function whole(value, low, high = 2 ** 31) { return isInt(value) && value >= low && value <= high; }

const between = (value, low, high) => isNumberOrBool(value) && value >= low && value <= high;

function readLimit(data, where, keys, outcomes) {
  if (!isDict(data)) refuse(`${where}: a limit is an object`);
  checkKeys(data, LIMIT, where);
  const name = get(data, "name");
  if (typeof name !== "string" || !name || name.includes("|")) {
    refuse(`${where}: limit name is required and can't contain |`);
  }
  const no = (message) => refuse(`${where} ${name}: ${message}`);
  const subjects = [...LIMIT_BY, ...Object.keys(keys)], by = get(data, "by");
  if (!subjects.includes(by)) no(`by must be one of ${listed(subjects)}`);
  const distinct = get(data, "distinct", "") || "";
  if (distinct) {
    const members = [...MEMBERS, ...Object.keys(keys)];
    if (by in COMPOUND) {
      no(`${by} already names what it counts; write it as by and distinct, or leave distinct out`);
    }
    if (!members.includes(distinct)) no(`distinct must be one of ${listed(members)}`);
    if (distinct === by) no("distinct must name something other than by");
  }
  const outcome = get(data, "outcome", "any"), allowed = [...OUTCOMES, ...Object.keys(outcomes)];
  if (!allowed.includes(outcome)) no(`outcome must be one of ${listed(allowed)}`);
  const verdict = get(data, "verdict", "challenge");
  if (!VERDICTS.slice(1).includes(verdict)) no("verdict must be challenge, hold, or block");
  for (const key of ["max", "window"]) {
    if (!isIntOrBool(get(data, key)) || data[key] < 1) no(`${key} must be a whole number above 0`);
  }
  const flagTtl = get(data, "flag_ttl", 0);
  if (!isIntOrBool(flagTtl) || flagTtl < 0) no("flag_ttl must be a whole number of seconds");
  const ratio = get(data, "min_failure_ratio", 0);
  if (!between(ratio, 0, 1)) no("min_failure_ratio must be between 0 and 1");
  if (Number(ratio) && outcome === "any") no("min_failure_ratio needs outcome failure or not_found");
  const surge = get(data, "surge_factor", 0);
  if (!isNumberOrBool(surge) || typeof surge === "boolean" || (Number(surge) && surge < 1)) {
    no("surge_factor must be 1 or more");
  }
  const windows = get(data, "baseline_windows", 24);
  if (!isInt(windows) || windows < 2) no("baseline_windows must be a whole number, 2 or more");
  const passable = get(data, "passable", false);
  if (typeof passable !== "boolean") no("passable must be true or false");
  if (passable && verdict !== "challenge") no("only a challenge can be passable");
  if (Number(surge) && by !== "all") {
    no("a surge limit compares the whole endpoint with its usual rate, so by must be all");
  }
  if (Number(surge) && distinct) no("a surge limit counts requests, so it can't count distinct values");
  const confirmed = get(data, "confirmed_by", "") || "";
  if (confirmed) {
    if (!has(outcomes, confirmed)) no("confirmed_by must be an outcome the policy declares in outcomes");
    if (outcome !== "any") no("a confirmed_by limit counts every attempt, so outcome must be any");
    if (distinct || by in COMPOUND) no("a confirmed_by limit counts attempts, not distinct values");
    if (Number(ratio) || Number(surge)) {
      no("a confirmed_by limit takes min_unconfirmed_ratio, not min_failure_ratio or surge_factor");
    }
  }
  const unconfirmed = get(data, "min_unconfirmed_ratio", 0);
  if (typeof unconfirmed === "boolean" || !between(unconfirmed, 0, 1)) {
    no("min_unconfirmed_ratio must be between 0 and 1");
  }
  if (Number(unconfirmed) && !confirmed) no("min_unconfirmed_ratio needs confirmed_by");
  const least = get(data, "min_distinct", 0);
  if (has(data, "min_distinct")) {
    if (!isInt(least) || least < 2) no("min_distinct must be a whole number, 2 or more");
    if (!distinct && !(by in COMPOUND)) no("min_distinct needs distinct, to say what it counts");
  }
  const spare = has(data, "spare") ? readSpare(data.spare, `${where} ${name}`, outcomes) : null;
  if (spare && by !== "all") no("spare is for a limit that stops every client, so by must be all");
  const assets = get(data, "assets_as_one", 0);
  if (has(data, "assets_as_one")) {
    if (!whole(assets, 2)) no("assets_as_one must be a whole number, 2 or more");
    if (outcome !== "any" || distinct || by in COMPOUND || confirmed || Number(surge)) {
      no("assets_as_one is for a limit that counts requests, so it can't go with outcome, distinct, confirmed_by, or "
        + "surge_factor");
    }
  }
  const people = get(data, "people_only", false);
  if (typeof people !== "boolean") no("people_only must be true or false");
  return new Limit({ name, by, max: Number(data.max), window: Number(data.window), outcome, verdict,
    flag_ttl: Number(flagTtl), min_failure_ratio: Number(ratio), surge_factor: Number(surge),
    baseline_windows: Number(windows), passable, distinct_of: distinct, confirmed_by: confirmed,
    min_unconfirmed_ratio: Number(unconfirmed), min_distinct: Number(least), spare, assets_as_one: Number(assets),
    people_only: people });
}

function readSpare(data, where, outcomes) {
  if (!isDict(data)) refuse(`${where}: spare is an object`);
  checkKeys(data, SPARE, `${where}: spare`);
  if (!has(data, "within") && !has(data, "min_trust")) refuse(`${where}: spare needs within, min_trust, or both`);
  if (has(data, "within") && !whole(data.within, 1)) {
    refuse(`${where}: spare.within must be a whole number of seconds above 0`);
  }
  if (has(data, "min_trust") && !whole(data.min_trust, 1, 5)) {
    refuse(`${where}: spare.min_trust must be a trust tier from 1 to 5`);
  }
  const outcome = get(data, "outcome", "success");
  if (has(data, "outcome") && !has(data, "within")) {
    refuse(`${where}: spare.outcome needs within, to say how recent it must be`);
  }
  if (outcome !== "success" && get(outcomes, outcome) !== "success") {
    refuse(`${where}: spare.outcome must be success, or an outcome the policy declares as a success`);
  }
  return { within: Number(get(data, "within", 0)), outcome, min_trust: Number(get(data, "min_trust", 0)) };
}

function readCaughtElsewhere(data) {
  if (!isDict(data)) refuse("caught_elsewhere must be an object, {} for the defaults");
  checkKeys(data, CAUGHT_ELSEWHERE, "caught_elsewhere");
  const verdict = get(data, "verdict", "challenge"), ttl = get(data, "ttl", 86400);
  if (!VERDICTS.slice(1).includes(verdict)) refuse("caught_elsewhere.verdict must be challenge, hold, or block");
  if (!whole(ttl, 1, CAUGHT_RETENTION)) {
    refuse(`caught_elsewhere.ttl must be a whole number of seconds from 1 to ${CAUGHT_RETENTION}`);
  }
  return { verdict, ttl: Number(ttl) };
}

/** How much longer an address's flag lasts when it comes back. A flag set within window of the last one that ran out
 * on the same address lasts factor times longer than the one before, up to max_ttl. factor 1 turns it off. */
function readRepeatFlags(data) {
  if (!isDict(data)) refuse("repeat_flags must be an object, {} for the defaults");
  checkKeys(data, REPEAT_FLAGS, "repeat_flags");
  const values = { factor: get(data, "factor", 4), window: get(data, "window", 86400),
    max_ttl: get(data, "max_ttl", 86400) };
  if (!whole(values.factor, 1, 16)) refuse("repeat_flags.factor must be a whole number from 1 to 16 (1 turns it off)");
  for (const name of ["window", "max_ttl"]) {
    if (!whole(values[name], 1, REPEAT_MAX)) {
      refuse(`repeat_flags.${name} must be a whole number of seconds from 1 to ${REPEAT_MAX}`);
    }
  }
  return { factor: Number(values.factor), window: Number(values.window), max_ttl: Number(values.max_ttl) };
}

function readNetworkPrefixes(data) {
  if (!isDict(data)) refuse("network_prefixes must be an object");
  checkKeys(data, new Set(Object.keys(NETWORK_PREFIXES)), "network_prefixes");
  const values = { ipv4: get(data, "ipv4", 24), ipv6: get(data, "ipv6", 48) };
  for (const [name, [low, high]] of Object.entries(NETWORK_PREFIXES)) {
    if (!whole(values[name], low, high)) {
      refuse(`network_prefixes.${name} must be a whole number from ${low} to ${high}`);
    }
  }
  return [Number(values.ipv4), Number(values.ipv6)];
}

/** One path of a list in canonical form, and whether it covers everything under it too. */
function readKnownPath(path, where) {
  if (typeof path !== "string" || !path.startsWith("/")) {
    refuse(`${where}: ${repr(path)} must be a path that starts with /`);
  }
  const under = path.endsWith("/*"), given = under ? path.slice(0, -2) : path;
  if (/[*{}?#]/.test(withoutParams(given, ""))) {
    refuse(`${where}: ${path} can use {name} for a segment and /* at the end, and no query string`);
  }
  const canonical = canonicalPath(given);
  if (under && canonical === "/") refuse(`${where}: ${path} covers every path, so the list would do nothing`);
  return [canonical, under];
}

function readKnownPaths(value, knownHosts) {
  if (!Array.isArray(value)) {
    refuse("known_paths must be a list of objects with paths, and hosts when they differ by host");
  }
  return value.map((item, i) => {
    const where = `known_paths[${i}]`;
    if (!isDict(item)) refuse(`${where}: an entry is an object`);
    checkKeys(item, KNOWN_PATHS, where);
    const hosts = hostsOf(item, where);
    for (const host of hosts) {
      if (!knownHosts.has(host) && ![...knownHosts].some((h) => hostMatches(h, host))) {
        refuse(`${where}: ${host} isn't in the policy's hosts or a route's hosts`);
      }
    }
    const paths = get(item, "paths");
    if (!Array.isArray(paths) || !paths.length) refuse(`${where}: paths must be a list of paths`);
    return new KnownPaths(hosts, paths.map((path) => readKnownPath(path, where)));
  });
}

function readNetworks(value, where) {
  try {
    return iterate(value).map((n) => parseNetwork(n));
  } catch (error) {
    return refuse(`${where} has a bad network (${error.message})`);
  }
}

function readPathEnds(value, where) {
  if (!Array.isArray(value) || !value.length) {
    refuse(`${where}: path_ends must be a list of path endings, such as login or oauth/token`);
  }
  return value.map((item) => {
    const text = typeof item === "string", rest = text && item.endsWith("/*") ? "/*" : "";
    const end = rest ? item.slice(0, -2) : item, whole = text ? canonicalPath(end) : "/";
    if (whole === "/" || /[*{}?#]/.test(end)) {
      refuse(`${where}: path_ends holds ${repr(item)}; an ending is one or more path segments, such as login or `
        + "oauth/token. /login is that whole path, and login/* takes what follows it too");
    }
    return (end.startsWith("/") ? whole : whole.slice(1)) + rest;
  });
}

function readFields(data, where) {
  const value = data.fields;
  if (!Array.isArray(value) || !value.length || !value.every((n) => typeof n === "string" && squash(n))) {
    refuse(`${where}: fields must be a list of field names, such as password`);
  }
  if (!has(data, "path_ends")) {
    refuse(`${where}: fields goes with path_ends; a route that names its path takes every request there, or a sender `
      + "could leave the route by renaming a field");
  }
  return value.map(squash);
}

function readCookies(value, where) {
  if (!Array.isArray(value) || !value.length || !value.every((n) => typeof n === "string" && n)) {
    refuse(`${where}: cookies must be a list of cookie names, such as sessionid`);
  }
  if (value.some((name) => name.slice(0, -1).includes("*") || name === "*")) {
    refuse(`${where}: cookies can use * only at the end of a name, as in wordpress_logged_in_*`);
  }
  return value.map((name) => name.toLowerCase());
}

function readUnread(data, where) {
  if (typeof data.unread !== "boolean") refuse(`${where}: unread must be true or false`);
  if (data.unread && !has(data, "path_ends")) {
    refuse(`${where}: unread goes with path_ends; a route that names its path takes every request there, or a sender `
      + "could leave the route by padding a body");
  }
  return data.unread;
}

function readRoute(data, index) {
  const where = `routes[${index}]`;
  if (!isDict(data)) refuse(`${where}: a route is an object`);
  checkKeys(data, ROUTE, where);
  if (typeof get(data, "name") !== "string" || !data.name) refuse(`${where}: name is required`);
  const kind = get(data, "kind", "human");
  if (kind !== "human" && kind !== "machine") refuse(`${where}: kind must be human or machine`);
  const mode = get(data, "mode", null);
  if (![null, "shadow", "enforce"].includes(mode)) refuse(`${where}: mode must be shadow or enforce`);
  const networks = readNetworks(get(data, "allow_networks", []), `${where}: allow_networks`);
  let asns;
  try {
    asns = iterate(get(data, "allow_asns", [])).map(toInt);
  } catch {
    refuse(`${where}: allow_asns must be numbers`);
  }
  return new Route({ name: data.name, action: get(data, "action", "default"), hosts: hostsOf(data, where),
    path_prefix: get(data, "path_prefix", ""),
    path_ends: has(data, "path_ends") ? readPathEnds(data.path_ends, where) : [],
    fields: has(data, "fields") ? readFields(data, where) : [],
    cookies: has(data, "cookies") ? readCookies(data.cookies, where) : [],
    unread: has(data, "unread") ? readUnread(data, where) : false,
    methods: iterate(get(data, "methods", [])).map((m) => m.toUpperCase()),
    kind, allow_asns: asns, allow_networks: networks, decoy: Boolean(get(data, "decoy", false)), mode });
}

function readAction(name, data, base, keys, outcomes) {
  const where = `actions.${name}`;
  if (!isDict(data)) refuse(`${where}: an action is an object`);
  checkKeys(data, ACTION, where);
  const config = { ...(base ?? {
    challenge_at: 60, block_at: 100, limits: [], min_trust: 0, below_trust: "hold", weights: dict(), disabled: [],
    forbidden_fields: [],
    failure_statuses: null, // null: the policy's
    fetches_urls: false, // the server fetches URLs this action is sent, so internal URLs are attacks
    key_values: dict(), // the only values a key may take here
  }), name };
  for (const key of ["challenge_at", "block_at"]) {
    if (!has(data, key)) continue;
    if (!whole(data[key], 0)) refuse(`${where}: ${key} must be a whole number`);
    config[key] = Number(data[key]);
  }
  if (has(data, "min_trust")) {
    if (!whole(data.min_trust, 0, 5)) refuse(`${where}: min_trust must be a trust tier from 0 to 5`);
    config.min_trust = Number(data.min_trust);
  }
  if (has(data, "below_trust")) {
    if (!VERDICTS.slice(1).includes(data.below_trust)) {
      refuse(`${where}: below_trust must be challenge, hold, or block`);
    }
    config.below_trust = data.below_trust;
  }
  if (has(data, "limits")) {
    config.limits = iterate(data.limits).map((item) => readLimit(item, `${where}.limits`, keys, outcomes));
  }
  if (has(data, "weights")) {
    const weights = data.weights;
    if (!isDict(weights) || !keysOf(weights).every((k) => k)) {
      refuse(`${where}: weights maps a signal's name or a custom rule's id to its weight`);
    }
    for (const signal of keysOf(weights)) {
      if (!whole(weights[signal], 0, 100)) refuse(`${where}: weights.${signal} must be a whole number from 0 to 100`);
    }
    config.weights = dict([...Object.entries(config.weights), ...keysOf(weights).map((k) => [k, Number(weights[k])])]);
  }
  if (has(data, "disabled")) {
    const names = data.disabled;
    if (!Array.isArray(names) || !names.every((n) => typeof n === "string" && n)) {
      refuse(`${where}: disabled must be a list of signal names and custom rule ids`);
    }
    config.disabled = [...names];
  }
  if (has(data, "forbidden_fields")) {
    const names = data.forbidden_fields;
    if (!Array.isArray(names) || !names.every((n) => typeof n === "string" && n)) {
      refuse(`${where}: forbidden_fields must be a list of field names`);
    }
    config.forbidden_fields = names.map((n) => n.toLowerCase());
  }
  if (has(data, "failure_statuses")) {
    config.failure_statuses = readStatuses(data.failure_statuses, `${where}.failure_statuses`);
  }
  if (has(data, "fetches_urls")) {
    if (typeof data.fetches_urls !== "boolean") refuse(`${where}: fetches_urls must be true or false`);
    config.fetches_urls = data.fetches_urls;
  }
  if (has(data, "key_values")) config.key_values = readKeyValues(data.key_values, where, keys);
  return config;
}

function readKeyValues(value, where, keys) {
  if (!isDict(value)) refuse(`${where}: key_values maps a key's name to the list of values it may take`);
  return dict(keysOf(value).map((key) => {
    if (!has(keys, key)) refuse(`${where}: key_values names ${key}, which isn't in the policy's keys`);
    const spec = keys[key], values = value[key];
    if (!Array.isArray(values) || !values.length
        || !values.every((v) => typeof v === "string" && keyValue(v, spec.normalize))) {
      refuse(`${where}: key_values.${key} must be a list of values`
        + (spec.normalize === "digits" ? " with digits in each" : ""));
    }
    if (spec.digits && !values.every((v) => /^[0-9]+$/.test(v) && v.length <= spec.digits)) {
      // A prefix key's list holds starting digits, so ["44", "1"] covers every number under +44 and +1.
      refuse(`${where}: key_values.${key} lists the digits a value may start with, up to ${spec.digits}`);
    }
    return [key, new Set(values.map((v) => keyValue(v, spec.normalize)))];
  }));
}

function readOutcomes(value) {
  if (value === null) return dict();
  if (!isDict(value)) {
    refuse("outcomes maps each outcome's name to what it also counts as: failure, success, or not_found");
  }
  return dict(keysOf(value).map((name) => {
    if (!NAME.test(name) || RESERVED_OUTCOMES.has(name)) {
      refuse(`outcomes: ${repr(name)} must be a lowercase name such as declined or invalid_code, and not one of `
        + listed(sortedText(RESERVED_OUTCOMES)));
    }
    if (!REPORTED.includes(value[name])) refuse(`outcomes.${name} counts as failure, success, or not_found`);
    return [name, value[name]];
  }));
}

function readKeys(value) {
  if (value === null) return dict();
  if (!isDict(value)) refuse("keys maps each key's name to its settings, {} for none");
  return dict(keysOf(value).map((name) => {
    const spec = value[name];
    if (!NAME.test(name) || RESERVED_KEYS.has(name)) {
      refuse(`keys: ${repr(name)} must be a lowercase name such as card or api_key, and not one of `
        + listed(sortedText(RESERVED_KEYS)));
    }
    if (!isDict(spec)) refuse(`keys.${name}: a key's settings are an object, {} for none`);
    checkKeys(spec, KEY, `keys.${name}`);
    const source = get(spec, "prefix_of", "") || "", digits = get(spec, "digits", 0) || 0;
    if (source || digits) {
      const other = typeof source === "string" ? get(value, source) : null;
      if (source === name || !isDict(other) || get(other, "prefix_of")) {
        refuse(`keys.${name}: prefix_of must name another key in keys that isn't a prefix itself`);
      }
      if (!whole(digits, 1, 15)) refuse(`keys.${name}: digits must be a whole number from 1 to 15`);
      if (has(spec, "normalize")) {
        refuse(`keys.${name}: a prefix key is digits already, so it takes no normalize`);
      }
    }
    const normalize = get(spec, "normalize", "text");
    if (!NORMALIZE.includes(normalize)) refuse(`keys.${name}: normalize must be text or digits`);
    return [name, { prefix_of: source, digits: Number(digits), normalize }];
  }));
}

function readStatuses(value, where) {
  if (!Array.isArray(value) || !value.every((v) => whole(v, 100, 599))) {
    refuse(`${where}: failure_statuses must be a list of HTTP status codes`);
  }
  return new Set(value.map(Number));
}

function readChallenge(data) {
  if (data === null) return { ...CHALLENGE_DEFAULTS };
  if (!isDict(data)) refuse("challenge must be an object");
  checkKeys(data, CHALLENGE, "challenge");
  const values = { ...CHALLENGE_DEFAULTS };
  for (const [key, low, high] of [["difficulty", 8, 28], ["token_ttl", 30, 3600], ["pass_ttl", 60, 86400 * 7],
    ["max_uses", 1, 10000]]) {
    if (!has(data, key)) continue;
    if (!whole(data[key], low, high)) refuse(`challenge.${key} must be a whole number from ${low} to ${high}`);
    values[key] = Number(data[key]);
  }
  if (get(data, "provider", null) !== null) values.provider = readProvider(data.provider);
  return values;
}

function readProvider(data) {
  const where = "challenge.provider";
  if (!isDict(data)) refuse(`${where} must be an object`);
  const name = get(data, "name");
  if (typeof name !== "string" || !NAME.test(name) || name === "challenge") {
    refuse(`${where}: name must be one of ${listed(Object.keys(SIZES))}, or a provider of your own`);
  }
  if (keysOf(data).some((key) => key.toLowerCase().includes("secret"))) {
    refuse(`${where}: a policy is no place for a secret, since policies get committed. Set the `
      + `OLUSO_${name.toUpperCase()}_SECRET environment variable instead`);
  }
  checkKeys(data, PROVIDER, where);
  const siteKey = get(data, "site_key");
  if (typeof siteKey !== "string" || !SITE_KEY.test(siteKey)) {
    refuse(`${where}: site_key is the public key the provider gave you, and it is required`);
  }
  const values = { name, site_key: siteKey, hosts: hostsOf(data, where), ...PROVIDER_DEFAULTS };
  if (!values.hosts.length) {
    refuse(`${where}: hosts is required. List each host whose pages show the widget, as in ["www.example.com"]`);
  }
  if (has(data, "size")) {
    const sizes = SIZES[name] ?? ANY_SIZE;
    if (!sizes.includes(data.size)) {
      refuse(sizes.length ? `${where}: size must be one of ${listed(sizes)}`
        : `${where}: ${name} shows no widget, so it takes no size`);
    }
    values.size = data.size;
  }
  if (has(data, "min_score")) {
    if (name in SIZES && name !== "recaptcha_v3") {
      refuse(`${where}: ${name} gives no score, so it takes no min_score`);
    }
    if (typeof data.min_score === "boolean" || !between(data.min_score, 0, 1)) {
      refuse(`${where}: min_score must be between 0 and 1`);
    }
    values.min_score = Number(data.min_score);
  }
  for (const [key, high] of [["timeout", 10], ["max_checks_per_client_minute", 10_000],
    ["max_checks_per_minute", 10_000], ["max_concurrent_checks", MAX_CONCURRENT_CHECKS]]) {
    if (!has(data, key)) continue;
    if (!whole(data[key], 1, high)) refuse(`${where}: ${key} must be a whole number from 1 to ${high}`);
    values[key] = Number(data[key]);
  }
  for (const key of ["send_ip", "allow_puzzle", "test_keys"]) {
    if (!has(data, key)) continue;
    if (typeof data[key] !== "boolean") refuse(`${where}: ${key} must be true or false`);
    values[key] = data[key];
  }
  return values;
}

/** Load and check a policy: an object, or its JSON as text. There's no file system at the edge, so a file is the
 * caller's to read. */
export function loadPolicy(source) {
  let data = source;
  if (typeof source === "string") {
    try {
      data = toPlain(parseJson(source));
    } catch (error) {
      refuse(`can't read policy: ${error.message}`);
    }
  }
  if (!isDict(data)) refuse("a policy is a JSON object");
  checkKeys(data, TOP, "policy");
  if (typeof get(data, "version") !== "string" || !data.version) refuse("version is required");
  const mode = get(data, "mode", "shadow");
  if (mode !== "shadow" && mode !== "enforce") refuse("mode must be shadow or enforce");

  const outcomes = readOutcomes(get(data, "outcomes", null)), keys = readKeys(get(data, "keys", null));
  const raw = get(data, "actions", {});
  const actions = dict();
  actions.default = readAction("default", get(raw, "default", {}), null, keys, outcomes);
  for (const name of keysOf(raw)) {
    if (name !== "default") actions[name] = readAction(name, raw[name], actions.default, keys, outcomes);
  }
  for (const [name, config] of Object.entries(actions)) {
    if (config.challenge_at > config.block_at) refuse(`actions.${name}: challenge_at is above block_at`);
  }

  const routes = iterate(get(data, "routes", [])).map(readRoute);
  const addressVerdict = get(data, "address_flag_verdict", "block");
  if (!VERDICTS.slice(1).includes(addressVerdict)) {
    refuse("address_flag_verdict must be challenge, hold, or block");
  }
  const trusted = readNetworks(get(data, "trusted_networks", []), "trusted_networks");
  const globalLimits = iterate(get(data, "global_limits", []))
    .map((item) => readLimit(item, "global_limits", keys, outcomes));
  const probeFlagTtl = get(data, "probe_flag_ttl", 3600), probeLimit = get(data, "probe_limit", 3);
  const probeWindow = get(data, "probe_window", 3600), urlProbeLimit = get(data, "url_probe_limit", 10);
  if (!isIntOrBool(urlProbeLimit) || urlProbeLimit < 0) {
    refuse("url_probe_limit must be a whole number (0 turns it off)");
  }
  if (!isIntOrBool(probeFlagTtl) || probeFlagTtl < 0) refuse("probe_flag_ttl must be a whole number of seconds");
  if (!isIntOrBool(probeLimit) || probeLimit < 0) refuse("probe_limit must be a whole number (0 turns it off)");
  if (!isIntOrBool(probeWindow) || probeWindow < 1) {
    refuse("probe_window must be a whole number of seconds above 0");
  }
  for (const limit of globalLimits) {
    if (limit.by === "all" && !limit.spare) {
      refuse(`global_limits ${limit.name}: an endpoint-wide limit (by all) belongs to one action, unless spare names `
        + "the clients it leaves alone");
    }
  }
  const hosts = hostsOf(data, "policy");
  const sessionKeys = get(data, "session_keys", []);
  if (!Array.isArray(sessionKeys) || !sessionKeys.every((k) => typeof k === "string" && k)) {
    refuse("session_keys must be a list of cookie or header names");
  }
  if (sessionKeys.some((k) => k.slice(0, -1).includes("*") || k === "*")) {
    refuse("session_keys can use * only at the end of a cookie's name, as in wordpress_logged_in_*");
  }
  for (const limit of [...globalLimits, ...Object.values(actions).flatMap((config) => config.limits)]) {
    if ((limit.subject === "session" || limit.member === "session") && !sessionKeys.length) {
      refuse(`limit ${limit.name}: a session limit needs session_keys, the cookies or headers that carry a session`);
    }
  }
  const knownHosts = new Set([...hosts, ...routes.flatMap((route) => route.hosts)]);
  return new Policy({
    version: data.version, mode, routes, actions, global_limits: globalLimits,
    failure_statuses: readStatuses(get(data, "failure_statuses", [401, 403, 429]), "policy"),
    not_found_statuses: new Set(iterate(get(data, "not_found_statuses", [404, 405])).map(Number)),
    decoy_flag_ttl: toInt(get(data, "decoy_flag_ttl", 86400)), trusted_networks: trusted,
    probe_flag_ttl: Number(probeFlagTtl), session_keys: sessionKeys.map((k) => k.toLowerCase()),
    probe_limit: Number(probeLimit), probe_window: Number(probeWindow), url_probe_limit: Number(urlProbeLimit),
    known_hosts: knownHosts,
    address_flag_verdict: addressVerdict, challenge: readChallenge(get(data, "challenge", null)), outcomes, keys,
    caught_elsewhere: has(data, "caught_elsewhere") ? readCaughtElsewhere(data.caught_elsewhere) : null,
    known_paths: readKnownPaths(get(data, "known_paths", []), knownHosts),
    network_prefixes: readNetworkPrefixes(get(data, "network_prefixes", {})),
    repeat_flags: readRepeatFlags(get(data, "repeat_flags", {})),
  });
}
