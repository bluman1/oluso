// Rule packs: versioned data that tells the checks what attacks look like.
//
// A rule pack holds no code. Updating one changes what Oluso recognizes without a new release, and its digest says
// exactly which data made a decision.
import { parseAddress, parseNetwork } from "./ipaddress.js";
import { dumpJson, parseJson, toPlain } from "./json.js";
import {
  dict, get, has, isDict, isIntOrBool, keysOf, len, repr, sortedText, str, strip, toInt, utf8 } from "./py.js";
import { escapeRegex, regex } from "./regex.js";
import { PACKS } from "./rulepacks.js";
import { NO_RULES, RuleError, resolveRules } from "./rules.js";
import { sha256Hex } from "./sha256.js";

const LIST_FIELDS = [
  "oob_domains", "scanner_paths", "bad_user_agents", "bad_user_agent_markers", "scanner_user_agent_markers",
  "automation_markers", "tool_user_agent_prefixes", "disposable_email_domains", "tor_exit_ips", "internal_hostnames",
  "internal_host_suffixes", "wildcard_dns_suffixes", "open_redirectors", "injection_markers", "header_markers",
  "tool_headers"];
const KNOWN = new Set([...LIST_FIELDS, "name", "version", "description", "min_browser_versions", "datacenter_asns",
  "blocked_networks", "extends", "remove", "verified_crawlers", "rules", "upstream", "overrides"]);
const MAX_EXTENDS = 4;
const SHIPPED = /^oluso:([a-z0-9_-]+(?:\/[a-z0-9_-]+)?)$/; // oluso:default, oluso:incidents/2026-12
const DATE = /^\p{Nd}{4}-\p{Nd}{2}-\p{Nd}{2}$/u;
const CRAWLER_NAME = /^[a-z0-9][a-z0-9._-]{0,39}$/;
const HEADER_NAME = /^[a-z0-9!#$%&'*+.^_`|~-]+$/;
const CRAWLER_KEYS = ["name", "markers", "networks", "source", "published", "checked"];
const STALE_CRAWLER_LIST_DAYS = 90;
const MAX_CRAWLERS = 50;
const MAX_CRAWLER_NETWORKS = 5000;
const WIDEST_CRAWLER_NETWORK = { 4: 16, 6: 32 }; // a published crawler range is never wider than these

export class RulepackError extends Error {
  constructor(message) {
    super(message);
    this.name = "RulepackError";
  }
}

const refuse = (message) => { throw new RulepackError(message); };

/** A search or AI crawler: the user agent markers that name it, and the networks its operator publishes. checked is the
 * day (YYYY-MM-DD) when update_crawlers.py last read the operator's list. */
class Crawler {
  constructor(name, markers, networks, checked) {
    Object.assign(this, { name, markers, networks, checked });
    // The markers as whole words, so Googlebot-Image/1.0 names googlebot and MyGooglebotChecker doesn't.
    this.pattern = regex(`(?<![a-z0-9])(?:${markers.map(escapeRegex).join("|")})(?![a-z0-9])`);
  }

  /** True inside the published networks, false outside, null when the list has no address of this kind (Bing publishes
   * IPv4 only, so it can't say anything about an IPv6 claim). */
  covers(address) {
    const same = this.networks.filter((network) => network.version === address.version);
    return same.length ? same.some((network) => address.in(network)) : null;
  }
}

/** One published crawler network: a public range no wider than /16 for IPv4 or /32 for IPv6. */
function crawlerNetwork(value, where) {
  if (typeof value !== "string") refuse(`${where}: ${repr(value)} isn't a network`);
  let network;
  try {
    network = parseNetwork(strip(value));
  } catch {
    refuse(`${where}: ${repr(value)} isn't a network`);
  }
  if (!network.isGlobal) refuse(`${where}: ${network} isn't a public network`);
  if (network.prefix < WIDEST_CRAWLER_NETWORK[network.version]) {
    refuse(`${where}: ${network} is wider than any crawler's published range`);
  }
  return network;
}

function readCrawlers(raw) {
  if (!Array.isArray(raw) || raw.length > MAX_CRAWLERS) {
    refuse(`verified_crawlers must be a list of at most ${MAX_CRAWLERS} crawlers`);
  }
  const crawlers = raw.map((entry) => {
    if (!isDict(entry)) refuse("verified_crawlers: each crawler is an object");
    const unknown = sortedText(keysOf(entry).filter((key) => !CRAWLER_KEYS.includes(key)));
    if (unknown.length) refuse(`verified_crawlers: unknown field ${unknown.join(", ")}`);
    const name = get(entry, "name", null);
    if (typeof name !== "string" || !CRAWLER_NAME.test(name)) {
      refuse(`verified_crawlers: ${repr(name)} isn't a name such as googlebot`);
    }
    const where = `verified_crawlers ${name}`, markers = get(entry, "markers"), networks = get(entry, "networks");
    if (!Array.isArray(markers) || !markers.length
        || !markers.every((m) => typeof m === "string" && len(strip(m)) >= 4)) {
      refuse(`${where}: markers must list the user agent words, of 4 letters or more, that name the crawler`);
    }
    if (!Array.isArray(networks) || !networks.length || networks.length > MAX_CRAWLER_NETWORKS) {
      refuse(`${where}: networks must list from 1 to ${MAX_CRAWLER_NETWORKS} networks`);
    }
    const checked = get(entry, "checked", "");
    if (typeof checked !== "string" || (checked && !DATE.test(checked))) {
      refuse(`${where}: checked must be a date such as 2026-12-21`);
    }
    return new Crawler(name, markers.map((m) => strip(m).toLowerCase()),
      networks.map((n) => crawlerNetwork(n, where)), checked);
  });
  if (new Set(crawlers.map((c) => c.name)).size !== crawlers.length) {
    refuse("verified_crawlers: a crawler is listed twice");
  }
  return crawlers;
}

const day = (seconds) => new Date(Math.floor(seconds) * 1000).toISOString().slice(0, 10);

/** An address with the IPv4 one inside it taken out, or null. */
function plainAddress(ip) {
  const address = parseAddress(ip);
  return address && (address.mapped ?? address);
}

export class Rulepack {
  constructor(fields) { Object.assign(this, { ruleset: NO_RULES, sources: [], unmatched_removals: [] }, fields); }

  /** The custom rules that run, shadow rules included. */
  get rules() { return this.ruleset.active; }

  get label() { return `${this.name}@${this.version}`; }

  /** The listed crawler a user agent names, if any, and whether ip is inside its published networks: true, false, or
   * null when the list can't say (no address, or none of its kind on the list). */
  crawlerClaim(ip, userAgent) {
    const lower = (userAgent || "").toLowerCase();
    const crawler = this.verified_crawlers.find((c) => c.pattern.search(lower));
    if (!crawler) return [null, null];
    const address = plainAddress(ip);
    return [crawler, address && crawler.covers(address)];
  }

  /** Things that load but need attention. now is a Unix time. */
  warnings(now = Date.now() / 1000) {
    const cutoff = day(now - STALE_CRAWLER_LIST_DAYS * 86400);
    const crawlers = this.verified_crawlers.filter((c) => !c.checked || c.checked < cutoff).map((c) => {
      const when = c.checked ? `last checked ${c.checked}` : "never checked";
      return `verified_crawlers ${c.name}: the network list was ${when}; a crawler on a newer range meets the browser `
        + "checks. Run scripts/update_crawlers.py";
    });
    return [...crawlers, ...this.unmatched_removals.map(([key, entry]) =>
      `remove: no pack this one extends lists ${repr(entry)} in ${key}, so nothing was removed`)];
  }

  /** The blocked network that contains ip, skipping blocks that have expired by now (a Unix time), or null. */
  blockedNetworkFor(ip, now = null) {
    if (!this.blocked_networks.length) return null;
    const address = plainAddress(ip);
    if (!address) return null;
    const today = day(now ?? Date.now() / 1000);
    return this.blocked_networks.find((entry) => !(entry.expires && entry.expires <= today)
      && address.in(entry.network)) ?? null;
  }
}

function strings(data, key, lower = true, where = "") {
  const value = get(data, key, []);
  if (!Array.isArray(value) || !value.every((v) => typeof v === "string")) {
    refuse(`${where}${key} must be a list of strings`);
  }
  return value.filter((v) => strip(v)).map((v) => asRead(v, lower));
}

/** A list's entry as the checks compare it. One that isn't text stays as it is, to be refused later. */
function asRead(value, lower = true) {
  if (typeof value !== "string") return value;
  return lower ? strip(value).toLowerCase() : strip(value);
}

/** Each entry as a header's name and the text its value holds: x-example-scan-id, or trace-test: example. */
function toolHeaders(entries) {
  return entries.map((entry) => {
    const colon = entry.indexOf(":"), name = colon < 0 ? entry : entry.slice(0, colon);
    if (!HEADER_NAME.test(name)) {
      refuse(`tool_headers: ${repr(entry)} isn't a header name, or a name, a colon, and a value`);
    }
    return [name, colon < 0 ? "" : strip(entry.slice(colon + 1))];
  });
}

/** What a pack's remove leaves out of the packs it extends: entries by list, written as they load. */
function removals(data) {
  const raw = get(data, "remove", {});
  if (!isDict(raw)) refuse("remove must map a list, such as scanner_paths, to the entries to leave out");
  const unknown = sortedText(keysOf(raw).filter((key) => !LIST_FIELDS.includes(key)));
  if (unknown.length) refuse(`remove: unknown list: ${unknown.join(", ")}`);
  return keysOf(raw).map((key) => [key, strings(raw, key, key !== "bad_user_agents", "remove: ")]);
}

function oobPattern(domains) {
  if (!domains.length) return regex("(?!x)x"); // matches nothing
  const longest = [...domains].sort((a, b) => len(b) - len(a)).map(escapeRegex).join("|");
  // The domain itself or any subdomain of it, and not a longer name that only contains it.
  return regex(`(?<![a-z0-9-])(?:${longest})(?![a-z0-9-]|\\.[a-z0-9])`);
}

/** The overlay's entries added to its base's. Lists keep the base's order, without the entries the overlay removes,
 * then the overlay's new entries; maps take the overlay's value for a key both name; name, version, and description
 * come from the overlay. unmatched collects each entry the overlay removes that its base doesn't have. */
function merge(given, overlay, unmatched) {
  const base = dict(Object.entries(given));
  for (const [key, gone] of removals(overlay)) {
    const old = get(base, key);
    const read = Array.isArray(old) ? old.map((v) => asRead(v, key !== "bad_user_agents")) : [];
    if (Array.isArray(old)) base[key] = old.filter((_, i) => !gone.includes(read[i]));
    unmatched.push(...gone.filter((entry) => !read.includes(entry)).map((entry) => [key, entry]));
  }
  const merged = dict(Object.entries(base));
  for (const key of keysOf(overlay)) {
    if (key === "extends" || key === "remove") continue;
    const old = get(base, key), value = overlay[key];
    if (Array.isArray(old) && Array.isArray(value)) {
      const seen = new Set(old.map((v) => dumpJson(v, { sort: true })));
      merged[key] = [...old, ...value.filter((v) => !seen.has(dumpJson(v, { sort: true })))];
    } else if (isDict(old) && isDict(value)) merged[key] = dict([...Object.entries(old), ...Object.entries(value)]);
    else merged[key] = value;
  }
  return merged;
}

/** data with the packs it extends merged in. extends is oluso:<name>, for a pack that ships with Oluso. layers collects
 * each pack as written, outermost first, and whether it ships with Oluso. unmatched is merge's. */
function resolvePack(data, shipped, chain, layers, unmatched) {
  layers.push([shipped, data]);
  const extended = get(data, "extends", null);
  if (extended === null) {
    if (has(data, "remove")) {
      refuse("remove leaves entries out of the pack this one extends, and this one extends none");
    }
    return data;
  }
  if (typeof extended !== "string" || !strip(extended)) {
    refuse("extends must be the path of another rule pack, or oluso:default");
  }
  const name = SHIPPED.exec(strip(extended))?.[1];
  if (!name) {
    refuse(strip(extended).startsWith("oluso:")
      ? "extends: oluso: names a pack that ships with Oluso, such as oluso:default"
      : "extends needs a rule pack read from a file, to resolve its path from");
  }
  const base = shippedPack(name);
  if (!base) refuse(`extends: Oluso ships no rule pack named ${name}`);
  const source = `oluso:${name}`;
  if (chain.includes(source) || chain.length > MAX_EXTENDS) {
    refuse(`extends goes in a circle or more than ${MAX_EXTENDS} packs deep: ${source}`);
  }
  chain.push(source);
  return merge(resolvePack(base, true, chain, layers, unmatched), data, unmatched);
}

function shippedPack(name) { return Object.hasOwn(PACKS, name) ? toPlain(parseJson(PACKS[name])) : null; }

/** Load and check a rule pack: an object, its JSON as text, or the name of one that ships with Oluso, such as
 * oluso:default, which is also what you get with no source. A pack that names another in extends adds to it, and leaves
 * out what it lists in remove. There's no file system at the edge, so a file is the caller's to read. */
export function loadRulepack(source = null) {
  const name = source === null ? "default" : typeof source === "string" ? SHIPPED.exec(strip(source))?.[1] : null;
  if (name) {
    const data = shippedPack(name);
    return data ? parseRulepack(data, `oluso:${name}`) : refuse(`Oluso ships no rule pack named ${name}`);
  }
  let data = source;
  if (typeof source === "string") {
    try {
      data = toPlain(parseJson(source));
    } catch (error) {
      refuse(`can't read rule pack: ${error.message}`);
    }
  }
  if (!isDict(data)) refuse("a rule pack is a JSON object");
  return parseRulepack(data);
}

/** Check a rule pack that's already parsed. shipped is its name when it's one that ships with Oluso. */
function parseRulepack(given, shipped = "") {
  const chain = shipped ? [shipped] : [], layers = [], unmatched = [];
  const checkFields = (data) => {
    const unknown = sortedText(keysOf(data).filter((key) => !KNOWN.has(key)));
    if (unknown.length) refuse(`unknown field: ${unknown.join(", ")}`);
  };
  checkFields(given);
  let data = resolvePack(given, Boolean(shipped), chain, layers, unmatched);
  checkFields(data);
  for (const key of ["name", "version"]) {
    if (typeof get(data, key) !== "string" || !strip(data[key])) refuse(`${key} is required`);
  }
  const lists = Object.fromEntries(LIST_FIELDS.map((key) => [key, strings(data, key)]));

  const versions = get(data, "min_browser_versions", {});
  if (!isDict(versions) || !Object.values(versions).every(isIntOrBool)) {
    refuse("min_browser_versions must map a browser name to a major version");
  }
  const asns = new Map(), rawAsns = get(data, "datacenter_asns", {});
  try {
    if (!isDict(rawAsns)) throw new TypeError("not an object");
    for (const key of keysOf(rawAsns)) asns.set(toInt(key), str(rawAsns[key]));
  } catch {
    refuse("datacenter_asns must map an ASN number to a name");
  }

  const rawNetworks = get(data, "blocked_networks", []);
  if (!Array.isArray(rawNetworks)) refuse("blocked_networks must be a list");
  const blocked = rawNetworks.map((entry) => {
    let network;
    try {
      if (!isDict(entry) || !has(entry, "cidr")) throw new TypeError("no cidr");
      network = parseNetwork(entry.cidr);
    } catch {
      refuse(`blocked_networks: bad entry ${repr(entry)}`);
    }
    // expires is YYYY-MM-DD in UTC; the block stops applying on that day.
    const expires = str(get(entry, "expires", ""));
    if (expires && !DATE.test(expires)) {
      refuse(`blocked_networks: expires must be a date such as 2027-06-30, not ${repr(entry.expires)}`);
    }
    return { network, reason: str(get(entry, "reason", "")), added: str(get(entry, "added", "")), expires };
  });

  const ruleset = readRules(layers, data);
  if (ruleset.local.length || ruleset.upstream.length) {
    // Two packs with the same entries can run different rules, by which file each rule sits in.
    data = { ...data, running: ruleset.active.map((r) => [r.id, r.fingerprint, r.weight, r.mode]) };
  }
  return new Rulepack({
    ...lists,
    name: strip(data.name),
    version: strip(data.version),
    digest: sha256Hex(utf8(dumpJson(data, { sort: true, compact: true, ascii: false }))),
    oob_pattern: oobPattern(lists.oob_domains),
    bad_user_agents: new Set(strings(data, "bad_user_agents", false)),
    min_browser_versions: dict(Object.entries(versions).map(([k, v]) => [k.toLowerCase(), Number(v)])),
    disposable_email_domains: new Set(lists.disposable_email_domains),
    datacenter_asns: asns,
    blocked_networks: blocked,
    tor_exit_ips: new Set(lists.tor_exit_ips),
    internal_hostnames: new Set(lists.internal_hostnames),
    tool_headers: toolHeaders(lists.tool_headers),
    verified_crawlers: readCrawlers(get(data, "verified_crawlers", [])),
    sources: [...chain].reverse(), // the packs this one was read from
    ruleset,
    unmatched_removals: unmatched,
  });
}

function readRules(layers, data) {
  const nearest = layers.find(([shipped]) => shipped)?.[1] ?? {};
  try {
    return resolveRules([...layers].reverse().map(([shipped, pack]) => [shipped, get(pack, "rules", [])]),
      get(data, "upstream", null), get(data, "overrides", null), str(get(nearest, "name", "")),
      str(get(nearest, "version", "")));
  } catch (error) {
    if (error instanceof RuleError) refuse(error.message);
    throw error;
  }
}
