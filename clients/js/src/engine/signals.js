// Checks on a single request. Each check is a plain rule that returns a named, weighted signal.
//
// Human routes (pages, sign-in, sign-up) get every check. Machine routes (SMS gateway callbacks, payment webhooks) skip
// the checks that assume a browser, because the caller there is a server.
//
// Each check runs by itself. One that throws on a strange input adds check_error and the others still run, so a single
// crafted header or body can't switch every check off.
import { TOO_DEEP, tooDeep } from "./body.js";
import { Address, parseAddress, parseNetwork } from "./ipaddress.js";
import { parseJson } from "./json.js";
import { log } from "./log.js";
import {
  after, afterLast, before, decimalDigits, head, len, nfkc, partition, sortedText, str, strip, stripEnd, tail, toInt,
  unquote, unquotePlus } from "./py.js";
import { IGNORECASE, regex } from "./regex.js";
import { decodedPath, hasDotSegments } from "./request.js";

const raw = String.raw;

export const DEFAULT_WEIGHTS = {
  ua_missing: 40,
  ua_attack_tool: 80,
  ua_scanner: 40,
  attack_tool_header: 80,
  ua_forged: 60,
  ua_automation: 50,
  ua_tool: 25,
  ua_stale_browser: 20,
  ua_impossible_version: 40,
  ua_header_mismatch: 50,
  no_accept_language: 30,
  no_fetch_metadata: 25,
  origin_without_fetch_metadata: 40,
  fetch_metadata_mismatch: 40,
  client_hints_mismatch: 40,
  client_hints_missing: 30,
  scanner_path: 70,
  cgi_path: 35,
  injection_probe: 50,
  script_injection: 70,
  sql_injection: 100,
  sql_probe: 30,
  command_injection: 80,
  crlf_injection: 80,
  parameter_flood: 30,
  unread_input: 20,
  check_error: 40,
  oob_callback: 100,
  oob_callback_shape: 100,
  callback_to_sender: 100,
  single_label_url: 40,
  ip_literal_url: 30,
  deserialization_probe: 80,
  prototype_pollution: 100,
  internal_url: 100,
  internal_url_mention: 40,
  open_redirector: 30,
  tor: 40,
  datacenter: 20,
  crawler_unverified: 40,
  blocked_network: 100,
  decoy: 100,
  source_not_allowed: 100,
  flagged_actor: 60,
  path_variant: 30,
  session_padding: 100,
  jwt_tampered: 100,
  forbidden_field: 100,
  desync_probe: 100,
  target_fragment: 100,
  key_not_listed: 100,
  unknown_path: 60,
  caught_elsewhere: 0, // the policy's caught_elsewhere names the verdict; the signal says why
};

// Signals that mark an injection attempt. When the app answers one with a server error, the probe found something and
// the sender is flagged.
export const PROBE_SIGNALS = new Set([
  "sql_injection", "sql_probe", "injection_probe", "script_injection", "command_injection", "crlf_injection"]);

// Signals about what a request carries, not how its client looks. A sender stopped for one of these several times in a
// row is trying variants until one gets through, so the engine flags it (probe_limit in the policy).
export const ATTACK_SIGNALS = new Set([...PROBE_SIGNALS, "oob_callback", "oob_callback_shape", "callback_to_sender",
  "internal_url", "deserialization_probe", "prototype_pollution", "jwt_tampered", "forbidden_field", "desync_probe",
  "scanner_path", "target_fragment"]);

// Signals about how the client looks: its software and its network. Every site checks these for itself, so a stop for
// them alone isn't shared through caught_elsewhere. A script's user agent on one site says nothing about the browser
// that the same address uses on another.
export const CLIENT_SIGNALS = new Set(["ua_missing", "ua_scanner", "ua_forged", "ua_automation", "ua_tool",
  "ua_stale_browser", "ua_impossible_version", "ua_header_mismatch", "no_accept_language", "no_fetch_metadata",
  "origin_without_fetch_metadata", "fetch_metadata_mismatch", "client_hints_mismatch", "client_hints_missing", "tor",
  "datacenter", "crawler_unverified", "blocked_network"]);

// A hard signal blocks on its own, whatever the score.
export const HARD = new Set(["oob_callback", "internal_url", "blocked_network", "decoy", "source_not_allowed",
  "jwt_tampered",
  "target_fragment"]);

const MAX_CONTENT = 64 * 1024; // characters of the raw body searched as text
const MAX_TEXT = 256 * 1024; // characters of parsed values and names searched as text
const MAX_JUDGED = 256 * 1024; // characters of values judged for SQL and shell commands
const VALUE_WINDOW = 4096; // a longer value is judged at its start and at its end
const SQL_PIECE = 4 * VALUE_WINDOW; // characters of a long value's start and end put in compatibility form
const MAX_URLS = 2000; // URLs judged in one request
const MAX_URL = 4096; // characters of one URL read, more than any host and user name need
const MAX_URL_STARTS = 20000; // places that start a URL, repeats included, read in one request
const MAX_COMMAND_VALUE = 256; // shell commands are judged in short values: IDs, host names, and file names
const FLOOD_NAMES = 100; // distinct parameter names that make parameter_flood

// A URL is a scheme and ://. For the schemes browsers treat as special, any run of / and \ after the colon counts,
// because http:/host and http:\\host reach host in a browser-style parser.
const URL_START = regex(raw`(?<![a-z0-9+.-])([a-z][a-z0-9+.-]{1,30}):([/\\]+)`, IGNORECASE);
const URL_END = regex(raw`[\s\"'<>${"`"}]`);
const AUTHORITY_END = /[/?#]/; // where the authority ends, as urlsplit reads it
const SPECIAL_SCHEMES = new Set(["http", "https", "ftp", "ws", "wss", "file"]);
const WEB_SCHEMES = new Set(["http", "https", "ftp", "ws", "wss"]);
// Schemes only server-side request forgery uses.
const ALWAYS_INTERNAL_SCHEMES = new Set(["gopher", "file", "dict", "ldap", "ldaps", "tftp", "jar", "netdoc"]);
// Cloud metadata services, which hand out credentials. These count wherever they appear. Other internal targets count
// fully only where a fetcher would read them.
const METADATA_HOSTS = new Set(["metadata", "metadata.google.internal", "metadata.goog", "instance-data",
  "instance-data.ec2.internal"]);
const METADATA_NETWORKS = ["169.254.0.0/16", "fd00:ec2::254/128", "100.100.100.200/32"].map((n) => parseNetwork(n));
const NAT64 = parseNetwork("64:ff9b::/96");
const CHROME = regex(raw`chrome/(\d{1,9})`);
const CHROME_VERSION = regex(raw`chrome/(\d+(?:\.\d+)*)`);
const FIREFOX = regex(raw`firefox/(\d{1,9})`);
const SAFARI = regex(raw`version/(\d{1,4})\.(\d{1,4})(?:\.\d{1,4})? (?:mobile/\S+ )?safari/`);
const BRAND = regex(raw`"([^"]+)";\s*v="(\d{1,9})`);
// Desktop Chrome has sent Chrome/<major>.0.0.0 since version 101. A full build number in an otherwise plain desktop
// Chrome user agent comes from a tool that copied an old string or made one up.
const PLAIN_DESKTOP_CHROME = regex(
  raw`^Mozilla/5\.0 \((?:Windows NT|Macintosh|X11|CrOS)[^)]*\) AppleWebKit/537\.36 \(KHTML, like Gecko\) `
  + raw`Chrome/(\d{1,9})\.(\d{1,9})\.(\d{1,9})\.(\d{1,9}) Safari/537\.36$`);
const FROZEN_WINDOWS = regex(raw`windows nt 6\.[0-3]`);
// Firefox 115, a long-support release, is the last Firefox for Windows 7, 8, and 8.1 and for macOS 10.12 to 10.14.
const FIREFOX_115_SYSTEMS = regex(raw`windows nt 6\.[1-3]|mac os x 10[._]1[2-4](?![0-9])`);
// Serialized Java, .NET, Python, and PHP objects, at the start of a value or after a prefix such as data:;base64,
const SERIALIZED = regex(raw`(?:^|[,:;=\s])(?:rO0AB|AAEAAAD/////|gASV|[aA][cC][eE][dD]0005)`
  + raw`|(?:^|[,;=\s])[OC]:\d+:"[\w\\]+":\d+:\{`);
// An interactsh-style callback hostname: a 20-character id in base32hex, then a 13-character nonce in z-base-32, as one
// 33-character label. Callback servers run on any domain, so this matches the shape, not the domain.
// A build tool's file name can have the shape too: a letter and an MD5 hash, as in v3b9d1c7e...8e1f.main.js. So a label
// that is an MD5 hash with one character added at either end doesn't count, whatever follows it. The random 13
// characters of a callback's label fit that about once in 20,000, before its 20-character id. A callback host with a
// file extension after it still counts, because an app that serves /favicon/<host>.png fetches the host.
const OOB_LABEL = raw`[0-9a-v]{20}[ybndrfg8ejkmcpqxot1uwisza345h769]{13}`
  + raw`(?<![0-9a-z][0-9a-f]{32})(?<![0-9a-f]{32}[a-z])\.[a-z0-9-]+`;
const OOB_SHAPE = regex(raw`(?<![a-z0-9-])` + OOB_LABEL);
// In a cookie the label must follow //, @, or a space, as a host does in a URL, an address, or a command. A signed
// cookie is a random token, a dot, and a signature, which can have the shape by chance.
const OOB_IN_COOKIE = regex(raw`(?://|[@\s])` + OOB_LABEL);
const SINGLE_LABEL = regex("[a-z0-9_-]+");
// A token header is JSON, so it starts with { and base64 makes that ey, or ew when whitespace follows the brace.
const KID_ATTACK = ["../", "..\\", "/dev/", "/etc/", "/proc/", "'", "|", ";", "`", "$("];
const BAD_HEADER_NAME = regex(raw`[\s\x00-\x1f\x7f]`);
export const FIELD_SPLIT = /[[\].]+/;
const TRANSFER_CODINGS = new Set(["chunked", "gzip", "x-gzip", "deflate", "compress", "x-compress", "identity"]);
// Template probes in any engine's syntax: {{7*7}}, ${7*7}, #{7*7}, <%= 7*7 %>, {{7*'7'}}, @(7*7)
const TEMPLATE_PROBE = regex(raw`(?:\{\{|\$\{|#\{|<%=?|\{%=?|\[\[|@\()\s*\d{1,6}\s*\*\s*['\"]?\d{1,6}['\"]?\s*`
  + raw`(?:\}\}|\}|%>|%\}|\]\]|\))`);
// An event handler inside a tag, such as <svg onload=...> or <img src=x onerror=...>
const EVENT_HANDLER = regex(raw`<[a-z][a-z0-9-]*\b[^<>]{0,200}?[\s/\"']on[a-z]{3,20}\s*=`);
// A script that runs in the page when an app echoes the URL back: a script tag, or a javascript: or vbscript: link as
// a parameter's value. Browsers drop tabs and line breaks inside a link's scheme, so java%09script: still runs.
const SCRIPT_TAG = regex(raw`<\s*script\b`);
const SCRIPT_LINK = regex(raw`(?:^|[?&=])\s*(?:javascript|vbscript)\s*:`);
const LINK_IGNORED = /[\t\r\n\x00]/g;
// MongoDB operators that bypass a password check or read data, as a JSON key or a bracketed parameter name.
const NOSQL_OPERATORS = new Set(["$ne", "$gt", "$gte", "$lt", "$lte", "$in", "$nin", "$not", "$nor", "$or", "$regex",
  "$where", "$exists", "$expr", "$function", "$accumulator", "$elemmatch"]);
// Headers whose values carry no input an app reads, or carry a session token that other checks read.
const HEADER_VALUE_SKIP = new Set(["host", "content-length", "connection", "accept-encoding", "authorization", "cookie",
  "priority", "cf-ray", "cdn-loop", "cf-ipcountry", "cf-connecting-ip"]);

const number = (digits) => Number(decimalDigits(digits));

export class Signal {
  constructor(key, weight, reason, hard = false) { Object.assign(this, { key, weight, reason, hard }); }

  asDict() { return { key: this.key, weight: this.weight, reason: this.reason, hard: this.hard }; }
}

/** Collects signals with the policy's weights, and drops disabled ones. */
export class SignalSet {
  #seen = new Set();

  constructor(weights = {}, disabled = []) {
    this.weights = weights;
    this.disabled = new Set(disabled);
    this.items = [];
  }

  add(key, reason) {
    if (this.disabled.has(key) || this.#seen.has(key)) return;
    this.#seen.add(key);
    const weight = Object.hasOwn(this.weights, key) ? toInt(this.weights[key]) : DEFAULT_WEIGHTS[key] ?? 0;
    this.items.push(new Signal(key, weight, reason, HARD.has(key)));
  }
}

// User agent

const isBrowserUa = (ua) => ua.startsWith("Mozilla/5.0") && ua.toLowerCase().includes("gecko");
const isMobile = (lower) => ["mobile", "android", "iphone", "ipad", "ipod"].some((m) => lower.includes(m));

function major(lower, pattern, iosName) {
  const match = lower.includes(iosName) ? null : pattern.search(lower);
  return match ? number(match[1]) : null;
}

const chromeMajor = (lower) => major(lower, CHROME, "crios/");
const firefoxMajor = (lower) => major(lower, FIREFOX, "fxios/");

/** Whether this is Safari 16.4 or later on macOS, iPhone, or iPad. Other browsers on WebKit, such as Chrome and Firefox
 * on iOS, and in-app web views, which don't send Version/, don't count. */
function recentSafari(lower) {
  if (["chrome/", "chromium/", "crios/", "fxios/", "edgios/", "android"].some((t) => lower.includes(t))) return false;
  const match = SAFARI.search(lower);
  if (!match) return false;
  const [first, second] = [number(match[1]), number(match[2])];
  return first > 16 || (first === 16 && second >= 4);
}

/** Chrome 80+, Firefox 90+, and Safari 16.4+ send Sec-Fetch-* on every request. Android in-app web views may not. */
function sendsFetchMetadata(lower) {
  if (lower.includes("; wv)")) return false;
  const chrome = chromeMajor(lower);
  if (chrome !== null) return chrome >= 80;
  const firefox = firefoxMajor(lower);
  return firefox !== null ? firefox >= 90 : recentSafari(lower);
}

function originHost(origin) {
  const rest = origin.includes("://") ? after(origin, "://") : origin;
  const authority = afterLast(rest.split(/[/?#]/, 1)[0], "@");
  if (authority.startsWith("[")) return authority.includes("]") ? authority.slice(1, authority.indexOf("]")) : "";
  return stripEnd(before(authority, ":"), ".");
}

function platformFromUa(lower) {
  if (lower.includes("android")) return "android";
  if (lower.includes("windows nt")) return "windows";
  if (lower.includes("cros ")) return "chrome os";
  if (lower.includes("macintosh") || lower.includes("mac os x")) return "macos";
  return lower.includes("linux") || lower.includes("x11") ? "linux" : null;
}

function namesAttackTool(ua, rp) {
  const lower = ua.toLowerCase();
  return rp.bad_user_agents.has(ua) || rp.bad_user_agent_markers.some((m) => lower.includes(m));
}

/**
 * The entry for the scanner this user agent names, if any. When it names an attack tool too, that one counts.
 */
function namedScanner(ua, rp) {
  const lower = ua.toLowerCase();
  const entry = rp.scanner_user_agent_markers.find((m) => lower.includes(m));
  return entry === undefined || namesAttackTool(ua, rp) ? null : entry;
}

// What the checks on whether a browser is genuine raise.
const BROWSER_CHECKS = new Set([
  "ua_forged", "ua_impossible_version", "ua_stale_browser", "ua_header_mismatch", "no_accept_language",
  "no_fetch_metadata", "origin_without_fetch_metadata", "client_hints_missing", "client_hints_mismatch",
  "fetch_metadata_mismatch"]);

/**
 * Several scanners put their name in an old or partial browser string, and the browser checks find fault with it. Then
 * the name adds nothing on top, so the scanner scores as that string would without it. Otherwise ua_scanner counts. A
 * name never lowers a score, so copying one into a forged browser string gains a script nothing.
 */
function settleScanner(out) {
  const keys = new Set(out.items.map((s) => s.key));
  if (keys.has("ua_scanner") && [...keys].some((k) => BROWSER_CHECKS.has(k))) {
    out.items = out.items.filter((s) => s.key !== "ua_scanner");
  }
}

/** With browser false (a verified crawler), only the attack tool, scanner, automation, and tool checks run. */
function checkUserAgent(req, rp, out, browser = true) {
  const ua = strip(req.user_agent);
  if (!ua || ua === "-") {
    out.add("ua_missing", "no user agent");
    return;
  }
  const lower = ua.toLowerCase();
  const scanner = namedScanner(ua, rp);
  if (scanner !== null) { // the reason names the entry, so an owner who hired the scanner can remove it
    out.add("ua_scanner", `user agent of a scanner that surveys sites or tests them for owners: ${scanner}`);
  } else if (namesAttackTool(ua, rp)) out.add("ua_attack_tool", "user agent of a known attack tool or campaign");
  const hints = req.header("sec-ch-ua").toLowerCase();
  if (rp.automation_markers.some((m) => lower.includes(m) || hints.includes(m))) {
    out.add("ua_automation", "automation framework in the user agent or client hints");
  }
  if (rp.tool_user_agent_prefixes.some((p) => lower.startsWith(p))) {
    out.add("ua_tool", "command-line tool or HTTP library");
  }
  if (!browser) return;
  if (ua.startsWith("Mozilla/5.0") && !lower.includes("gecko") && !lower.includes("(compatible;")) {
    out.add("ua_forged", "claims to be a browser but lacks the engine token every browser sends");
  }
  const plain = PLAIN_DESKTOP_CHROME.match(ua);
  if (plain && number(plain[1]) >= 101 && plain.slice(2, 5).some((part) => part !== "0")) {
    out.add("ua_impossible_version", "desktop Chrome with a full build number, which Chrome stopped sending in version "
      + "101");
  }
  const version = CHROME_VERSION.search(lower);
  if (version && version[1].split(".").length !== 4) {
    out.add("ua_impossible_version", `Chrome version ${version[1]}, but every Chrome sends four numbers`);
  }
  if (isMobile(lower)) return;
  // Random user-agent lists, such as sqlmap's, are full of browsers retired years ago.
  if (lower.includes("msie ") || lower.includes("trident/")) {
    out.add("ua_stale_browser", "Internet Explorer, which Microsoft retired in 2022");
  } else if ((lower.startsWith("opera/") || lower.includes("presto/")) && !lower.includes("opera mini")) {
    out.add("ua_stale_browser", "Opera on the Presto engine, which Opera replaced in 2013");
  }
  const chrome = chromeMajor(lower), firefox = firefoxMajor(lower);
  // Windows 7 and 8 can't run Chrome after 109, so 109 is current for them.
  const frozen = chrome === 109 && FROZEN_WINDOWS.search(lower) !== null;
  const frozenFirefox = firefox === 115 && FIREFOX_115_SYSTEMS.search(lower) !== null;
  if (chrome !== null && !frozen && chrome < (rp.min_browser_versions.chrome ?? 0)) {
    out.add("ua_stale_browser", `desktop Chrome ${chrome}, which auto-update replaced long ago`);
  } else if (firefox !== null && !frozenFirefox && firefox < (rp.min_browser_versions.firefox ?? 0)) {
    out.add("ua_stale_browser", `desktop Firefox ${firefox}, which auto-update replaced long ago`);
  }
}

function checkHeaders(req, rp, out) {
  const ua = req.user_agent;
  if (!isBrowserUa(ua)) {
    // A real browser under a user-agent override still sends these. Node's fetch sends Sec-Fetch-Mode alone, so that
    // one doesn't count.
    if (strip(ua) && (req.hasHeader("sec-fetch-site") || req.hasHeader("sec-ch-ua"))) {
      out.add("ua_header_mismatch", "sends headers only a browser sends, under a user agent that isn't a browser's");
    }
    return;
  }
  const lower = ua.toLowerCase(), chrome = chromeMajor(lower);
  // Browsers send Sec-Fetch-* and client hints only over HTTPS, so a request known to be plain HTTP skips these.
  const secure = req.scheme !== "http";
  if (req.headers_complete) {
    if (!req.hasHeader("accept-language")) {
      out.add("no_accept_language", "browser user agent without Accept-Language");
    }
    // Browsers send Sec-Fetch-Site on every request. Node's fetch sends Sec-Fetch-Mode alone, so Mode by itself doesn't
    // count.
    if (secure && sendsFetchMetadata(lower) && !req.hasHeader("sec-fetch-site")) {
      if (req.hasHeader("origin")) {
        out.add("origin_without_fetch_metadata",
          "sets Origin like a browser but lacks the Sec-Fetch headers that browser always sends");
      } else out.add("no_fetch_metadata", "browser user agent without the Sec-Fetch headers it always sends");
    }
    // Chrome leaves client hints off a CORS preflight (OPTIONS), though it sends the Sec-Fetch headers there.
    if (req.scheme === "https" && req.method !== "OPTIONS" && chrome !== null && chrome >= 90 && !isMobile(lower)
        && !lower.includes("; wv)") && !req.hasHeader("sec-ch-ua")) {
      out.add("client_hints_missing", `desktop Chrome ${chrome} over HTTPS without the Sec-CH-UA header it always `
        + "sends");
    }
  }

  const site = strip(req.header("sec-fetch-site")).toLowerCase(), origin = strip(req.header("origin")).toLowerCase();
  if (site === "same-origin" && origin && origin !== "null") {
    const host = originHost(origin);
    const allowed = req.header("x-forwarded-host").split(",").filter(Boolean).map((h) => originHost(strip(h)));
    if (host && host !== req.host && !allowed.includes(host)) {
      out.add("fetch_metadata_mismatch", `Sec-Fetch-Site says same-origin, but Origin names ${host}`);
    }
  }

  const platformHint = strip(req.header("sec-ch-ua-platform")).replace(/^"+|"+$/g, "").toLowerCase();
  const platform = platformFromUa(lower);
  if (["windows", "macos", "linux", "android", "chrome os"].includes(platformHint) && platform
      && platformHint !== platform) {
    out.add("client_hints_mismatch", `client hints say ${platformHint}, user agent says ${platform}`);
    return;
  }
  const mobileHint = strip(req.header("sec-ch-ua-mobile"));
  const phone = lower.includes("android") && lower.includes("mobile");
  const desktop = ["windows", "macos", "linux", "chrome os"].includes(platform) && !isMobile(lower);
  if ((mobileHint === "?0" && phone) || (mobileHint === "?1" && desktop)) {
    out.add("client_hints_mismatch", `Sec-CH-UA-Mobile says ${mobileHint}, but the user agent is a `
      + (phone ? "phone" : "desktop"));
    return;
  }
  let chromium = null;
  for (const [, name, v] of BRAND.matches(req.header("sec-ch-ua"))) {
    if (name.toLowerCase() === "chromium") chromium = number(v);
  }
  if (chrome !== null && chromium !== null && chromium !== chrome) {
    out.add("client_hints_mismatch", `client hints say Chromium ${chromium}, user agent says Chrome ${chrome}`);
  }
}

// Content: URLs, callback domains, injection strings

/** The parsed values and names to search as text, and whether they all fit under MAX_TEXT. */
function textItems(req) {
  const items = [];
  let used = 0;
  for (const list of [req.parsed.values, req.parsed.names]) {
    for (const item of list) {
      used += len(item);
      if (used > MAX_TEXT) return [items, false];
      items.push(item);
    }
  }
  return [items, true];
}

/** The path, query, and body as text, decoded the ways an app might decode them: percent-encoding, twice for a URL
 * inside another URL's parameter; JSON escapes, through the parsed values and names; and Unicode compatibility forms,
 * so a full-width ＜script reads as <script and a circled ① as 1. */
function contentOf(req) {
  const joined = [req.path + (req.query ? "?" + req.query : ""), head(req.body, MAX_CONTENT), ...textItems(req)[0]]
    .join("\n");
  let text = unquotePlus(joined).replaceAll("\\/", "/");
  if (text.includes("%")) text += "\n" + unquote(text); // one more level, for a URL inside another URL's parameter
  return nfkc(text).toLowerCase();
}

/** A script in the path or query, read as an app might decode it: once, and once more for a URL inside a parameter.
 * No real visitor needs one there, unlike a body, where an editor may save a page's embed code. */
function urlRunsScript(req) {
  const text = unquotePlus(req.path + (req.query ? "?" + req.query : ""));
  const levels = text.includes("%") ? [text, unquote(text)] : [text];
  for (const given of levels) {
    const level = nfkc(given).toLowerCase();
    if (SCRIPT_TAG.search(level) || EVENT_HANDLER.search(level)) return true;
    if (SCRIPT_LINK.search(level.replace(LINK_IGNORED, ""))) return true;
  }
  return false;
}

/** Read an IPv4 address the way inet_aton does, so 2852039166, 0xa9fea9fe and 0251.0376.0251.0376 all count as
 * 169.254.169.254. */
function parseInetAton(host) {
  const parts = host.split(".");
  if (parts.length > 4) return null;
  const values = [];
  for (const part of parts) {
    if (/^0x[0-9a-f]+$/.test(part) || /^(?:0|[1-9][0-9]*)$/.test(part)) values.push(BigInt(part));
    else if (/^0[0-7]+$/.test(part)) values.push(BigInt("0o" + part));
    else return null;
  }
  const last = values.pop(), bits = 32n - 8n * BigInt(values.length);
  if (values.some((v) => v > 255n) || last >= 1n << bits) return null;
  return new Address(4, values.reduce((sum, v) => sum << 8n | v, 0n) << bits | last);
}

// What URL parsers delete from a host: the list Node 22 (ICU 78, Unicode 17) deletes under UTS #46, soft hyphens,
// zero-width spaces, variation selectors, and format controls among them, and the joiners and Mongolian todo soft
// hyphen that Python's idna codec (IDNA 2003 nameprep) also deletes.
const HOST_IGNORED = new RegExp("[\\u00ad\\u034f\\u1806\\u180b-\\u180d\\u180f\\u200b-\\u200d\\u2060\\u2064\\ufeff"
  + "\\ufe00-\\ufe0f\\u{1bca0}-\\u{1bca3}\\u{e0100}-\\u{e01ef}]", "gu");

/** Text without the characters URL parsers delete from a host, and with ideographic full stops as dots. */
function asHostsRead(text) {
  return text.replace(HOST_IGNORED, "").replace(/[\u3002\uff61]/g, ".");
}

/** The host of a URL as each kind of parser reads it. Browsers end the host at a backslash; Python's urlsplit keeps
 * reading to the next / and takes what follows the last @, so http://a.example\@10.0.0.5/ has two. Each host also
 * counts as browsers and Node read it once split off: percent-decoded, without the characters UTS #46 deletes, in
 * compatibility form, with ideographic full stops as dots, so http://127.0.0.%31/ and
 * http://１２７。0。0。1/ reach 127.0.0.1. */
export function hostsOf(url) {
  return [...hostsAndPorts(url).keys()];
}

/** Each host hostsOf finds, in order, and whether the reading that found it gives a port after it. The port is read
 * from the authority, never the raw URL, so http://re\u00addis:6379/ and http://redis.:6379/ have one. */
function hostsAndPorts(url) {
  const rest = after(url, "://"), hosts = new Map();
  for (const ends of [/[/\\?#]/, /[/?#]/]) {
    const authority = afterLast(rest.split(ends, 1)[0], "@");
    let forms, tail;
    if (authority.startsWith("[")) {
      const end = authority.indexOf("]");
      forms = [end >= 0 ? authority.slice(1, end) : authority.slice(1)];
      tail = end >= 0 ? authority.slice(end + 1) : "";
    } else {
      const colon = authority.indexOf(":");
      const host = stripEnd(colon >= 0 ? authority.slice(0, colon) : authority, ".");
      const decoded = nfkc(unquote(host).replace(HOST_IGNORED, "")).toLowerCase();
      forms = [host, stripEnd(decoded.replace(/[\u3002\uff61]/g, "."), ".")];
      tail = colon >= 0 ? authority.slice(colon) : "";
    }
    const hasPort = /^:[0-9]/.test(tail);
    for (const form of forms) hosts.set(form, (hosts.get(form) ?? false) || hasPort);
  }
  return hosts;
}

function ipOfHost(host) { return parseAddress(host) ?? (/^[0-9a-fx.]+$/.test(host) ? parseInetAton(host) : null); }

/** The IPv4 address inside an IPv6 one that carries it: mapped (::ffff:a.b.c.d), NAT64 (64:ff9b::a.b.c.d), or 6to4
 * (2002:ab:cd::). */
function unwrap(address) {
  if (address === null || address.version === 4) return address;
  return address.mapped ?? (address.in(NAT64) ? new Address(4, address.value & 0xffffffffn) : null)
    ?? address.sixToFour ?? address;
}

export function internalHostReason(host, rp) {
  if (!host) return null;
  if (rp.internal_hostnames.has(host) || rp.internal_host_suffixes.some((s) => host.endsWith(s))) {
    return `internal host name ${host}`;
  }
  if (rp.wildcard_dns_suffixes.some((s) => host.endsWith(s))) {
    return `wildcard DNS name ${host}, which can point at any address`;
  }
  const address = unwrap(ipOfHost(host));
  return address === null || address.isGlobal ? null : `non-public address ${address}`;
}

/** Whether what ends at end is a word and a space, on the same line. A URL there, as in "my app at
 * http://localhost:3000", sits in a sentence. A fetcher reads a value that starts with the URL, so one after =, a
 * quote, or a bracket, or at the start of a line, isn't in one. */
function afterAWord(text, end) {
  let at = end;
  while (at > 0 && (text[at - 1] === " " || text[at - 1] === "\t")) at--;
  return at > 0 && at < end && /[a-z0-9.,:;!?)\]]/.test(text[at - 1]);
}

/** [found, whole]. found is every URL in the text, including one nested inside another URL's parameters, written with
 * :// whatever run of slashes the text used, and whether each sits in a sentence. whole is false when there are more
 * than MAX_URLS, or a URL's host and user name run past MAX_URL, which no real URL's do.
 *
 * URLs nest (http://http://http://...), so the work for each one is kept to its own part of the text: the end found
 * for one URL serves the next while it lies ahead, and a URL is cut at MAX_URL. A URL with the scheme and authority of
 * one already found counts once, and the scan stops at MAX_URL_STARTS of them. */
function urlsWithPlace(text) {
  const found = [], seen = new Set(); // seen: a URL judged the same way as one already found
  let n = 0, whole = true;
  let end = -1; // where the URL found last ends, or the text's length when nothing after it ends one
  for (const match of URL_START.matches(text)) {
    if (n++ === MAX_URL_STARTS) return [found, false];
    const scheme = match[1].toLowerCase(), slashes = match[2], from = match.index + match[0].length;
    if (slashes !== "//" && !SPECIAL_SCHEMES.has(scheme)) continue;
    if (end < from) end = URL_END.searchFrom(text, from)?.index ?? text.length;
    // Twice MAX_URL is enough to cut from, since a character is at most two places long.
    const rest = head(text.slice(from, Math.min(end, from + 2 * MAX_URL)), MAX_URL);
    const authorityEnd = rest.search(AUTHORITY_END), authority = authorityEnd < 0 ? rest : rest.slice(0, authorityEnd);
    if (from + rest.length < end && authorityEnd < 0) whole = false;
    // file:///tmp/x has no host; any other run of slashes reads as // (file://// is a Windows share).
    const lead = scheme === "file" && slashes === "///" ? `${scheme}:///` : `${scheme}://`;
    const inSentence = afterAWord(text, match.index), key = `${inSentence} ${lead}${authority}`;
    if (seen.has(key)) continue;
    if (found.length === MAX_URLS) return [found, false];
    seen.add(key);
    found.push([lead + rest, inSentence]);
  }
  return [found, whole];
}

/** Every URL in the text, each cut at MAX_URL characters, up to MAX_URLS of them. */
export const urlsIn = (text) => urlsWithPlace(text)[0].map(([url]) => url);

const NO_SCHEME = /^[/\\]{2,}(?=[^/\\])/; // //host, ///host, \\host: a URL that takes the page's scheme

// A leading run of slashes, which browsers read as // however long, cut to four. The run counts the full-width slashes
// compatibility form turns into / and \, and the scheme before it may be full-width too.
const SLASH = raw`/\\\uff0f\uff3c\ufe68`; // / and \, as a character class, and what compatibility form makes them
const ANY_WIDTH_SCHEME = raw`[a-z\uff41-\uff5a][a-z0-9+.\uff41-\uff5a\uff10-\uff19\uff0b\uff0e\uff0d-]{1,30}[:\uff1a]`;
const SLASH_RUN = regex(`((?:${ANY_WIDTH_SCHEME})?[${SLASH}]{4})[${SLASH}]+`, IGNORECASE);
const ONLY_SLASHES = regex(raw`(?:[a-z][a-z0-9+.-]{1,30}:)?[/\\]+`, IGNORECASE);
const BROWSER_AUTHORITY_END = /[/\\?#]/; // where browsers end the authority; urlsplit ends it at [/?#]

/** A value as a fetcher reads a URL: browsers, Node's URL, and Python's urlsplit strip control characters and spaces
 * from the ends and drop tabs and line breaks from inside, so http://loc\talhost/ fetches localhost. A leading run of
 * slashes is cut to four. Linear in the value. */
function fetcherForm(value) {
  value = strip(value); // spaces as Python's str.strip has them, then U+0000 to U+0020
  let start = 0, end = value.length;
  while (end > 0 && value[end - 1] <= " ") end--;
  while (start < end && value[start] <= " ") start++;
  value = value.slice(start, end).replace(/[\t\n\r]/g, "");
  const run = SLASH_RUN.match(value);
  return run ? run[1] + value.slice(run[0].length) : value;
}

/** [urls, whole]: the URLs a fetcher could reach from each value that is one, which is what an app fetches, and whether
 * each was read whole.
 *
 * A value is read as given and decoded once more, since a fetcher reads http://example.com%2f@10.0.0.5/ undecoded and
 * reaches 10.0.0.5, while an app that decodes it first reaches example.com. Both readings are cleaned in full and
 * searched whole for where the authority ends, so no padding or user name, however long, keeps the host out of reach.
 * An app may also put a value in compatibility form before it fetches it, which turns http://example.com／@10.0.0.5/
 * into a different URL. That form can make one character eighteen, so it covers the first 3 * MAX_URL characters, read
 * after the leading run of slashes is cut. */
function valueUrls(req) {
  const urls = new Set();
  let whole = true;
  for (const given of req.parsed.values) {
    const readings = new Map(); // in this order, as in Python, so both name the same host in the reason
    for (const form of [given, unquotePlus(given).replaceAll("\\/", "/")]) {
      const cleaned = fetcherForm(form).toLowerCase();
      if (!readings.has(cleaned)) readings.set(cleaned, false);
      const start = head(cleaned, 3 * MAX_URL), normal = fetcherForm(nfkc(start)).toLowerCase();
      if (!readings.has(normal)) readings.set(normal, start.length < cleaned.length);
    }
    for (const [reading, cut] of readings) {
      const [found, read] = wholeValueUrls(reading, cut);
      whole &&= read;
      for (const url of found) urls.add(url);
    }
  }
  return [[...urls], whole];
}

/** An authority's host, brackets kept, and its port with the colon, leading zeros dropped as fetchers drop them, so
 * :0000080 reads as :80. */
function hostAndPort(authority) {
  const bracketed = authority.startsWith("["), at = authority.indexOf(bracketed ? "]" : ":");
  if (at < 0) return [authority, ""];
  const end = bracketed ? at + 1 : at;
  let port = authority.slice(end);
  if (/^[0-9]+$/.test(port.slice(1))) port = `:${port.slice(1).replace(/^0+/, "") || "0"}`;
  return [authority.slice(0, end), head(port, 32)];
}

/** [urls, read]: the URLs a value that is one leads to: its scheme with the host and port after the last @ of its
 * authority, as browsers end the authority and as urlsplit does. A value with no scheme counts as http when it starts
 * with two or more slashes or backslashes, which browsers and Node resolve against the page as //host. False when a
 * host is longer than MAX_URL even once decoded and stripped of what parsers delete, which no real host is, or when the
 * value was cut before its authority ended. */
function wholeValueUrls(value, cut) {
  let match = URL_START.match(value), lead = "http://";
  if (match) {
    const scheme = match[1].toLowerCase(), slashes = match[2];
    if (slashes !== "//" && !SPECIAL_SCHEMES.has(scheme)) return [[], true];
    lead = scheme === "file" && slashes === "///" ? `${scheme}:///` : `${scheme}://`;
  } else match = NO_SCHEME.exec(value);
  if (!match) return [[], !(cut && ONLY_SLASHES.fullmatch(value))]; // cut before what follows the slashes
  const rest = value.slice(match[0].length), urls = new Set();
  let read = true;
  for (const authorityEnd of [BROWSER_AUTHORITY_END, AUTHORITY_END]) {
    const end = rest.search(authorityEnd);
    if (end < 0 && cut) read = false;
    let [host, port] = hostAndPort(afterLast(end < 0 ? rest : rest.slice(0, end), "@"));
    if (len(host) > MAX_URL) {
      host = asHostsRead(unquote(host)); // what a fetcher reads of it, which may be short
      if (len(host) > MAX_URL) {
        read = false;
        host = head(host, MAX_URL);
      }
    }
    urls.add(`${lead}${host}${port}/`);
  }
  return [urls, read];
}

function checkContent(req, rp, out, fetchesUrls) {
  const text = contentOf(req);
  // A soft hyphen or 。 in a callback domain, which a fetcher drops or reads as a dot.
  const hostsRead = asHostsRead(text), padded = hostsRead !== text;
  if (rp.oob_pattern.search(text) || (padded && rp.oob_pattern.search(hostsRead))) {
    out.add("oob_callback", "points at an out-of-band callback service used to confirm blind attacks");
  } else if (OOB_SHAPE.search(text) || (padded && OOB_SHAPE.search(hostsRead))) {
    out.add("oob_callback_shape", "contains a hostname shaped like an interactsh callback, on any domain");
  }
  const slashed = text.replaceAll("\\", "/"); // Windows servers read ..\\..\\ as ../../
  if (urlRunsScript(req)) { // in place of injection_probe: the same test string, where only an attack puts it
    out.add("script_injection", "the URL carries a script tag, an event handler, or a javascript: link, which "
      + "runs in the page when the app echoes it");
  } else if (rp.injection_markers.some((m) => text.includes(m) || slashed.includes(m))) {
    out.add("injection_probe", "contains an injection test string");
  } else if (TEMPLATE_PROBE.search(text)) {
    out.add("injection_probe", "contains a template injection test, such as {{7*7}} or ${7*7}");
  } else if (EVENT_HANDLER.search(text)) {
    out.add("injection_probe", "contains an HTML tag with an event handler, such as <svg onload=...>");
  } else if (req.parsed.names.some((name) => name.toLowerCase().split(FIELD_SPLIT)
    .some((part) => NOSQL_OPERATORS.has(part)))) {
    out.add("injection_probe", "contains a MongoDB operator, such as $ne or $where, as a field name");
  }
  const sender = req.ip ? unwrap(ipOfHost(req.ip.toLowerCase())) : null;
  // An action that fetches URLs (a link preview, a PDF renderer) may fetch one inside a sentence too.
  const [found, foundWhole] = urlsWithPlace(text), [held, heldWhole] = valueUrls(req), whole = foundWhole && heldWhole;
  if (!whole) out.add("unread_input", "more URLs, or a longer one, than Oluso judges in one request");
  if (fetchesUrls && !(whole && req.parsed.complete && req.body_complete && textItems(req)[1])) {
    // A URL in what Oluso didn't read could be the one the server fetches.
    out.add("internal_url", "Oluso couldn't read all of this request, on an action that fetches URLs");
  }
  // A field that holds a URL whole is what an app fetches, so it's judged however many URLs the text has.
  for (const [url, inSentence] of [...held.map((url) => [url, false]), ...found]) {
    const scheme = before(url, "://");
    for (const [host, hasPort] of hostsAndPorts(url)) {
      judgeUrl(url, scheme, host, hasPort, sender, rp, out, inSentence && !fetchesUrls);
    }
  }
}

function isMetadata(host, address) {
  return METADATA_HOSTS.has(host) || (address !== null && METADATA_NETWORKS.some((network) => address.in(network)));
}

/** Internal targets people name in ordinary writing: a loopback or private address written as an address, localhost, a
 * local file (file:/// or file://localhost/), and, with service, a bare service name given a port. A wildcard DNS name
 * can point at a metadata service, an internal name at anything, and a file:// URL with a host at a Windows network
 * share, so those, link-local addresses, and metadata services never are. */
function mentionable(host, address, service = false) {
  if (isMetadata(host, address)) return false;
  if (address !== null) return (address.isLoopback || address.isPrivate) && !address.isLinkLocal;
  return service || host === "" || host === "localhost" || host.endsWith(".localhost");
}

/** mention is true for a URL in a sentence on an action that doesn't fetch URLs. There a loopback or private address,
 * localhost, a service name with a port, or a file:// URL is internal_url_mention, which doesn't stop the request
 * alone: someone asking for help with http://localhost:3000 isn't attacking. Every other internal target stays
 * internal_url. */
function judgeUrl(url, scheme, host, hasPort, sender, rp, out, mention) {
  const address = unwrap(ipOfHost(host)), fromSender = sender !== null && address !== null && address.equals(sender);
  const internal = (soft, reason) => out.add(mention && soft ? "internal_url_mention" : "internal_url", reason);
  if (fromSender) {
    out.add("callback_to_sender", "a URL aimed back at the sender's own address, where an attacker listens for "
      + "callbacks");
  }
  if (ALWAYS_INTERNAL_SCHEMES.has(scheme)) {
    internal(scheme === "file" && mentionable(host, address),
      `${scheme}:// URL, which only server-side request forgery uses`);
    return;
  }
  const reason = internalHostReason(host, rp);
  if (reason) {
    internal(mentionable(host, address), `URL aimed inside the network: ${reason}`);
    return;
  }
  if (!WEB_SCHEMES.has(scheme)) return; // an app's own scheme, such as myapp://callback, names no host on the network
  if (address !== null) {
    if (!fromSender) {
      out.add("ip_literal_url", `URL aimed at the raw address ${address} instead of a host name, as a test server's `
        + "listener often is");
    }
  } else if (SINGLE_LABEL.fullmatch(host)) {
    if (hasPort) { // http://redis:6379/ names a service inside a container network
      internal(mentionable(host, address, true), `URL aimed inside the network: service name ${host} with a port`);
    } else {
      out.add("single_label_url", `URL with the bare host name ${host}, which resolves only inside a network`);
    }
  }
  if (rp.open_redirectors.some((r) => host === r || host.endsWith("." + r))) {
    out.add("open_redirector", `URL through the open redirector ${host}`);
  }
}

// Header values: the strong checks on cookies, Referer, User-Agent, and the rest, which log libraries and apps read

/** Every header value an app or its logger might read, with each cookie value on its own, decoded. */
export function headerValues(req) {
  const values = req.cookies().map(([, value]) => unquotePlus(value));
  for (const name of Object.keys(req.headers)) if (!HEADER_VALUE_SKIP.has(name)) values.push(req.headers[name]);
  return values.filter(Boolean).map((v) => nfkc(v).toLowerCase());
}

/** Whether the text holds a callback host, as sent or once its percent-encoding is undone: once, and once more for a
 * URL inside another URL's parameter. The F of %2F would otherwise run into the host's first label. */
function namesCallback(shape, text) {
  const levels = [text];
  while (levels.at(-1).includes("%") && levels.length < 3) levels.push(unquote(levels.at(-1)));
  return levels.some((level) => {
    const read = nfkc(level).toLowerCase(), hostsRead = asHostsRead(read);
    return shape.search(read) || (hostsRead !== read && shape.search(hostsRead));
  });
}

function checkHeaderValues(req, rp, out) {
  const values = headerValues(req), joined = values.join("\n");
  const hostsRead = asHostsRead(joined); // a soft hyphen or 。 in a callback domain, as in the body
  if (rp.oob_pattern.search(joined) || (hostsRead !== joined && rp.oob_pattern.search(hostsRead))) {
    out.add("oob_callback", "a header names an out-of-band callback service used to confirm blind attacks");
  } else {
    const sent = Object.keys(req.headers).filter((name) => !HEADER_VALUE_SKIP.has(name))
      .map((name) => req.headers[name]).join("\n");
    const cookies = req.cookies().map(([, value]) => value).join("\0"); // \0, so the start of a value isn't a space
    if (namesCallback(OOB_SHAPE, sent) || namesCallback(OOB_IN_COOKIE, unquotePlus(cookies))) {
      out.add("oob_callback_shape", "a header or cookie contains a hostname shaped like an interactsh callback, on any "
        + "domain");
    }
  }
  if (rp.header_markers.some((m) => joined.includes(m))) {
    out.add("injection_probe", "a header carries an injection test string, such as ${jndi:");
  }
  if (req.cookies().some(([, value]) => serialized(value))) {
    out.add("deserialization_probe", "a cookie carries a serialized Java, .NET, PHP, or Python object");
  }
  for (const value of values) {
    const normal = sqlNormal(head(value, VALUE_WINDOW));
    if (SQL_STRONG.some((p) => p.search(normal))) {
      out.add("sql_injection", "a header or cookie carries SQL injection");
      return;
    }
  }
}

/** Headers some attack tools add to every request, which give the tool away under any user agent. */
function checkToolHeaders(req, rp, out) {
  for (const [name, value] of rp.tool_headers) {
    if (req.hasHeader(name) && req.header(name).toLowerCase().includes(value)) {
      out.add("attack_tool_header", `a header only an attack tool sends: ${value ? `${name}: ${value}` : name}`);
      return;
    }
  }
}

// Tokens: a JSON Web Token whose header turns off or redirects signature checks

const BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64_VALUES = new Map([...BASE64].map((char, i) => [char, i]));

/** base64.b64decode as Python does it by default: it skips characters outside the alphabet, and stops at the padding
 * that completes a group. Null where Python raises. */
function decodeBase64(text) {
  if (/[^\x00-\x7f]/.test(text)) return null;
  const out = [];
  let position = 0, left = 0, pads = 0;
  for (const char of text) {
    if (char === "=") {
      if (position >= 2 && position + ++pads >= 4) return Uint8Array.from(out);
      continue;
    }
    const value = BASE64_VALUES.get(char);
    if (value === undefined) continue;
    pads = 0;
    if (position === 0) left = value;
    else if (position === 1) { out.push(left << 2 | value >> 4); left = value & 15; }
    else if (position === 2) { out.push(left << 4 | value >> 2); left = value & 3; }
    else out.push(left << 6 | value);
    position = (position + 1) % 4;
  }
  return position === 0 ? Uint8Array.from(out) : null;
}

const fromUrlSafe = (text) => text.replaceAll("-", "+").replaceAll("_", "/");
const padding = (text) => "=".repeat((4 - text.length % 4) % 4);

/** JSON in bytes as json.loads reads it: UTF-8, or UTF-16 or UTF-32 when zero bytes say so. Throws when it can't. */
function decodeJsonBytes(bytes) {
  const step = bytes.length >= 2 && bytes[0] && !bytes[1] ? (bytes.length >= 4 && !bytes[2] && !bytes[3] ? 4 : 2) : 1;
  if (step === 1) {
    // Python passes encoded halves of surrogate pairs through. They can't change what the checks look for.
    const text = new TextDecoder("utf-8", { ignoreBOM: true }).decode(bytes);
    if (text.includes("\ufffd") && !validUtf8(bytes)) throw new Error("not UTF-8");
    return text;
  }
  if (bytes.length % step) throw new Error("truncated data");
  let out = "";
  for (let i = 0; i < bytes.length; i += step) {
    const code = bytes[i] | bytes[i + 1] << 8;
    out += step === 2 ? String.fromCharCode(code)
      : String.fromCodePoint((code | bytes[i + 2] << 16 | bytes[i + 3] << 24) >>> 0);
  }
  return out;
}

const UTF8 = new RegExp(raw`^(?:[\0-\x7f]|[\xc2-\xdf][\x80-\xbf]|\xe0[\xa0-\xbf][\x80-\xbf]|[\xe1-\xef][\x80-\xbf]{2}`
  + raw`|\xf0[\x90-\xbf][\x80-\xbf]{2}|[\xf1-\xf3][\x80-\xbf]{3}|\xf4[\x80-\x8f][\x80-\xbf]{2})*$`);

/** Whether bytes are UTF-8, where an encoded half of a surrogate pair counts as one too (Python's surrogatepass). */
function validUtf8(bytes) {
  let text = "";
  for (const byte of bytes) text += String.fromCharCode(byte);
  return UTF8.test(text);
}

const TOKEN_RUN = /[A-Za-z0-9_-]+/g;
const TOKEN_REST = /\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*/y;

/** What e[yw][A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]* finds in the text, in linear time. That pattern reads a
 * run of eyJeyJeyJ again from each ey in it. Only a run that ends at a dot can hold a token, so here each is read
 * once. */
export function* tokensIn(text) {
  let at = 0;
  for (;;) {
    TOKEN_RUN.lastIndex = at;
    const run = TOKEN_RUN.exec(text);
    if (!run) return;
    const end = run.index + run[0].length, start = run[0].search(/e[yw]/);
    TOKEN_REST.lastIndex = end;
    const rest = start >= 0 && run[0].length - start >= 6 ? TOKEN_REST.exec(text) : null;
    at = rest ? end + rest[0].length : end; // with no token here, what follows the dot can start one
    if (rest) yield text.slice(run.index + start, at);
  }
}

/** Each signed token's header, from any request header (X-Access-Token as much as Authorization), the query, or the
 * body. */
function* jwtHeaders(req) {
  for (const source of [...Object.values(req.headers), unquote(req.query), head(req.body, MAX_CONTENT)]) {
    if (!source) continue;
    for (const token of tokensIn(source)) {
      const first = before(token, ".");
      let text, header;
      try {
        text = decodeJsonBytes(decodeBase64(fromUrlSafe(first) + padding(first)));
      } catch {
        continue;
      }
      if (tooDeep(text)) {
        yield [TOO_DEEP, token];
        continue;
      }
      try {
        header = parseJson(text);
      } catch {
        continue;
      }
      if (header instanceof Map && !header.has("enc")) yield [header, token]; // signed tokens only, not encrypted ones
    }
  }
}

function checkTokens(req, out) {
  for (const [header, token] of jwtHeaders(req)) {
    if (header === TOO_DEEP) {
      out.add("jwt_tampered", "token whose header is nested deeper than a parser accepts, which can hide alg none "
        + "from one parser and not another");
      return;
    }
    const alg = header.get("alg"), kid = header.get("kid");
    if (typeof alg === "string" && strip(alg).toLowerCase() === "none") {
      out.add("jwt_tampered", "token with alg none, which turns off signature checks");
      return;
    }
    if (typeof kid === "string" && KID_ATTACK.some((m) => kid.includes(m))) {
      out.add("jwt_tampered", "token whose key id carries a file path or injection string");
      return;
    }
    if (["jku", "x5u", "jwk"].some((k) => header.has(k))
        && (header.has("typ") ? str(header.get("typ")) : "").toLowerCase() !== "dpop+jwt") {
      out.add("jwt_tampered", "token that tells the server where to fetch its key (jku, x5u, or jwk), so the sender "
        + "can sign with a key of their own");
      return;
    }
    if (token.endsWith(".")) {
      out.add("jwt_tampered", "token with its signature stripped");
      return;
    }
  }
}

// Fields an action never accepts from a client, such as is_admin on sign-up

/** Every field name in the query string and the JSON, form, or multipart body, at any depth, lowercased. user[role] and
 * user.role give user and role. */
export function fieldNames(req) {
  return new Set(req.parsed.names.flatMap((name) => name.toLowerCase().split(FIELD_SPLIT)).filter(Boolean));
}

const SQUASHED = regex(raw`[_\-\s]`);

/** A field name as frameworks match it: is_admin, isAdmin, is-admin, and IsAdmin are one field. */
export const squash = (name) => SQUASHED.sub(() => "", name.toLowerCase());

function checkFields(req, forbiddenFields, out) {
  if (!req.body && !req.query) return;
  const names = fieldNames(req);
  if (names.has("__proto__") || (names.has("constructor") && names.has("prototype"))) {
    out.add("prototype_pollution", "sets __proto__ or constructor.prototype, which rewrites every object in a "
      + "JavaScript server");
  }
  if (forbiddenFields.length) {
    const forbidden = new Map(forbiddenFields.map((f) => [squash(f), f]));
    const sent = sortedText(new Set([...names].map((n) => forbidden.get(squash(n))).filter((f) => f !== undefined)));
    if (sent.length) {
      out.add("forbidden_field", `sent ${sent.join(", ")}, which this action never accepts from a client`);
    }
  }
  const { data, query_names: queryNames, body_names: bodyNames } = req.parsed;
  const count = new Set(queryNames).size
    + (data instanceof Map ? data.size : data !== null ? 0 : new Set(bodyNames).size);
  if (count > FLOOD_NAMES) {
    out.add("parameter_flood", `${count} parameter names in one request, as a parameter-mining tool sends`);
  }
}

// Framing: headers that make a front proxy and the app disagree on where a request ends

function checkFraming(req, out) {
  if (req.fragment) {
    // Hard: a solved puzzle mustn't let it through, since a script that solves one can still send the #.
    out.add("target_fragment", "a # in the request target, which no browser sends and servers read in different ways, "
      + "so the path Oluso judges may not be the one the app serves");
  }
  const encoded = req.hasHeader("transfer-encoding");
  if (req.hasHeader("content-length") && encoded) {
    out.add("desync_probe", "sends both Content-Length and Transfer-Encoding, a request smuggling probe");
  } else if (req.header("content-length").includes(",")) {
    out.add("desync_probe", "sends Content-Length more than once, a request smuggling probe");
  } else if (encoded && req.header("transfer-encoding").split(",")
    .some((c) => !TRANSFER_CODINGS.has(strip(c).toLowerCase()))) {
    out.add("desync_probe", "a Transfer-Encoding no server defines, such as xchunked, a request smuggling probe");
  } else if (Object.keys(req.headers).some((name) => BAD_HEADER_NAME.search(name))) {
    out.add("desync_probe", "a header name with whitespace or a control character, a request smuggling probe");
  }
}

// SQL injection, judged one parameter value at a time

const isSpace = (char) => strip(char) === "";

/** ORDER BY and a column number to the end of the query, after a quote or a bracket: 1' ORDER BY 3--. As the pattern
 * (?:^|['")])\s*\)*\s*order\s+by\s+\d+\s*(?:--|#|$), this retried the brackets before it from every bracket and took
 * time in the square of their number. The scan finds each ORDER BY and looks back once. */
const ORDER_BY = {
  tail: regex(raw`order\s+by\s+\d+\s*(?:--|#|$)`),

  search(text) {
    for (const match of this.tail.matches(text)) {
      let start = match.index, bracket = false;
      while (start && (text[start - 1] === ")" || isSpace(text[start - 1]))) {
        start--;
        if (text[start] === ")") bracket = true;
      }
      if (!start || bracket || text[start - 1] === "'" || text[start - 1] === '"') return match;
    }
    return null;
  },
};

/** sqlmap's heuristic characters, 1)(.,""'.( and the like: five or more of ()'". in a row with a quote and a bracket
 * among them. As a pattern with two lookaheads, this read a run again from each of its characters and took time in the
 * square of its length. */
const SQLMAP_CHARACTERS = {
  run: regex(raw`[()'\".,]{5,}`),

  search(text) {
    for (const match of this.run.matches(text)) if (/['"]/.test(match[0]) && /[()]/.test(match[0])) return match;
    return null;
  },
};

const SQL_STRONG = [
  // Boolean tests: OR 1=1, AND 2786=2786, AND 7614=8105, ' OR 'a'='a
  raw`(?:^|['\")\s])(?:and|or|xor|&&|\|\|)\s*['\"(]?\s*`
  + raw`(?:(\w+)\s*['\")]?\s*=\s*['\"(]?\s*\1(?!\w)|\d{3,}\s*(?:=|<>|!=|<|>)\s*\d{3,})`,
  // Time delays, with plain arithmetic allowed inside the brackets: SLEEP(5), SLEEP(2+3)
  raw`\b(?:sleep|pg_sleep)\s*\(\s*\d[\d.\s+*/()-]{0,20}\)`,
  raw`\bbenchmark\s*\(\s*\d+\s*,`,
  raw`\bwaitfor\s+(?:delay|time)\s+'`,
  raw`\b(?:dbms_pipe\.receive_message|dbms_lock\.sleep)\b|\brandomblob\s*\(\s*\d{6,}`,
  // UNION SELECT followed by something only a query has. A bracket can stand in for a space: UNION(SELECT 1,2)
  raw`\bunion(?:\s+(?:all|distinct))?(?:\s+|\s*\(\s*)select\s+(?:null\b|@@|0x|char\s*\(|concat|`
  + raw`\(*\s*\d+\s*(?:,|--|#|\)|$|from\b)|[\w.]+\s*(?:,|\(|from\b))`,
  // Error-based extraction and system catalogs
  raw`\b(?:extractvalue|updatexml)\s*\(|\bconvert\s*\(\s*int\s*,`,
  raw`@@version\b|\binformation_schema\b|\bpg_catalog\b|\bsysobjects\b|\bmysql\.user\b|\bxp_cmdshell\b|`
  + raw`\bload_file\s*\(|\binto\s+(?:out|dump)file\b`,
  // Column counting (ORDER BY 3--, in ORDER_BY) and stacked statements
  raw`;\s*(?:drop\s+(?:table|database)|truncate\s+table|exec(?:ute)?\s*(?:\(|master|xp_)|declare\s+@|`
  + raw`shutdown\b|insert\s+into|delete\s+from|update\s+\w+\s+set\s+\w+\s*=|select\s+(?:pg_sleep|sleep|\*|@@|\d))`,
  // A quote that closes the string, then a comment that cuts off the rest of the query: admin'--
  raw`['\"]\s*\)*\s*(?:--[\s-]*|#)$`,
].map((p) => regex(p)).concat(ORDER_BY);
const SQL_PROBE = [
  raw`^[\w.@-]*\s*['\"\\]+\)*$`, // 1'  admin"  5\\  3 '
  raw`^['\"]+[\w.@-]*$`, // '1
].map((p) => regex(p)).concat(SQLMAP_CHARACTERS);
const SPACE_RUNS = regex(raw`\s+`);
const DIGITS = regex(raw`\d*`);

/** Path segments, then every query, form, JSON, and multipart value, decoded the way the app decodes them. */
export function parameterValues(req) {
  return [...req.path.split("/").filter(Boolean).map(unquote), ...req.parsed.values.filter(Boolean)];
}

/** A value decoded until it stops changing, up to three times: sqlmap and WAF-evasion tampers encode twice or more. */
function decoded(value) {
  for (let i = 0; i < 3; i++) {
    const next = unquotePlus(value);
    if (next === value) break;
    value = next;
  }
  return value;
}

function stripComments(value, opener, replace) {
  const out = [];
  let at = 0;
  for (;;) {
    const start = value.indexOf(opener, at);
    if (start < 0) break;
    const inner = start + opener.length, end = value.indexOf("*/", inner);
    if (end < 0) break; // no comment after this one closes either
    out.push(value.slice(at, start), replace(value.slice(inner, end)));
    at = end + 2;
  }
  return out.length ? out.join("") + value.slice(at) : value;
}

/** Versioned comments become their text, since /*!50000UNION*\/ runs as UNION in MySQL, and then every other comment
 * becomes a space (UNION/**\/SELECT). A comment with no end stays. Each pass finds a comment's end once, so the time
 * grows with the length: a pattern looked for the end from every unclosed start, and a body of unclosed comments took
 * minutes. */
function stripSqlComments(value) {
  const plain = stripComments(value, "/*!", (inner) => ` ${inner.slice(DIGITS.match(inner)[0].length)} `);
  return stripComments(plain, "/*", () => " ");
}

function sqlNormal(value) {
  return sqlFinish(stripSqlComments(decoded(value)));
}

function sqlFinish(value) {
  return strip(SPACE_RUNS.sub(() => " ", nfkc(value).toLowerCase()));
}

/** windows(sqlNormal(value)), in time linear in the value. Comments are cut and white space collapsed first, so
 * padding still can't push a payload out of the windows, and then only the start and end of a value that's still long
 * are put in compatibility form, which can make one character eighteen. */
function sqlWindows(value) {
  const text = SPACE_RUNS.sub(() => " ", stripSqlComments(decoded(value)));
  if (len(text) <= SQL_PIECE) return windows(sqlFinish(text));
  const start = sqlFinish(head(text, SQL_PIECE)), end = sqlFinish(tail(text, SQL_PIECE));
  // Too little was left to cut by windows.
  if (len(start) + len(end) <= 2 * VALUE_WINDOW) return windows(sqlFinish(text));
  return [head(start, VALUE_WINDOW), tail(end, VALUE_WINDOW)];
}

/** A value, or its start and end when it's long. Padding is cut before this, since sqlNormal collapses whitespace and
 * comments. */
function windows(value) {
  return len(value) <= VALUE_WINDOW ? [value] : [head(value, VALUE_WINDOW), tail(value, VALUE_WINDOW)];
}

// Shell commands after a separator: ; id, | whoami, && cat /etc/passwd, $(id), `id`, a newline, and so on
const TICK = "`";
const CMD_SEP = raw`(?:[;|${TICK}\n\r]|&&|\$\()`;
const CMD_END = raw`\s*(?:$|[;|${TICK}&#)\n\r])`;
const PATHISH = raw`(?:[/~]|\.\.?/|[a-z]:\\)`;
const COMMAND = [
  CMD_SEP + raw`\s*(?:id|whoami|uname(?:\s+-[a-z]+)?|pwd|hostname|ifconfig|ipconfig|printenv|env)` + CMD_END,
  CMD_SEP + raw`\s*(?:cat|head|tail|more|less|type|nl|tac)\s+(?:-[a-z]+\s+)*` + PATHISH,
  CMD_SEP + raw`\s*(?:ls|dir)(?:\s+-[a-z]+)*(?:` + CMD_END + raw`|\s+` + PATHISH + ")",
  CMD_SEP + raw`\s*(?:sleep|timeout)\s+\d+` + CMD_END,
  CMD_SEP + raw`\s*ping\s+-[cn]\s*\d+`,
  CMD_SEP + raw`\s*(?:curl|wget|nc|ncat|netcat|bash|sh|nslookup|dig|powershell(?:\.exe)?|cmd(?:\.exe)?|python3?`
  + raw`|perl|php)\s+(?:-|https?:|/)`,
  raw`${TICK}\s*(?:id|whoami|uname|hostname|curl|wget|sleep|nslookup|ping)\b[^${TICK}]*${TICK}`,
].map((p) => regex(p));
const IFS = regex(raw`\$\{ifs[^}]*\}|\$ifs\b`);

const commandNormal = (value) => IFS.sub(() => " ", nfkc(decoded(value)).toLowerCase());

/** A base64 Python pickle of protocol 2 to 5: it starts with byte 0x80 and the protocol, and ends with STOP. */
function pickle(given) {
  const value = strip(given);
  if (!value.startsWith("gA") || value.length < 8 || value.length > MAX_CONTENT) return false;
  const urlSafe = value.includes("-") || value.includes("_");
  const bytes = decodeBase64((urlSafe ? fromUrlSafe(value) : value) + padding(value));
  return bytes !== null && bytes.length >= 3 && bytes[0] === 0x80 && bytes[1] >= 2 && bytes[1] <= 5
    && bytes.at(-1) === 0x2e;
}

const SERIALIZED_HINTS = ["rO0AB", "AAEAAAD", "gASV", "0005", ':"'];

/** A serialized object, or a pickle of protocol 2 to 5. The substring test first keeps long text fast. */
export function serialized(value) {
  return (SERIALIZED_HINTS.some((hint) => value.includes(hint)) && SERIALIZED.search(strip(value)) !== null)
    || pickle(value);
}

function checkValues(req, out) {
  const values = parameterValues(req);
  if (values.some(serialized)) {
    out.add("deserialization_probe", "a parameter carries a serialized Java, .NET, PHP, or Python object");
  }
  checkSql(judgedValues([...values, ...req.parsed.names], out), out);
  for (const given of values) {
    if (len(given) > MAX_COMMAND_VALUE * 3) continue;
    const value = commandNormal(given);
    if (len(value) <= MAX_COMMAND_VALUE && COMMAND.some((p) => p.search(value))) {
      out.add("command_injection", "a parameter carries a shell command after a separator, such as ; id or | whoami");
      break;
    }
  }
}

function judgedValues(values, out) {
  const judged = [];
  let budget = MAX_JUDGED;
  for (const given of values) {
    for (const window of sqlWindows(given)) {
      budget -= len(window);
      if (budget < 0) {
        out.add("unread_input", "more parameter text than Oluso judges in one request");
        return judged;
      }
      judged.push(window);
    }
  }
  return judged;
}

function checkSql(values, out) {
  let probe = false;
  for (const value of values) {
    if (SQL_STRONG.some((p) => p.search(value))) {
      out.add("sql_injection", "a parameter carries SQL injection: a boolean test, delay, UNION, or comment");
      return;
    }
    probe ||= SQL_PROBE.some((p) => p.search(value));
  }
  if (probe) {
    out.add("sql_probe", "a parameter carries a stray quote or the characters sqlmap uses to test for errors");
  }
}

// Header injection: a CR or LF in the path or query, followed by something shaped like a header

const LINE_BREAK = regex(raw`[\r\n\u560a\u560d]`);
const SPACE_RUN = regex(raw`\s*`);
const HEADER_NAME = regex(raw`[a-z0-9-]{2,40}\s*:`, IGNORECASE);

/** A line break, spaces, then a header name and a colon: %0d%0aSet-Cookie:. As one pattern, this read a run of breaks
 * again from each break in it. Only the end of a run can start a name, so each run is read once. */
function crlfHeader(text) {
  let after = -1;
  for (const { index } of LINE_BREAK.matches(text)) {
    if (index < after) continue; // a break inside the run just read, which ends at the same place
    after = index + 1 + SPACE_RUN.matchAt(text, index + 1)[0].length;
    if (HEADER_NAME.matchAt(text, after)) return true;
  }
  return false;
}

function checkCrlf(req, out) {
  let text = req.path + "?" + req.query;
  for (let i = 0; i < 3; i++) {
    const next = unquote(text);
    if (next === text) break;
    text = next;
  }
  if (crlfHeader(text)) {
    out.add("crlf_injection", "the path or query carries a line break followed by a header, which splits a response or "
      + "a redirect");
  }
}

// Limits on how much of a request Oluso reads

function checkLimits(req, out) {
  if (!req.body_complete) {
    out.add("unread_input", "the body is over the adapter's size limit, so Oluso didn't read it");
  } else if (req.parsed.deep) out.add("unread_input", "JSON nested deeper than a parser accepts");
  else if (req.parsed.unclear) out.add("unread_input", req.parsed.unclear);
  else if (!req.parsed.complete) out.add("unread_input", "more fields or nesting than Oluso reads");
  else if (!textItems(req)[1]) out.add("unread_input", "more parameter text than Oluso searches in one request");
}

// Path

/** Scanner word-list paths, in the raw path and in canonical form, so /%2eenv and /.git;x/config count. An entry inside
 * the matched route's own path prefix is the site's, as /wp-login.php is on a WordPress site that names it as a route,
 * so it doesn't count there. */
const PAGE_ASSET = /\.(?:css|js|mjs|map|png|jpe?g|gif|svg|webp|avif|ico|bmp|woff2?|ttf|otf|eot|mp4|webm|mp3|ogg)$/;
const SERVER_SCRIPT = /\.(?:php[0-9]?|phtml|aspx?|ashx|jsp|cgi)(?:\/|$)/;
// More of what can run a script and hand it the rest of the path. .pl and .py are also country domains, and page caches
// and image proxies put host names in paths, so www.example.pl/ and https://example.pl/ don't count.
const PATH_TO_SCRIPT = /\/cgi-bin\/|\.(?:phar|asmx|svc|jspx|cf[cm]|fcgi|rb)\/|(?:^|[^:])\/[^/.]+\.p[ly]\//;
// What no page asset's address holds once it's decoded: a ? or #, which a second decode turns into a query or a
// fragment (/login%3f.png), a null byte or a line break, which can end the path early (/login%00.png), a \, and a %
// that's left over, which servers read in different ways (/login%u003f.png).
const NOT_IN_ASSET = /[\x00-\x1f\x7f\\?#%]/;
const CGI_FOLDER = "/cgi-bin/";
// WordPress's folder for pictures and documents, and a name in it that a server may run, with or without more path
// after it. An attacker uploads one to run it. A picture that WordPress stores as index.php_.png isn't one.
const UPLOADS_FOLDER = "/wp-content/uploads/";
const RUNNABLE = /\.(?:ph(?:p[0-9s]?|t|tml?|ar)|aspx?|ashx|asmx|jspx?|cf[cm]|f?cgi)(?:[/\x00]|$)/;
const uploadedScript = (path) => path.includes(UPLOADS_FOLDER)
  && RUNNABLE.test(path.slice(path.indexOf(UPLOADS_FOLDER)));
// What follows /cgi-bin/ in the address of a page asset that no script there answers: a file in the folder itself, or
// in a folder that sites name for their assets, as in images/nav/logo.gif. A server runs the script that a path names,
// whatever comes after it, so luci/x.css is a request for luci.
const CGI_ASSET = regex(raw`^(?:(?:images?|img|icons?|pics|graphics|media|css|styles?|js|static|assets|fonts?)/`
  + raw`(?:[^/.\x00-\x1f\x7f\\?#%]+/)*)?[^/\x00-\x1f\x7f\\?#%]+$`);
// A . or .. segment, plain or encoded, as in /cgi-bin/x/.%2e/%%32%65%%32%65/bin/sh. Browsers resolve these before they
// send a path, so only a tool sends one. hasDotSegments knows every spelling but the overlong one, %c0%ae.
const DOT_SEGMENT = regex(raw`(?:[/\\]|%(?:25)*(?:2f|5c)|%c0%af)(?:\.|%(?:25)*2e|%%32%65|%c0%ae){1,2}`
  + raw`(?:[/\\;]|%(?:25)*(?:2f|5c)|%c0%af|$)`);

// A page asset (a stylesheet, script, image, or font) under a folder entry such as /wp-content/ is a reader of a site
// on that platform loading the page, so folder entries don't count for it. Hidden folders such as /.git/ and file
// entries such as /.env still do, and so does a path with a server script before the asset, as in
// /uploads/x.php/style.css. A .pl folder is a script only in /cgi-bin/: elsewhere it's more likely a page cache's
// folder for a site, as in /wp-content/cache/example.pl/style.css.
//
// The rule pack lists the scripts under /cgi-bin/ that attackers go after. They count whatever follows the name, and so
// does a path with a dot segment, even one that leaves no /cgi-bin/ once it's resolved. Anything else there is
// cgi_path, which needs a second oddity to challenge: scanners guess names in that folder, but older sites and ad
// trackers serve real scripts from it, and a script's own stylesheets carry its name. The engine counts the names one
// sender asks for that the app doesn't have. Page assets that no script answers (see CGI_ASSET) never count. A route
// that covers the folder makes all of it the site's.
function checkPath(req, rp, out, routePrefix) {
  const sent = req.path.toLowerCase(), canonical = req.canonical_path;
  const paths = [sent, canonical, canonical + "/"];
  const declared = routePrefix ? routePrefix + "/" : "";
  const script = SERVER_SCRIPT.test(canonical) || (canonical.includes(CGI_FOLDER) && canonical.includes(".pl/"));
  const asset = PAGE_ASSET.test(canonical) && !script;
  const folder = (p) => p.endsWith("/") && !p.startsWith("/.") && !p.includes(CGI_FOLDER);
  // The path decoded, with its dot segments and ;parameters still in place: /%63gi-bin/.%2e/x as /cgi-bin/../x.
  const opened = decodedPath(req.path).replaceAll("\\", "/").toLowerCase().replace(/\/{2,}/g, "/");
  const inCgi = [...paths, opened].some((path) => path.includes(CGI_FOLDER));
  const climbs = inCgi && (hasDotSegments(req.path) || DOT_SEGMENT.search(sent));
  if (inCgi) paths.push(opened);
  const served = asset && !climbs
    && [canonical, opened].every((path) => CGI_ASSET.search(partition(path, CGI_FOLDER)[2]));
  const cgi = inCgi && !served && !declared.includes(CGI_FOLDER);
  if (rp.scanner_paths.some((p) => !(declared && declared.includes(p)) && !(asset && folder(p))
    && !(inCgi && !cgi && p.includes(CGI_FOLDER)) && paths.some((path) => path.includes(p)))) {
    out.add("scanner_path", "path from a vulnerability scanner's word list");
  } else if ([canonical, opened].some(uploadedScript) && !uploadedScript(declared)) { // a route may name one
    out.add("scanner_path", "a server script in the folder for uploads, which holds pictures and documents");
  } else if (cgi && climbs) {
    out.add("scanner_path", "a path through /cgi-bin/ with a . or .. segment, which browsers resolve before they send "
      + "it");
  } else if (cgi) {
    out.add("cgi_path", "a script in /cgi-bin/, a folder scanners guess names in and few sites still have");
  }
}

/** The script a path in /cgi-bin/ names: the path up to the first name in the folder. What follows it is the script's
 * own input, which a tracker may fill with an ID. */
export function cgiScript(req) {
  const path = req.canonical_path, at = path.indexOf(CGI_FOLDER);
  const end = at >= 0 ? path.indexOf("/", at + CGI_FOLDER.length) : -1;
  return end < 0 ? path : path.slice(0, end);
}

/** True for a request that looks like it loads a page asset: a GET or HEAD whose path ends in an asset's file name.
 * Limits with assets_as_one count these at a discount, so a path that servers are known to read as something else is
 * not one: a server script before the asset (/login.php/x.png), a ;parameter before the file name (/login;/x.png), a
 * dot segment (/login/..%2fx.png), a character that ends a path (see NOT_IN_ASSET), a file with no name (/login/.png),
 * or a wiki's page about a file (/wiki/File:Map.png). The query doesn't count either way: /login.php?x=.png is a page,
 * and /site.css?v=2 an asset.
 *
 * An app's own route can still answer such a path with a page: /search/<term> takes /search/x.png as a search. The path
 * can't tell, so a route like that needs a limit of its own. */
export function isPageAsset(req) {
  if ((req.method !== "GET" && req.method !== "HEAD") || req.method_override) return false;
  const canonical = req.canonical_path;
  if (!PAGE_ASSET.test(canonical) || SERVER_SCRIPT.test(canonical) || PATH_TO_SCRIPT.test(canonical)) return false;
  const name = afterLast(canonical, "/");
  if (name.startsWith(".") || name.includes(":")) return false;
  const text = decodedPath(req.path);
  const [path, , params] = partition(text, ";"); // /site.css;jsessionid=1 is the asset, however a server reads it
  return !(NOT_IN_ASSET.test(text) || params.includes("/") || path.endsWith("/")
    || path.split("/").some((segment) => segment === "." || segment === ".."));
}

// Network

function checkNetwork(req, rp, out, machine, crawler) {
  if (req.country.toUpperCase() === "T1" || (req.ip && rp.tor_exit_ips.has(req.ip.toLowerCase()))) {
    out.add("tor", "Tor exit node");
  }
  const operator = req.asn === null ? undefined : rp.datacenter_asns.get(Number(req.asn));
  if (!machine && !crawler && operator !== undefined) {
    out.add("datacenter", `hosting network (${operator}), not a home or mobile one`);
  }
  if (req.ip) {
    const entry = rp.blockedNetworkFor(req.ip, req.ts || null); // a replayed log is judged as of its own time
    if (entry) out.add("blocked_network", entry.reason || `blocked network ${entry.network}`);
  }
}

/** route_prefix is the part of the path that the matched route names, in canonical form (see Route.declared), and
 * fetches_urls the action's setting. */
export function requestSignals(req, rp, {
  weights = {}, disabled = [], kind = "human", forbidden_fields = [], route_prefix = "", fetches_urls = false } = {}) {
  const out = new SignalSet(weights, disabled), machine = kind === "machine", checks = [];
  // A search or AI crawler from the networks its operator publishes can't pass the browser checks (it sends no
  // Accept-Language, Sec-Fetch headers, or client hints, and its Chrome lags), so it skips them and the hosting network
  // check. Its user agent still meets the attack tool checks, and what it sends is still checked. A claim from anywhere
  // else keeps every check.
  const [crawler, verified] = machine ? [null, null] : rp.crawlerClaim(req.ip, req.user_agent);
  if (verified) checks.push(["user agent", () => checkUserAgent(req, rp, out, false)]);
  else if (!machine) {
    checks.push(["user agent", () => checkUserAgent(req, rp, out)], ["headers", () => checkHeaders(req, rp, out)]);
  }
  if (crawler && verified === false) {
    out.add("crawler_unverified", `says it is ${crawler.name} but comes from outside the networks ${crawler.name}'s `
      + "operator publishes");
  }
  checks.push(
    ["path", () => checkPath(req, rp, out, route_prefix)],
    ["content", () => checkContent(req, rp, out, fetches_urls)],
    ["values", () => checkValues(req, out)],
    ["header values", () => checkHeaderValues(req, rp, out)],
    ["tool headers", () => checkToolHeaders(req, rp, out)],
    ["line breaks", () => checkCrlf(req, out)],
    ["tokens", () => checkTokens(req, out)],
    ["framing", () => checkFraming(req, out)],
    ["fields", () => checkFields(req, forbidden_fields, out)],
    ["limits", () => checkLimits(req, out)],
    ["network", () => checkNetwork(req, rp, out, machine, Boolean(verified))]);
  for (const [name, check] of checks) {
    try {
      check();
    } catch (error) { // one check failing must not stop the others
      log.error(`oluso: the ${name} check failed on this request; the other checks still ran`, error);
      out.add("check_error", `the ${name} check failed on this input`);
    }
  }
  settleScanner(out);
  return out.items;
}
