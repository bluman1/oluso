// The request Oluso judges, independent of platform.
import { everyName, parse } from "./body.js";
import { parseAddress, parseNetwork } from "./ipaddress.js";
import { after, before, decodeUtf8, partition, str, strip, stripEnd, unquote, withoutSurrogates } from "./py.js";

/** Lowercase header names, and join repeated or list values with ", ". */
export function normalizeHeaders(headers) {
  const items = typeof headers?.[Symbol.iterator] === "function" ? headers : Object.entries(headers ?? {});
  const out = Object.create(null);
  for (const [name, given] of items) {
    const value = Array.isArray(given) ? given.map(str).join(", ") : str(given), key = str(name).toLowerCase();
    out[key] = key in out ? `${out[key]}, ${value}` : value;
  }
  return out;
}

const ABSOLUTE = /^[A-Za-z][A-Za-z0-9+.-]*:\/\//;

/** The path and query of a request target as the client sent it, and whether it held a #.
 *
 * A target can be a full URL, as some proxies send it. It's split by hand, because a URL parser reads //api/login as
 * the path /login on a host named api. The path and query end at a #, as most servers read them. No browser sends a #,
 * and servers disagree on what follows one, so the third value lets the checks block the request. */
export function splitTarget(target) {
  const [rest, hash] = partition(target || "", "#");
  let [path, , query] = partition(rest, "?");
  const absolute = ABSOLUTE.exec(path);
  // The scheme and host go. A path that only holds :// somewhere, such as /r/http://x/, stays whole.
  if (absolute) path = "/" + after(path.slice(absolute[0].length), "/");
  return [path, query, Boolean(hash)];
}

/** The path decoded until it stops changing, up to three times (see canonicalPath). */
export function decodedPath(path) {
  path = path || "";
  for (let i = 0; i < 3; i++) {
    const decoded = unquote(path);
    if (decoded === path) break;
    path = decoded;
  }
  return path;
}

/** The path's segments as a lenient server reads them, before dot segments are resolved. */
function decodedSegments(path) {
  return decodedPath(path).replaceAll("\\", "/").toLowerCase().split("/").map((segment) => before(segment, ";"));
}

/** True when . or .. is a whole segment once every separator is decoded, as in /orders/..%2fadmin. */
export function hasDotSegments(path) {
  return decodedSegments(path).some((segment) => segment === "." || segment === "..");
}

/** The path with no repeated slashes, dot segments, or trailing slash. */
function normal(path) {
  const parts = [];
  for (const part of path.split("/")) {
    if (part === "..") parts.pop();
    else if (part && part !== ".") parts.push(part);
  }
  return "/" + parts.join("/");
}

/** The path as a lenient server reads it: decoded, lowercase, with \ as /, no ;parameters, no repeated slashes, no dot
 * segments, and no trailing slash. Routes match on this, so /API/Login/, //api/login and /api/%6cogin all count as
 * /api/login. It's decoded until it stops changing, up to three times, because a proxy and an app that each decode
 * once read %256c as l. */
export function canonicalPath(path) { return normal(decodedSegments(path).join("/")); }

const ENCODED_SEPARATOR = /%(?:25)*(?:2f|5c)/gi;

/** canonicalPath for a router that splits the path into segments before it decodes them, as many do. There an encoded /
 * or \ (%2f, %252f, %5c) or a bare \ stays inside its segment, so /orders/a%2fb/pay is one order's pay route. Path
 * parameter routes match on this as well as on canonicalPath. The separator is kept as \x00. */
export function segmentPath(path) {
  path = (path || "").replaceAll("\\", "\0");
  for (let i = 0; i < 3; i++) {
    path = path.replace(ENCODED_SEPARATOR, "\0");
    const decoded = unquote(path);
    if (decoded === path) break;
    path = decoded;
  }
  path = path.replaceAll("\\", "\0").toLowerCase();
  return normal(path.split("/").map((segment) => before(segment, ";")).join("/"));
}

/** The address in its usual form. A dual-stack server reports an IPv4 client as ::ffff:203.0.113.5, which becomes
 * 203.0.113.5, so IPv4 blocks and counts still apply. */
export function cleanIp(ip) {
  ip = strip(ip || "");
  const address = parseAddress(ip);
  return address ? String(address.mapped ?? address) : ip;
}

/** What counts as one sender: an IPv4 address, or the /64 network an IPv6 address sits in. Every home, phone, and
 * rented server with IPv6 gets at least a /64, so counting single IPv6 addresses lets one sender rotate through
 * billions of them. */
export function networkKey(ip) {
  const address = parseAddress(ip);
  if (!address) return ip;
  return address.version === 6 ? String(parseNetwork(`${address}/64`)) : String(address);
}

/** The block of neighboring addresses an address sits in, by prefix length: 198.51.100.0/24 for 198.51.100.7. */
export function networkBlock(ip, ipv4 = 24, ipv6 = 48) {
  const address = parseAddress(ip);
  return address ? String(parseNetwork(`${address}/${address.version === 6 ? ipv6 : ipv4}`)) : ip;
}

const METHOD_OVERRIDES = ["x-http-method-override", "x-http-method", "x-method-override"];
const DEFAULTS = {
  query: "", ip: "", country: "", asn: null, body: "", ts: 0, headers_complete: true, scheme: "", body_complete: true,
  fragment: false };

/** One HTTP request.
 *
 * headers_complete is false when the source kept only some headers (an nginx combined log keeps the user agent and
 * nothing else). Checks that look for a missing header skip such requests, so a log format can't make a browser look
 * like a bot.
 *
 * scheme is the scheme the client used (https or http), or "" when the source doesn't say. body_complete is false when
 * the request had a body that the adapter didn't pass on whole, such as one over its size cap. fragment is true when
 * the request target as sent held a # (see splitTarget). Only a source that has the raw target can tell, because a
 * decoded path turns an encoded %23 into one. */
export class Request {
  #canonical;
  #segment;
  #parsed;
  #names;

  /** headers has lowercase names. Request.build takes them as they came.
   *
   * Half of a surrogate pair on its own becomes a question mark, as Python's Request and the sidecar's API do it. */
  constructor({ method, host, path, headers = Object.create(null), ...rest }) {
    for (const key of Object.keys(rest)) {
      if (!Object.hasOwn(DEFAULTS, key)) throw new TypeError(`Request got an unexpected option ${key}`);
    }
    this.method = withoutSurrogates(method);
    this.host = withoutSurrogates(host);
    this.path = withoutSurrogates(path);
    this.headers = Object.create(null); // so it has constructor only when it was sent
    for (const name of Object.keys(headers)) this.headers[withoutSurrogates(name)] = withoutSurrogates(headers[name]);
    for (const [key, value] of Object.entries(DEFAULTS)) this[key] = rest[key] ?? value;
    this.query = withoutSurrogates(this.query);
  }

  static build(method, host, path, headers = [], options = {}) {
    host = (host || "").toLowerCase();
    if (host.startsWith("[") && host.includes("]")) host = host.slice(1, host.indexOf("]")); // IPv6 with a port
    else if (host.split(":").length === 2) host = before(host, ":");
    host = stripEnd(host, "."); // api.example.com. is the same name, written with the DNS root
    if (options.body instanceof ArrayBuffer || ArrayBuffer.isView(options.body)) { // read as the adapters read it
      const { body } = options;
      const bytes = body instanceof ArrayBuffer ? new Uint8Array(body)
        : new Uint8Array(body.buffer, body.byteOffset, body.byteLength);
      options = { ...options, body: decodeUtf8(bytes) };
    }
    return new Request({ ...options, method: (method || "GET").toUpperCase(), host, path: path || "/",
      headers: normalizeHeaders(headers), ip: cleanIp(options.ip), scheme: (options.scheme || "").toLowerCase() });
  }

  header(name) { return this.headers[name.toLowerCase()] ?? ""; }

  hasHeader(name) { return name.toLowerCase() in this.headers; }

  /** Every cookie the request sends, as [name, value], or only those with one name. A name can appear more than once,
   * and frameworks disagree on which one wins: Django reads the last. */
  cookies(name = null) {
    const out = [];
    for (const part of this.header("cookie").split(";")) {
      const [key, equals, value] = partition(strip(part), "=");
      if (equals && (name === null || key.toLowerCase() === name.toLowerCase())) out.push([key, strip(value)]);
    }
    return out;
  }

  /** The value of one cookie, or "" when the request doesn't send it. With repeats, the last one. */
  cookie(name) { return this.cookies(name).at(-1)?.[1] ?? ""; }

  /** The method an X-HTTP-Method-Override header (or one of its variants) asks for, which some frameworks obey instead
   * of the request line's method. */
  get method_override() {
    for (const name of METHOD_OVERRIDES) {
      const value = strip(this.header(name)).toUpperCase();
      if (value) return value;
    }
    return "";
  }

  get user_agent() { return this.header("user-agent"); }

  get canonical_path() { return this.#canonical ??= canonicalPath(this.path); }

  get segment_path() { return this.#segment ??= segmentPath(this.path); }

  /** The query and body as the app would parse them. See body.js. */
  get parsed() { return this.#parsed ??= parse(this); }

  /** Every field name in the query and body, however padded, with a [ between names. See body.js. */
  get every_name() {
    const whole = () => this.parsed.complete && !this.body.includes("\0");
    return this.#names ??= whole() ? this.parsed.names.join("[") : everyName(this);
  }
}
