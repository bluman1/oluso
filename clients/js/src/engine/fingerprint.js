// A client fingerprint from the headers a client sends the same way on every request.
//
// A proxy service can hand an attacker a new address for every try, but the software sending the requests keeps the
// same user agent, languages, encodings, client hints, and set of header names. Grouping by this fingerprint shows one
// client spread across many addresses.
//
// Only header names that browsers, HTTP libraries, and phone apps commonly send count by name. Any other name counts as
// one yes-or-no ("sent a header no list knows"), so a client can't become a new one on every request by adding a
// made-up header.
import { sortedText, utf8 } from "./py.js";
import { regex } from "./regex.js";
import { sha256Hex } from "./sha256.js";

const VALUES = ["user-agent", "accept-language", "accept-encoding", "sec-ch-ua", "sec-ch-ua-platform",
  "sec-ch-ua-mobile"];

// Headers that change per request, per hop, or per request type, so they say nothing about the client.
const VOLATILE = new Set([
  "accept", "authorization", "cache-control", "cdn-loop", "connection", "content-length", "content-type", "cookie",
  "forwarded", "host", "if-match", "if-modified-since", "if-none-match", "if-range", "keep-alive", "origin", "pragma",
  "priority", "purpose", "range", "referer", "sec-purpose", "te", "traceparent", "tracestate", "true-client-ip",
  "upgrade-insecure-requests", "via", "x-real-ip", "x-request-id", "x-amzn-trace-id", "x-cloud-trace-context",
  "baggage", "sentry-trace", "access-control-request-method", "access-control-request-headers", "content-encoding",
  "expect", "transfer-encoding"]);
const VOLATILE_PREFIXES = ["cf-", "x-forwarded-", "sec-fetch-", "x-vercel-", "x-oluso-"];

// Names that count one by one. Browsers' optional headers and client hints, and what HTTP libraries add.
const KNOWN = new Set([
  "user-agent", "accept-language", "accept-encoding", "accept-charset", "dnt", "sec-gpc", "save-data",
  "x-requested-with", "device-memory", "dpr", "viewport-width", "width", "rtt", "downlink", "ect", "sec-ch-ua",
  "sec-ch-ua-mobile", "sec-ch-ua-platform", "keep-alive", "x-http-method-override"]);

const stable = (name) => !VOLATILE.has(name) && !VOLATILE_PREFIXES.some((prefix) => name.startsWith(prefix));
const known = (name) => KNOWN.has(name) || name.startsWith("sec-ch-");

const DIGITS = regex(String.raw`\d+`);
const BRAND = regex(String.raw`"([^"]*)"\s*;\s*v=`);

/** Which program sent the request: its user agent and client hints, without version numbers. Session limits count
 * these, since a session cookie that two programs send was copied from one to the other.
 *
 * Only headers that stay the same on page loads, API calls, and media requests count. A page's own code can set
 * Accept-Language or add headers such as X-CSRFToken. Version numbers and Chrome's decoy brand (Not:A-Brand,
 * Not(A:Brand, and so on) change when the browser updates, which can happen in the middle of a session. */
export function clientId(req) {
  const brands = [...BRAND.matches(req.header("sec-ch-ua"))].map((match) => match[1])
    .filter((brand) => !brand.toLowerCase().includes("brand"));
  const parts = [DIGITS.sub(() => "", req.user_agent), sortedText(brands).join(","), req.header("sec-ch-ua-mobile"),
    req.header("sec-ch-ua-platform")];
  return sha256Hex(utf8(parts.join("\n"))).slice(0, 16);
}

export function fingerprint(req) {
  const parts = VALUES.map((name) => `${name}=${req.header(name)}`);
  if (req.headers_complete) {
    const names = Object.keys(req.headers).filter(stable);
    parts.push("names=" + sortedText(names.filter(known)).join(","));
    parts.push("unknown=" + (names.every(known) ? "0" : "1"));
  }
  return sha256Hex(utf8(parts.join("\n"))).slice(0, 16);
}
