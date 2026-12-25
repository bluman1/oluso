// The query and body as the app behind Oluso parses them.
//
// Checks that search raw text miss what a parser decodes: a JSON escape such as \u002f, a multipart field, or a form
// whose body happens to start with {. This module reads the body by its Content-Type, the way frameworks do, and falls
// back to the other readings when the first one fails, so the checks judge every value an app could receive. Every
// limit below is a fixed number, and Parsed.complete says when one was reached.
import { DepthError, parseJson } from "./json.js";
import {
  before, head, isNumberOrBool, len, partition, splitLines, str, strip, stripEnd, stripStart, unquotePlus, utf8,
  withoutSurrogates
} from "./py.js";
import { IGNORECASE, regex } from "./regex.js";

export const MAX_PARSE = 1024 * 1024; // body characters parsed
const MAX_ITEMS = 2000; // names and values collected
const MAX_DEPTH = 32; // JSON nesting followed
const MAX_NESTING = 512; // JSON nesting parsed at all: PHP's json_decode default, and inside every Python's own limit
const MAX_PARTS = 200; // multipart parts read

const BOUNDARY_PARAMETER = regex(String.raw`;\s*boundary(\*[^=;\s]*)?\s*=\s*`, IGNORECASE);
const TOKEN_BOUNDARY = regex("[0-9A-Za-z'+_.-]{1,70}"); // what RFC 2046 and an HTTP token both allow
const QUOTED_BOUNDARY = regex("[0-9A-Za-z'()+_,./:=? -]{0,69}[0-9A-Za-z'()+_,./:=?-]");
const AFTER_A_PARAMETER = regex(String.raw`\s*(?:;|$)`);
const SPACES = regex(String.raw`\s+`);
// A part's headers as browsers and apps write them. Anything else may read differently to the app's parser.
const PART_HEADER = regex(String.raw`([!#$%&'*+.^_${"`"}|~0-9A-Za-z-]+):[ \t]*([^\r\n]*)`);
// A value in quotes, or one with no character that a parser could stop at or read as a quote.
const PLAIN_DISPOSITION = regex(
  String.raw`form-data((?:[ \t]*;[ \t]*[a-z]+=(?:"[^"\\\r\n]*"|[0-9A-Za-z_.-]+))+)[ \t]*`, IGNORECASE);
const DISPOSITION_PARAMETER = regex(
  String.raw`[ \t]*;[ \t]*([a-z]+)=(?:"([^"\\\r\n]*)"|([0-9A-Za-z_.-]+))`, IGNORECASE);
const PLAIN_TEXT_TYPE = regex(
  String.raw`text/plain(?:[ \t]*;[ \t]*charset="?(?:utf-?8|us-ascii|ascii|iso-8859-1|latin-?1)"?)?[ \t]*`, IGNORECASE);
const PLAIN_ENCODING = regex(String.raw`(?:binary|8bit|7bit)[ \t]*`, IGNORECASE); // the value as it is; base64 is not
const PART_LENGTH = regex(String.raw`([0-9]+)[ \t]*`);
const CHARSET_PARAMETER = regex(String.raw`;\s*charset(\*[^=;\s]*)?\s*=\s*("[^"]*"?|[^;\s]*)`, IGNORECASE);
// Character sets that keep ASCII as ASCII, so a body in one reads as the same parameters and payloads in UTF-8.
const PLAIN_CHARSETS = new Set(["utf-8", "utf8", "us-ascii", "ascii", "iso-8859-1", "latin1", "latin-1"]);
// One run of base64, hex, or a token, as an app sends that encrypts its bodies and still labels them JSON. A JSON
// parser that takes it at all reads one string. Only for a media type that is JSON and nothing else, because an app may
// read a form from a type that only mentions json, as in text/x; a=json.
const ONE_STRING = regex("[0-9A-Za-z+/_.-]+={0,2}");
const JSON_TYPE = regex(String.raw`application/json|[0-9a-z!#$&^_.+-]+/[0-9a-z!#$&^_.+-]+\+json`);
const PAIRS = /[^&]+/g, FORM_VALUES = /=[^&]*/g, OPEN_BRACE = /\{|%7b/i;

/** values: every value a parameter can carry (query, form, JSON strings and numbers, multipart text fields). names:
 * every parameter name and JSON key. pairs: [name, value] for each value whose name is known, for checks that care
 * which field a value came from. data: the JSON body, with objects as Maps. complete is false when a cap stopped the
 * reading, or when the body wasn't passed on whole. */
export class Parsed {
  constructor(complete = true) {
    this.values = [];
    this.names = [];
    this.pairs = [];
    this.query_names = [];
    this.body_names = [];
    this.data = null;
    this.complete = complete;
    this.deep = false; // a JSON body nested past what the parser accepts
    this.unclear = ""; // why the body may read differently to the app's parser, when it may
  }

  full() {
    if (this.values.length + this.names.length < MAX_ITEMS) return false;
    this.complete = false;
    return true;
  }

  add(name, value) {
    if (this.full()) return;
    if (value) this.values.push(value);
    if (name !== null) this.pairs.push([name, value]);
  }
}

/** What readJson returns for JSON nested past MAX_NESTING. value is what parses once each array and object that opens
 * past it is cut out, or null, so the levels the checks follow are read however deep the rest goes. */
export class TooDeep {
  constructor(value = null) {
    this.value = value;
  }
}

export const TOO_DEEP = new TooDeep();

/** What readJson returns for text that isn't JSON. */
const NOT_JSON = Symbol("not JSON");

/** Where the JSON string that starts at at, an opening quote, ends: past its closing quote, or at the end of text. A
 * backslash takes the character after it, as Python's oluso/body.py reads strings. */
function stringEnd(text, at) {
  for (at++; at < text.length && text[at] !== '"'; at += text[at] === "\\" ? 2 : 1);
  return at + 1;
}

/** Whether text opens more than MAX_NESTING arrays and objects inside each other, counting brackets outside strings
 * whether or not the text is valid JSON. The count is fixed, so this port and every Python agree. */
export function tooDeep(text) {
  let opened = 0;
  for (let at = 0; at < text.length; at++) {
    const char = text[at];
    if (char === "[" || char === "{") opened++;
  }
  if (opened <= MAX_NESTING) return false;
  let depth = 0;
  for (let at = 0; at < text.length;) {
    const char = text[at];
    if (char === '"') {
      at = stringEnd(text, at);
      continue;
    }
    if (char === "[" || char === "{") {
      if (++depth > MAX_NESTING) return true;
    } else if (char === "]" || char === "}") depth--;
    at++;
  }
  return false;
}

/** text with each array and object that opens past MAX_NESTING replaced by 0. One still open at the end is cut to the
 * end. */
export function cutDeep(text) {
  let out = "", depth = 0, kept = 0;
  for (let at = 0; at < text.length;) {
    const char = text[at];
    if (char === '"') {
      at = stringEnd(text, at);
      continue;
    }
    if (char === "[" || char === "{") {
      if (++depth === MAX_NESTING + 1) out += text.slice(kept, at) + "0";
    } else if (char === "]" || char === "}") {
      if (--depth === MAX_NESTING) kept = at + 1;
    }
    at++;
  }
  return depth > MAX_NESTING ? out : out + text.slice(kept);
}

const withoutMark = (text) => (text.startsWith("\ufeff") ? text.slice(1) : text);

function jsonOrMark(text) {
  try {
    return parseJson(withoutMark(text));
  } catch (error) {
    return error instanceof DepthError ? TOO_DEEP : NOT_JSON;
  }
}

/** The parsed JSON, NOT_JSON, or a TooDeep. One byte order mark first is skipped, as Python's json.loads skips it in
 * bytes and Express's parser skips it. */
function readJson(text) {
  if (tooDeep(text)) {
    const value = jsonOrMark(cutDeep(text));
    return new TooDeep(value === NOT_JSON || value === TOO_DEEP ? null : value);
  }
  return jsonOrMark(text);
}

/** The parsed JSON, or null when it isn't JSON. JSON past MAX_NESTING comes back with the part past it cut out. */
export function loadJson(text) {
  const data = readJson(text);
  if (data instanceof TooDeep) return data.value;
  return data === NOT_JSON ? null : data;
}

function scalar(value) {
  if (typeof value === "string") return value;
  return isNumberOrBool(value) && typeof value !== "boolean" ? str(value) : null;
}

/** Every key and scalar in a parsed JSON value, without recursion, to MAX_DEPTH levels. */
function walkJson(value, out, where) {
  const stack = [[value, null, 0]];
  while (stack.length) {
    const [item, name, depth] = stack.pop();
    if (out.full()) return;
    if (depth > MAX_DEPTH) {
      out.complete = false;
      continue;
    }
    if (item instanceof Map) {
      const children = [];
      for (const [key, child] of item) {
        out.names.push(key);
        where.push(key);
        children.push([child, key, depth + 1]);
      }
      while (children.length) stack.push(children.pop());
    } else if (Array.isArray(item)) {
      for (let i = item.length - 1; i >= 0; i--) stack.push([item[i], name, depth + 1]);
    } else {
      const text = scalar(item);
      if (text === null) continue;
      out.add(name, text);
      nested(text, out, where);
    }
  }
}

/** JSON carried inside a string: a form field, a query value, or a JSON string. Read one level down only. */
function nested(text, out, where) {
  const stripped = strip(text);
  if (stripped.length < 2 || stripped[0] !== "{" && stripped[0] !== "[") return;
  let data = readJson(stripped);
  if (data instanceof TooDeep) {
    out.deep = true;
    out.complete = false;
    data = data.value;
  }
  if (data instanceof Map || Array.isArray(data)) walkJsonOnce(data, out, where);
}

/** walkJson for a nested value, which doesn't look for JSON inside its own strings again. */
function walkJsonOnce(data, out, where) {
  const stack = [[data, null, 1]];
  while (stack.length) {
    const [item, name, depth] = stack.pop();
    if (out.full()) return;
    if (depth > MAX_DEPTH) {
      out.complete = false;
      continue;
    }
    if (item instanceof Map) {
      for (const [key, child] of item) {
        out.names.push(key);
        where.push(key);
        stack.push([child, key, depth + 1]);
      }
    } else if (Array.isArray(item)) {
      for (const child of item) stack.push([child, name, depth + 1]);
    } else {
      const text = scalar(item);
      if (text !== null) out.add(name, text);
    }
  }
}

/** The parameters that parseQsl finds, blank ones too, one at a time, so a reader that stops at a cap doesn't pay for
 * the rest. */
function* pairs(text) {
  for (const [pair] of text.matchAll(PAIRS)) {
    const [name, , value] = partition(pair, "=");
    yield [unquotePlus(name), unquotePlus(value)];
  }
}

function form(text, out, where) {
  for (const [name, value] of pairs(text)) {
    if (out.full()) return;
    out.names.push(name);
    where.push(name);
    out.add(name, value);
    nested(value, out, where);
  }
}

/** [name, value, isFile] for each part of a multipart/form-data body. A file part's value is its file name, since the
 * file's bytes are data, not parameters. */
export function multipartFields(body, contentType) { return multipartParts(body, contentType)[0]; }

/** Whether a Content-Type leaves the body in a character set that reads the same in UTF-8: none named, or one plain
 * charset parameter naming UTF-8, ASCII, or Latin-1. Django and Spring decode a body in the charset it names, so in
 * UTF-16 or EBCDIC (IBM037) its bytes are other text to the app than to Oluso. */
function plainCharset(contentType) {
  const found = [...CHARSET_PARAMETER.matches(contentType)];
  if (!found.length) return true;
  const [, extended, value] = found[0];
  return found.length === 1 && !extended
    && PLAIN_CHARSETS.has(strip(stripStart(stripEnd(value, '"'), '"')).toLowerCase());
}

/** [boundary, plain]: the boundary a multipart Content-Type names, or null, and whether it names it plainly. It
 * doesn't when the header has two boundary parameters or an extended one (boundary*=, from RFC 2231), quotes one with
 * an escape, leaves text after the closing quote, or uses characters outside RFC 2046's, since parsers read those
 * differently. */
function multipartBoundary(contentType) {
  const starts = [...BOUNDARY_PARAMETER.matches(contentType)], first = starts.find((match) => !match[1]);
  if (!first) return [null, false];
  const at = first.index + first[0].length;
  let plain = starts.length === 1, boundary = "";
  if (contentType[at] === '"') {
    let i = at + 1;
    for (; i < contentType.length && contentType[i] !== '"'; i++) {
      if (contentType[i] === "\\") {
        plain = false;
        i++;
      }
      boundary += contentType[i] ?? "";
    }
    plain &&= i < contentType.length && QUOTED_BOUNDARY.fullmatch(boundary) !== null
      && AFTER_A_PARAMETER.matchAt(contentType, i + 1) !== null;
  } else {
    boundary = strip(before(contentType.slice(at), ";"));
    if (!TOKEN_BOUNDARY.fullmatch(boundary)) [plain, boundary] = [false, SPACES.split(boundary)[0]];
  }
  return boundary ? [boundary, plain] : [null, false];
}

/** [fields, whole]: multipartFields, and whether the body was read whole. Pass the Content-Type as sent: a boundary is
 * case-sensitive, and a browser's has capitals. most is how many parts to read.
 *
 * A boundary ends a part only where RFC 2046 puts one: at the start of the body or of a line, followed by spaces or
 * tabs and a line break, or by -- for the last. The body counts as not read whole when the boundary isn't named
 * plainly, appears anywhere else, sits between line breaks other than CRLF, never closes the body, or has parts or
 * data after the close; when a part has no headers, headers that end in a bare LF, headers other than the ones
 * plainPartHead knows, or no name; when a part with content has an empty file name, which Django reads as a field and
 * others as a file; when a _charset_ field (RFC 7578) names a charset that isn't plain; or past most parts. Parsers
 * that split those differently could read a field Oluso doesn't. A part's text is judged unless it has a file name. */
function multipartParts(body, contentType, most = MAX_PARTS) {
  let [boundary, whole] = multipartBoundary(contentType);
  if (boundary === null) return [[], false];
  const delimiter = "--" + boundary, found = []; // where the boundary starts, where its line's break starts, and
  for (let at = body.indexOf(delimiter); at >= 0;) { // whether it closes the body
    const end = at + delimiter.length, closing = body.startsWith("--", end);
    let next = closing ? end + 2 : end;
    while (body[next] === " " || body[next] === "\t") next++;
    if ((at === 0 || body[at - 1] === "\n") && (next === body.length || body[next] === "\r" || body[next] === "\n")) {
      found.push([at, next, closing]);
      // Only CRLF is unambiguous: some parsers split on a bare LF and some don't.
      if (!((at === 0 || body.startsWith("\r\n", at - 2))
          && (body.startsWith("\r\n", next) || (closing && next === body.length)))) whole = false;
    } else whole = false; // the boundary inside a part, where some parsers split
    at = body.indexOf(delimiter, end);
  }
  if (found[0]?.[0]) whole = false; // text before the first boundary, which some parsers read as a part
  const fields = [];
  for (const [n, [, next, closing]] of found.entries()) {
    const last = n + 1 === found.length;
    if (closing) return [fields, whole && last && !strip(body.slice(next))];
    if (n === most) return [fields, false];
    const start = next + (body.startsWith("\r\n", next) ? 2 : next < body.length ? 1 : 0);
    let chunk = body.slice(start, last ? body.length : found[n + 1][0]);
    if (!last) { // the line break before a boundary belongs to the boundary
      if (chunk.endsWith("\r\n")) chunk = chunk.slice(0, -2);
      else if (chunk.endsWith("\n")) chunk = chunk.slice(0, -1);
    }
    let [top, gap, content] = partition(chunk, "\r\n\r\n");
    if (!gap) {
      [top, gap, content] = partition(chunk, "\n\n");
      whole = false;
    }
    let parameters = gap ? plainPartHead(top, content) : null;
    if (!parameters) {
      whole = false;
      const disposition = splitLines(top).find((line) => line.toLowerCase().startsWith("content-disposition")) ?? "";
      parameters = disposition ? dispositionParameters(partition(disposition, ":")[2]) : new Map();
    }
    if (!gap || !parameters.has("name")) {
      whole = false;
      continue;
    }
    const name = parameters.get("name"), fileName = parameters.get("filename") ?? parameters.get("filename*");
    if (fileName) {
      fields.push([name, fileName, true]);
      continue;
    }
    // An empty file name with content is a field to Django and a file to others.
    if (fileName !== undefined && content) whole = false;
    if (name === "_charset_" && !PLAIN_CHARSETS.has(strip(content).toLowerCase())) whole = false;
    fields.push([name, content, false]);
  }
  return [fields, false]; // no boundary closed the body
}

/** A Content-Disposition's parameters in a Map, as a lenient parser reads them, for a part whose headers aren't plain:
 * split at semicolons outside quotes, with backslash escapes inside them, keeping the first of each name. A quote that
 * never closes runs to the end. */
function dispositionParameters(value) {
  const segments = [];
  let start = 0, quoted = false;
  for (let i = 0; i < value.length; i++) {
    if (quoted && value[i] === "\\") i++;
    else if (value[i] === '"') quoted = !quoted;
    else if (value[i] === ";" && !quoted) {
      segments.push(value.slice(start, i));
      start = i + 1;
    }
  }
  segments.push(value.slice(start));
  const parameters = new Map();
  for (const segment of segments.slice(1)) { // the first is the disposition type
    let [key, equals, given] = partition(segment, "=");
    if (!equals) continue;
    given = strip(given);
    if (given.startsWith('"')) {
      given = given.slice(1, given.length > 1 && given.endsWith('"') ? -1 : undefined).replace(/\\([^])/g, "$1");
    }
    key = strip(key).toLowerCase();
    if (!parameters.has(key)) parameters.set(key, given);
  }
  return parameters;
}

/** A part's Content-Disposition parameters, in a Map, when every parser reads the same field from its headers, or null.
 * That takes CRLF lines of name: value, one Content-Disposition of form-data with a name and maybe a file name, and at
 * most one Content-Type, plain text in a plain charset unless the part is a file. Apps write two more headers than
 * browsers do. Content-Transfer-Encoding is plain when it leaves the value as it is, where base64 makes some parsers
 * decode it first. Content-Length has to be the value's own, because some parsers read that many bytes, whatever
 * boundary comes first. Any other header isn't plain. */
function plainPartHead(top, content) {
  const found = new Map(["content-disposition", "content-type", "content-transfer-encoding", "content-length"]
    .map((name) => [name, []]));
  for (const line of top.split("\r\n")) {
    const match = PART_HEADER.fullmatch(line), values = match && found.get(match[1].toLowerCase());
    if (!values) return null;
    values.push(match[2]);
  }
  const [disposition, contentType, encoding, length] = found.values();
  if (disposition.length !== 1 || !PLAIN_DISPOSITION.fullmatch(disposition[0])) return null;
  if (Math.max(contentType.length, encoding.length, length.length) > 1) return null;
  const pairs = [...DISPOSITION_PARAMETER.matches(disposition[0])]
    .map(([, key, quoted, bare]) => [key.toLowerCase(), quoted || bare || ""]);
  const keys = pairs.map(([key]) => key).sort().join();
  if (keys !== "name" && keys !== "filename,name") return null;
  const parameters = new Map(pairs), name = parameters.get("name"), isFile = parameters.has("filename");
  if (name !== strip(name)) return null; // Django trims the name, and other parsers don't
  if (encoding.length && !PLAIN_ENCODING.fullmatch(encoding[0])) return null;
  if (length.length) {
    const given = PART_LENGTH.fullmatch(length[0]);
    if (!given) return null;
    // A byte that isn't UTF-8 became U+FFFD on the way here, which is three bytes long, so the length the app saw can't
    // be told. A file's doesn't matter, because its content isn't judged.
    if (!isFile && (content.includes("\ufffd") || given[1] !== String(utf8(withoutSurrogates(content)).length))) {
      return null;
    }
  }
  return isFile || !contentType.length || PLAIN_TEXT_TYPE.fullmatch(contentType[0]) ? parameters : null;
}

/** Every field name in the query and body, for telling which route a request takes, in one text with a [ between names,
 * since fieldNames divides a name there anyway. A padded body can hold 100,000 names, and one text of them is quick to
 * go through. Unlike parse, this reads past the caps on items, depth, and parts, so a sender can't hide a field by
 * padding the request. A body with a null in it is read twice: as it was sent, and without its nulls. The second
 * reading finds the names in UTF-16, whose every ASCII letter comes with one, and an app that reads the body as UTF-8
 * sees the first. */
export function everyName(req) {
  const names = [];
  try {
    formNames(req.query, names);
    const sentType = req.header("content-type");
    bodyNames(head(req.body, MAX_PARSE), sentType, req.parsed.data, names); // the same text that parse read
    if (req.body.includes("\0")) {
      // UTF-16 or UTF-32 that was read as UTF-8, with the nulls and the spoiled byte order mark taken out.
      const body = head(req.body.replaceAll("\0", "").replace(/^[\ufffd\ufeff]+/, ""), MAX_PARSE);
      bodyNames(body, sentType, loadJson(strip(body)), names);
    }
  } catch { /* as in parse, a parser bug must not stop the other checks */ }
  return names.join("[");
}

/** The names parse finds in a body, without its caps. data is the body as JSON, or null. */
function bodyNames(body, sentType, data, names) {
  const contentType = sentType.toLowerCase();
  if (contentType.startsWith("multipart/")) {
    for (const [name, value] of multipartParts(body, sentType, Infinity)[0]) {
      names.push(name);
      nestedNames(value, names);
    }
    return;
  }
  if (data instanceof Map || Array.isArray(data) || (data !== null && contentType.includes("json"))) {
    jsonNames(data, names);
    if (!contentType.includes("x-www-form-urlencoded")) return;
  }
  if (body.includes("=")) formNames(strip(body), names);
}

function formNames(text, names) {
  names.push(unquotePlus(text.replace(FORM_VALUES, "").replaceAll("&", "[")));
  if (!OPEN_BRACE.test(text)) return;
  for (const [pair] of text.matchAll(PAIRS)) {
    if (OPEN_BRACE.test(pair)) nestedNames(unquotePlus(partition(pair, "=")[2]), names);
  }
}

/** Every key in a parsed JSON value and, one level down, in the JSON its strings carry. */
function jsonNames(data, names, nested = true) {
  const stack = [[data]];
  while (stack.length) {
    const item = stack.pop();
    if (item instanceof Map) for (const key of item.keys()) names.push(key);
    for (const child of item.values()) {
      if (child instanceof Map || Array.isArray(child)) stack.push(child);
      else if (nested && typeof child === "string") nestedNames(child, names);
    }
  }
}

function nestedNames(text, names) {
  if (!text.includes("{")) return; // a name is in an object
  const stripped = strip(text);
  if (stripped[0] !== "{" && stripped[0] !== "[") return;
  const data = loadJson(stripped);
  if (data instanceof Map || Array.isArray(data)) jsonNames(data, names, false);
}

/** Whether the body could hold a field that everyName doesn't find: the adapter didn't pass the body on whole, it's
 * longer than MAX_PARSE, or another parser may read it another way. A form or JSON body that is only big or deep has
 * every name in everyName, so it isn't. */
export function outOfReach(req) {
  const { parsed } = req;
  return !req.body_complete || len(req.body) > MAX_PARSE || parsed.unclear !== "" || req.body.includes("\0")
    || (parsed.deep && parsed.data === null);
}

export function parse(req) {
  const out = new Parsed(req.body_complete);
  try {
    readAll(req, out);
  } catch { // a parser bug must not stop the other checks; the request counts as not fully read
    out.complete = false;
  }
  return out;
}

function readAll(req, out) {
  form(req.query, out, out.query_names);
  // A value that repeats is joined with commas by some servers (Express, ASP.NET), so judge the join too.
  const repeated = new Map();
  let read = 0;
  for (const [name, value] of pairs(req.query)) {
    if (++read > MAX_ITEMS) break;
    if (repeated.has(name)) repeated.get(name).push(value); else repeated.set(name, [value]);
  }
  for (const values of repeated.values()) if (values.length > 1) out.add(null, values.join(","));
  let { body } = req;
  if (len(body) > MAX_PARSE) {
    body = head(body, MAX_PARSE);
    out.complete = false;
  }
  const stripped = strip(body);
  if (!stripped) return;
  const sentType = req.header("content-type"), contentType = sentType.toLowerCase();
  if (!plainCharset(sentType)) {
    out.complete = false;
    out.unclear = "a body in a character set other than UTF-8, which the app may decode to other text";
  }
  if (contentType.startsWith("multipart/")) {
    const [fields, whole] = multipartParts(body, sentType);
    if (!whole) {
      out.complete = false;
      out.unclear ||= "a multipart body that breaks RFC 2046's rules, which parsers split differently";
    }
    for (const [name, value] of fields) {
      if (out.full()) break;
      out.names.push(name);
      out.body_names.push(name);
      out.add(name, value);
      nested(value, out, out.body_names);
    }
    return;
  }
  const json = contentType.includes("json");
  const looksJson = /^[{[]/.test(withoutMark(stripped));
  let data = json || looksJson ? readJson(stripped) : null;
  if (data instanceof TooDeep) {
    out.deep = true;
    out.complete = false;
    data = data.value;
  } else if (data === NOT_JSON) {
    if (JSON_TYPE.fullmatch(strip(before(contentType, ";"))) && ONE_STRING.fullmatch(stripped)) {
      out.add(null, stripped);
      // The name of an empty field, to an app that reads any body as a form.
      if (stripped.includes("=")) form(stripped, out, out.body_names);
      return;
    }
    if (json) {
      out.complete = false;
      out.unclear ||= "a body labeled JSON that doesn't parse, which another JSON parser may read";
    }
    data = null;
  }
  if (data instanceof Map || Array.isArray(data) || (data !== null && json)) {
    out.data = data;
    walkJson(data, out, out.body_names);
    if (contentType.includes("x-www-form-urlencoded") && stripped.includes("=")) form(stripped, out, out.body_names);
  } else if (stripped.includes("=")) form(stripped, out, out.body_names);
  else out.add(null, stripped);
}
