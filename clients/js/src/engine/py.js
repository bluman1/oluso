// The parts of Python's text and number handling that the engine's results depend on. Python counts and cuts text by
// code point, strips a slightly different set of blanks, and writes floats its own way. Each of these reaches a hash,
// a key, or a limit somewhere, so the port uses them wherever the Python code uses the built-in.

/** A float that a JavaScript number can't tell from an integer, such as the 5.0 in a JSON body, or infinity. */
export class PyFloat {
  constructor(value) { this.value = value; }
  valueOf() { return this.value; }
  toString() { return floatRepr(this.value); }
  toJSON() { return this.value; }
}

// Kinds of value

export function isDict(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value) && !(value instanceof PyFloat)
    && !(value instanceof Map) && !(value instanceof Set) && !ArrayBuffer.isView(value);
}

/** A whole number that isn't true or false. */
export function isInt(value) {
  return typeof value === "bigint" || (typeof value === "number" && Number.isInteger(value));
}

/** isinstance(value, int), which True and False pass in Python. */
export function isIntOrBool(value) { return typeof value === "boolean" || isInt(value); }

/** isinstance(value, (int, float)), bool included. */
export function isNumberOrBool(value) {
  return typeof value === "boolean" || typeof value === "number" || typeof value === "bigint"
    || value instanceof PyFloat;
}

/** isinstance(value, (str, int, float)), bool included. */
export function isScalar(value) { return typeof value === "string" || isNumberOrBool(value); }

/** The entry of a plain object, and never something it inherits. Undefined counts as absent. */
export function get(data, key, fallback = undefined) {
  const value = Object.hasOwn(data, key) ? data[key] : undefined;
  return value === undefined ? fallback : value;
}

export function has(data, key) { return Object.hasOwn(data, key) && data[key] !== undefined; }

export function keysOf(data) { return Object.keys(data).filter((key) => data[key] !== undefined); }

/** A dict with text keys. It has no prototype, so a key such as constructor is an entry or nothing. */
export function dict(entries = []) {
  const out = Object.create(null);
  for (const [key, value] of entries) out[key] = value;
  return out;
}

/** What a for loop over a setting visits: a list's items, a text's characters, or an object's keys. */
export function iterate(value) {
  if (Array.isArray(value) || typeof value === "string") return [...value];
  if (isDict(value)) return keysOf(value);
  const kind = value === null || value === undefined ? "NoneType" : typeof value === "boolean" ? "bool"
    : isInt(value) ? "int" : "float";
  throw new TypeError(`'${kind}' object is not iterable`);
}

/** The first of the items whose key is greatest. Keys are lists, compared item by item. */
export function greatest(items, keyOf) {
  let best, top = null;
  for (const item of items) {
    const key = keyOf(item).map(Number);
    const at = top === null ? 0 : key.findIndex((part, i) => part !== top[i]);
    if (top === null || (at >= 0 && key[at] > top[at])) [best, top] = [item, key];
  }
  return best;
}

// Text

const SURROGATE = /[\ud800-\udfff]/;
const ASCII = /^[\x00-\x7f]*$/;

/** len(text), in code points. */
export function len(text) {
  if (!SURROGATE.test(text)) return text.length;
  let n = 0;
  for (const _ of text) n++; // eslint-disable-line no-unused-vars
  return n;
}

/** text[:count] */
export function head(text, count) {
  if (text.length <= count) return text;
  const cut = text.slice(0, count);
  if (!SURROGATE.test(cut)) return cut;
  let at = 0;
  for (let n = 0; n < count && at < text.length; n++) at += text.codePointAt(at) > 0xffff ? 2 : 1;
  return text.slice(0, at);
}

/** text[-count:] */
export function tail(text, count) {
  if (text.length <= count) return text;
  const cut = text.slice(-count);
  if (!SURROGATE.test(cut)) return cut;
  const points = Array.from(text);
  return points.length <= count ? text : points.slice(-count).join("");
}

/** Python's order for text, which is by code point. */
export function compareText(a, b) {
  if (a === b) return 0;
  const end = Math.min(a.length, b.length);
  for (let i = 0; i < end; i++) {
    let x = a.charCodeAt(i), y = b.charCodeAt(i);
    if (x === y) continue;
    if (x >= 0xd800 && y >= 0xd800) { // a surrogate pair stands for a code point above every other unit
      const pairX = x <= 0xdfff && partOfPair(a, i), pairY = y <= 0xdfff && partOfPair(b, i);
      if (pairX !== pairY) return pairX ? 1 : -1;
    }
    return x < y ? -1 : 1;
  }
  return a.length < b.length ? -1 : 1;
}

function partOfPair(text, i) {
  const unit = text.charCodeAt(i);
  if (unit <= 0xdbff) { const next = text.charCodeAt(i + 1); return next >= 0xdc00 && next <= 0xdfff; }
  const before = text.charCodeAt(i - 1);
  return before >= 0xd800 && before <= 0xdbff;
}

export function sortedText(values) { return [...values].sort(compareText); }

// str.isspace. JavaScript's trim leaves \x1c to \x1f and \x85, and takes \ufeff.
export const SPACES = "\\t-\\r\\x1c-\\x20\\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000";
const SPACE_START = new RegExp(`^[${SPACES}]+`);
const IS_SPACE = new RegExp(`[${SPACES}]`);

export function strip(text) {
  let end = text.length;
  while (end > 0 && IS_SPACE.test(text[end - 1])) end--;
  return (end < text.length ? text.slice(0, end) : text).replace(SPACE_START, "");
}

/** text.rstrip(chars) */
export function stripEnd(text, chars) {
  let end = text.length;
  while (end > 0 && chars.includes(text[end - 1])) end--;
  return text.slice(0, end);
}

export function stripStart(text, char) {
  let start = 0;
  while (text[start] === char) start++;
  return text.slice(start);
}

/** text.partition(sep) */
export function partition(text, sep) {
  const at = text.indexOf(sep);
  return at < 0 ? [text, "", ""] : [text.slice(0, at), sep, text.slice(at + sep.length)];
}

export function before(text, sep) {
  const at = text.indexOf(sep);
  return at < 0 ? text : text.slice(0, at);
}

/** What follows the first sep, or nothing. */
export function after(text, sep) {
  const at = text.indexOf(sep);
  return at < 0 ? "" : text.slice(at + sep.length);
}

/** What follows the last sep, or all of text. */
export function afterLast(text, sep) {
  const at = text.lastIndexOf(sep);
  return at < 0 ? text : text.slice(at + sep.length);
}

export function splitLines(text) { return text.split(/\r\n|[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]/); }

export function nfkc(text) { return ASCII.test(text) ? text : text.normalize("NFKC"); }

const encoder = new TextEncoder();
const LONE_SURROGATE = /\p{Surrogate}/u;
const LONE_SURROGATES = /\p{Surrogate}/gu;

/** text.encode("utf-8"), which refuses half of a surrogate pair. */
export function utf8(text) {
  if (SURROGATE.test(text) && LONE_SURROGATE.test(text)) {
    throw new Error("'utf-8' codec can't encode characters: surrogates not allowed");
  }
  return encoder.encode(text);
}

/** text.encode("utf-8", "surrogatepass") */
export function utf8Lenient(text) {
  if (!SURROGATE.test(text) || !LONE_SURROGATE.test(text)) return encoder.encode(text);
  const parts = [];
  for (const char of text) {
    const code = char.codePointAt(0);
    if (code >= 0xd800 && code <= 0xdfff) parts.push(0xe0 | code >> 12, 0x80 | code >> 6 & 63, 0x80 | code & 63);
    else parts.push(...encoder.encode(char));
  }
  return Uint8Array.from(parts);
}

/** Text with each half of a surrogate pair replaced, as encode("utf-8", "replace") does it. */
export function withoutSurrogates(text) {
  return SURROGATE.test(text) ? text.replace(LONE_SURROGATES, "?") : text;
}

const replacing = new TextDecoder("utf-8", { ignoreBOM: true });

/** bytes.decode("utf-8", "replace") */
export function decodeUtf8(bytes) { return replacing.decode(bytes); }

// Digits

const DECIMAL = /\p{Nd}/u;

/** The digits of a value in ASCII, in order: every script's decimal digits come in runs of ten that start at zero. */
export function decimalDigits(text) {
  let out = "";
  for (const char of text) {
    if (char >= "0" && char <= "9") out += char;
    else if (char > "\x7f" && DECIMAL.test(char)) {
      const code = char.codePointAt(0);
      let start = code;
      while (DECIMAL.test(String.fromCodePoint(start - 1))) start--;
      out += String((code - start) % 10);
    }
  }
  return out;
}

export function isAsciiDigits(text) { return /^[0-9]+$/.test(text); }

/** int(value) for a setting: a number cut to a whole one, or text that holds one. */
export function toInt(value) {
  if (typeof value === "string") {
    const text = strip(value);
    if (/^[+-]?[0-9]+(?:_[0-9]+)*$/.test(text)) return Number(text.replaceAll("_", ""));
    throw new Error(`invalid literal for int() with base 10: ${repr(value)}`);
  }
  if (!isNumberOrBool(value)) throw new TypeError("int() argument must be a string or a number");
  const number = Math.trunc(Number(value));
  if (!Number.isFinite(number)) throw new Error("cannot convert float infinity or NaN to integer");
  return number + 0; // so -0 is 0
}

/** round(value, 3): a tie goes to the even digit. */
export function round3(value) {
  if (!Number.isFinite(value) || value === 0) return value;
  const sixteenths = value * 16;
  if (Number.isInteger(sixteenths) && sixteenths % 2 !== 0 && Math.abs(value) < 2 ** 40) {
    // Only an odd number of sixteenths is halfway between two thousandths.
    const low = Math.floor(value * 1000);
    return (low % 2 === 0 ? low : low + 1) / 1000;
  }
  return Math.abs(value) < 1e21 ? Number(value.toFixed(3)) : value;
}

// Python's spellings

/** repr of a float: 5.0, 1e+16, 0.0001, 1e-05. */
export function floatRepr(value) {
  if (Number.isNaN(value)) return "nan";
  if (!Number.isFinite(value)) return value > 0 ? "inf" : "-inf";
  if (value === 0) return Object.is(value, -0) ? "-0.0" : "0.0";
  const [mantissa, exponent] = value.toExponential().split("e");
  const power = Number(exponent);
  if (power >= 16 || power < -4) {
    const size = String(Math.abs(power)).padStart(2, "0");
    return `${mantissa}e${power < 0 ? "-" : "+"}${size}`;
  }
  const text = value < 0 ? mantissa.slice(1) : mantissa, digits = text.replace(".", "");
  let plain;
  if (power < 0) plain = "0." + "0".repeat(-power - 1) + digits;
  else if (digits.length <= power + 1) plain = digits + "0".repeat(power + 1 - digits.length) + ".0";
  else plain = digits.slice(0, power + 1) + "." + digits.slice(power + 1);
  return (value < 0 ? "-" : "") + plain;
}

/** repr of a number. An integer past 2**53 that came as a JavaScript number prints every digit, as an int does. */
export function numberText(value) {
  if (typeof value === "bigint") return value.toString();
  if (value instanceof PyFloat) return floatRepr(value.value);
  if (!Number.isInteger(value)) return floatRepr(value);
  return Number.isSafeInteger(value) ? String(value + 0) : BigInt(value).toString();
}

/** str(value) */
export function str(value) { return typeof value === "string" ? value : repr(value); }

const UNPRINTABLE = /[\p{C}\p{Z}]/u;

/** repr(value) */
export function repr(value) {
  if (value === null || value === undefined) return "None";
  if (value === true) return "True";
  if (value === false) return "False";
  if (typeof value === "string") return textRepr(value);
  if (isNumberOrBool(value)) return numberText(value);
  if (Array.isArray(value)) return `[${value.map(repr).join(", ")}]`;
  const entries = value instanceof Map ? [...value] : typeof value === "object" ? Object.entries(value) : null;
  return entries ? `{${entries.map(([k, v]) => `${repr(k)}: ${repr(v)}`).join(", ")}}` : String(value);
}

function textRepr(text) {
  const quote = text.includes("'") && !text.includes('"') ? '"' : "'";
  let out = "";
  for (const char of text) {
    const code = char.codePointAt(0);
    if (char === "\\" || char === quote) out += "\\" + char;
    else if (char === "\n") out += "\\n";
    else if (char === "\r") out += "\\r";
    else if (char === "\t") out += "\\t";
    else if (char === " " || !UNPRINTABLE.test(char)) out += char;
    else if (code <= 0xff) out += "\\x" + hex(code, 2);
    else if (code <= 0xffff) out += "\\u" + hex(code, 4);
    else out += "\\U" + hex(code, 8);
  }
  return quote + out + quote;
}

export function hex(number, width) { return number.toString(16).padStart(width, "0"); }

export function hexOf(bytes) {
  let out = "";
  for (const byte of bytes) out += hex(byte, 2);
  return out;
}

// URLs

const ESCAPES = /(?:%[0-9a-fA-F]{2})+/g;

/** urllib.parse.unquote: bytes that aren't UTF-8 become U+FFFD, and a % that escapes nothing stays. */
export function unquote(text) {
  if (!text.includes("%")) return text;
  return text.replace(ESCAPES, (run) => {
    const bytes = new Uint8Array(run.length / 3);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(run.slice(i * 3 + 1, i * 3 + 3), 16);
    return replacing.decode(bytes);
  });
}

const hexDigit = (byte) => parseInt(String.fromCharCode(byte), 16);

/** urllib.parse.unquote_to_bytes(text.encode("utf-8", "replace")) */
export function unquoteToBytes(text) {
  const bytes = utf8(withoutSurrogates(text));
  let size = 0;
  for (let i = 0; i < bytes.length; i++) {
    const escaped = bytes[i] === 0x25 ? hexDigit(bytes[i + 1]) * 16 + hexDigit(bytes[i + 2]) : NaN;
    bytes[size++] = Number.isNaN(escaped) ? bytes[i] : escaped;
    if (!Number.isNaN(escaped)) i += 2;
  }
  return bytes.subarray(0, size);
}

export function unquotePlus(text) { return unquote(text.includes("+") ? text.replaceAll("+", " ") : text); }

/** urllib.parse.parse_qsl. A name with no value is left out unless keepBlank is true. */
export function parseQsl(text, keepBlank = false) {
  const out = [];
  if (!text) return out;
  for (const part of text.split("&")) {
    if (!part) continue;
    const [name, , value] = partition(part, "=");
    if (value || keepBlank) out.push([unquotePlus(name), unquotePlus(value)]);
  }
  return out;
}
