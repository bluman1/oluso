// JSON as Python's json module reads and writes it. The engine judges bodies by it, and hashes rules and rule packs
// written with it. JSON.parse differs where it matters: it turns 5.0 into 5, rounds a long integer, moves keys that
// look like numbers to the front, and refuses NaN.
import { PyFloat, compareText, dict, isDict, keysOf, numberText } from "./py.js";

const MAX_DEPTH = 9997; // what CPython 3.12's parser takes before it raises RecursionError
const MAX_INT_DIGITS = 4300; // and the longest integer its int() reads
const NUMBER = /-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][-+]?[0-9]+)?/y;
const BLANK = /[ \t\n\r]*/y;
const PLAIN = /[^"\\\x00-\x1f]*/y;
const HEX4 = /[0-9a-fA-F]{4}/y;
const ESCAPED = { '"': '"', "\\": "\\", "/": "/", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" };
const CONSTANTS = [["null", null], ["true", true], ["false", false], ["NaN", new PyFloat(NaN)],
  ["Infinity", new PyFloat(Infinity)], ["-Infinity", new PyFloat(-Infinity)]];

/** Text that isn't JSON. */
export class JsonError extends Error {
  constructor(message, text, at) {
    const lines = text.slice(0, at).split("\n");
    super(`${message}: line ${lines.length} column ${lines.at(-1).length + 1} (char ${at})`);
  }
}

/** JSON nested deeper than Python's parser goes. */
export class DepthError extends Error {}

function take(pattern, text, at) {
  pattern.lastIndex = at;
  return pattern.exec(text);
}

function skip(text, at) { return at + take(BLANK, text, at)[0].length; }

function readString(text, at) { // at is just past the opening quote
  const begin = at - 1;
  let out = "";
  for (;;) {
    const chunk = take(PLAIN, text, at)[0];
    out += chunk;
    at += chunk.length;
    const char = text[at];
    if (char === '"') return [out, at + 1];
    if (char === undefined) throw new JsonError("Unterminated string starting at", text, begin);
    if (char !== "\\") throw new JsonError("Invalid control character at", text, at);
    const escape = text[at + 1];
    if (escape === undefined) throw new JsonError("Unterminated string starting at", text, begin);
    if (escape === "u") {
      const found = take(HEX4, text, at + 2);
      if (!found) throw new JsonError("Invalid \\uXXXX escape", text, at + 1);
      out += String.fromCharCode(parseInt(found[0], 16));
      at += 6;
    } else if (Object.hasOwn(ESCAPED, escape)) {
      out += ESCAPED[escape];
      at += 2;
    } else throw new JsonError("Invalid \\escape", text, at);
  }
}

function readScalar(text, at) {
  if (text[at] === '"') return readString(text, at + 1);
  const found = take(NUMBER, text, at);
  if (found) {
    const digits = found[0];
    if (found[1] === undefined && found[2] === undefined) {
      if (digits.length - (digits[0] === "-" ? 1 : 0) > MAX_INT_DIGITS) {
        throw new Error("Exceeds the limit (4300 digits) for integer string conversion");
      }
      const number = Number(digits);
      return [Number.isSafeInteger(number) ? number + 0 : BigInt(digits), at + digits.length];
    }
    const number = Number(digits);
    return [Number.isInteger(number) || !Number.isFinite(number) ? new PyFloat(number) : number, at + digits.length];
  }
  for (const [name, value] of CONSTANTS) if (text.startsWith(name, at)) return [value, at + name.length];
  throw new JsonError("Expecting value", text, at);
}

function readKey(text, at) {
  if (text[at] !== '"') throw new JsonError("Expecting property name enclosed in double quotes", text, at);
  const [key, end] = readString(text, at + 1);
  at = skip(text, end);
  if (text[at] !== ":") throw new JsonError("Expecting ':' delimiter", text, at);
  return [key, skip(text, at + 1)];
}

/** json.loads: objects as Maps, in the order written, and numbers a float can't be told from as PyFloat. It keeps
 * its own stack, so a body nested thousands deep can't use up the runtime's. */
export function parseJson(text) {
  if (text.startsWith("\ufeff")) throw new JsonError("Unexpected UTF-8 BOM (decode using utf-8-sig)", text, 0);
  const open = [];
  let at = skip(text, 0), value;
  for (;;) {
    const char = text[at];
    if (char === "{" || char === "[") {
      if (open.length >= MAX_DEPTH) throw new DepthError("maximum recursion depth exceeded");
      const box = char === "{" ? new Map() : [];
      at = skip(text, at + 1);
      if (text[at] === (char === "{" ? "}" : "]")) {
        value = box;
        at++;
      } else {
        let key;
        if (char === "{") [key, at] = readKey(text, at);
        open.push({ box, key });
        continue;
      }
    } else [value, at] = readScalar(text, at);
    for (;;) { // the value is whole: put it in what holds it, and close whatever ends here
      const top = open.at(-1);
      at = skip(text, at);
      if (!top) {
        if (at !== text.length) throw new JsonError("Extra data", text, at);
        return value;
      }
      const list = Array.isArray(top.box);
      if (list) top.box.push(value); else top.box.set(top.key, value);
      if (text[at] === ",") {
        at = skip(text, at + 1);
        if (!list) [top.key, at] = readKey(text, at);
        break;
      }
      if (text[at] !== (list ? "]" : "}")) throw new JsonError("Expecting ',' delimiter", text, at);
      value = top.box;
      at++;
      open.pop();
    }
  }
}

/** Parsed JSON with plain objects in place of Maps, for settings. */
export function toPlain(value) {
  if (Array.isArray(value)) return value.map(toPlain);
  return value instanceof Map ? dict([...value].map(([key, child]) => [key, toPlain(child)])) : value;
}

const SHORT = { '"': '\\"', "\\": "\\\\", "\n": "\\n", "\r": "\\r", "\t": "\\t", "\f": "\\f", "\b": "\\b" };
const unit = (char) => SHORT[char] ?? "\\u" + char.charCodeAt(0).toString(16).padStart(4, "0");

/** json.dumps. compact leaves out the spaces, sort orders the keys, and ascii escapes everything else. */
export function dumpJson(value, { compact = false, sort = false, ascii = true } = {}) {
  const comma = compact ? "," : ", ", colon = compact ? ":" : ": ";
  const text = (part) => `"${part.replace(ascii ? /["\\]|[^ -~]/g : /["\\\x00-\x1f]/g, unit)}"`;
  const write = (item) => {
    if (item === null || item === undefined) return "null";
    if (typeof item === "boolean") return item ? "true" : "false";
    if (typeof item === "string") return text(item);
    if (Array.isArray(item)) return `[${item.map(write).join(comma)}]`;
    if (item instanceof Map || isDict(item)) {
      const map = item instanceof Map;
      const keys = map ? [...item.keys()] : keysOf(item);
      if (sort) keys.sort(compareText);
      return `{${keys.map((key) => text(key) + colon + write(map ? item.get(key) : item[key])).join(comma)}}`;
    }
    const number = item instanceof PyFloat ? item.value : item;
    if (typeof number === "number" && !Number.isFinite(number)) {
      return Number.isNaN(number) ? "NaN" : number > 0 ? "Infinity" : "-Infinity";
    }
    return numberText(item);
  };
  return write(value);
}
