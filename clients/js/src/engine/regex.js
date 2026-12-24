// Python's regular expressions, run by JavaScript's.
//
// The checks, the rule packs, and a business's rules are written in Python's syntax, and the two languages differ in
// ways that change a verdict: \w, \d, \s, and \b are Unicode in Python and ASCII in JavaScript, $ matches before a last
// newline, (?i) and \A and \Z don't exist, and ignoring case pairs different letters. So a pattern is parsed here the
// way CPython 3.12's re._parser does it, with the same errors, and written out again in JavaScript's syntax. The parsed
// form also gives rules.js the same worst-case step count that Python gives a pattern.
//
// Patterns are built with the RegExp constructor alone, since Workers refuse generated code.
import { SPACES, hex, repr } from "./py.js";

/** A pattern Python refuses. The message is Python's. */
export class RegexError extends Error {}

/** A pattern Python runs and this port can't. */
export class UntranslatableError extends RegexError {}

export const IGNORECASE = 2, MULTILINE = 8, DOTALL = 16, VERBOSE = 64, ASCII = 256;
const LOCALE = 4, UNICODE = 32, TEMPLATE = 1;
const TYPE_FLAGS = ASCII | LOCALE | UNICODE;
const FLAGS = { i: IGNORECASE, L: LOCALE, m: MULTILINE, s: DOTALL, x: VERBOSE, a: ASCII, t: TEMPLATE, u: UNICODE };
export const MAXREPEAT = 4294967295;
const MAXGROUPS = 2147483647 / 2;
const MAXWIDTH = 2 ** 64;

const code = (char) => char.codePointAt(0);
const literal = (value) => ({ op: "literal", value });
const category = (value) => ({ op: "in", items: [{ op: "category", value }] });
const at = (where) => ({ op: "at", where });
const ESCAPES = { "\\a": 7, "\\b": 8, "\\f": 12, "\\n": 10, "\\r": 13, "\\t": 9, "\\v": 11, "\\\\": 92 };
const CATEGORIES = {
  "\\A": () => at("beginning_string"), "\\b": () => at("boundary"), "\\B": () => at("non_boundary"),
  "\\d": () => category("d"), "\\D": () => category("D"), "\\s": () => category("s"), "\\S": () => category("S"),
  "\\w": () => category("w"), "\\W": () => category("W"), "\\Z": () => at("end_string") };
const SPECIAL = ".\\[{()*+?^$|";
const REPEATS = ["max_repeat", "min_repeat", "possessive_repeat"];
const isDigit = (char) => char !== null && char.length === 1 && char >= "0" && char <= "9";
const isOctal = (char) => char !== null && char.length === 1 && char >= "0" && char <= "7";
const isHex = (char) => char !== null && /^[0-9a-fA-F]$/.test(char);
const isLetter = (char) => /^[a-zA-Z]$/.test(char);
const own = (table, key) => (Object.hasOwn(table, key) ? table[key] : undefined);

class Tokenizer {
  constructor(text) {
    this.text = text;
    this.chars = Array.from(text);
    this.index = 0;
    this.advance();
  }

  advance() {
    let index = this.index;
    if (index >= this.chars.length) { this.next = null; return; }
    let char = this.chars[index];
    if (char === "\\") {
      index++;
      if (index >= this.chars.length) throw this.errorAt("bad escape (end of pattern)", this.chars.length - 1);
      char += this.chars[index];
    }
    this.index = index + 1;
    this.next = char;
  }

  match(char) {
    if (char !== this.next) return false;
    this.advance();
    return true;
  }

  get() {
    const char = this.next;
    this.advance();
    return char;
  }

  getWhile(count, test) {
    let out = "";
    for (let i = 0; i < count && test(this.next); i++) out += this.get();
    return out;
  }

  getUntil(end, name) {
    let out = "";
    for (;;) {
      const char = this.next;
      this.advance();
      if (char === null) {
        throw out ? this.error(`missing ${end}, unterminated name`, Array.from(out).length)
          : this.error(`missing ${name}`);
      }
      if (char === end) {
        if (!out) throw this.error(`missing ${name}`, 1);
        return out;
      }
      out += char;
    }
  }

  tell() { return this.index - (this.next === null ? 0 : Array.from(this.next).length); }

  seek(index) {
    this.index = index;
    this.advance();
  }

  error(message, offset = 0) { return this.errorAt(message, this.tell() - offset); }

  errorAt(message, position) {
    const before = this.chars.slice(0, position), line = before.filter((c) => c === "\n").length + 1;
    const column = position - before.lastIndexOf("\n");
    return new RegexError(`${message} at position ${position}`
      + (this.chars.includes("\n") ? ` (line ${line}, column ${column})` : ""));
  }

  checkGroupName(name, offset) {
    if (!/^[\p{ID_Start}_][\p{ID_Continue}]*$/u.test(name)) {
      throw this.error(`bad character in group name ${repr(name)}`, Array.from(name).length + offset);
    }
  }
}

class State {
  constructor(flags) {
    this.flags = flags;
    this.names = new Map();
    this.closed = [true]; // by group number: whether the group has ended
    this.lookbehind = null;
    this.conditions = new Map();
  }

  get groups() { return this.closed.length; }

  open(name) {
    const group = this.groups;
    if (name !== null && this.names.has(name)) {
      return `redefinition of group name ${repr(name)} as group ${group}; was group ${this.names.get(name)}`;
    }
    this.closed.push(false);
    if (name !== null) this.names.set(name, group);
    return group;
  }

  check(group) { return group < this.groups && group > 0 && this.closed[group]; }

  checkLookbehind(group, source) {
    if (this.lookbehind === null) return;
    if (!this.check(group)) throw source.error("cannot refer to an open group");
    if (group >= this.lookbehind) {
      throw source.error("cannot refer to group defined in the same lookbehind subpattern");
    }
  }
}

function characterEscape(source, escape) { // \x, \u, \U, and \N, which mean the same inside a class and outside
  const size = { x: 2, u: 4, U: 8 }[escape[1]];
  if (size) {
    escape += source.getWhile(size, isHex);
    if (escape.length !== size + 2) throw source.error(`incomplete escape ${escape}`, escape.length);
    const value = parseInt(escape.slice(2), 16);
    if (value > 0x10ffff) throw source.error(`bad escape ${escape}`, escape.length);
    return literal(value);
  }
  if (escape[1] === "N") {
    if (!source.match("{")) throw source.error("missing {");
    const name = source.getUntil("}", "character name");
    throw new UntranslatableError(`\\N{${name}} names a character, and JavaScript has no list of names; write it as `
      + "\\u and four hexadecimal digits");
  }
  return null;
}

function plainEscape(source, escape) {
  if (Array.from(escape).length === 2) {
    if (isLetter(escape[1])) throw source.error(`bad escape ${escape}`, escape.length);
    return literal(escape.codePointAt(1));
  }
  throw source.error(`bad escape ${escape}`, escape.length);
}

function classEscape(source, escape) {
  if (own(ESCAPES, escape) !== undefined) return literal(ESCAPES[escape]);
  const known = own(CATEGORIES, escape)?.();
  if (known?.op === "in") return known.items[0];
  const char = characterEscape(source, escape);
  if (char) return char;
  if (isOctal(escape[1])) {
    escape += source.getWhile(2, isOctal);
    const value = parseInt(escape.slice(1), 8);
    if (value > 0o377) {
      throw source.error(`octal escape value ${escape} outside of range 0-0o377`, escape.length);
    }
    return literal(value);
  }
  if (isDigit(escape[1])) throw source.error(`bad escape ${escape}`, escape.length);
  return plainEscape(source, escape);
}

function outerEscape(source, escape, state) {
  const known = own(CATEGORIES, escape);
  if (known) return known();
  if (own(ESCAPES, escape) !== undefined) return literal(ESCAPES[escape]);
  const char = characterEscape(source, escape);
  if (char) return char;
  if (escape[1] === "0") return literal(parseInt((escape + source.getWhile(2, isOctal)).slice(1), 8));
  if (isDigit(escape[1])) {
    if (isDigit(source.next)) {
      escape += source.get();
      if (isOctal(escape[1]) && isOctal(escape[2]) && isOctal(source.next)) {
        escape += source.get();
        const value = parseInt(escape.slice(1), 8);
        if (value > 0o377) {
          throw source.error(`octal escape value ${escape} outside of range 0-0o377`, escape.length);
        }
        return literal(value);
      }
    }
    const group = Number(escape.slice(1));
    if (group >= state.groups) throw source.error(`invalid group reference ${group}`, escape.length - 1);
    if (!state.check(group)) throw source.error("cannot refer to an open group", escape.length);
    state.checkLookbehind(group, source);
    return { op: "groupref", group };
  }
  return plainEscape(source, escape);
}

const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

function unique(items) {
  const seen = new Map();
  for (const item of items) {
    const key = JSON.stringify(item);
    if (!seen.has(key)) seen.set(key, item);
  }
  return [...seen.values()];
}

function parseSub(source, state, verbose, nested) {
  const branches = [];
  for (;;) {
    branches.push(parseItems(source, state, verbose, nested + 1, !nested && !branches.length));
    if (!source.match("|")) break;
    if (!nested) verbose = state.flags & VERBOSE;
  }
  if (branches.length === 1) return branches[0];
  const out = [];
  // What every branch starts with moves out in front of them.
  while (branches.every((branch) => branch.length && same(branch[0], branches[0][0]))) {
    out.push(branches[0][0]);
    for (const branch of branches) branch.shift();
  }
  // Branches of one character each are a set.
  const set = [];
  for (const branch of branches) {
    const [item] = branch;
    if (branch.length === 1 && item.op === "literal") set.push(item);
    else if (branch.length === 1 && item.op === "in" && item.items[0].op !== "negate") set.push(...item.items);
    else {
      out.push({ op: "branch", branches });
      return out;
    }
  }
  out.push({ op: "in", items: unique(set) });
  return out;
}

function parseClass(source) {
  const here = source.tell() - 1, items = [];
  const unterminated = () => source.error("unterminated character set", source.tell() - here);
  const negate = source.match("^");
  for (;;) {
    const from = source.get();
    if (from === null) throw unterminated();
    if (from === "]" && items.length) break;
    const low = from[0] === "\\" ? classEscape(source, from) : literal(code(from));
    if (!source.match("-")) {
      items.push(low);
      continue;
    }
    const to = source.get();
    if (to === null) throw unterminated();
    if (to === "]") {
      items.push(low, literal(45));
      break;
    }
    const high = to[0] === "\\" ? classEscape(source, to) : literal(code(to));
    if (low.op !== "literal" || high.op !== "literal" || high.value < low.value) {
      throw source.error(`bad character range ${from}-${to}`, Array.from(from).length + 1 + Array.from(to).length);
    }
    items.push({ op: "range", low: low.value, high: high.value });
  }
  const set = unique(items);
  if (set.length === 1 && set[0].op === "literal") return negate ? { op: "not_literal", value: set[0].value } : set[0];
  return { op: "in", items: negate ? [{ op: "negate" }, ...set] : set };
}

function parseFlags(source, state, char) {
  let add = 0, drop = 0;
  const bad = (message) => source.error(`bad inline flags: ${message}`);
  if (char !== "-") {
    for (;;) {
      if (char === "L") throw bad("cannot use 'L' flag with a str pattern");
      const flag = FLAGS[char];
      add |= flag;
      if (flag & TYPE_FLAGS && (add & TYPE_FLAGS) !== flag) throw bad("flags 'a', 'u' and 'L' are incompatible");
      char = source.get();
      if (char === null) throw source.error("missing -, : or )");
      if (")-:".includes(char)) break;
      if (own(FLAGS, char) === undefined) {
        throw source.error(/^\p{L}$/u.test(char) ? "unknown flag" : "missing -, : or )", Array.from(char).length);
      }
    }
  }
  if (char === ")") {
    state.flags |= add;
    return null;
  }
  if (add & TEMPLATE) throw source.error("bad inline flags: cannot turn on global flag", 1);
  if (char === "-") {
    char = source.get();
    if (char === null) throw source.error("missing flag");
    if (own(FLAGS, char) === undefined) {
      throw source.error(/^\p{L}$/u.test(char) ? "unknown flag" : "missing flag", Array.from(char).length);
    }
    for (;;) {
      const flag = FLAGS[char];
      if (flag & TYPE_FLAGS) throw bad("cannot turn off flags 'a', 'u' and 'L'");
      drop |= flag;
      char = source.get();
      if (char === null) throw source.error("missing :");
      if (char === ":") break;
      if (own(FLAGS, char) === undefined) {
        throw source.error(/^\p{L}$/u.test(char) ? "unknown flag" : "missing :", Array.from(char).length);
      }
    }
  }
  if (drop & TEMPLATE) throw source.error("bad inline flags: cannot turn off global flag", 1);
  if (add & drop) throw source.error("bad inline flags: flag turned on and off", 1);
  return [add, drop];
}

function parseRepeat(source, char, out) {
  const here = source.tell();
  let min = 0, max = MAXREPEAT;
  if (char === "?") max = 1;
  else if (char === "+") min = 1;
  else if (char === "{") {
    if (source.next === "}") { out.push(literal(123)); return; }
    const low = source.getWhile(Infinity, isDigit);
    const high = source.match(",") ? source.getWhile(Infinity, isDigit) : low;
    if (!source.match("}")) {
      out.push(literal(123));
      source.seek(here);
      return;
    }
    if (low) min = Number(low);
    if (high) max = Number(high);
    if (low && min >= MAXREPEAT || high && max >= MAXREPEAT) {
      throw new RegexError("the repetition number is too large");
    }
    if (max < min) throw source.error("min repeat greater than max repeat", source.tell() - here);
  }
  const last = out.at(-1);
  if (!last || last.op === "at") throw source.error("nothing to repeat", source.tell() - here + 1);
  if (REPEATS.includes(last.op)) throw source.error("multiple repeat", source.tell() - here + 1);
  const items = last.op === "group" && plainGroup(last) ? last.items : [last];
  const op = source.match("?") ? "min_repeat" : source.match("+") ? "possessive_repeat" : "max_repeat";
  out[out.length - 1] = { op, min, max, items };
}

const plainGroup = (item) => item.group === null && !item.add && !item.drop;

/** What follows ( up to its closing bracket, added to out. */
function parseGroup(source, state, verbose, nested, first, out) {
  const start = source.tell() - 1;
  const close = () => {
    if (!source.match(")")) throw source.error("missing ), unterminated subpattern", source.tell() - start);
  };
  let capture = true, atomic = false, name = null, add = 0, drop = 0;
  if (source.match("?")) {
    let char = source.get();
    if (char === null) throw source.error("unexpected end of pattern");
    if (char === "P") {
      if (source.match("<")) {
        name = source.getUntil(">", "group name");
        source.checkGroupName(name, 1);
      } else if (source.match("=")) {
        const wanted = source.getUntil(")", "group name"), size = Array.from(wanted).length;
        source.checkGroupName(wanted, 1);
        const group = state.names.get(wanted);
        if (group === undefined) throw source.error(`unknown group name ${repr(wanted)}`, size + 1);
        if (!state.check(group)) throw source.error("cannot refer to an open group", size + 1);
        state.checkLookbehind(group, source);
        out.push({ op: "groupref", group });
        return verbose;
      } else {
        char = source.get();
        if (char === null) throw source.error("unexpected end of pattern");
        throw source.error(`unknown extension ?P${char}`, Array.from(char).length + 2);
      }
    } else if (char === ":") capture = false;
    else if (char === "#") {
      do if (source.next === null) throw source.error("missing ), unterminated comment", source.tell() - start);
      while (source.get() !== ")");
      return verbose;
    } else if ("=!<".includes(char)) {
      let ahead = true;
      const outer = state.lookbehind;
      if (char === "<") {
        char = source.get();
        if (char === null) throw source.error("unexpected end of pattern");
        if (char !== "=" && char !== "!") {
          throw source.error(`unknown extension ?<${char}`, Array.from(char).length + 2);
        }
        ahead = false;
        if (outer === null) state.lookbehind = state.groups;
      }
      const items = parseSub(source, state, verbose, nested + 1);
      if (!ahead && outer === null) state.lookbehind = null;
      close();
      out.push({ op: char === "=" ? "assert" : "assert_not", ahead, items });
      return verbose;
    } else if (char === "(") {
      const wanted = source.getUntil(")", "group name"), size = Array.from(wanted).length;
      let group;
      if (/^[0-9]+$/.test(wanted)) {
        group = Number(wanted);
        if (!group) throw source.error("bad group number", size + 1);
        if (group >= MAXGROUPS) throw source.error(`invalid group reference ${group}`, size + 1);
        if (!state.conditions.has(group)) state.conditions.set(group, source.tell() - size - 1);
      } else {
        source.checkGroupName(wanted, 1);
        group = state.names.get(wanted);
        if (group === undefined) throw source.error(`unknown group name ${repr(wanted)}`, size + 1);
      }
      state.checkLookbehind(group, source);
      const yes = parseItems(source, state, verbose, nested + 1);
      const no = source.match("|") ? parseItems(source, state, verbose, nested + 1) : null;
      if (no && source.next === "|") throw source.error("conditional backref with more than two branches");
      close();
      out.push({ op: "groupref_exists", group, yes, no });
      return verbose;
    } else if (char === ">") {
      capture = false;
      atomic = true;
    } else if (own(FLAGS, char) !== undefined || char === "-") {
      const flags = parseFlags(source, state, char);
      if (flags === null) {
        if (!first || out.length) {
          throw source.error("global flags not at the start of the expression", source.tell() - start);
        }
        return state.flags & VERBOSE;
      }
      [add, drop] = flags;
      capture = false;
    } else throw source.error(`unknown extension ?${char}`, Array.from(char).length + 1);
  }
  const group = capture ? state.open(name) : null;
  if (typeof group === "string") throw source.error(group, Array.from(name).length + 1);
  const items = parseSub(source, state, (verbose || add & VERBOSE) && !(drop & VERBOSE), nested + 1);
  close();
  if (group !== null) state.closed[group] = true;
  out.push(atomic ? { op: "atomic", items } : { op: "group", group, add, drop, items });
  return verbose;
}

function parseItems(source, state, verbose, nested, first = false) {
  const out = [];
  for (;;) {
    const char = source.next;
    if (char === null || char === "|" || char === ")") break;
    source.get();
    if (verbose) {
      if (" \t\n\r\v\f".includes(char)) continue;
      if (char === "#") {
        for (let c = source.get(); c !== null && c !== "\n";) c = source.get();
        continue;
      }
    }
    if (char[0] === "\\") out.push(outerEscape(source, char, state));
    else if (!SPECIAL.includes(char)) out.push(literal(code(char)));
    else if (char === "[") out.push(parseClass(source));
    else if ("*+?{".includes(char)) parseRepeat(source, char, out);
    else if (char === ".") out.push({ op: "any" });
    else if (char === "(") verbose = parseGroup(source, state, verbose, nested, first, out);
    else out.push(at(char === "^" ? "beginning" : "end"));
  }
  return out.flatMap((item) => (item.op === "group" && plainGroup(item) ? item.items : [item]));
}

/** The shortest and longest text items can match, as SubPattern.getwidth counts it. */
function width(items) {
  let low = 0, high = 0;
  for (const item of items) {
    let part = [0, 0];
    if (item.op === "branch") {
      const all = item.branches.map(width);
      part = [Math.min(...all.map((w) => w[0])), Math.max(...all.map((w) => w[1]))];
    } else if (item.op === "group" || item.op === "atomic") part = width(item.items);
    else if (REPEATS.includes(item.op)) {
      const [least, most] = width(item.items);
      part = [least * item.min, most ? most * (item.max === MAXREPEAT ? MAXWIDTH : item.max) : 0];
    } else if (["any", "in", "literal", "not_literal"].includes(item.op)) part = [1, 1];
    else if (item.op === "groupref") part = [0, MAXWIDTH]; // its group's width, which only a look-behind asks about
    else if (item.op === "groupref_exists") {
      const yes = width(item.yes), no = item.no ? width(item.no) : [0, 0];
      part = [Math.min(yes[0], no[0]), Math.max(yes[1], no[1])];
    }
    low += part[0];
    high += part[1];
  }
  return [Math.min(low, MAXWIDTH), Math.min(high, MAXWIDTH)];
}

function checkLookbehinds(items) {
  for (const item of items) {
    if ((item.op === "assert" || item.op === "assert_not") && !item.ahead) {
      const [low, high] = width(item.items);
      if (low !== high) throw new RegexError("look-behind requires fixed-width pattern");
    }
    for (const inner of [item.items, item.yes, item.no, ...(item.branches ?? [])]) {
      if (inner && item.op !== "in") checkLookbehinds(inner);
    }
  }
}

/** The parsed pattern and its flags. */
export function parseRegex(text, flags = 0) {
  const source = new Tokenizer(text), state = new State(flags);
  const items = parseSub(source, state, flags & VERBOSE, 0);
  if (state.flags & ASCII && state.flags & UNICODE) throw new RegexError("ASCII and UNICODE flags are incompatible");
  if (source.next !== null) throw source.error("unbalanced parenthesis");
  for (const [group, position] of state.conditions) {
    if (group >= state.groups) throw source.errorAt(`invalid group reference ${group}`, position);
  }
  checkLookbehinds(items);
  return { items, flags: state.flags };
}

// Ignoring case, as Python does it: two characters match when they have the same simple lowercase, or when the
// lowercase of one is listed here beside the other's. The list is re._casefix from CPython 3.12.

const EXTRA_CASES = new Map([
  [0x69, [0x131]], [0x73, [0x17f]], [0xb5, [0x3bc]], [0x131, [0x69]], [0x17f, [0x73]], [0x345, [0x3b9, 0x1fbe]],
  [0x390, [0x1fd3]], [0x3b0, [0x1fe3]], [0x3b2, [0x3d0]], [0x3b5, [0x3f5]], [0x3b8, [0x3d1]],
  [0x3b9, [0x345, 0x1fbe]], [0x3ba, [0x3f0]], [0x3bc, [0xb5]], [0x3c0, [0x3d6]], [0x3c1, [0x3f1]], [0x3c2, [0x3c3]],
  [0x3c3, [0x3c2]], [0x3c6, [0x3d5]], [0x3d0, [0x3b2]], [0x3d1, [0x3b8]], [0x3d5, [0x3c6]], [0x3d6, [0x3c0]],
  [0x3f0, [0x3ba]], [0x3f1, [0x3c1]], [0x3f5, [0x3b5]], [0x432, [0x1c80]], [0x434, [0x1c81]], [0x43e, [0x1c82]],
  [0x441, [0x1c83]], [0x442, [0x1c84, 0x1c85]], [0x44a, [0x1c86]], [0x463, [0x1c87]], [0x1c80, [0x432]],
  [0x1c81, [0x434]], [0x1c82, [0x43e]], [0x1c83, [0x441]], [0x1c84, [0x442, 0x1c85]], [0x1c85, [0x442, 0x1c84]],
  [0x1c86, [0x44a]], [0x1c87, [0x463]], [0x1c88, [0xa64b]], [0x1e61, [0x1e9b]], [0x1e9b, [0x1e61]],
  [0x1fbe, [0x345, 0x3b9]], [0x1fd3, [0x390]], [0x1fe3, [0x3b0]], [0xa64b, [0x1c88]], [0xfb05, [0xfb06]],
  [0xfb06, [0xfb05]]]);
const LAST_CASED = 0x1e943;
let uppers = null; // lowercase code point to the others that lower to it

function lower(point, ascii) {
  if (point < 128 || ascii) return point >= 65 && point <= 90 ? point + 32 : point;
  return point === 0x130 ? 0x69 : code(String.fromCodePoint(point).toLowerCase());
}

function uppersOf(point) {
  if (point < 128) { // the common case, without building the table
    const found = point >= 97 && point <= 122 ? [point - 32] : [];
    return point === 0x69 ? [...found, 0x130] : point === 0x6b ? [...found, 0x212a] : found;
  }
  if (!uppers) {
    uppers = new Map();
    for (let from = 128; from <= LAST_CASED; from++) {
      if (from === 0xd800) from = 0xe000;
      const to = lower(from, false);
      if (to !== from) uppers.set(to, [...(uppers.get(to) ?? []), from]);
    }
  }
  return uppers.get(point) ?? [];
}

/** The code points outside low to high that match one inside it once case is ignored. */
function otherCases(low, high, ascii) {
  const found = new Set();
  for (let point = low; point <= Math.min(high, ascii ? 127 : LAST_CASED); point++) {
    const base = lower(point, ascii);
    for (const same of ascii ? [base] : [base, ...(EXTRA_CASES.get(base) ?? [])]) {
      for (const other of [same, ...(ascii ? (same >= 97 && same <= 122 ? [same - 32] : []) : uppersOf(same))]) {
        if (other < low || other > high) found.add(other);
      }
    }
  }
  return [...found];
}

// Writing it out

const DIGIT = "\\p{Nd}", WORD = "\\p{L}\\p{N}_";
// Everything but letters, numbers, and _, since a class can't hold the complement of several properties.
const NOT_WORD = "\\p{M}\\p{S}\\p{Z}\\p{C}\\p{Pd}\\p{Ps}\\p{Pe}\\p{Pi}\\p{Pf}\\p{Po}"
  + "\\u203f\\u2040\\u2054\\ufe33\\ufe34\\ufe4d-\\ufe4f\\uff3f";
const NOT_SPACE = "\\0-\\x08\\x0e-\\x1b\\x21-\\x84\\x86-\\x9f\\xa1-\\u167f\\u1681-\\u1fff\\u200b-\\u2027\\u202a-\\u202e"
  + "\\u2030-\\u205e\\u2060-\\u2fff\\u3001-\\u{10ffff}";
const CLASSES = { d: DIGIT, D: "\\P{Nd}", s: SPACES, S: NOT_SPACE, w: WORD, W: NOT_WORD };
const ASCII_CLASSES = { d: "0-9", D: "\\0-/:-\\u{10ffff}", s: "\\t-\\r\\x20",
  S: "\\0-\\x08\\x0e-\\x1f\\x21-\\u{10ffff}", w: "a-zA-Z0-9_", W: "\\0-/:-@\\[-\\^`\\{-\\u{10ffff}" };

function char(point) {
  const text = String.fromCodePoint(point);
  return /^[a-zA-Z0-9_ ]$/.test(text) ? text : point < 256 ? `\\x${hex(point, 2)}` : `\\u{${point.toString(16)}}`;
}

function classText(items, flags) {
  const ascii = Boolean(flags & ASCII);
  let out = "";
  for (const item of items) {
    if (item.op === "category") out += (ascii ? ASCII_CLASSES : CLASSES)[item.value];
    else if (item.op !== "negate") {
      const low = item.op === "range" ? item.low : item.value, high = item.op === "range" ? item.high : item.value;
      out += low === high ? char(low) : `${char(low)}-${char(high)}`;
      if (flags & IGNORECASE) out += otherCases(low, high, ascii).map(char).join("");
    }
  }
  return out;
}

function atText(where, flags) {
  if (where === "beginning_string") return "^";
  if (where === "end_string") return "$";
  // Not (?<![^\n]) and (?![^\n]), which V8 finds between the halves of a surrogate pair too.
  if (where === "beginning") return flags & MULTILINE ? "(?<=\\n|^)" : "^";
  if (where === "end") return flags & MULTILINE ? "(?=\\n|$)" : "(?=\\n?$)";
  const word = `[${flags & ASCII ? ASCII_CLASSES.w : WORD}]`;
  return where === "boundary" ? `(?:(?<=${word})(?!${word})|(?<!${word})(?=${word}))`
    : `(?:(?<=${word})(?=${word})|(?<!${word})(?!${word})(?:(?<=[^])|(?=[^])))`; // \B never matches in empty text
}

function write(items, flags) {
  let out = "";
  for (const item of items) {
    switch (item.op) {
      case "literal": {
        const text = classText([item], flags);
        out += flags & IGNORECASE && text !== char(item.value) ? `[${text}]` : text;
        break;
      }
      case "not_literal": out += `[^${classText([item], flags)}]`; break;
      case "in": out += `[${item.items[0].op === "negate" ? "^" : ""}${classText(item.items, flags)}]`; break;
      case "any": out += flags & DOTALL ? "[^]" : "[^\\n]"; break;
      case "at": out += atText(item.where, flags); break;
      case "branch": out += `(?:${item.branches.map((branch) => write(branch, flags)).join("|")})`; break;
      case "group":
        out += (item.group === null ? "(?:" : "(") + write(item.items, (flags | item.add) & ~item.drop) + ")";
        break;
      case "max_repeat":
      case "min_repeat": {
        const { min, max } = item, open = max === MAXREPEAT;
        const count = open && min < 2 ? "*+"[min] : min === 0 && max === 1 ? "?"
          : min === max ? `{${min}}` : `{${min},${open ? "" : max}}`;
        out += `(?:${write(item.items, flags)})${count}${item.op === "min_repeat" ? "?" : ""}`;
        break;
      }
      case "assert": out += `(?${item.ahead ? "" : "<"}=${write(item.items, flags)})`; break;
      case "assert_not": out += `(?${item.ahead ? "" : "<"}!${write(item.items, flags)})`; break;
      case "groupref":
        if (flags & IGNORECASE) throw new UntranslatableError("JavaScript can't ignore case in a back-reference here");
        out += `(?:\\${item.group})`;
        break;
      default:
        throw new UntranslatableError("JavaScript has no possessive repeats, atomic groups, or conditional groups");
    }
  }
  return out;
}

/** A compiled pattern with Python's ways to match. source is the pattern as written, in Python's syntax. */
export class Regex {
  constructor(source, flags = 0) {
    const parsed = parseRegex(source, flags);
    this.source = source;
    this.flags = flags;
    this.items = parsed.items;
    this.all = parsed.flags; // with the ones the pattern sets itself
    this.text = write(parsed.items, parsed.flags);
    this.anywhere = build(this.text);
    this.start = this.whole = this.each = this.at = null;
  }

  /** The first match anywhere, or null. */
  search(text) { return this.anywhere.exec(text); }

  /** The first match at from or after it, or null. */
  searchFrom(text, from) {
    this.each ??= build(this.text, "g");
    this.each.lastIndex = from;
    return this.each.exec(text);
  }

  /** The match that starts exactly at from, or null. */
  matchAt(text, from) {
    this.at ??= build(this.text, "y");
    this.at.lastIndex = from;
    return this.at.exec(text);
  }

  match(text) {
    this.start ??= build(`^(?:${this.text})`);
    return this.start.exec(text);
  }

  fullmatch(text) {
    this.whole ??= build(`^(?:${this.text})$`);
    return this.whole.exec(text);
  }

  matches(text) {
    this.each ??= build(this.text, "g");
    this.each.lastIndex = 0; // matchAll starts there
    return text.matchAll(this.each);
  }

  /** The text with each match replaced by what replace returns for it. */
  sub(replace, text) {
    this.each ??= build(this.text, "g");
    this.each.lastIndex = 0;
    return text.replace(this.each, replace);
  }

  split(text) { return text.split(this.anywhere); }
}

function build(text, flags = "") {
  try {
    return new RegExp(text, "u" + flags);
  } catch (error) {
    throw new UntranslatableError(`JavaScript can't run this pattern (${error.message})`);
  }
}

export function regex(source, flags = 0) { return new Regex(source, flags); }

/** re.escape */
export function escapeRegex(text) { return text.replace(/[()[\]{}?*+\-|^$\\.&~# \t\n\r\v\f]/g, "\\$&"); }
