// What an app is built with and the routes it serves, read from its source, for oluso-shield init.
//
// scan(folder) reads the folder and returns what it found. policy(found) turns that into a starter policy in shadow
// mode. Nothing here runs the app or follows a link out of the folder. This mirrors oluso/discover.py line for line,
// and both are tested against the apps in tests/discover/: change them together. The tables it works from, and the
// policy parts, are in data.js, which python -m tests.discover.record writes.
import { closeSync, openSync, readdirSync, readSync, statSync } from "node:fs";
import { join as joinFile } from "node:path";
import { CATALOG, DATA } from "./data.js";

const USES = new Map(DATA.uses.map((entry) => [entry.id, entry]));
const ORDER = new Map(DATA.uses.map((entry, at) => [entry.id, at]));
const JS_EXT = DATA.source_ext.filter((ext) => ext !== ".py");
const VERBS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
const SERVER_PACKAGES = new Set(["express", "fastify", "fastify-plugin", "hono", "elysia", "itty-router", "koa",
  "@koa/router", "koa-router"]);
const NOT_ROUTERS = new Set(["axios", "ky", "got", "superagent", "request", "http", "https", "client", "api", "$http",
  "fetch", "this", "supertest", "agent", "window", "document", "location", "cy", "page"]);

/** The policy parts init can add, each with {{name}} where a route's path goes. The parts that a framework names have
 * its own paths. */
export function catalog() {
  return structuredClone(CATALOG);
}

// What Python has built in, and JavaScript does differently

/** Orders strings by code point, as Python does. */
function compare(a, b) {
  const end = Math.min(a.length, b.length);
  for (let at = 0; at < end; at++) {
    const x = a.charCodeAt(at);
    const y = b.charCodeAt(at);
    if (x === y) continue;
    const xHigh = x >= 0xd800 && x <= 0xdfff;
    const yHigh = y >= 0xd800 && y <= 0xdfff;
    return xHigh === yHigh ? x - y : xHigh ? 1 : -1;
  }
  return a.length - b.length;
}

/** The first comparison that isn't a tie, for sorting by several fields. */
function first(...results) {
  return results.find((result) => result !== 0) ?? 0;
}

/** The length in code points, as Python's len(). */
function size(text) {
  let pairs = 0;
  for (const _ of text.matchAll(/[\ud800-\udbff][\udc00-\udfff]/g)) pairs++;
  return text.length - pairs;
}

/** The index that is count code points after at, or the end of text. */
function past(text, at, count) {
  for (; count > 0 && at < text.length; count--) at += text.codePointAt(at) > 0xffff ? 2 : 1;
  return at;
}

function ljust(text, width) {
  return text + " ".repeat(Math.max(0, width - size(text)));
}

function lstrip(text, chars) {
  let at = 0;
  while (at < text.length && chars.includes(text[at])) at++;
  return text.slice(at);
}

function strip(text, chars) {
  const rest = lstrip(text, chars);
  let end = rest.length;
  while (end > 0 && chars.includes(rest[end - 1])) end--;
  return rest.slice(0, end);
}

/** Python's split() with no argument, with the characters Python counts as space. */
function words(text) {
  return text.split(/[\t-\r\x1c-\x20\x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+/).filter(Boolean);
}

/** Python's pattern.match(text, at), for a pattern with the y flag. */
function matchAt(pattern, text, at = 0) {
  pattern.lastIndex = at;
  return pattern.exec(text);
}

/** Python's match.end(). */
function endOf(match) {
  return match.index + match[0].length;
}

// A pattern that Python compiles with re.M starts with (?<![^\n]) here: ^ with the m flag also matches after \r,
// U+2028, and U+2029.

// Reading the folder

const WANTED = new Set([...DATA.python_dep_files, "package.json",
  ...["frameworks", "hosting"].flatMap((table) => DATA[table].flatMap((entry) => entry.files ?? []))]);

/** Whether init reads a file with this name: source, or a file that names packages or hosting. */
function wanted(name) {
  return DATA.source_ext.some((ext) => name.endsWith(ext)) || WANTED.has(name)
    || name.startsWith("requirements") && name.endsWith(".txt");
}

/** The files under root that init reads, as paths relative to it with / between folders, in sorted order, and
 * whether the walk stopped early. Links, folders whose names start with a dot, and the folders in skip_dirs are
 * left out. The cap counts folders and the files init reads, so a folder of images costs only its listing. Folders
 * nested past limits.depth are left out too, and count as stopping early. */
function walk(root) {
  const skip = new Set(DATA.skip_dirs);
  const files = [];
  const count = [0, 0];
  let deep = false;

  function visit(rel, depth) {
    let entries;
    try {
      entries = readdirSync(rel ? joinFile(root, rel) : root, { withFileTypes: true });
    } catch {
      return true;
    }
    entries.sort((a, b) => compare(a.name, b.name));
    for (const entry of entries) {
      const name = entry.name;
      count[1] += 1;
      if (count[1] > DATA.limits.listed) return false;
      const child = rel ? rel + "/" + name : name;
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (name.startsWith(".") || skip.has(name)) continue;
        if (depth >= DATA.limits.depth) {
          deep = true;
          continue;
        }
        count[0] += 1;
        if (count[0] > DATA.limits.entries || !visit(child, depth + 1)) return false;
      } else if (wanted(name) && entry.isFile()) {
        count[0] += 1;
        if (count[0] > DATA.limits.entries) return false;
        files.push(child);
      }
    }
    return true;
  }

  const done = visit("", 0);
  return [files, !done || deep];
}

let buffer = null;

function read(root, rel) {
  const limit = DATA.limits.bytes;
  buffer ??= Buffer.allocUnsafe(limit + 1);
  let length = 0;
  try {
    const fd = openSync(joinFile(root, rel), "r");
    try {
      while (length <= limit) {
        const got = readSync(fd, buffer, length, limit + 1 - length, null);
        if (got === 0) break;
        length += got;
      }
    } finally {
      closeSync(fd);
    }
  } catch {
    return null;
  }
  if (length > limit) return null;
  const text = new TextDecoder("utf-8", { ignoreBOM: true }).decode(buffer.subarray(0, length));
  return text.startsWith("\ufeff") ? text.slice(1) : text;
}

function base(rel) {
  return rel.slice(rel.lastIndexOf("/") + 1);
}

function dir(rel) {
  return rel.includes("/") ? rel.slice(0, rel.lastIndexOf("/")) : "";
}

function isSource(rel) {
  const name = base(rel);
  return DATA.source_ext.some((ext) => name.endsWith(ext)) && !DATA.skip_files.some((mark) => name.includes(mark));
}

function lineOf(text, at) {
  let count = 1;
  for (let next = text.indexOf("\n"); next >= 0 && next < at; next = text.indexOf("\n", next + 1)) count++;
  return count;
}

/** Whether the line holding text[at] starts with a comment. */
function commented(text, at, marks) {
  const start = at > 0 ? text.lastIndexOf("\n", at - 1) + 1 : 0;
  const head = lstrip(text.slice(start, at), " \t");
  return marks.some((mark) => head.startsWith(mark));
}

// Reading calls

const QUOTES = "\"'`";
const SKIPS = QUOTES + "/";
const CLOSE = { "(": ")", "[": "]", "{": "}" };

/** The index just past the string that starts at text[at]. A line ends a ' or " string, so a stray quote in a
 * comment can't swallow the rest of the file. */
function stringEnd(text, at) {
  const quote = text[at];
  at += 1;
  while (at < text.length) {
    const char = text[at];
    if (char === "\\") {
      at += 2;
      continue;
    }
    if (char === quote) return at + 1;
    if (char === "\n" && quote !== "`") return at;
    at += 1;
  }
  return text.length;
}

/** The index just past a comment that starts at text[at], or -1 when none does: # in Python, // and /* *\/ in
 * JavaScript. */
function commentEnd(text, at, py) {
  if (py) {
    if (text[at] !== "#") return -1;
  } else if (!text.startsWith("//", at)) {
    if (!text.startsWith("/*", at)) return -1;
    const end = text.indexOf("*/", at + 2);
    return end < 0 ? text.length : end + 2;
  }
  const line = text.indexOf("\n", at);
  return line < 0 ? text.length : line;
}

const REGEX_AFTER = "(,=:[!&|?{;";
const REGEX_WORDS = new Set(["return", "typeof", "instanceof", "case", "do", "else", "in", "of", "new", "delete",
  "void", "throw", "yield", "await"]);
const WORD = /[A-Za-z0-9_$]/;

/** The index just past the JavaScript regular expression that starts at the / at text[at], or -1 when that /
 * divides. What comes before it decides: a bracket, an operator, =>, a keyword such as return, or nothing at all. */
function regexEnd(text, at) {
  let back = at - 1;
  while (back >= 0 && " \t\r\n".includes(text[back])) back -= 1;
  const arrow = back > 0 && text.slice(back - 1, back + 1) === "=>";
  if (back >= 0 && !REGEX_AFTER.includes(text[back]) && !arrow) {
    const word = back + 1;
    while (back >= 0 && WORD.test(text[back])) back -= 1;
    if (!REGEX_WORDS.has(text.slice(back + 1, word))) return -1;
  }
  let group = false;
  at += 1;
  while (at < text.length) {
    const char = text[at];
    if (char === "\\") {
      at += 2;
      continue;
    }
    if ("\r\n\u2028\u2029".includes(char)) return -1;
    if (group) {
      group = char !== "]";
    } else if (char === "[") {
      group = true;
    } else if (char === "/") {
      return at + 1;
    }
    at += 1;
  }
  return -1;
}

/** The index just past the string or JavaScript regular expression that starts at text[at], or -1. */
function skipAt(text, at, py) {
  const char = text[at];
  if (QUOTES.includes(char)) return stringEnd(text, at);
  return char === "/" && !py ? regexEnd(text, at) : -1;
}

/** The index just past the bracket that closes the one at text[at], or -1. */
function close(text, at, py = false) {
  const stack = [];
  const start = at;
  let end = Math.min(text.length, at + 20000);
  // Python counts 20000 code points, so work out where that is before stopping.
  while (at < end || at < (end = past(text, start, 20000))) {
    const char = text[at];
    let skip = commentEnd(text, at, py);
    if (skip < 0 && SKIPS.includes(char)) skip = skipAt(text, at, py);
    if (skip >= 0) {
      at = skip;
      continue;
    }
    if ("([{".includes(char)) {
      stack.push(CLOSE[char]);
    } else if (")]}".includes(char)) {
      if (!stack.length || stack.pop() !== char) return -1;
      if (!stack.length) return at + 1;
    }
    at += 1;
  }
  return -1;
}

/** Where text[begin:end] starts and stops once the space and comments around it are left out; start is -1 when
 * nothing is left. */
function trim(text, begin, end, py) {
  let [start, stop, at] = [-1, begin, begin];
  while (at < end) {
    const char = text[at];
    if (" \t\r\n".includes(char)) {
      at += 1;
      continue;
    }
    const skip = commentEnd(text, at, py);
    if (skip >= 0) {
      at = skip;
      continue;
    }
    if (start < 0) start = at;
    const next = SKIPS.includes(char) ? skipAt(text, at, py) : -1;
    at = next >= 0 ? next : at + 1;
    stop = Math.min(at, end);
  }
  return [start, stop];
}

/** text[start:end] split at the commas outside brackets, strings, and comments: each part without the space and
 * comments around it, with where it starts in text, and empty parts left out. */
function spans(text, start, end, py = false) {
  const parts = [];
  let [depth, begin, at] = [0, start, start];
  while (at < end) {
    const char = text[at];
    let skip = commentEnd(text, at, py);
    if (skip >= 0) {
      at = Math.min(skip, end);
      continue;
    }
    skip = SKIPS.includes(char) ? skipAt(text, at, py) : -1;
    if (skip >= 0) {
      at = skip;
      continue;
    }
    if ("([{".includes(char)) {
      depth += 1;
    } else if (")]}".includes(char)) {
      depth -= 1;
    } else if (char === "," && depth === 0) {
      parts.push([begin, at]);
      begin = at + 1;
    }
    at += 1;
  }
  parts.push([begin, end]);
  const out = [];
  for (const [from, stop] of parts) {
    const [head, last] = trim(text, from, stop, py);
    if (head >= 0) out.push([head, text.slice(head, last)]);
  }
  return out;
}

function split(inner, py = false) {
  return spans(inner, 0, inner.length, py).map(([, part]) => part);
}

/** The parts inside the bracket at text[at], with where each starts. */
function itemsAt(text, at, py = false) {
  const end = close(text, at, py);
  return end < 0 ? null : spans(text, at + 1, end - 1, py);
}

/** The arguments of the call whose ( is at text[at]. */
function argsAt(text, at, py = false) {
  const items = itemsAt(text, at, py);
  return items === null ? null : items.map(([, part]) => part);
}

const LITERAL = /([rRbBuUfF]{0,2})(["'`])/y;

/** The text of a string literal, or null when arg is anything else. */
function literal(arg) {
  if (arg === null) return null;
  const match = matchAt(LITERAL, arg);
  if (!match || arg.length < endOf(match) + 1 || arg.at(-1) !== match[2]) return null;
  const body = arg.slice(endOf(match), -1);
  const quote = match[2];
  if (body.includes(quote) || (quote === "`" && body.includes("${"))
      || (match[1].toLowerCase().includes("f") && body.includes("{"))) return null;
  return body;
}

/** The value of the argument name= (Python) or the property name: (an object), or null when it's not there. Python
 * escapes name and sep for the pattern; every one used here is plain. */
function named(args, name, sep) {
  const pattern = new RegExp(`["']?${name}["']?[ \\t\\r\\n]*${sep}(?!=)`, "y");
  for (const arg of args) {
    const match = matchAt(pattern, arg);
    if (match) return strip(arg.slice(endOf(match)), " \t\r\n");
  }
  return null;
}

function props(arg) {
  return arg.startsWith("{") && arg.endsWith("}") ? split(arg.slice(1, -1)) : [];
}

/** The strings in a literal list or tuple, or the one string a literal holds. */
function strings(arg, py = false) {
  if (arg === null) return null;
  const one = literal(arg);
  if (one !== null) return [one];
  // As in Python, an empty arg passes both tests and gives an empty list.
  if ("[(".includes(arg.slice(0, 1)) && "])".includes(arg.slice(-1))) {
    const values = split(arg.slice(1, -1), py).map((part) => literal(part));
    return values.includes(null) ? null : values;
  }
  return null;
}

// Paths

const PARAM_STYLES = {
  express: /^(?::([A-Za-z_$][\w$]*)(?:\{[^}]*\}|\([^)]*\))?)$/,
  py: /^(?:\{([A-Za-z_]\w*)(?::(\w+))?\}|<(?:(\w+):)?([A-Za-z_]\w*)>)$/,
};
const PLAIN = /^(?:[\w.~@!$&'+,;=%-]*)$/;
const RE_GROUP = /^(?:\(\?P<([A-Za-z_]\w*)>[^/]*\))$/;

function param(name) {
  name = name.replace(/[^\w]/g, "_");
  return "{" + (/^[A-Za-z_]/.test(name) ? name : "_" + name) + "}";
}

/** seg as one segment of a path_prefix, or null where the path has to stop. */
function segment(seg, style) {
  if (style === "re") {
    const group = RE_GROUP.exec(seg);
    if (group) return param(group[1]);
    return /^(?:[\w~-]*)$/.test(seg) ? seg : null;
  }
  if (Object.hasOwn(PARAM_STYLES, style)) {
    const match = PARAM_STYLES[style].exec(seg);
    if (match) {
      if (style === "express") return param(match[1]);
      if ((match[2] || match[3]) === "path") return null;
      return param(match[1] || match[4]);
    }
  }
  return PLAIN.test(seg) && !seg.includes("*") && !seg.includes(":") ? seg : null;
}

/** path as a path_prefix, and whether it had to stop early: params become {name}, and the path stops before a
 * wildcard, an optional part, or anything else a path_prefix can't hold. */
export function clean(path, style) {
  if (style === "re") {
    path = path.startsWith("^") ? path.slice(1) : path;
    path = path.endsWith("$") && !path.endsWith("\\$") ? path.slice(0, -1) : path;
  }
  const out = [];
  let cut = false;
  for (const seg of path.split("/")) {
    if (!seg) continue;
    const piece = segment(seg, style);
    if (piece === null) {
      cut = true;
      break;
    }
    out.push(piece);
  }
  return ["/" + out.join("/"), cut];
}

function join(...parts) {
  return parts.map((part) => strip(part, "/")).filter(Boolean).join("/");
}

function termsOf(path) {
  const terms = new Set();
  for (const seg of path.split("/")) {
    if (!seg || seg.startsWith("{")) continue;
    const spaced = seg.replace(/([a-z0-9])([A-Z])/g, "$1 $2");
    const found = spaced.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
    for (const word of found) terms.add(word);
    terms.add(found.join(""));
  }
  return terms;
}

/** The first entry in uses whose words the path has. */
export function useOf(path) {
  const terms = termsOf(path);
  for (const entry of DATA.uses) {
    if ((entry.none ?? []).some((word) => terms.has(word))) continue;
    if (entry.any.some((groups) => groups.every((group) => group.split("|").some((word) => terms.has(word))))) {
      return entry;
    }
  }
  return null;
}

function partMethods(entry) {
  const slot = "{{" + (entry.slot ?? "path") + "}}";
  const part = CATALOG[entry.part];
  return part.routes.find((route) => route.path_prefix === slot).methods ?? [];
}

/** Whether a route can be put to this use: a page takes only form posts, a REST framework resource is never a
 * webhook, and the route has to take one of the methods the use limits. */
function accepts(entry, route) {
  const methods = route.methods;
  if (route.page && !entry.form || route.resource && entry.not_resource) return false;
  const allowed = partMethods(entry);
  return methods === null || !allowed.length || methods.some((method) => allowed.includes(method));
}

// The app's packages

const JS_SPEC = /(?:\bfrom[ \t]*|\bimport[ \t]*\(?[ \t]*|\brequire[ \t]*\([ \t]*)(["'])([^"'\n]+)\1/g;
const PY_TOP = /(?<![^\n])[ \t]*(?:from|import)[ \t]+([A-Za-z_]\w*)/g;
const TOKEN = /[A-Za-z0-9][A-Za-z0-9._-]*/g;

function packageOf(spec) {
  if (spec.startsWith(".") || spec.startsWith("/") || spec.includes(":")) return null;
  const parts = spec.split("/");
  return spec.startsWith("@") && parts.length > 1 ? parts.slice(0, 2).join("/") : parts[0];
}

function pip(name) {
  return name.toLowerCase().replace(/[_.]/g, "-");
}

function isObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** The JavaScript packages, the Python packages, and the folders with a package.json that depends on next. */
function packages(files, texts, root) {
  const [js, py, nextRoots] = [new Set(), new Set(), []];
  for (const rel of files) {
    const name = base(rel);
    if (name === "package.json") {
      const text = read(root, rel);
      let data;
      try {
        data = text !== null ? JSON.parse(text) : null;
      } catch {
        data = null;
      }
      if (!isObject(data)) continue;
      const deps = new Set();
      for (const field of ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"]) {
        if (isObject(data[field])) for (const dep of Object.keys(data[field])) deps.add(dep);
      }
      for (const dep of deps) js.add(dep);
      if (deps.has("next")) nextRoots.push(dir(rel));
    } else if (DATA.python_dep_files.includes(name) || (name.startsWith("requirements") && name.endsWith(".txt"))) {
      const text = read(root, rel);
      if (text !== null) for (const [token] of text.matchAll(TOKEN)) py.add(pip(token));
    }
  }
  for (const [rel, text] of texts) {
    if (rel.endsWith(".py")) {
      for (const match of text.matchAll(PY_TOP)) py.add(pip(match[1]));
    } else {
      for (const match of text.matchAll(JS_SPEC)) {
        const name = packageOf(match[2]);
        if (name) js.add(name);
      }
    }
  }
  return [js, py, nextRoots];
}

function has(entry, js, py) {
  return (entry.js ?? []).some((name) => js.has(name)) || (entry.py ?? []).some((name) => py.has(pip(name)));
}

// Next.js routes, from the folders under app/ and pages/api/

const NEXT_FILE = /^(?:(route|page)\.(?:js|jsx|ts|tsx|mjs))$/;
const NEXT_API = /^(?:[^_][^/]*\.(?:js|jsx|ts|tsx|mjs))$/;
const NEXT_METHOD = new RegExp(
  "\\bexport[ \\t]+(?:async[ \\t]+)?(?:function[ \\t]*\\*?[ \\t]*|const[ \\t]+|let[ \\t]+|var[ \\t]+)"
  + "(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\\b", "g");
const NEXT_EXPORTS = /\bexport[ \t]+(?:const[ \t]+)?\{([^}]*)\}/g;

/** The route a folder path serves, and the name of the catch-all it ends in. null when the folder serves no route
 * of its own: a private folder, or a route that intercepts another. */
function nextPath(segments) {
  const out = [];
  for (const seg of segments) {
    if (seg.startsWith("_") || seg.startsWith("(.")) return [null, null];
    if (seg.startsWith("@") || /^(?:\([^)]*\))$/.test(seg)) continue;
    const catchAll = /^(?:\[\[?\.\.\.(\w+)\]\]?)$/.exec(seg);
    if (catchAll) return ["/" + out.join("/"), catchAll[1]];
    const single = /^(?:\[(\w+)\])$/.exec(seg);
    if (single) {
      out.push(param(single[1]));
    } else if (PLAIN.test(seg)) {
      out.push(seg);
    } else {
      return ["/" + out.join("/"), "?"];
    }
  }
  return ["/" + out.join("/"), null];
}

function nextMethods(text) {
  const found = new Set(Array.from(text.matchAll(NEXT_METHOD), (match) => match[1]));
  for (const [, group] of text.matchAll(NEXT_EXPORTS)) {
    for (const item of group.split(",")) {
      const name = strip(item.split(" as ").at(-1), " \t\r\n");
      if (VERBS.includes(name)) found.add(name);
    }
  }
  return [...found].sort(compare);
}

function nextRoutes(files, texts, nextRoots) {
  const routes = [];
  for (const root of nextRoots) {
    for (const folder of ["app", "src/app", "pages/api", "src/pages/api"]) {
      const top = join(root, folder) + "/";
      for (const rel of files) {
        if (!rel.startsWith(top) || !texts.has(rel)) continue;
        const segments = rel.slice(top.length).split("/");
        const name = segments.pop();
        let path, catchAll, methods, page;
        if (folder.endsWith("api")) {
          if (!NEXT_API.test(name)) continue;
          const stem = name.slice(0, name.lastIndexOf("."));
          [path, catchAll] = nextPath(["api", ...segments, ...(stem === "index" ? [] : [stem])]);
          [methods, page] = [null, false];
        } else {
          const kind = NEXT_FILE.exec(name);
          if (!kind) continue;
          [path, catchAll] = nextPath(segments);
          page = kind[1] === "page";
          methods = page ? null : nextMethods(texts.get(rel));
          if (methods !== null && !methods.length) continue;
        }
        if (path === null) continue;
        routes.push({ path, methods, at: rel, page });
        if (catchAll === "nextauth") {
          for (const extra of DATA.nextauth_routes) {
            routes.push({ path: joinPath(path, extra), methods: ["POST"], at: rel, page: false });
          }
        }
      }
    }
  }
  return routes;
}

function joinPath(prefix, path) {
  return "/" + join(prefix, path);
}

// Calls that add routes, and calls that mount a group of them under a prefix

const JS_IMPORT = new RegExp(
  "\\bimport[ \\t]+(?:type[ \\t]+)?([A-Za-z_$][\\w$]*)?[ \\t]*,?[ \\t]*(\\{[^}]*\\})?[ \\t]*"
  + "(?:\\*[ \\t]*as[ \\t]+([A-Za-z_$][\\w$]*))?[ \\t\\r\\n]*from[ \\t]*([\"'])([^\"'\\n]+)\\4", "g");
const JS_REQUIRE = new RegExp(
  "\\b(?:const|let|var)[ \\t]+([A-Za-z_$][\\w$]*)[ \\t]*=[ \\t]*require[ \\t]*\\([ \\t]*([\"'])"
  + "([^\"'\\n]+)\\2[ \\t]*\\)", "g");
const JS_CTOR = new RegExp(
  "\\b(?:const|let|var)[ \\t]+([A-Za-z_$][\\w$]*)[ \\t]*(?::[^=\\n]+)?=[ \\t]*(?:new[ \\t]+)?"
  + "(?:[A-Za-z_$][\\w$]*\\.)?(express|Router|Fastify|fastify|Hono|OpenAPIHono|Elysia|AutoRouter|"
  + "IttyRouter)[ \\t]*\\(", "g");
const JS_BASE_PATH = /[ \t\r\n]*\.[ \t\r\n]*basePath[ \t]*\(/y;
const JS_CALL = new RegExp(
  "(?<![\\w$.])([A-Za-z_$][\\w$]*)[ \\t\\r\\n]*\\.[ \\t\\r\\n]*(get|post|put|patch|delete|all|use|route|"
  + "register)[ \\t]*\\(", "g");
const JS_PATH_ARG = /[ \t\r\n]*["'`]\//y;
const JS_CHAINED = /[ \t\r\n]*\.[ \t\r\n]*(get|post|put|patch|delete|all)[ \t]*\(/y;
const JS_TARGET = new RegExp(
  "^(?:([A-Za-z_$][\\w$]*)(?:\\.routes\\(\\))?|(?:require|import)[ \\t]*\\([ \\t]*([\"'])([^\"'\\n]+)\\2"
  + "[ \\t]*\\))$");
const JS_MEMBER = /^(?:[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+|[A-Z][A-Z0-9_]*)$/;
const FETCH_HANDLER = new RegExp(
  "\\basync[ \\t]+fetch[ \\t]*\\(|\\bfetch[ \\t]*:[ \\t]*(?:async[ \\t]*)?(?:function[ \\t]*)?\\(|"
  + "addEventListener\\([ \\t]*[\"']fetch[\"']");
const PATHNAME = new RegExp(
  "\\bpathname[ \\t]*===?[ \\t]*([\"'`])(/[^\"'`\\n]*)\\1|([\"'`])(/[^\"'`\\n]*)\\3[ \\t]*===?[ \\t]*"
  + "[\\w$.]*pathname\\b|\\bpathname[ \\t]*\\.[ \\t]*startsWith[ \\t]*\\([ \\t]*([\"'`])(/[^\"'`\\n]*)\\5", "g");
const CASE = /\bcase[ \t]+(["'`])(\/[^"'`\n]*)\1[ \t]*:/g;
const SWITCH = /\bswitch[ \t]*\([ \t]*[\w$.]*pathname\b/;

const PY_FROM = /(?<![^\n])[ \t]*from[ \t]+(\.*[\w.]*)[ \t]+import[ \t]+(\([^)]*\)|[^\n#]+)/g;
const PY_IMPORT = /(?<![^\n])[ \t]*import[ \t]+([^\n#]+)/g;
const PY_CTOR = new RegExp(
  "(?<![^\\n])[ \\t]*([A-Za-z_]\\w*)[ \\t]*(?::[^=\\n]+)?=[ \\t]*(?:[A-Za-z_][\\w.]*\\.)?(FastAPI|APIRouter|Flask|"
  + "Blueprint|Starlette)[ \\t]*\\(", "g");
const PY_SERVER = /(?<![^\n])[ \t]*(?:from|import)[ \t]+(?:fastapi|flask|starlette)\b/;
const PY_DECORATOR = new RegExp(
  "(?<![^\\n])[ \\t]*@([A-Za-z_]\\w*)[ \\t]*\\.[ \\t]*(get|post|put|patch|delete|head|options|route|"
  + "api_route)[ \\t]*\\(", "g");
const PY_MOUNT = /(?<![\w.])([A-Za-z_]\w*)[ \t]*\.[ \t]*(include_router|register_blueprint)[ \t]*\(/g;
const PY_TARGET = /^(?:([A-Za-z_]\w*)(?:\.([A-Za-z_]\w*))?)$/;
const DJANGO_ROOT = /(?<![^\n])[ \t]*ROOT_URLCONF[ \t]*=[ \t]*["']([\w.]+)["']/g;
const DJANGO_PATTERNS = /(?<![^\n])[ \t]*urlpatterns[ \t]*(?::[^=\n]+)?\+?=[ \t]*/g;
const DJANGO_PATH = /(path|re_path|url)[ \t]*\(/y;
const DJANGO_INCLUDE = /include[ \t]*\(/y;
const DJANGO_TERM = /\*?[ \t]*([A-Za-z_][\w.]*)/y;
const DRF_ROUTER = new RegExp(
  "(?<![^\\n])[ \\t]*([A-Za-z_]\\w*)[ \\t]*=[ \\t]*(?:[A-Za-z_][\\w.]*\\.)?(?:DefaultRouter|SimpleRouter)"
  + "[ \\t]*\\(", "g");
const DRF_REGISTER = /(?<![\w.])([A-Za-z_]\w*)[ \t]*\.[ \t]*register[ \t]*\(/g;

/** A (file, receiver) pair as a Map key. */
function keyOf(file, receiver) {
  return JSON.stringify([file, receiver]);
}

/** Where each group of routes is mounted. A key is (file, receiver), with receiver null for every receiver in the
 * file that has no mount of its own; a value lists (file, receiver, prefix, replaces its own prefix). A prefix of
 * null is one the source sets at run time. */
class Mounts {
  constructor() {
    this.into = new Map();
    this.own = new Map();
  }

  add(target, source, prefix, replaces = false) {
    const key = keyOf(...target);
    if (!this.into.has(key)) this.into.set(key, []);
    this.into.get(key).push([source[0], source[1], prefix, replaces]);
  }

  targets(rel) {
    return [...this.into.keys()].some((key) => JSON.parse(key)[0] === rel);
  }

  /** Every prefix the receiver's routes are served under, joined with its own; null for one that isn't known. */
  prefixes(rel, receiver, seen = []) {
    const key = keyOf(rel, receiver);
    const own = this.own.has(key) ? this.own.get(key) : "";
    if (seen.includes(key) || seen.length > 20) return [null];
    const incoming = this.into.get(key) ?? this.into.get(keyOf(rel, null));
    if (!incoming) return [own];
    const out = [];
    const cap = DATA.limits.mounts;
    for (const [source, parent, prefix, replaces] of incoming) {
      for (const outer of this.prefixes(source, parent, [...seen, key])) {
        const tail = replaces ? "" : own;
        out.push(outer === null || prefix === null || tail === null ? null : join(outer, prefix, tail));
        if (out.length >= cap) return out;
      }
    }
    return out;
  }
}

function resolveJs(files, rel, spec) {
  if (!spec.startsWith(".")) return null;
  const parts = !dir(rel) ? [] : dir(rel).split("/");
  for (const piece of spec.split("/")) {
    if (piece === "..") {
      if (!parts.length) return null;
      parts.pop();
    } else if (piece !== "." && piece !== "") {
      parts.push(piece);
    }
  }
  const path = parts.join("/");
  if (!path) return JS_EXT.map((ext) => "index" + ext).find((name) => files.has(name)) ?? null;
  const stems = [path, ...(path.endsWith(".js") ? [path.slice(0, -3)] : [])];
  for (const stem of stems) {
    for (const candidate of [stem, ...JS_EXT.map((ext) => stem + ext), ...JS_EXT.map((ext) => stem + "/index" + ext)]) {
      if (files.has(candidate)) return candidate;
    }
  }
  return null;
}

/** Reads one JavaScript file's imports, routers, and mounts, and adds its route calls to found. */
function jsScan(rel, text, files, mounts, found) {
  const imports = new Map();
  for (const match of text.matchAll(JS_IMPORT)) {
    const target = resolveJs(files, rel, match[5]);
    const names = [match[1], match[3], ...(match[2] || "{}").slice(1, -1).split(",")
      .map((item) => strip(item.split(" as ").at(-1), " \t\r\n"))];
    for (const name of names) if (name && target) imports.set(name, target);
  }
  for (const match of text.matchAll(JS_REQUIRE)) {
    const target = resolveJs(files, rel, match[3]);
    if (target) imports.set(match[1], target);
  }
  const routers = new Set();
  for (const match of text.matchAll(JS_CTOR)) {
    routers.add(match[1]);
    const end = close(text, endOf(match) - 1);
    const basePath = end > 0 ? matchAt(JS_BASE_PATH, text, end) : null;
    if (basePath) {
      const args = argsAt(text, endOf(basePath) - 1);
      mounts.own.set(keyOf(rel, match[1]), args?.length ? literal(args[0]) : null);
    }
  }
  const server = Array.from(text.matchAll(JS_SPEC)).some((match) => SERVER_PACKAGES.has(packageOf(match[2])));

  function targetOf(arg) {
    const match = JS_TARGET.exec(arg);
    if (!match) return null;
    if (match[3]) {
      const target = resolveJs(files, rel, match[3]);
      return target ? [target, null] : null;
    }
    const name = match[1];
    if (routers.has(name)) return [rel, name];
    return imports.has(name) ? [imports.get(name), null] : null;
  }

  for (const match of text.matchAll(JS_CALL)) {
    if (commented(text, match.index, ["//", "/*", "*"])) continue;
    const [, receiver, verb] = match;
    if (!["use", "route", "register"].includes(verb) && !matchAt(JS_PATH_ARG, text, endOf(match))) continue;
    const args = argsAt(text, endOf(match) - 1);
    if (!args?.length) continue;
    if (verb === "use" || verb === "register" || verb === "route" && args.length > 1 && !args[0].startsWith("{")) {
      let target, prefix;
      if (verb === "register") {
        target = targetOf(args[0]);
        const options = args.length > 1 ? args[1] : "{}";
        const given = options.startsWith("{") ? named(props(options), "prefix", ":") : "options";
        prefix = given === null ? "" : literal(given);
      } else {
        target = targetOf(args.at(-1));
        const head = args.length > 1 ? literal(args[0]) : "";
        if (head !== null) {
          prefix = head;
        } else if (args[0].startsWith("`") || args[0].includes("+") || JS_MEMBER.test(args[0])) {
          prefix = null;
        } else {
          prefix = "";
        }
      }
      if (target !== null) mounts.add(target, [rel, receiver], prefix);
      continue;
    }
    if (NOT_ROUTERS.has(receiver) && !routers.has(receiver)) continue;
    let path, methods;
    if (verb === "route") {
      if (args[0].startsWith("{")) {
        const options = props(args[0]);
        path = literal(named(options, "url", ":") || named(options, "path", ":"));
        methods = strings(named(options, "method", ":"));
      } else {
        let end;
        [path, methods, end] = [literal(args[0]), [], close(text, endOf(match) - 1)];
        let chained = end > 0 && args.length === 1 ? matchAt(JS_CHAINED, text, end) : null;
        while (chained) {
          methods.push(chained[1]);
          end = close(text, endOf(chained) - 1);
          chained = end > 0 ? matchAt(JS_CHAINED, text, end) : null;
        }
      }
      if (path === null || !path.startsWith("/") || !methods?.length) continue;
    } else {
      [path, methods] = [literal(args[0]), [verb]];
      if (path === null || !path.startsWith("/")) continue;
    }
    found.push({ file: rel, receiver, raw: path, style: "express", methods: verbsOf(methods),
      at: `${rel}:${lineOf(text, match.index)}`, router: routers.has(receiver) || receiver === "fastify", server });
  }
  if (FETCH_HANDLER.test(text)) {
    let hits = Array.from(text.matchAll(PATHNAME), (m) => [m.index, m[2] || m[4] || m[6]]);
    if (SWITCH.test(text)) hits = hits.concat(Array.from(text.matchAll(CASE), (m) => [m.index, m[2]]));
    for (const [at, path] of hits.sort((a, b) => first(a[0] - b[0], compare(a[1], b[1])))) {
      if (!commented(text, at, ["//", "/*", "*"])) {
        found.push({ file: rel, receiver: null, raw: path, style: "plain", methods: null,
          at: `${rel}:${lineOf(text, at)}`, router: true, server: true });
      }
    }
  }
}

function verbsOf(methods) {
  const upper = [...new Set(methods.map((method) => method.toUpperCase()))].sort(compare);
  return upper.includes("ALL") || !upper.length ? null : upper;
}

/** The Python files by module path, so a module name finds its file without reading the whole list. */
class Modules {
  constructor(files) {
    this.files = new Set(files);
    this.byTail = new Map();
    for (const rel of files) {
      if (!rel.endsWith(".py")) continue;
      let stem = rel.slice(0, -3);
      stem = stem.endsWith("/__init__") ? stem.slice(0, -"/__init__".length) : stem;
      const parts = stem.split("/");
      for (let start = 0; start < parts.length; start++) {
        const tail = parts.slice(start).join("/");
        if (!this.byTail.has(tail)) this.byTail.set(tail, []);
        this.byTail.get(tail).push(rel);
      }
    }
    for (const found of this.byTail.values()) found.sort((a, b) => first(size(a) - size(b), compare(a, b)));
  }
}

/** The file a module name is in, from the file that imports it. */
function resolvePy(modules, rel, module) {
  const files = modules.files;
  if (module.startsWith(".")) {
    const level = module.length - lstrip(module, ".").length;
    let parts = dir(rel) ? dir(rel).split("/") : [];
    if (level - 1 > parts.length) return null;
    parts = parts.slice(0, parts.length - (level - 1));
    const rest = module.slice(level);
    const stem = [...parts, ...(rest ? rest.split(".") : [])].join("/");
    for (const candidate of stem ? [stem + ".py", stem + "/__init__.py"] : ["__init__.py"]) {
      if (files.has(candidate)) return candidate;
    }
    return null;
  }
  const matches = modules.byTail.get(module.replaceAll(".", "/"));
  return matches ? matches[0] : null;
}

/** What each imported name is: (file, null) for a module, (file, name) for a name inside one. */
function pyBindings(rel, text, files) {
  const out = new Map();
  for (const match of text.matchAll(PY_FROM)) {
    const module = match[1];
    for (const item of strip(match[2], "() \t\r\n").split(",")) {
      const pieces = words(item);
      if (!pieces.length) continue;
      const [name, bound] = [pieces[0], pieces.at(-1)];
      const child = resolvePy(files, rel, module + (module.endsWith(".") ? "" : ".") + name);
      if (child) {
        out.set(bound, [child, null]);
        continue;
      }
      const parent = resolvePy(files, rel, module);
      if (parent) out.set(bound, [parent, name]);
    }
  }
  for (const match of text.matchAll(PY_IMPORT)) {
    for (const item of match[1].split(",")) {
      const pieces = words(item);
      if (pieces.length === 3 && pieces[1] === "as") {
        const target = resolvePy(files, rel, pieces[0]);
        if (target) out.set(pieces[2], [target, null]);
      }
    }
  }
  return out;
}

/** Reads one Python file's routers and mounts, and adds its route decorators to found. */
function pyScan(rel, text, files, mounts, found) {
  const bindings = pyBindings(rel, text, files);
  const routers = new Map();
  for (const match of text.matchAll(PY_CTOR)) {
    routers.set(match[1], match[2]);
    const args = argsAt(text, endOf(match) - 1, true) ?? [];
    const given = named(args, match[2] === "Blueprint" ? "url_prefix" : "prefix", "=");
    if (given !== null) mounts.own.set(keyOf(rel, match[1]), literal(given));
  }
  const server = PY_SERVER.test(text);
  for (const match of text.matchAll(PY_MOUNT)) {
    if (commented(text, match.index, ["#"])) continue;
    const args = argsAt(text, endOf(match) - 1, true);
    const target = args?.length ? PY_TARGET.exec(args[0]) : null;
    if (!target) continue;
    const [, name, attr] = target;
    let key;
    if (attr === undefined && routers.has(name)) {
      key = [rel, name];
    } else if (attr === undefined && bindings.has(name) && bindings.get(name)[1]) {
      key = bindings.get(name);
    } else if (attr !== undefined && bindings.has(name) && bindings.get(name)[1] === null) {
      key = [bindings.get(name)[0], attr];
    } else {
      key = null;
    }
    if (key === null) continue;
    const flask = match[2] === "register_blueprint";
    const given = named(args.slice(1), flask ? "url_prefix" : "prefix", "=");
    mounts.add(key, [rel, match[1]], given === null ? "" : literal(given), flask && given !== null);
  }
  for (const match of text.matchAll(PY_DECORATOR)) {
    const [, receiver, verb] = match;
    const args = argsAt(text, endOf(match) - 1, true);
    const path = args?.length ? literal(args[0]) : null;
    if (path === null) continue;
    let methods;
    if (verb === "route" || verb === "api_route") {
      methods = strings(named(args.slice(1), "methods", "="), true);
      methods = methods === null ? ["GET"] : methods;
    } else {
      methods = [verb];
    }
    found.push({ file: rel, receiver, raw: path, style: "py", methods: verbsOf(methods),
      at: `${rel}:${lineOf(text, match.index)}`, router: routers.has(receiver), server });
  }
}

/** The routes the JavaScript and Python files add with calls, and the ones under a prefix set at run time. */
function callsIn(files, texts) {
  const [names, modules, mounts, found] = [new Set(files), new Modules(files), new Mounts(), []];
  for (const [rel, text] of texts) {
    if (rel.endsWith(".py")) {
      pyScan(rel, text, modules, mounts, found);
    } else {
      jsScan(rel, text, names, mounts, found);
    }
  }
  const [routes, unresolved] = [[], []];
  for (const call of found) {
    const targeted = mounts.into.has(keyOf(call.file, call.receiver)) || mounts.into.has(keyOf(call.file, null));
    if (!(call.router || (call.server || targeted) && !NOT_ROUTERS.has(call.receiver))) continue;
    const prefixes = call.receiver ? mounts.prefixes(call.file, call.receiver) : [""];
    for (const prefix of prefixes) {
      const [path] = clean(prefix === null ? call.raw : "/" + join(prefix, call.raw), call.style);
      const route = { path, methods: call.methods, at: call.at, page: false };
      if (prefix === null) unresolved.push({ ...route, why: "prefix" });
      else routes.push(route);
    }
  }
  return [routes, unresolved];
}

// Django, from ROOT_URLCONF down through each include

function django(files, texts) {
  const modules = new Modules(files);
  let roots = [];
  for (const [rel, text] of texts) {
    if (rel.endsWith(".py")) {
      for (const [, module] of text.matchAll(DJANGO_ROOT)) {
        const target = resolvePy(modules, "", module);
        if (target && !roots.includes(target)) roots.push(target);
      }
    }
  }
  const confs = new Map();
  for (const [rel, text] of texts) {
    if (rel.endsWith(".py") && text.includes("urlpatterns")) confs.set(rel, urlconf(rel, text, modules, texts));
  }
  if (!roots.length) {
    const included = new Set();

    const targets = (entries) => {
      for (const entry of entries) {
        if (entry.kind === "file") included.add(entry.target);
        else if (entry.kind === "nested") targets(entry.items);
      }
    };

    for (const entries of confs.values()) targets(entries);
    roots = [...confs.keys()].sort(compare).filter((rel) => !included.has(rel));
  }
  const routes = [];
  const unresolved = [];

  function visit(rel, entries, prefix, chain) {
    for (const entry of entries) {
      const [piece, cut] = clean(entry.route, entry.style);
      const path = "/" + join(prefix, piece);
      const at = `${rel}:${entry.line}`;
      const kind = entry.kind;
      if (kind === "leaf") {
        routes.push({ path, methods: null, at, page: false });
      } else if (kind === "known" && !cut) {
        for (const leaf of entry.leaves) {
          const [leafPath] = clean(leaf, entry.leaf_style);
          routes.push({ path: "/" + join(path, leafPath), methods: null, at: `${at} (${entry.module})`, page: false,
            resource: entry.resource ?? false });
        }
      } else if (cut || kind === "unknown" || chain.length > DATA.limits.includes || kind === "file" && (
        chain.includes(entry.target) || !confs.has(entry.target))) {
        unresolved.push({ path, methods: null, at, page: false, why: "include" });
      } else if (kind === "nested") {
        visit(rel, entry.items, path, chain);
      } else {
        visit(entry.target, confs.get(entry.target), path, [...chain, entry.target]);
      }
    }
  }

  for (const root of roots) if (confs.has(root)) visit(root, confs.get(root), "", [root]);
  return [routes, unresolved];
}

/** The prefixes each Django REST framework router in a file registers. */
function drfRouters(text) {
  const routers = new Map(Array.from(text.matchAll(DRF_ROUTER), (match) => [match[1], []]));
  for (const match of text.matchAll(DRF_REGISTER)) {
    if (routers.has(match[1]) && !commented(text, match.index, ["#"])) {
      const args = argsAt(text, endOf(match) - 1, true);
      const prefix = args?.length ? literal(args[0]) : null;
      if (prefix !== null) routers.get(match[1]).push(prefix);
    }
  }
  return routers;
}

/** The entries of a file's urlpatterns: each a path() with what it leads to. */
function urlconf(rel, text, modules, texts) {
  const bindings = pyBindings(rel, text, modules);
  const routers = drfRouters(text);

  /** The prefixes a router's .urls holds, and the router's name, for an expression such as router.urls. */
  function router(expr) {
    if (!expr.endsWith(".urls")) return null;
    const name = expr.slice(0, -".urls".length);
    if (routers.has(name)) return [name, routers.get(name)];
    const bound = bindings.get(name);
    if (bound && bound[1] && texts.has(bound[0])) {
      const found = drfRouters(texts.get(bound[0]));
      if (found.has(bound[1])) return [name, found.get(bound[1])];
    }
    return null;
  }

  function fromRouter(line, route, style, expr) {
    const found = router(expr);
    if (found === null) return null;
    return { route, style, line, kind: "known", module: found[0], leaves: found[1], leaf_style: "re", resource: true };
  }

  function entriesOf(items, depth = 0) {
    const out = [];
    for (const [offset, item] of items) {
      const line = lineOf(text, offset);
      if (item.startsWith("*")) {
        const spread = fromRouter(line, "", "py", lstrip(item, "* \t"));
        if (spread) out.push(spread);
        continue;
      }
      const call = matchAt(DJANGO_PATH, item);
      if (!call) continue;
      const parts = itemsAt(text, offset + endOf(call) - 1, true);
      const route = parts?.length ? literal(parts[0][1]) : null;
      if (route === null) continue;
      const style = call[1] === "path" ? "py" : "re";
      const target = parts.length > 1 ? parts[1] : null;
      const include = target ? matchAt(DJANGO_INCLUDE, target[1]) : null;
      if (!include) {
        out.push({ route, style, line, kind: "leaf" });
        continue;
      }
      const inner = itemsAt(text, target[0] + endOf(include) - 1, true) ?? [];
      let [headAt, head] = inner.length ? inner[0] : [0, ""];
      if (head.startsWith("(") && head.endsWith(")")) head = split(head.slice(1, -1), true)[0] ?? "";
      const module = literal(head);
      let entry = { route, style, line };
      if (head.startsWith("[") && depth >= DATA.limits.includes) {
        Object.assign(entry, { kind: "unknown" });
      } else if (head.startsWith("[")) {
        Object.assign(entry, { kind: "nested", items: entriesOf(itemsAt(text, headAt, true) ?? [], depth + 1) });
      } else if (module !== null && Object.hasOwn(DATA.django_includes, module)) {
        Object.assign(entry, { kind: "known", module, leaves: DATA.django_includes[module], leaf_style: "py" });
      } else if (module !== null) {
        const found = resolvePy(modules, "", module);
        Object.assign(entry, found ? { kind: "file", target: found } : { kind: "unknown" });
      } else if (bindings.has(head) && bindings.get(head)[1] === null) {
        Object.assign(entry, { kind: "file", target: bindings.get(head)[0] });
      } else {
        entry = fromRouter(line, route, style, head) ?? { ...entry, kind: "unknown" };
      }
      out.push(entry);
    }
    return out;
  }

  let out = [];
  for (const match of text.matchAll(DJANGO_PATTERNS)) {
    let at = endOf(match);
    while (at < text.length) {
      let end;
      if (text[at] === "[") {
        end = close(text, at, true);
        if (end < 0) break;
        out = out.concat(entriesOf(itemsAt(text, at, true) ?? []));
      } else {
        const term = matchAt(DJANGO_TERM, text, at);
        if (!term) break;
        const spread = fromRouter(lineOf(text, at), "", "py", term[1]);
        if (spread) out.push(spread);
        end = endOf(term);
        if (end < text.length && text[end] === "(") {
          end = close(text, end, true);
          if (end < 0) break;
        }
      }
      const gap = /^[ \t]*\+[ \t\r\n]*/.exec(text.slice(end, end + 200));
      if (!gap) break;
      at = end + endOf(gap);
    }
  }
  return out;
}

// Putting it together

function isDir(path) {
  try {
    return statSync(path).isDirectory();
  } catch {
    return false;
  }
}

/** What the app in root is built with, and its routes: the ones to limit, the ones whose path isn't known until
 * the app runs, and the rest. */
export function scan(root) {
  const [files, truncated] = walk(root);
  const texts = new Map();
  for (const rel of files) {
    if (isSource(rel) && texts.size < DATA.limits.files) {
      const text = read(root, rel);
      if (text !== null) texts.set(rel, text);
    }
  }
  const [js, py, nextRoots] = packages(files, texts, root);
  const names = new Set(files.map(base));
  const there = (entry) => (entry.files ?? []).some((name) => names.has(name))
    || (entry.dirs ?? []).some((name) => isDir(joinFile(root, name)));
  const frameworks = [];
  for (const entry of DATA.frameworks) {
    if ((entry.unless ?? []).some((other) => frameworks.includes(other))) continue;
    if (has(entry, js, py) || there(entry)) frameworks.push(entry.id);
  }
  const hosting = DATA.hosting.filter(there).map((entry) => entry.id);
  const found = {
    frameworks,
    hosting,
    payments: DATA.payments.filter((entry) => has(entry, js, py)).map((entry) => entry.id),
    messaging: DATA.messaging.filter((entry) => has(entry, js, py)).map((entry) => entry.id),
    sessions: DATA.sessions.filter((entry) => has(entry, js, py) || frameworks.includes(entry.framework))
      .map((entry) => entry.id),
  };
  const keys = [];
  for (const entry of DATA.sessions) {
    if (found.sessions.includes(entry.id)) keys.push(...entry.cookies.filter((cookie) => !keys.includes(cookie)));
  }

  let [raw, unknown] = callsIn(files, texts);
  raw = [...nextRoutes(files, texts, nextRoots), ...raw];
  if (frameworks.includes("django")) {
    const [more, missing] = django(files, texts);
    raw = [...raw, ...more];
    unknown = [...unknown, ...missing];
  }
  const [routes, other, unresolved] = [[], [], []];
  for (const route of raw) {
    const entry = useOf(route.path);
    if (entry && accepts(entry, route)) {
      routes.push({ use: entry.id, path: route.path, methods: route.methods, at: route.at });
    } else {
      other.push({ path: route.path, methods: route.methods, at: route.at });
    }
  }
  for (const route of unknown) {
    const entry = useOf(route.path);
    if (route.why === "include" || entry && accepts(entry, route)) {
      unresolved.push({ use: entry ? entry.id : null, path: route.path, at: route.at, why: route.why });
    }
  }
  return {
    found,
    session_keys: keys.length ? keys : [...DATA.default_session_keys],
    routes: unique(routes.sort((a, b) => first(ORDER.get(a.use) - ORDER.get(b.use), compare(a.path, b.path),
      compare(a.at, b.at))), ["use", "path"]),
    unresolved: unresolved.sort((a, b) => first(compare(a.at, b.at), compare(a.path, b.path))),
    other: unique(other.sort((a, b) => first(compare(a.path, b.path), compare(a.at, b.at))), ["path"]),
    truncated,
  };
}

function unique(items, fields) {
  const [seen, out] = [new Set(), []];
  for (const item of items) {
    const key = JSON.stringify(fields.map((field) => item[field]));
    if (!seen.has(key)) {
      seen.add(key);
      out.push(item);
    }
  }
  return out;
}

function segmentsOf(path) {
  return path.split("/").filter(Boolean);
}

/** Whether every path under longer is also under shorter, and shorter is the shorter of the two. */
function covers(shorter, longer) {
  const [outer, inner] = [segmentsOf(shorter), segmentsOf(longer)];
  return outer.length < inner.length && outer.every((seg, at) => inner[at] === seg);
}

/** Python's into.setdefault(name, value) for each entry of from. */
function setDefaults(into, from) {
  for (const [name, value] of Object.entries(from)) if (!Object.hasOwn(into, name)) into[name] = value;
}

/** The entries of an object whose names are in names. */
function only(object, names) {
  return Object.fromEntries(Object.entries(object).filter(([name]) => names.has(name)));
}

/** limits, with each of added at the end, or in place of the limit that has its name. */
function mergeLimits(limits, added) {
  return [...new Map([...limits, ...added].map((limit) => [limit.name, limit])).values()];
}

/** action, with the limits and forbidden fields it doesn't have from another part's action of the same name. */
function mergeAction(action, added) {
  const merged = { ...action, limits: mergeLimits(added.limits ?? [], action.limits ?? []) };
  const fields = [...new Set([...action.forbidden_fields ?? [], ...added.forbidden_fields ?? []])];
  return fields.length ? { ...merged, forbidden_fields: fields } : merged;
}

/** The name and policy part of each framework found that serves the same paths on every site, as WordPress does. */
function knownParts(found) {
  return DATA.frameworks.filter((entry) => "part" in entry && found.found.frameworks.includes(entry.id))
    .map((entry) => [entry.name, structuredClone(CATALOG[entry.part])]);
}

/** A starter policy in shadow mode with a route for each route found, the routes of a framework that has the same ones
 * on every site, and only the actions, keys, and outcomes those routes use, or the framework's plugin names. */
export function policy(found) {
  const data = structuredClone(CATALOG.base);
  data.session_keys = [...found.session_keys];
  const routes = [];
  let keys = {};
  let outcomes = {};
  const signsUp = found.routes.some((route) => route.use === "sign-up");
  const verifies = found.routes.some((route) => route.use === "verify-email");
  for (const route of found.routes) {
    const entry = USES.get(route.use);
    if (entry.id === "verify-email" && !signsUp) continue;
    const part = structuredClone(CATALOG[entry.id === "sign-up" && verifies ? "sign_up_verified" : entry.part]);
    const slot = "{{" + (entry.slot ?? "path") + "}}";
    for (const item of part.routes) {
      if (item.path_prefix === slot) {
        item.path_prefix = route.path;
        const text = item.description.replaceAll(" Change the path to yours.", "");
        item.description = `${text} Found at ${route.at}.`;
        routes.push(item);
      }
    }
    setDefaults(data.actions, part.actions);
    setDefaults(keys, part.keys);
    setDefaults(outcomes, part.outcomes);
  }
  // A route that a shorter one for the same action already covers adds nothing.
  const kept = routes.filter((route) => !routes.some(
    (other) => other.action === route.action && covers(other.path_prefix, route.path_prefix)));
  const knownActions = ["default"];
  for (const [, part] of knownParts(found)) {
    kept.push(...part.routes);
    knownActions.push(...Object.keys(part.actions));
    data.global_limits = mergeLimits(data.global_limits, part.global_limits ?? []);
    for (const [name, action] of Object.entries(part.actions)) {
      data.actions[name] = Object.hasOwn(data.actions, name) ? mergeAction(data.actions[name], action) : action;
    }
    setDefaults(keys, part.keys);
    setDefaults(outcomes, part.outcomes);
  }
  const taken = new Map();
  for (const route of kept) {
    const name = route.name;
    taken.set(name, (taken.get(name) ?? 0) + 1);
    if (taken.get(name) > 1) route.name = `${name}-${taken.get(name)}`;
  }
  // The most exact route comes first: the longest path, and of two routes on one path, the one that names methods.
  kept.sort((a, b) => first(segmentsOf(b.path_prefix).length - segmentsOf(a.path_prefix).length,
    size(b.path_prefix) - size(a.path_prefix), compare(a.path_prefix, b.path_prefix),
    !a.methods?.length - !b.methods?.length, compare(a.name, b.name)));
  data.routes = [...kept, ...data.routes];
  const usedActions = new Set([...data.routes.filter((route) => "action" in route).map((route) => route.action),
    ...knownActions]);
  data.actions = only(data.actions, usedActions);
  const limits = Object.values(data.actions).flatMap((action) => action.limits ?? []);
  limits.push(...data.global_limits);
  const usedKeys = new Set(limits.flatMap((limit) => [limit.by, limit.distinct]));
  for (const name of [...usedKeys]) {
    if (Object.hasOwn(keys, name) && "prefix_of" in keys[name]) usedKeys.add(keys[name].prefix_of);
  }
  const usedOutcomes = new Set(limits.flatMap((limit) => [limit.outcome, limit.confirmed_by]));
  keys = only(keys, usedKeys);
  outcomes = only(outcomes, usedOutcomes);
  if (Object.keys(keys).length) data.keys = keys;
  if (Object.keys(outcomes).length) data.outcomes = outcomes;
  return data;
}

const TABLES = ["frameworks", "hosting", "payments", "messaging", "sessions"];
const NAMES = Object.fromEntries(TABLES.map((table) => [table,
  new Map(DATA[table].map((entry) => [entry.id, entry.name ?? entry.id]))]));
const WHY = { prefix: "prefix set at run time", include: "include not followed" };

/** What init found and wrote, for a person to read. */
export function report(found, data, wrote, rulepack = null) {
  const names = TABLES.flatMap((table) => found.found[table]
    .filter((item) => table !== "sessions" || !found.found.frameworks.includes(item))
    .map((item) => NAMES[table].get(item)));
  const limited = new Map(data.routes.filter((route) => !route.decoy).map((route) => [route.path_prefix, route]));
  const shown = found.routes.filter((route) => limited.has(route.path));
  const known = knownParts(found).flatMap(([name, part]) => part.routes.map((route) => [name, route]));
  const lines = [`Found      ${names.join(", ") || "nothing"}`];
  const counts = [`${shown.length + known.length} to limit`];
  if (found.unresolved.length) counts.push(`${found.unresolved.length} to check`);
  counts.push(`${found.other.length} other` + (found.other.length === 1 ? "" : "s"));
  lines.push(`Routes     ${counts.join(", ")}`);
  let rows = shown.map((route) => {
    const methods = limited.get(route.path).methods;
    return [route.use, (methods?.length ? methods : ["any"]).join(" "), route.path, route.at];
  });
  rows = rows.concat(known.map(([name, route]) => [route.name,
    (route.methods?.length ? route.methods : ["any"]).join(" "), route.path_prefix, name]));
  rows = rows.concat(found.unresolved.map(
    (item) => [item.use || "-", "", item.path, `${item.at}, ${WHY[item.why]}`]));
  const widths = [0, 1, 2].map((col) => rows.reduce((width, row) => Math.max(width, size(row[col])), 0));
  for (const [at, row] of rows.entries()) {
    if (at === shown.length + known.length) lines.push("To check");
    lines.push("  " + widths.map((width, col) => ljust(row[col], width)).join("  ") + "  " + row[3]);
  }
  const usesDefault = !found.found.sessions.length;
  lines.push(`Sessions   ${found.session_keys.join(", ")}` + (usesDefault ? ", none found" : ""));
  if (found.truncated) lines.push("Stopped    folder too large or too deep; run init in the app's own folder");
  if (wrote) {
    lines.push(`Wrote      ${wrote}, in shadow mode` + (rulepack ? `, and ${rulepack}` : ""));
  } else {
    lines.push("Wrote      nothing (dry run)");
  }
  const links = ["hosting", "frameworks"].flatMap((table) => DATA[table]
    .filter((entry) => found.found[table].includes(entry.id)).map((entry) => entry.docs));
  const steps = [...new Set(links.length ? links : [DATA.wire_docs])].map((link) => `Wire it in: ${link}`);
  if (limited.size) {
    steps.push(`Report outcomes: ${DATA.outcomes_docs}`);
  } else {
    steps.push(`Add routes: ${DATA.templates_docs}`);
  }
  if ([...limited.values()].some((route) => route.kind === "machine")) {
    steps.push("Webhooks: add allow_networks to each");
  }
  if (usesDefault) steps.push("Sessions: set session_keys to your session cookie");
  if (found.unresolved.length) steps.push("To check: add those routes by hand");
  lines.push(...steps.map((step, at) => (at === 0 ? "Next       " : "           ") + step));
  return lines.join("\n") + "\n";
}

/** What the tests compare between the Python and JavaScript commands: the scan, the policy, and the report. */
export function record(root) {
  const found = scan(root);
  const data = policy(found);
  return { scan: found, policy: data, report: report(found, data, "oluso-policy.json") };
}
