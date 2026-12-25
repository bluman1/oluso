// oluso-shield dashboard: one HTML page that shows what Oluso decided, built from its event log lines. It does what
// python -m oluso dashboard does (oluso/dashboard.py), with the same options, and the two are held to the cases in
// tests/dashboard/ at the top of the repository.
//
//     npx oluso-shield dashboard app.log [more.log ...] [--policy [NAME=]FILE] [--before [NAME=]FILE]
//                                [--out oluso-dashboard.html] [--force] [--show-ips] [--max-events 50000]
//
// An event is the rest of a line from its first "oluso {", or the rest of a message field (message, msg, log, text,
// @message, textPayload) in a JSON log line, the kind a hosting platform exports. It has to end where the line or
// the field ends, so a path or user agent that holds text shaped like an event can't add one from the middle of a
// line. A log with no such line is read as JSON documents one after another, as an export or wrangler tail --format
// json writes them, when it's MAX_DOCUMENT bytes or less. The page is one file that makes no requests. Addresses and
// fingerprints stay out of it unless --show-ips is given.
import { createReadStream, existsSync, readFileSync, writeFileSync } from "node:fs";
import { basename } from "node:path";
import { REASONS, TEMPLATE } from "./page.js";

export const MARK = "oluso {";
export const MAX_LINE = 1_000_000;
export const MAX_DOCUMENT = 64_000_000;
export const MAX_EVENTS = 50_000;
const MAX_TEXT = 200;
const MAX_ITEMS = 64;
const MAX_NESTING = 64;
const MAX_DEPTH = 8;
const SAFE = 2 ** 53;
const MESSAGE_KEYS = new Set(["message", "msg", "log", "text", "@message", "textPayload"]);
const VERDICTS = ["allow", "challenge", "hold", "block"];
const FIELDS = ["ts", "app", "host", "method", "path", "country", "asn", "route", "action", "verdict", "enforced",
  "score", "signals", "limits", "trust", "policy", "rulepack", "reference", "shadow_rules"];
const ADDRESS_FIELDS = ["ip", "fingerprint"];
const NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const STRINGS = /"(?:[^"\\]|\\[\s\S])*"/g;
const BRACKETS = /[[\]{}]/g;
const TOKENS = /"(?:[^"\\]|\\[\s\S])*"|[[\]{}]/g;
const SPACE = /^[ \t\n\r]*$/;
const NEWLINE = 0x0a;

const VERSION = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8")).version;
const own = (object, key) => (Object.prototype.hasOwnProperty.call(object, key) ? object[key] : undefined);
const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);

// Finding events

function tooDeep(text) {
  let count = 0;
  for (let at = 0; at < text.length; at++) {
    const code = text.charCodeAt(at);
    if (code === 0x5b || code === 0x7b) count++;
  }
  if (count <= MAX_NESTING) return false;
  let depth = 0;
  for (const [bracket] of text.replace(STRINGS, "").matchAll(BRACKETS)) {
    depth += bracket === "[" || bracket === "{" ? 1 : -1;
    if (depth > MAX_NESTING) return true;
  }
  return false;
}

/** text read as JSON, or undefined. JSON.parse already refuses NaN and Infinity; nesting past MAX_NESTING isn't
 *  read, so both commands give up on the same lines. */
export function readJson(text) {
  if (tooDeep(text)) return undefined;
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

function eventIn(text) {
  const at = text.indexOf(MARK);
  if (at < 0) return undefined;
  const value = readJson(text.slice(at + MARK.length - 1));
  return isObject(value) ? value : undefined;
}

function* messages(value, depth = 0) {
  if (depth > MAX_DEPTH) return;
  if (isObject(value)) {
    for (const [key, item] of Object.entries(value)) {
      if (MESSAGE_KEYS.has(key) && typeof item === "string") {
        yield item;
      } else if (MESSAGE_KEYS.has(key) && Array.isArray(item)) {
        for (const part of item) {
          if (typeof part === "string") yield part;
          else yield* messages(part, depth + 1);
        }
      } else {
        yield* messages(item, depth + 1);
      }
    }
  } else if (Array.isArray(value)) {
    for (const item of value) yield* messages(item, depth + 1);
  }
}

/** The events one log line holds. */
export function eventsIn(line) {
  const found = eventIn(line);
  if (found !== undefined) return [found];
  const start = line.replace(/^[ \t]*/, "");
  if (!line.includes(MARK) || !(start.startsWith("{") || start.startsWith("["))) return [];
  const record = readJson(line);
  if (record === null || typeof record !== "object") return [];
  const out = [];
  for (const text of messages(record)) {
    const event = eventIn(text);
    if (event !== undefined) out.push(event);
  }
  return out;
}

/** The JSON values text holds one after another, objects and arrays with only whitespace between them, or null when
 *  it holds something else. */
export function documents(text) {
  const pieces = [];
  let [depth, start, end] = [0, 0, 0];
  for (const match of text.matchAll(TOKENS)) {
    const token = match[0];
    if (token === "[" || token === "{") {
      if (depth === 0) {
        if (!SPACE.test(text.slice(end, match.index))) return null;
        start = match.index;
      }
      depth += 1;
    } else if (token === "]" || token === "}") {
      depth -= 1;
      if (depth < 0) return null;
      if (depth === 0) {
        end = match.index + 1;
        pieces.push(text.slice(start, end));
      }
    } else if (depth === 0) {
      return null;
    }
  }
  if (depth || !SPACE.test(text.slice(end))) return null;
  return pieces.map(readJson).filter((value) => value !== undefined);
}

/** Reads a stream of byte chunks as lines, each as UTF-8 on its own, with its size in bytes. A line past MAX_LINE
 *  bytes is counted in skipped.tooLong and left out. A byte order mark at the start is dropped. */
export async function* lines(chunks, skipped) {
  let parts = [];
  let size = 0;
  let long = false;
  let first = true;
  const take = (piece) => {
    if (long) return;
    size += piece.length;
    if (size > MAX_LINE) {
      long = true;
      parts = [];
      return;
    }
    parts.push(piece);
  };
  // The line and its size in bytes, with its newline when it had one; null when it was too long.
  const finish = (newline) => {
    let line = null;
    if (long) {
      skipped.tooLong += 1;
    } else {
      line = Buffer.concat(parts).toString("utf8");
      if (first && line.startsWith("\ufeff")) line = line.slice(1);
    }
    const out = line === null ? null : [line, size + (newline ? 1 : 0)];
    [parts, size, long, first] = [[], 0, false, false];
    return out;
  };
  for await (const chunk of chunks) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    let from = 0;
    for (let at = bytes.indexOf(NEWLINE, from); at >= 0; at = bytes.indexOf(NEWLINE, from)) {
      take(bytes.subarray(from, at));
      const line = finish(true);
      if (line !== null) yield line;
      from = at + 1;
    }
    if (from < bytes.length) take(bytes.subarray(from));
  }
  if (size > 0 || long) {
    const line = finish(false);
    if (line !== null) yield line;
  }
}

/** The events in a log, how many lines it has, and how many were too long to read. */
export async function read(chunks) {
  const skipped = { tooLong: 0 };
  const events = [];
  let [count, size, whole] = [0, 0, null];
  let kept = [];
  for await (const [line, length] of lines(chunks, skipped)) {
    count += 1;
    events.push(...eventsIn(line));
    // Kept in case no line holds an event and the log is JSON documents, until it can't be.
    if (whole === null && line.replace(/^[ \t\r]+|[ \t\r]+$/g, "")) {
      const start = line.replace(/^[ \t\r]*/, "");
      whole = start.startsWith("{") || start.startsWith("[");
    }
    size += length;
    if (whole !== false && !events.length && !skipped.tooLong && size <= MAX_DOCUMENT) {
      kept.push(line);
    } else {
      [whole, kept] = [false, []];
    }
  }
  if (whole && !events.length) {
    for (const value of documents(kept.join("\n")) || []) {
      for (const text of messages(value)) {
        const event = eventIn(text);
        if (event !== undefined) events.push(event);
      }
    }
  }
  return { events, lines: count, too_long: skipped.tooLong };
}

// Turning events into the page's rows

/** The first MAX_TEXT characters of text, counting a surrogate pair as one, as Python counts code points. */
function cut(text) {
  if (text.length <= MAX_TEXT) return text;
  let at = 0;
  for (let kept = 0; kept < MAX_TEXT && at < text.length; kept++) {
    const code = text.charCodeAt(at);
    const pair = code >= 0xd800 && code <= 0xdbff && at + 1 < text.length
      && (text.charCodeAt(at + 1) & 0xfc00) === 0xdc00;
    at += pair ? 2 : 1;
  }
  return text.slice(0, at);
}

const text = (value) => (typeof value === "string" ? cut(value) : null);
const whole = (value) => (typeof value === "number" && Number.isInteger(value) && Math.abs(value) < SAFE
  ? value + 0 : null);
const names = (value) => (Array.isArray(value)
  ? value.filter((item) => typeof item === "string").map(cut).slice(0, MAX_ITEMS) : []);

function ms(value) {
  if (typeof value !== "number" || !(value >= 0 && value < 1e11)) return null;
  return Math.floor(value * 1000 + 0.5);
}

/** An event as the page's row, or null when it isn't one of Oluso's: it needs a time and a verdict. */
export function row(event, app, showIps) {
  const get = (key) => own(event, key);
  const ts = ms(get("ts"));
  const verdict = get("verdict");
  if (ts === null || !VERDICTS.includes(verdict)) return null;
  const out = [ts, app, text(get("host")), text(get("method")), text(get("path")), text(get("country")),
    whole(get("asn")), text(get("route")), text(get("action")), verdict, get("enforced") === true,
    whole(get("score")), names(get("signals")), names(get("limits")), whole(get("trust")), text(get("policy")),
    text(get("rulepack")), text(get("reference")), names(get("shadow_rules"))];
  if (showIps) out.push(text(get("ip")), text(get("fingerprint")));
  return out;
}

/** value as JSON in ASCII, the way Python's json.dumps writes it with ensure_ascii. */
export function ascii(value) {
  return JSON.stringify(value).replace(/[\u007f-\uffff]/g,
    (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

/** The page's data. Each app has a name, the read() of its log, and the text of its policy and of an earlier one
 *  (policy and before, or null), with policy_file and before_file naming them. */
export function build(apps, showIps = false, maxEvents = MAX_EVENTS) {
  const keyed = [];
  apps.forEach((app, index) => {
    for (const event of app.log.events) {
      const made = row(event, index, showIps);
      if (made !== null) keyed.push([ascii(made), made]);
    }
  });
  // By time, then by the row itself, so events at the same moment come out in one order in both commands.
  keyed.sort(([a, rowA], [b, rowB]) => rowA[0] - rowB[0] || (a < b ? -1 : a > b ? 1 : 0));
  const rows = keyed.map(([, made]) => made);
  return {
    version: VERSION,
    show_ips: showIps,
    fields: showIps ? [...FIELDS, ...ADDRESS_FIELDS] : [...FIELDS],
    found: rows.length,
    apps: apps.map((app) => ({ name: app.name, lines: app.log.lines, too_long: app.log.too_long,
      policy: app.policy ?? null, policy_file: app.policy_file ?? null, before: app.before ?? null,
      before_file: app.before_file ?? null })),
    reasons: REASONS,
    rows: maxEvents > 0 ? rows.slice(-maxEvents) : [],
  };
}

/** data as JSON that can sit inside a script element: ASCII, with no <, >, or & a browser could read as markup. */
export function embed(data) {
  return ascii(data).replace(/</g, "\\u003c").replace(/>/g, "\\u003e").replace(/&/g, "\\u0026");
}

/** The dashboard: the page, or template, with data in it. */
export function page(data, template = TEMPLATE) {
  const at = template.indexOf("__OLUSO_DATA__");
  if (at < 0 || template.indexOf("__OLUSO_DATA__", at + 1) >= 0) throw new Error("the page needs one __OLUSO_DATA__");
  return template.slice(0, at) + embed(data) + template.slice(at + "__OLUSO_DATA__".length);
}

// The command

export const USAGE = `usage: oluso-shield dashboard LOG [LOG ...] [--policy [NAME=]FILE] [--before [NAME=]FILE]
                              [--out FILE] [--force] [--show-ips] [--max-events N]

Writes a page that shows what Oluso decided, from its logs.

  LOG                  a log file with Oluso's event lines, - for standard input, or NAME=FILE to name the app
  --policy [NAME=]FILE the app's policy, to show its routes and modes
  --before [NAME=]FILE an earlier policy, to show what changed since
  --out FILE           file to write; oluso-dashboard.html by default
  --force              replace the file if it exists
  --show-ips           keep addresses and fingerprints in the page
  --max-events N       the newest events to keep
`;

/** The options in argv, or a message that says what's wrong with them. */
export function parse(argv) {
  const args = { logs: [], policy: [], before: [], out: "oluso-dashboard.html", force: false, showIps: false,
    maxEvents: MAX_EVENTS, help: false };
  for (let at = 0; at < argv.length; at++) {
    const arg = argv[at];
    if (arg === "-" || !arg.startsWith("-")) {
      args.logs.push(arg);
      continue;
    }
    const [name, given] = arg.startsWith("--") && arg.includes("=")
      ? [arg.slice(0, arg.indexOf("=")), arg.slice(arg.indexOf("=") + 1)] : [arg, null];
    if (["--force", "--show-ips", "--help", "-h"].includes(name) && given === null) {
      args[{ "--force": "force", "--show-ips": "showIps", "--help": "help", "-h": "help" }[name]] = true;
    } else if (["--policy", "--before", "--out", "--max-events"].includes(name)) {
      const value = given ?? argv[++at];
      if (value === undefined) return { error: `${name} needs a value` };
      if (name === "--max-events") {
        if (!/^[+-]?\d+$/.test(value.trim())) return { error: `--max-events takes a whole number, not ${value}` };
        args.maxEvents = Number(value.trim());
      } else if (name === "--out") {
        args.out = value;
      } else {
        args[name.slice(2)].push(value);
      }
    } else {
      return { error: `unknown option ${arg}` };
    }
  }
  if (!args.help && !args.logs.length) return { error: "name at least one log" };
  return args;
}

function named(value) {
  const at = value.indexOf("=");
  if (at > 0 && NAME.test(value.slice(0, at)) && !existsSync(value)) return [value.slice(0, at), value.slice(at + 1)];
  return [null, value];
}

function policyText(path) {
  const text = readFileSync(path, "utf8");
  if (!isObject(readJson(text))) throw new Error(`${path} isn't a JSON policy`);
  return text;
}

function appName(path) {
  if (path === "-") return "stdin";
  const base = basename(path);
  for (const end of [".log", ".jsonl", ".json", ".txt"]) {
    if (base.endsWith(end) && base.length > end.length) return base.slice(0, -end.length);
  }
  return base;
}

/** The apps the command's arguments name, with their logs read and their policies loaded. stdin is an async
 *  iterable of byte chunks. */
export async function gather(logs, policies, befores, stdin) {
  if (logs.filter((given) => named(given)[1] === "-").length > 1) throw new Error("standard input can be read once");
  const apps = [];
  for (const given of logs) {
    const [label, path] = named(given);
    const name = label || appName(path);
    if (apps.some((app) => app.name === name)) throw new Error(`two logs are named ${name}; name them with NAME=FILE`);
    const log = await read(path === "-" ? stdin : createReadStream(path));
    apps.push({ name, log, policy: null, policy_file: null, before: null, before_file: null });
  }
  const list = apps.map((app) => app.name);
  for (const [option, key, values] of [["--policy", "policy", policies], ["--before", "before", befores]]) {
    for (const given of values) {
      const [label, path] = named(given);
      if (label !== null && !list.includes(label)) throw new Error(`${option} ${given}: no log is named ${label}`);
      if (label === null && apps.length > 1) {
        throw new Error(`${option} ${given}: name the app, as NAME=FILE, when there are several logs`);
      }
      const app = label ? apps[list.indexOf(label)] : apps[0];
      if (app[key] !== null) throw new Error(`${option} given twice for ${app.name}`);
      app[key] = policyText(path);
      app[`${key}_file`] = basename(path);
    }
  }
  return apps;
}

const count = new Intl.NumberFormat("en-US");

/** Runs the command. out and err take text; the result is the exit code. */
export async function main(argv, out, err, stdin = process.stdin) {
  const args = parse(argv);
  if (args.error) {
    err(`dashboard: ${args.error}\n`);
    return 2;
  }
  if (args.help) {
    out(USAGE);
    return 0;
  }
  if (existsSync(args.out) && !args.force) {
    err(`dashboard: ${args.out} already exists; add --force to replace it\n`);
    return 1;
  }
  try {
    const apps = await gather(args.logs, args.policy, args.before, stdin);
    const data = build(apps, args.showIps, args.maxEvents);
    writeFileSync(args.out, page(data));
    const [kept, found] = [data.rows.length, data.found];
    out(`wrote ${args.out}: ${count.format(kept)} decisions`
      + (kept < found ? `, the newest of ${count.format(found)}` : "") + "\n");
    const long = apps.reduce((sum, app) => sum + app.log.too_long, 0);
    if (long) out(`skipped ${count.format(long)} lines longer than ${count.format(MAX_LINE)} bytes\n`);
    if (!found) out("found no Oluso events; Oluso logs a line for each request it flags\n");
    return 0;
  } catch (error) {
    err(`dashboard failed: ${error.message}\n`);
    return 1;
  }
}
