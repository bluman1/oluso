// The dashboard command. What it builds from each case in tests/dashboard/ is held to what the Python command builds,
// which python -m tests.discover.record writes to tests/dashboard/expected/; this file also covers the options, the
// page, and the bin.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { runInNewContext } from "node:vm";
import { build, documents, embed, eventsIn, gather, MAX_LINE, page, read } from "../src/cli/dashboard.js";
import { main } from "../src/cli/index.js";
import { REASONS, TEMPLATE } from "../src/cli/page.js";

const CASES = fileURLToPath(new URL("../../../tests/dashboard/", import.meta.url));
const skip = existsSync(CASES) ? false : "the sample logs are in the repository, not the package";
const BIN = fileURLToPath(new URL("../bin/oluso-shield.js", import.meta.url));
const digest = (text) => `sha256:${createHash("sha256").update(text, "utf8").digest("hex")}`;
const chunks = (...parts) => Readable.from(parts.map((part) => Buffer.from(part)));

function folder(t) {
  const dir = mkdtempSync(join(tmpdir(), "oluso-dashboard-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

async function run(argv, stdin = chunks()) {
  let out = "";
  let err = "";
  const code = await main(argv, (text) => { out += text; }, (text) => { err += text; }, stdin);
  return { code, out, err };
}

/** What the command builds for a case, the way tests/dashboard/__init__.py records it. */
async function record(item) {
  const args = (pairs) => (pairs || [])
    .map(([name, file]) => (name ? `${name}=${join(CASES, file)}` : join(CASES, file)));
  const apps = await gather(args(item.logs), args(item.policy), args(item.before), chunks());
  const data = build(apps, item.show_ips ?? false, item.max_events ?? 50_000);
  data.version = "0";
  const html = page(data);
  const { version, reasons, ...out } = data;
  out.apps = data.apps.map((app) => ({ ...app, policy: app.policy && digest(app.policy),
    before: app.before && digest(app.before) }));
  out.page = digest(html);
  return out;
}

if (!skip) {
  const cases = JSON.parse(readFileSync(join(CASES, "cases.json"), "utf8"));
  for (const item of cases) {
    test(`the same page as the Python command: ${item.name}`, async () => {
      const expected = JSON.parse(readFileSync(join(CASES, "expected", `${item.name}.json`), "utf8"));
      assert.deepStrictEqual(await record(item), expected);
    });
  }
}

test("the page's Content-Security-Policy names its script's hash", () => {
  const scripts = [...TEMPLATE.matchAll(/<script>([\s\S]*?)<\/script>/g)];
  assert.equal(scripts.length, 1);
  const hash = createHash("sha256").update(scripts[0][1], "utf8").digest("base64");
  assert.ok(TEMPLATE.includes(`script-src 'sha256-${hash}'`));
  assert.match(TEMPLATE, /default-src 'none'/);
});

test("the reasons come with the page", () => {
  assert.equal(REASONS.ua_missing, "There is no user agent.");
  assert.ok(REASONS["probe-limit"]);
});

/** Enough of a page for its script to draw on, with each node's text. */
class Node {
  constructor(tag = "", text = "") { Object.assign(this, { tag, own: text, kids: [], style: {}, attributes: {} }); }

  get textContent() { return this.own + this.kids.map((kid) => kid.textContent).join(""); }

  set textContent(text) { this.own = text; }

  append(...kids) { this.kids.push(...kids.map((kid) => (kid instanceof Node ? kid : new Node("", String(kid))))); }

  replaceChildren(...kids) { this.kids = []; this.append(...kids); }

  setAttribute(name, value) { this.attributes[name] = value; }

  addEventListener() {}

  getBoundingClientRect() { return { width: 800, height: 200 }; }

  all(tag) { return this.kids.flatMap((kid) => [...(kid.tag === tag ? [kid] : []), ...kid.all(tag)]); }
}

test("the policy card shows a route's path_ends", () => {
  const routes = [{ name: "sign-in", path_prefix: "/login" }, { name: "guess", path_ends: ["login", "/session"] },
    { name: "api-guess", path_prefix: "/api/", path_ends: ["login", "oauth/token"] }, { name: "bare" }];
  const log = { events: [], lines: 0, too_long: 0 };
  const data = build([{ name: "app", log, policy: JSON.stringify({ version: "v", routes }), policy_file: "p.json" }]);
  const html = page(data), script = /<script>([\s\S]*?)<\/script>/.exec(html)[1];
  const [, held] = /<script[^>]*id="oluso-data"[^>]*>([\s\S]*?)<\/script>/.exec(html);
  const nodes = { "oluso-data": new Node("script", held), page: new Node("div"), tip: new Node("div") };
  const document = { getElementById: (id) => nodes[id], createElement: (tag) => new Node(tag),
    createElementNS: (_, tag) => new Node(tag) };
  runInNewContext(script, { document, window: { addEventListener() {} }, Node, Intl, setTimeout, clearTimeout });
  const rows = nodes.page.all("tr").map((row) => row.all("td").map((cell) => cell.textContent));
  const shown = Object.fromEntries(rows.filter((cells) => cells.length === 6).map(([name, path]) => [name, path]));
  assert.deepStrictEqual(shown, { "sign-in": "/login", guess: "\u2026/login, /session",
    "api-guess": "/api/ \u2026/login, \u2026/oauth/token", bare: "" });
});

test("an event in the middle of a line, or with text after it, isn't one", () => {
  const event = JSON.stringify({ ts: 1766361600, verdict: "block" });
  assert.equal(eventsIn(`WARNING oluso ${event}`).length, 1);
  assert.equal(eventsIn(`login failed for oluso ${event} from the form`).length, 0);
  assert.equal(eventsIn(JSON.stringify({ path: `oluso ${event}` })).length, 0);
  assert.equal(eventsIn(JSON.stringify({ message: `oluso ${event}` })).length, 1);
  assert.equal(eventsIn(JSON.stringify({ logs: [{ message: [`oluso ${event}`, "and"] }] })).length, 1);
});

test("a log with no event lines is read as JSON documents", async () => {
  const event = JSON.stringify({ ts: 1766361600, verdict: "block" });
  const pretty = JSON.stringify({ logs: [{ message: [`oluso ${event}`] }] }, null, 4);
  assert.equal((await read(chunks(pretty.slice(0, 40), `${pretty.slice(40)}\n${pretty}`))).events.length, 2);
  assert.equal((await read(chunks("\ufeff[", pretty, "]"))).events.length, 1);
  assert.deepStrictEqual(documents('{"a": 1} [2]\n'), [{ a: 1 }, [2]]);
  assert.equal(documents("[2025-12-22 10:00] INFO started\n[2025-12-22 10:01] INFO ready"), null);
  assert.equal(documents('{"a": 1} "b"'), null);
  assert.equal(documents('{"a": 1}}'), null);
  assert.equal((await read(chunks(`oluso ${event}\n${pretty}`))).events.length, 1);
});

test("a line past the cap is counted and skipped, wherever the chunks split it", async () => {
  const event = `oluso ${JSON.stringify({ ts: 1766361600, verdict: "block" })}`;
  const long = "x".repeat(MAX_LINE + 1);
  const exact = "y".repeat(MAX_LINE);
  const log = await read(chunks(`${event}\n${long.slice(0, 500)}`, `${long.slice(500)}\n${exact}\n`, event));
  assert.deepStrictEqual([log.lines, log.too_long, log.events.length], [3, 1, 2]);
  const last = await read(chunks(event, "\n", long));
  assert.deepStrictEqual([last.lines, last.too_long], [1, 1]);
});

test("text from the log can't close the script that carries it", () => {
  const text = embed({ path: "</script><script>alert(1)</script><!--&" });
  assert.ok(!/[<>&]/.test(text));
  assert.deepStrictEqual(JSON.parse(text), { path: "</script><script>alert(1)</script><!--&" });
});

test("dashboard writes the page, and won't replace it without --force", { skip }, async (t) => {
  const out = join(folder(t), "page.html");
  const log = join(CASES, "logs", "python.log");
  const first = await run(["dashboard", log, "--policy", join(CASES, "policies", "store.json"), "--out", out]);
  assert.equal(first.code, 0, first.err);
  assert.match(first.out, /wrote .*page\.html: 29 decisions/);
  const html = readFileSync(out, "utf8");
  assert.match(html, /^<!DOCTYPE html>/);
  assert.ok(!html.includes("198.51.100.23"), "addresses stay out without --show-ips");
  assert.equal((await run(["dashboard", log, "--out", out])).code, 1);
  assert.equal((await run(["dashboard", log, "--out", out, "--force", "--show-ips"])).code, 0);
  assert.ok(readFileSync(out, "utf8").includes("198.51.100.23"));
});

test("dashboard reads standard input, and keeps the newest events", { skip }, async (t) => {
  const out = join(folder(t), "page.html");
  const result = await run(["dashboard", "-", "--out", out, "--max-events", "3"],
    Readable.from([readFileSync(join(CASES, "logs", "python.log"))]));
  assert.equal(result.code, 0, result.err);
  assert.match(result.out, /3 decisions, the newest of 29/);
});

test("dashboard refuses what it can't use", { skip }, async (t) => {
  const dir = folder(t);
  const out = join(dir, "page.html");
  const log = join(CASES, "logs", "python.log");
  const other = join(CASES, "logs", "docker.log");
  assert.equal((await run(["dashboard"])).code, 2);
  assert.equal((await run(["dashboard", log, "--colour"])).code, 2);
  assert.equal((await run(["dashboard", log, "--max-events", "many"])).code, 2);
  assert.match((await run(["dashboard", log, log, "--out", out])).err, /two logs are named python/);
  assert.match((await run(["dashboard", "-", "x=-", "--out", out])).err, /standard input can be read once/);
  assert.match((await run(["dashboard", log, other, "--policy", log, "--out", out])).err, /name the app/);
  assert.match((await run(["dashboard", log, "--policy", `shop=${log}`, "--out", out])).err, /no log is named shop/);
  assert.match((await run(["dashboard", log, "--policy", log, "--out", out])).err, /isn't a JSON policy/);
  assert.match((await run(["dashboard", join(dir, "missing.log"), "--out", out])).err, /dashboard failed/);
  assert.ok(!existsSync(out));
});

test("dashboard says when a log has no events", async (t) => {
  const dir = folder(t);
  writeFileSync(join(dir, "app.log"), "INFO started\n");
  const result = await run(["dashboard", join(dir, "app.log"), "--out", join(dir, "page.html")]);
  assert.equal(result.code, 0);
  assert.match(result.out, /found no Oluso events/);
});

test("the bin runs the dashboard", { skip }, (t) => {
  const out = join(folder(t), "page.html");
  const printed = execFileSync(process.execPath, [BIN, "dashboard", "-", "--out", out],
    { input: readFileSync(join(CASES, "logs", "tail.json")), encoding: "utf8" });
  assert.match(printed, /8 decisions/);
});
