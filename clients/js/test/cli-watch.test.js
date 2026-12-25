// The alert and blocklist commands, which read Oluso's event lines off the request path. The cases are the ones in
// tests/test_watch.py, with the same output; this file also covers the options and the bin.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { main } from "../src/cli/index.js";
import { seconds } from "../src/cli/watch.js";

const BIN = fileURLToPath(new URL("../bin/oluso-shield.js", import.meta.url));
const NOW = 1766600000;

function event(ip, { verdict = "block", ago = 60, host = "api.example.com", signals = ["scanner_path"],
  enforced = false } = {}) {
  return `WARNING oluso ${JSON.stringify({ ts: NOW - ago, verdict, ip, host, signals, enforced })}`;
}

const times = (count, make) => Array.from({ length: count }, (_, n) => make(n));

async function run(argv, lines = []) {
  let out = "";
  let err = "";
  const code = await main(argv, (text) => { out += text; }, (text) => { err += text; },
    Readable.from([Buffer.from(`${lines.join("\n")}\n`)]), () => NOW);
  return { code, out, err };
}

const ATTACK = [...times(30, () => event("203.0.113.9")),
  ...times(5, () => event("203.0.113.9", { signals: ["unknown_path"] }))];

test("alert stays quiet below the level", async () => {
  const { code, out } = await run(["alert", "-", "--min", "50"], ATTACK);
  assert.equal(code, 0);
  assert.equal(out, "Oluso flagged 35 requests: 35 would be blocked or were blocked (0 enforced), 0 held, "
    + "0 challenged.\nNetworks: 203.0.113.9: 35\nHosts: api.example.com: 35\n"
    + "Reasons: scanner_path 30, unknown_path 5\nThat is below the alert level of 50 blocks.\n");
});

test("alert exits 3 at the level", async () => {
  const lines = [...ATTACK, event("2001:db8:7:7::1", { verdict: "challenge" }),
    event("198.51.100.4", { enforced: true })];
  const { code, out } = await run(["alert", "-", "--min", "36"], lines);
  assert.equal(code, 3);
  assert.equal(out, "Oluso flagged 37 requests: 36 would be blocked or were blocked (1 enforced), 0 held, "
    + "1 challenged.\nNetworks: 203.0.113.9: 35, 2001:db8:7:7::/64: 1, 198.51.100.4: 1\n"
    + "Hosts: api.example.com: 37\nReasons: scanner_path 32, unknown_path 5\n"
    + "Alert: 36 blocks reach the alert level of 36.\n");
});

test("alert leaves out events older than the window", async () => {
  const lines = [...ATTACK, ...times(100, () => event("198.51.100.4", { ago: 7200 }))];
  const { code, out } = await run(["alert", "-", "--since", "15m", "--min", "50"], lines);
  assert.equal(code, 0);
  assert.match(out, /35 requests in the last 15m/);
});

test("a bad window is an error", async () => {
  const { code, out, err } = await run(["alert", "-", "--since", "soon"], ATTACK);
  assert.deepEqual([code, out], [1, ""]);
  assert.equal(err, "alert failed: --since soon: give a time such as 90s, 15m, 2h, or 1d\n");
  for (const text of ["", "0", "0m", "-5m", "15 minutes", "1w"]) assert.throws(() => seconds(text), /--since/);
  assert.deepEqual(["90s", "15m", "2h", "1d", " 1.5 h ", "30"].map(seconds), [90, 900, 7200, 86400, 5400, 30]);
});

test("alert reads files", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "oluso-watch-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, "app.log");
  writeFileSync(path, `${ATTACK.join("\n")}\n`);
  assert.equal((await run(["alert", path, "--min", "10"])).code, 3);
  const missing = await run(["alert", join(dir, "missing.log")]);
  assert.equal(missing.code, 1);
  assert.match(missing.err, /^alert failed: /);
});

const LINES = [...times(60, () => event("203.0.113.9")), ...times(60, (n) => event(`2001:db8:7:7::${n + 1}`)),
  ...times(10, () => event("198.51.100.4")), ...times(80, () => event("198.51.100.5", { verdict: "challenge" })),
  ...times(90, () => event("172.18.0.1")), ...times(90, () => event("::1"))];

test("blocklist lists the addresses blocked most", async () => {
  const { code, out, err } = await run(["blocklist", "-", "--min-blocks", "50"], LINES);
  assert.equal(code, 0);
  assert.equal(out, "2001:db8:7:7::/64\n203.0.113.9\n");
  assert.match(err, /^2 networks blocked at least 50 times$/m);
});

test("blocklist never lists a private address", async () => {
  const { out, err } = await run(["blocklist", "-", "--min-blocks", "1"], LINES);
  assert.equal(out, "2001:db8:7:7::/64\n198.51.100.4\n203.0.113.9\n");
  assert.equal(err, "skipped 2 addresses that aren't public, such as 172.18.0.1. If that is a proxy, the app isn't "
    + "reading the client address from the right header.\n3 networks blocked at least 1 times\n");
});

test("blocklist writes each format", async () => {
  const expected = {
    plain: "2001:db8:7:7::/64\n203.0.113.9\n",
    cloudflare: "(ip.src in {2001:db8:7:7::/64 203.0.113.9})\n",
    nginx: "deny 2001:db8:7:7::/64;\ndeny 203.0.113.9;\n",
    ipset: "add oluso-block-v6 2001:db8:7:7::/64\nadd oluso-block 203.0.113.9\n",
  };
  for (const [format, text] of Object.entries(expected)) {
    const { code, out } = await run(["blocklist", "-", "--min-blocks", "50", "--format", format], LINES);
    assert.deepEqual([code, out], [0, text], format);
  }
});

test("blocklist's limit keeps the busiest", async () => {
  const lines = [...LINES, ...times(10, () => event("203.0.113.9"))];
  const { out, err } = await run(["blocklist", "-", "--min-blocks", "5", "--limit", "1"], lines);
  assert.equal(out, "203.0.113.9\n");
  assert.match(err, /left out 2 past --limit/);
});

test("blocklist with nothing to list", async () => {
  const { code, out, err } = await run(["blocklist", "-", "--min-blocks", "500"], LINES);
  assert.deepEqual([code, out], [0, ""]);
  assert.match(err, /no network was blocked 500 times/);
});

test("alert and blocklist refuse options they can't use", async () => {
  for (const argv of [["alert"], ["alert", "-", "--colour"], ["alert", "-", "--min", "many"], ["alert", "-", "--min"],
    ["blocklist"], ["blocklist", "-", "--format", "xml"], ["blocklist", "-", "--min", "5"]]) {
    const { code, out, err } = await run(argv, LINES);
    assert.deepEqual([code, out], [2, ""], argv.join(" "));
    assert.ok(err.startsWith(`${argv[0]}: `));
  }
  for (const command of ["alert", "blocklist"]) {
    const { code, out } = await run([command, "--help"]);
    assert.equal(code, 0);
    assert.ok(out.startsWith(`usage: oluso-shield ${command} LOG`));
  }
});

test("the bin passes on alert's exit status", () => {
  const done = spawnSync(process.execPath, [BIN, "alert", "-", "--min", "35"],
    { input: `${ATTACK.join("\n")}\n`, encoding: "utf8" });
  assert.equal(done.status, 3, done.stderr);
  assert.match(done.stdout, /Alert: 35 blocks reach the alert level of 35\.\n$/);
});
