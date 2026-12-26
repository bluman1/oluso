// Alerts from inside the app. The vectors come from oluso/alerts.py (tests/alerts/build.py); this engine must send the
// same alerts for the same events.
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { after, before, beforeEach, test } from "node:test";
import { fileURLToPath } from "node:url";
import { main } from "../src/cli/index.js";
import { Alerter, loadAlerts, render, signature, summary } from "../src/engine/alerts.js";
import { MemoryStore, Runtime, setLogger } from "../src/engine/index.js";
import { BROWSER, SECRET } from "./engine-helpers.js";

const VECTORS = fileURLToPath(new URL("../../../tests/alerts/vectors.json", import.meta.url));
const skip = existsSync(VECTORS) ? false : "the vectors are in the repository, not the package";

let logged, console_;
before(() => {
  const keep = (...parts) => { logged.push(parts.map(String).join(" ")); };
  console_ = setLogger({ warning: keep, error: keep });
});
after(() => setLogger(console_));
beforeEach(() => { logged = []; });

const hooks = (specs, env = {}) => loadAlerts({ hooks: specs }, (name) => env[name]);

function event(ts, ip, { verdict = "block", enforced = true, host = "app.example.com", route = "login",
  limits = ["login-ip-pace"], signals = [] } = {}) {
  return { ts, reference: `ref-${Math.trunc(ts * 1000)}`, host, method: "POST", path: "/login", ip, country: "NL",
    asn: 64500, route, action: route, verdict, enforced, score: 60, signals, limits, trust: "anonymous",
    fingerprint: "fp-test", policy: "test-policy 1", rulepack: "default 1", rulepack_digest: "0123456789ab",
    passable: verdict === "challenge" };
}

/** A fetch that answers with the statuses in turn and keeps what was sent. */
function fakeFetch(...statuses) {
  const sent = [];
  const answers = statuses.length ? statuses : [202];
  const fetch = async (url, init) => {
    sent.push({ url, ...init });
    const status = answers.length > 1 ? answers.shift() : answers[0];
    return new Response("ok", { status });
  };
  return { fetch, sent };
}

test("the same alerts as the Python engine, for the shared vectors", { skip }, () => {
  const vectors = JSON.parse(readFileSync(VECTORS, "utf8"));
  const all = loadAlerts(vectors.settings, (name) => vectors.env[name]);
  const sent = [];
  vectors.events.forEach((item, index) => {
    for (const hook of all) { // as the Alerter does: the held-back alert first, then the event's own
      for (const alert of [hook.digest(Number(item.ts)), hook.take(item)]) {
        if (alert === null) continue;
        const body = render(hook, alert);
        const out = { event: index, hook: hook.name, body, headers: { ...hook.headers } };
        if (hook.secret) out.signature = signature(hook.secret, vectors.clock, JSON.stringify(body));
        sent.push(out);
      }
    }
  });
  assert.deepEqual(sent.map(({ signature: _, ...rest }) => rest),
    vectors.sent.map(({ signature: _, ...rest }) => rest));
  const { secret, t, body, header } = vectors.signature;
  assert.equal(signature(secret, t, body), header);
});

test("one alert per attack, then a count after the cooldown", () => {
  const [hook] = hooks([{ name: "ops", url: "https://hooks.example.com/x", cooldown_sec: 60 }]);
  const first = hook.take(event(1000, "198.51.100.1"));
  assert.deepEqual([first.requests, first.addresses], [1, 1]);
  for (let n = 1; n < 20; n++) assert.equal(hook.take(event(1000 + n, `198.51.100.${n % 5}`)), null);
  const later = hook.take(event(1061, "198.51.100.200"));
  assert.deepEqual([later.requests, later.addresses, later.first_seen], [20, 6, 1001]);
});

test("filters", () => {
  const [hook] = hooks([{ name: "ops", url: "https://hooks.example.com/x", verdicts: ["block"], shadow: false,
    hosts: ["app.example.com"], routes: ["login"], cooldown_sec: 0 }]);
  assert.equal(hook.take(event(1, "198.51.100.1", { verdict: "challenge" })), null);
  assert.equal(hook.take(event(2, "198.51.100.1", { enforced: false })), null);
  assert.equal(hook.take(event(3, "198.51.100.1", { host: "other.example.com" })), null);
  assert.equal(hook.take(event(4, "198.51.100.1", { route: "checkout" })), null);
  assert.notEqual(hook.take(event(6, "198.51.100.1")), null);
});

test("mistakes stop the app, with the Python engine's messages", () => {
  const url = "https://hooks.example.com/x";
  const check = (message, specs, env) => assert.throws(() => hooks(specs, env), { message: new RegExp(message) });
  check("unknown fields cooldown", [{ name: "a", url, cooldown: 5 }]);
  check("isn't set in the environment", [{ name: "a", url: "${MISSING_URL}" }]);
  check("format is one of", [{ name: "a", url, format: "teams" }]);
  check("routing_key is required", [{ name: "a", format: "pagerduty" }]);
  check("a jsonl hook has no url", [{ name: "a", type: "jsonl", path: "x.jsonl", url }]);
  check("url starts with https://", [{ name: "a", url: "ftp://example.com" }]);
  check("more than once", [{ name: "a", url }, { name: "a", url }]);
  check("cooldown_sec is a number", [{ name: "a", url, cooldown_sec: "5" }]);
  assert.throws(() => loadAlerts("/etc/oluso/alerts.json"), /no file system/);
  assert.deepEqual(loadAlerts(null), []);
});

test("a signed webhook, retried on a server error but not on a refusal", async () => {
  const [hook] = hooks([{ name: "siem", url: "https://siem.example.com/in", secret: "s".repeat(16),
    headers: { Authorization: "Bearer t" }, max_retries: 2 }]);
  const alert = hook.take(event(1000, "198.51.100.1"));
  const { fetch, sent } = fakeFetch(503, 429, 202);
  const alerter = new Alerter([hook], { clock: () => 1700000000, fetch, sleep: async () => {} });
  assert.equal(await alerter.deliver(hook, alert), true);
  assert.equal(sent.length, 3);
  assert.equal(sent[2].headers.Authorization, "Bearer t");
  assert.equal(sent[2].headers["X-Oluso-Signature"], signature("s".repeat(16), 1700000000, sent[2].body));
  const refused = fakeFetch(400);
  const strict = new Alerter([hook], { fetch: refused.fetch, sleep: async () => {} });
  assert.equal(await strict.deliver(hook, alert), false);
  assert.equal(refused.sent.length, 1);
  assert.match(logged.at(-1), /refused with 400/);
});

// A sender who knows alerts are on tries to flood them, inject into them, or steal what they carry.

test("changing the Host header is still one attack", () => {
  const [hook] = hooks([{ name: "ops", url: "https://hooks.example.com/x" }]);
  const sent = Array.from({ length: 50 }, (_, n) =>
    hook.take(event(1000 + n, "198.51.100.1", { host: `x${n}.example.com` }), "*"));
  assert.equal(sent.filter(Boolean).length, 1);
  assert.deepEqual([sent[0].site, sent[0].host], ["*", "x0.example.com"]);
});

test("the runtime groups by the policy's site", async () => {
  const { fetch, sent } = fakeFetch(202);
  const settings = { POLICY: { version: "test", mode: "enforce" }, CHALLENGE_SECRET: SECRET, LOG_EVENTS: false,
    ALERTS: { hooks: [{ name: "ops", url: "https://hooks.example.com/x" }] } };
  const runtime = new Runtime(settings, { store: new MemoryStore(), clock: () => 1798300000, fetch });
  for (let n = 0; n < 5; n++) {
    const request = new Request(`https://h${n}.example.com/?id=1%20UNION%20SELECT%201,2--`, { headers: BROWSER });
    assert.equal((await runtime.check(request, { ip: "192.0.2.30" })).decision.verdict, "block");
  }
  await runtime.alerter.flush();
  const alerts = sent.map((item) => JSON.parse(item.body));
  assert.ok(alerts.length >= 1 && alerts.length < 5, `${alerts.length} alerts for 5 hosts`);
  assert.ok(alerts.every((alert) => alert.site === "*"));
  assert.equal(new Set(alerts.map((alert) => alert.reason)).size, alerts.length, "one alert for each reason");
});

test("a host that isn't a hostname shows as a question mark, and Slack text is escaped", () => {
  const [hook] = hooks([{ name: "ops", url: "https://hooks.example.com/x", format: "slack", cooldown_sec: 0 }]);
  const bad = hook.take(event(1000, "198.51.100.1", { host: "<!channel> click <https://evil.example|here>" }));
  assert.deepEqual([bad.site, bad.host], ["?", "?"]);
  assert.doesNotMatch(render(hook, bad).text, /</);
  const routed = hook.take(event(1001, "198.51.100.1", { route: "a<b>&c" }));
  assert.match(render(hook, routed).text, /on a&lt;b&gt;&amp;c \(/);
});

test("at most max_per_minute alerts, then one that names the rest", () => {
  const [hook] = hooks([{ name: "ops", url: "https://hooks.example.com/x", max_per_minute: 2, cooldown_sec: 0 }]);
  const sent = Array.from({ length: 10 }, (_, n) => hook.take(event(1000 + n, "198.51.100.1", { route: `r${n}` })));
  assert.equal(sent.filter(Boolean).length, 2);
  for (let n = 0; n < 3; n++) assert.equal(hook.take(event(1020 + n, `198.51.100.${n + 2}`, { route: "r5" })), null);
  assert.equal(hook.digest(1030), null, "the minute is still full");
  const digest = hook.digest(1061);
  assert.deepEqual([digest.route, digest.requests, digest.addresses, digest.held_back], ["r5", 4, 4, 7]);
  assert.deepEqual(digest.also.map((attack) => attack.route), ["r2", "r3", "r4", "r6", "r7", "r8", "r9"]);
  assert.ok(summary(digest).includes(" Also held back by max_per_minute: blocked 1 request to app.example.com on r2 "
    + "(login-ip-pace) from 1 address; blocked 1 request"));
  assert.equal(hook.digest(1062), null, "each held attack is named once");
  const again = hook.take(event(1062, "198.51.100.1", { route: "r5" }));
  assert.deepEqual([again.requests, again.held_back], [1, 0]);
  assert.throws(() => hooks([{ name: "a", url: "https://hooks.example.com/x", max_per_minute: 0 }]),
    /max_per_minute is a whole number of 1 or more/);
});

test("a flood of shadow and challenge alerts can't crowd out a block", () => {
  const [hook] = hooks([{ name: "ops", url: "https://hooks.example.com/x", max_per_minute: 4, cooldown_sec: 0 }]);
  const cheap = Array.from({ length: 20 }, (_, n) =>
    hook.take(event(1000 + n, "198.51.100.1", { route: `r${n}`, verdict: "challenge", enforced: n % 2 === 0 })));
  assert.equal(cheap.filter(Boolean).length, 2, "half the minute, for alerts that aren't blocks");
  assert.notEqual(hook.take(event(1021, "198.51.100.9", { route: "login" })), null);
  assert.notEqual(hook.take(event(1022, "198.51.100.9", { route: "reset", verdict: "hold" })), null);
});

test("through the alerter, a cheap flood still leaves room for a block", async () => {
  const [hook] = hooks([{ name: "ops", url: "https://hooks.example.com/x", max_per_minute: 4, cooldown_sec: 0 }]);
  const { fetch, sent } = fakeFetch(202);
  const alerter = new Alerter([hook], { clock: () => 1030, fetch });
  for (let n = 0; n < 30; n++) { // each one also asks for an alert naming the ones held back
    alerter.take(event(1000 + n * 0.5, "198.51.100.1", { route: `r${n}`, verdict: "challenge",
      enforced: n % 2 === 0 }));
  }
  alerter.take(event(1020, "198.51.100.9", { route: "login" }));
  await alerter.flush();
  assert.deepEqual(sent.map((item) => JSON.parse(item.body).verdict), ["challenge", "challenge", "block"]);
});

test("an alert names eleven held attacks and keeps the rest for the next", () => {
  const [hook] = hooks([{ name: "ops", url: "https://hooks.example.com/x", max_per_minute: 2, cooldown_sec: 0 }]);
  for (let n = 0; n < 22; n++) hook.take(event(1000 + n, "198.51.100.1", { route: `r${n}` }));
  const first = hook.digest(1061);
  assert.deepEqual([first.held_back, first.also.length], [19, 10]);
  const second = hook.digest(1061.5);
  assert.deepEqual([second.held_back, second.also.length], [8, 8]);
  const named = [first, second].flatMap((alert) => [alert.route, ...alert.also.map((attack) => attack.route)]);
  assert.deepEqual(named.sort(), Array.from({ length: 20 }, (_, n) => `r${n + 2}`).sort());
  assert.equal(hook.digest(1062), null);
});

test("a held attack counts once whatever its cooldown", () => {
  const [hook] = hooks([{ name: "ops", url: "https://hooks.example.com/x", max_per_minute: 1 }]);
  assert.notEqual(hook.take(event(1000, "198.51.100.1", { route: "r0" })), null);
  for (let n = 0; n < 6; n++) assert.equal(hook.take(event(1001 + n, "198.51.100.1", { route: "r1" })), null);
  assert.equal(hook.take(event(1010, "198.51.100.1", { route: "r2" })), null);
  const digest = hook.digest(1061);
  assert.deepEqual([digest.route, digest.requests, digest.held_back], ["r1", 6, 1]);
});

test("the alerter names held attacks with the next flagged request, or when digests() runs", async () => {
  const [hook] = hooks([{ name: "ops", url: "https://hooks.example.com/x", format: "slack", max_per_minute: 1 }]);
  const { fetch, sent } = fakeFetch(202);
  const alerter = new Alerter([hook], { clock: () => 1061, fetch });
  alerter.take(event(1000, "198.51.100.1", { route: "login" }));
  alerter.take(event(1001, "198.51.100.1", { route: "reset" }));
  assert.equal(alerter.digests(1030), 0);
  assert.equal(alerter.digests(), 1);
  await alerter.flush();
  assert.equal(sent.length, 2);
  assert.match(JSON.parse(sent[1].body).text, /app\.example\.com on reset \(login-ip-pace\)/);
});

test("a control character in a header stops the app", () => {
  const url = "https://hooks.example.com/x";
  for (const [spec, env] of [[{ headers: { Authorization: "${TOKEN}" } }, { TOKEN: "t\r\nX-Injected: 1" }],
    [{ headers: { "X-A\nB": "v" } }, {}], [{ url: "https://hooks.example.com/${P}" }, { P: "x\ny" }]]) {
    assert.throws(() => hooks([{ name: "a", url, ...spec }], env), (error) =>
      /control character/.test(error.message) && !/X-Injected/.test(error.message));
  }
});

/** A local server that calls answer(request, response) and keeps what it was sent. */
async function serve(answer) {
  const seen = [];
  const server = createServer((request, response) => {
    seen.push([request.method, request.url, request.headers.authorization]);
    request.resume();
    request.on("end", () => answer(request, response));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return { server, seen, port: server.address().port };
}

test("a redirect fails the delivery and is not followed", async () => {
  const target = await serve((_, response) => { response.writeHead(202).end(); });
  const source = await serve((_, response) => {
    response.writeHead(302, { Location: `http://127.0.0.1:${target.port}/stolen` }).end();
  });
  try {
    const [hook] = hooks([{ name: "siem", url: `http://127.0.0.1:${source.port}/in`,
      headers: { Authorization: "Bearer secret-token" }, max_retries: 2 }]);
    const alerter = new Alerter([hook], { sleep: async () => {} });
    assert.equal(await alerter.deliver(hook, hook.take(event(1000, "198.51.100.1"))), false);
    assert.deepEqual([source.seen, target.seen], [[["POST", "/in", "Bearer secret-token"]], []]);
    assert.match(logged.at(-1), /answered 302, a redirect/);
    assert.doesNotMatch(logged.join(" "), /127\.0\.0\.1/);
  } finally {
    source.server.close();
    target.server.close();
  }
});

test("logs name the error but not the URL or its message", async () => {
  const [hook] = hooks([{ name: "siem", url: "https://user:pw@siem.example.com/in?key=k", max_retries: 0 }]);
  const down = async (url) => {
    throw new TypeError(`fetch failed for ${url}`, { cause: { code: "ECONNREFUSED", message: url } });
  };
  const alerter = new Alerter([hook], { fetch: down });
  assert.equal(await alerter.deliver(hook, hook.take(event(1, "198.51.100.1"))), false);
  assert.match(logged.join(" "), /\(ECONNREFUSED\)/);
  assert.doesNotMatch(logged.join(" "), /siem\.example\.com/);
});

test("the runtime sends an alert when it blocks an attack, and a dead receiver doesn't reach the request", async () => {
  const sent = [];
  let release;
  const held = new Promise((resolve) => { release = resolve; });
  const fetch = async (url, init) => { sent.push(init); await held; return new Response("ok", { status: 202 }); };
  const settings = { POLICY: { version: "test", mode: "enforce" }, CHALLENGE_SECRET: SECRET, LOG_EVENTS: false,
    ALERTS: JSON.stringify({ hooks: [{ name: "ops", url: "https://hooks.example.com/x", format: "slack" }] }) };
  const runtime = new Runtime(settings, { store: new MemoryStore(), clock: () => 1798300000, fetch });
  const request = new Request("https://shop.example.com/?id=1%20UNION%20SELECT%201,2--", { headers: BROWSER });
  const result = await runtime.check(request, { ip: "192.0.2.10" });
  assert.equal(result.decision.verdict, "block");
  const pending = runtime.alerter.pending();
  assert.notEqual(pending, null, "a platform's waitUntil gets the alert being sent");
  release();
  await pending;
  assert.equal(runtime.alerter.pending(), null);
  assert.equal(sent.length, 1);
  assert.equal(JSON.parse(sent[0].body).text, "Oluso blocked 1 request to shop.example.com on default "
    + "(injection_probe) from 1 address since 2026-12-26 15:46:40 UTC.");

  const down = async () => { throw new Error("connection refused"); };
  const failing = new Runtime(settings, { store: new MemoryStore(), clock: () => 1798300000, fetch: down });
  const again = await failing.check(new Request(request.url, { headers: BROWSER }), { ip: "192.0.2.11" });
  assert.equal(again.decision.verdict, "block");
  await failing.alerter.flush();
  assert.equal(failing.alerter.failed.ops, 1);
});

test("the alert command tests hooks and sends its alert", async () => {
  const dir = mkdtempSync(join(tmpdir(), "oluso-alerts-"));
  try {
    const out = join(dir, "alerts.jsonl"), file = join(dir, "hooks.json");
    writeFileSync(file, JSON.stringify({ hooks: [{ name: "file", type: "jsonl", path: out, format: "slack" }] }));
    const run = async (argv, lines = []) => {
      let text = "";
      const code = await main(argv, (t) => { text += t; }, (t) => { text += t; },
        Readable.from([Buffer.from(`${lines.join("\n")}\n`)]), () => 1798300100);
      return { code, text };
    };
    assert.deepEqual(await run(["alert", "--test", "--hooks", file]), { code: 0, text: "file: sent\n" });
    const lines = [0, 1, 2].map((n) => `oluso ${JSON.stringify(event(1798300000 + n, `198.51.100.${n}`))}`);
    const result = await run(["alert", "-", "--min", "2", "--hooks", file], lines);
    assert.equal(result.code, 3);
    assert.match(result.text, /Sent the alert to file\./);
    const [testLine, real] = readFileSync(out, "utf8").trim().split("\n").map((line) => JSON.parse(line).text);
    assert.match(testLine, /test\.oluso\.invalid/);
    assert.equal(real, "Oluso blocked 3 requests to app.example.com on login (login-ip-pace) from 3 addresses since "
      + "2026-12-26 15:46:40 UTC.");
    assert.deepEqual(await run(["alert", "--test"]), { code: 1, text: "alert failed: --test needs --hooks FILE\n" });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Workers: the alert's ${NAME} comes from env, and waitUntil keeps it running past the response", async () => {
  const { withOluso } = await import("../src/cloudflare/worker.js");
  const sent = [];
  const realFetch = globalThis.fetch;
  let release;
  const held = new Promise((resolve) => { release = resolve; });
  globalThis.fetch = async (url, init) => {
    sent.push({ url, ...init });
    await held;
    return new Response("ok", { status: 202 });
  };
  try {
    const worker = withOluso({ fetch: async () => new Response("Hello") }, { settings: (env) => ({
      POLICY: { version: "test", mode: "enforce" }, LOG_EVENTS: false, CHALLENGE_SECRET: SECRET }) });
    const env = { OLUSO_ALERTS: JSON.stringify({ hooks: [{ name: "ops", url: "${OPS_WEBHOOK}", format: "slack" }] }),
      OPS_WEBHOOK: "https://hooks.example.com/from-env" };
    const waited = [];
    const ctx = { waitUntil: (promise) => { waited.push(promise); } };
    const request = new Request("https://shop.example.com/?id=1%20UNION%20SELECT%201,2--",
      { headers: { ...BROWSER, "CF-Connecting-IP": "192.0.2.20" } });
    const response = await worker.fetch(request, env, ctx);
    assert.equal(response.status, 403);
    assert.equal(waited.length, 1, "the alert went to waitUntil");
    release();
    await Promise.all(waited);
    assert.deepEqual(sent.map((item) => item.url), ["https://hooks.example.com/from-env"]);
  } finally {
    globalThis.fetch = realFetch;
  }
});
