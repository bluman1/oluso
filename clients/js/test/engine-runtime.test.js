// The runtime, which every adapter goes through: a standard Request in, a standard Response or nothing out.
import assert from "node:assert/strict";
import { after, before, beforeEach, test } from "node:test";
import {
  loadPolicy, loadRulepack, MemoryStore, Request as OlusoRequest, Runtime, setLogger, solve
} from "../src/engine/index.js";
import { BROWSER, CountingStore, SECRET } from "./engine-helpers.js";
import { ALONE_NOTE } from "../src/engine/engine.js";

const NOW = 1_797_900_000, SITE = "https://shop.example.com";
const POLICY = {
  version: "test", mode: "enforce", challenge: { difficulty: 8 }, keys: { api_key: {}, code: {}, card: {} },
  outcomes: { declined: "failure" },
  routes: [{ name: "login", path_prefix: "/login", action: "login" },
    { name: "pay", path_prefix: "/pay", action: "pay" },
    { name: "hooks", path_prefix: "/webhooks/new", action: "hooks" }],
  actions: {
    login: { limits: [{ name: "failed", by: "target", outcome: "failure", max: 3, window: 600, verdict: "hold" },
      { name: "many", by: "ip", max: 5, window: 600, verdict: "challenge", passable: true }] },
    pay: { limits: [{ name: "declines", by: "card", outcome: "declined", max: 2, window: 600, verdict: "block" }] },
    hooks: { min_trust: 3 } } };

let logged, console_;
before(() => {
  const keep = (...parts) => { logged.push(parts.map(String).join(" ")); };
  console_ = setLogger({ warning: keep, error: keep });
});
after(() => setLogger(console_));
beforeEach(() => { logged = []; });

const runtimeWith = (settings = {}, options = {}) => new Runtime({ POLICY, CHALLENGE_SECRET: SECRET, LOG_EVENTS: false,
  ...settings }, { store: new MemoryStore(), clock: () => NOW, ...options });

const get = (path = "/", headers = {}) => new Request(SITE + path, { headers: { ...BROWSER, ...headers } });
const post = (path, body, headers = {}) => new Request(SITE + path, { method: "POST", body, duplex: "half",
  headers: { ...BROWSER, ...body instanceof FormData ? {} : { "Content-Type": "application/json" }, ...headers } });
const ip = "192.0.2.10", ATTACK = "/?id=1%20UNION%20SELECT%201,2--";

test("an ordinary request goes on, and an attack gets a 403 with its reference", async () => {
  const runtime = runtimeWith(), fine = await runtime.check(get("/"), { ip });
  assert.equal(fine.response, null);
  assert.equal(fine.decision.verdict, "allow");
  assert.equal(fine.req.ip, ip);
  const { decision, response } = await runtime.check(get(ATTACK), { ip });
  assert.equal(response.status, 403);
  assert.equal(response.headers.get("cache-control"), "no-store");
  assert.deepEqual(await response.json(), { error: "Blocked", reference: decision.reference });
});

test("a shadow policy never stops a request", async () => {
  const runtime = runtimeWith({ POLICY: { ...POLICY, mode: "shadow" } });
  const { decision, response } = await runtime.check(get(ATTACK), { ip });
  assert.deepEqual([decision.verdict, decision.enforced, response], ["block", false, null]);
});

test("the policy and the rule pack can be objects, JSON, or loaded ones, and never a path", () => {
  const pack = { extends: "oluso:default", name: "acme", version: "2" };
  for (const [policy, rulepack, label] of [[POLICY, null, loadRulepack().label],
    [JSON.stringify(POLICY), pack, "acme@2"],
    [loadPolicy(POLICY), loadRulepack(pack), "acme@2"], [` ${JSON.stringify(POLICY)}`, JSON.stringify(pack), "acme@2"],
    [POLICY, "oluso:incidents/2026-12", ""]]) {
    const { engine } = runtimeWith({ POLICY: policy, RULEPACK: rulepack });
    assert.equal(engine.policy.version, "test");
    assert.ok(engine.rulepack.label.startsWith(label));
  }
  for (const path of ["policy.json", "./policy.json", "/srv/policy.json"]) {
    assert.throws(() => runtimeWith({ POLICY: path }), /no file system/);
    assert.throws(() => runtimeWith({ RULEPACK: path }), /no file system/);
  }
});

test("settings that would quietly do nothing are refused", () => {
  assert.throws(() => runtimeWith({ Polcy: 1 }), /unknown Oluso settings: Polcy/);
  assert.throws(() => new Runtime({}), /POLICY/);
  assert.throws(() => new Runtime({ POLICY, STORE: "redis://localhost" }), /run method/);
  assert.throws(() => runtimeWith({ TRUST_PROVIDER: "app.trust" }), /must be a function/);
  assert.throws(() => runtimeWith({ PROVIDER_SECRETS: { turnstyle: "x" } }), /turnstyle/);
  assert.throws(() => runtimeWith({ CHALLENGE_SECRET: "short" }), /16 bytes/);
});

// Reading the request

test("the body is checked, and the app can still read it", async () => {
  const runtime = runtimeWith(), body = JSON.stringify({ email: "ann@example.com", note: "' UNION SELECT 1,2--" });
  const request = post("/login", body), { req, decision } = await runtime.check(request, { ip });
  assert.equal(decision.verdict, "block");
  assert.equal(req.body, body);
  assert.equal(await request.text(), body);
});

test("a body over MAX_BODY counts as unread, and still reaches the app whole", async () => {
  const runtime = runtimeWith({ MAX_BODY: 1000 }), chunk = new TextEncoder().encode("x".repeat(400));
  for (const make of [() => "x".repeat(1001), () => new ReadableStream({
    start(controller) {
      for (let i = 0; i < 5; i++) controller.enqueue(chunk);
      controller.close();
    } })]) {
    const request = post("/login", make()), { req, decision } = await runtime.check(request, { ip });
    assert.deepEqual([req.body, req.body_complete], ["", false]);
    assert.ok(decision.signals.some((s) => s.key === "unread_input"));
    assert.ok((await request.text()).length > 1000);
  }
  assert.equal((await runtime.check(post("/login", "{}"), { ip })).req.body_complete, true);
});

test("a body that breaks off, or that the app has already read, counts as unread", async () => {
  const runtime = runtimeWith(), broken = post("/login", new ReadableStream({
    start(controller) { controller.enqueue(new Uint8Array([123])); },
    pull(controller) { controller.error(new Error("the client left")); } }));
  assert.equal((await runtime.read(broken, { ip })).body_complete, false);
  const read = post("/login", "{}");
  await read.text();
  assert.equal((await runtime.read(read, { ip })).body_complete, false);
});

test("an uploaded form's fields are read, and name the account", async () => {
  const runtime = runtimeWith(), form = new FormData();
  form.set("email", "ann@example.com");
  form.set("photo", new Blob(["binary"]), "ann.png");
  const req = await runtime.read(post("/login", form), { ip });
  assert.equal(runtime.target(req), "ann@example.com");
});

test("the client's address comes from the platform, or from a header that a trusted proxy set", async () => {
  const forwarded = { "X-Forwarded-For": "203.0.113.9, 198.51.100.4" };
  const read = async (settings, headers, from) => (await runtimeWith(settings).read(get("/", headers), from)).ip;
  assert.equal(await read({}, forwarded, { ip }), ip);
  assert.equal(await read({ TRUSTED_PROXIES: ["192.0.2.0/24"] }, forwarded, { ip }), "198.51.100.4");
  assert.equal(await read({ TRUSTED_PROXIES: ["192.0.2.0/24", "198.51.100.0/24"] }, forwarded, { ip }), "203.0.113.9");
  assert.equal(await read({ TRUSTED_PROXIES: ["203.0.113.0/24"] }, forwarded, { ip }), ip);
  assert.equal(await read({ TRUST_SOCKET_PEER: true }, forwarded, {}), "198.51.100.4");
  assert.equal(await read({}, forwarded, {}), "");
  assert.match(logged.join("\n"), /no client address/);
});

test("country, ASN, and scheme come from the platform, and from a header only through a trusted proxy", async () => {
  const headers = { "CF-IPCountry": "NL", "X-ASN": "64496", "X-Forwarded-Proto": "http" };
  const names = { COUNTRY_HEADER: "CF-IPCountry", ASN_HEADER: "HTTP_X_ASN" };
  const read = async (settings, from) => {
    const { country, asn, scheme } = await runtimeWith({ ...names, ...settings }).read(get("/", headers), from);
    return [country, asn, scheme];
  };
  assert.deepEqual(await read({}, { ip }), ["", null, "https"]);
  assert.deepEqual(await read({ TRUSTED_PROXIES: ["192.0.2.0/24"] }, { ip }), ["NL", 64496, "http"]);
  assert.deepEqual(await read({}, { ip, country: "BR", asn: 64500, scheme: "http" }), ["BR", 64500, "http"]);
  assert.deepEqual(await read({}, { ip, asn: "64501" }), ["", 64501, "https"]);
});

test("the raw request target is judged when the adapter has it", async () => {
  const runtime = runtimeWith(), request = get("/a/../b");
  assert.equal((await runtime.read(request, { ip })).path, "/b");
  const req = await runtime.read(request, { ip, url: "/a/../b?x=1#y" });
  assert.deepEqual([req.path, req.query, req.fragment], ["/a/../b", "x=1", true]);
});

// What the app knows

test("TRUST_PROVIDER is asked only when the decision needs the account, and the account can be passed in", async () => {
  const asked = [], runtime = runtimeWith({ TRUST_PROVIDER: async (request) => {
    asked.push(new URL(request.url).pathname);
    return request.headers.get("cookie") === "user=ann" ? { approved: true } : null;
  } });
  const verdict = async (request, options) => (await runtime.check(request, { ip, ...options })).decision.verdict;
  assert.equal(await verdict(get("/")), "allow");
  assert.deepEqual(asked, []);
  assert.equal(await verdict(get("/webhooks/new", { Cookie: "user=ann" })), "allow");
  assert.notEqual(await verdict(get("/webhooks/new")), "allow");
  assert.equal(await verdict(get("/webhooks/new"), { account: { approved: true } }), "allow");
  assert.deepEqual(asked, ["/webhooks/new", "/webhooks/new"]);
});

test("keys come from the body, a header, KEY_PROVIDER, and the caller", async () => {
  const runtime = runtimeWith({ KEY_FIELDS: { code: ["coupon", "promo_code"], other: ["x"] },
    KEY_HEADERS: { api_key: "X-API-Key" },
    KEY_PROVIDER: async (request) => ({ card: request.headers.get("x-card") }) });
  const request = post("/pay", '{"promo_code": 1234}', { "X-API-Key": "abc", "X-Card": "f1" });
  const req = await runtime.read(request, { ip });
  assert.deepEqual({ ...await runtime.keys(req, request) }, { code: 1234, api_key: "abc", card: "f1" });
  const { decision } = await runtime.check(request, { ip, keys: { card: "f2" } });
  assert.deepEqual(Object.keys(decision.key_hashes).sort(), ["api_key", "card", "code"]);
});

// Outcomes

test("failed sign-ins on one account put it on hold, whatever address they come from", async () => {
  const runtime = runtimeWith(), attempt = (n) => runtime.check(post("/login", '{"email": "Ann@Example.com"}'),
    { ip: `198.51.100.${n}` });
  for (let n = 1; n <= 3; n++) {
    const { req, decision, response } = await attempt(n);
    assert.equal(response, null);
    await runtime.record(req, decision, 401);
  }
  const { response } = await attempt(4);
  assert.equal(response.status, 403);
  assert.equal((await response.json()).error, "On hold");
});

test("the app names an outcome in a header that never leaves, and an unknown one is ignored", async () => {
  const runtime = runtimeWith();
  for (let n = 1; n <= 2; n++) {
    const { req, decision } = await runtime.check(post("/pay", "{}"), { ip: `198.51.100.${n}` });
    const answer = new Response("no", { headers: { "X-Oluso-Outcome": " Declined" } });
    const [outcome, response] = runtime.takeOutcome(answer);
    assert.equal(outcome, "declined");
    assert.equal(response.headers.get("x-oluso-outcome"), null);
    assert.equal(await response.text(), "no");
    await runtime.record(req, decision, 200, { outcome, keys: { card: "f1" } });
  }
  const { response } = await runtime.check(post("/pay", "{}"), { ip: "203.0.113.5", keys: { card: "f1" } });
  assert.equal(response.status, 403);

  const plain = new Response("ok");
  assert.deepEqual(runtime.takeOutcome(plain), [null, plain]);
  const locked = Response.redirect("https://shop.example.com/"); // its headers can't be changed
  assert.deepEqual(runtime.takeOutcome(locked), [null, locked]);
  assert.deepEqual(runtime.takeOutcome([["A", "1"], ["x-oluso-OUTCOME", "failure"]]), ["failure", [["A", "1"]]]);
  const { req, decision } = await runtime.check(get("/"), { ip });
  await runtime.record(req, decision, 200, { outcome: "lost" });
  assert.match(logged.join("\n"), /ignored the outcome 'lost'/);
});

// The challenge

const cookieOf = (response) => response.headers.get("set-cookie").split(";")[0];

async function challenged(runtime, make, from = { ip }) {
  for (let i = 0; i < 5; i++) assert.equal((await runtime.check(make(), from)).response, null);
  return (await runtime.check(make(), from)).response;
}

test("a script gets the puzzle as JSON, and its answer opens the route", async () => {
  const runtime = runtimeWith(), response = await challenged(runtime, () => get("/login"));
  assert.equal(response.status, 429);
  const { challenge } = await response.json();
  assert.equal(challenge.submit, "/.oluso/challenge");
  const answer = solve(challenge.token, challenge.difficulty);
  const { decision, response: passed } = await runtime.check(
    post(challenge.submit, JSON.stringify({ token: challenge.token, answer })), { ip });
  assert.equal(decision, null);
  assert.equal(passed.status, 200);
  assert.match(passed.headers.get("set-cookie"), /^oluso_pass=v1\..*; Secure$/);
  assert.equal((await runtime.check(get("/login", { Cookie: cookieOf(passed) }), { ip })).response, null);
  assert.equal((await runtime.check(get("/login"), { ip })).response.status, 429);
});

test("a browser loading a page gets the page, under a policy that lets only its own script run", async () => {
  const runtime = runtimeWith(), navigation = { "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document" };
  const response = await challenged(runtime, () => get("/login", navigation));
  assert.equal(response.status, 429);
  assert.match(response.headers.get("content-type"), /^text\/html/);
  const [, nonce] = /script-src 'nonce-([\w-]+)'/.exec(response.headers.get("content-security-policy"));
  const html = await response.text();
  assert.ok(html.includes(`<script nonce="${nonce}">`));
  assert.match(html, /<small>Reference ol_[0-9a-f]{12}<\/small>/);
});

test("the challenge path answers on its own for an adapter that routes it", async () => {
  const runtime = runtimeWith(), path = "/.oluso/challenge";
  assert.equal(runtime.isChallengePath(get(path)), true);
  assert.equal(runtime.isChallengePath(get("/%2eoluso/challenge?x=1")), true);
  assert.equal(runtime.isChallengePath(get("/login")), false);
  assert.equal(runtimeWith({ CHALLENGE_SECRET: null }).isChallengePath(get(path)), false);
  const fresh = await runtime.challengeEndpoint(get(path), { ip, prefix: "/shop" });
  assert.deepEqual([fresh.status, (await fresh.json()).challenge.submit], [200, "/shop/.oluso/challenge"]);
  for (const body of ["{}", "[]", "not json", '{"token": 5}', `{"token": "${"x".repeat(3000)}"}`]) {
    const refused = await runtime.challengeEndpoint(post(path, body), { ip });
    assert.equal(refused.status, 403);
    assert.ok((await refused.json()).challenge.token);
  }
  const wrong = await runtime.challengeEndpoint(new Request(SITE + path, { method: "PUT" }), { ip });
  assert.deepEqual([wrong.status, wrong.headers.get("allow")], [405, "GET, POST"]);
});

test("a provider's widget is answered through the runtime, with the secret from the settings", async () => {
  const provider = { name: "turnstile", site_key: "site-key", hosts: ["shop.example.com"] };
  let challenge, sent;
  const runtime = runtimeWith({ POLICY: { ...POLICY, challenge: { provider } },
    PROVIDER_SECRETS: { turnstile: "a-provider-secret" } }, { fetch: async (url, { body }) => {
    sent = new URLSearchParams(body);
    return Response.json({ success: true, hostname: "shop.example.com", action: challenge.provider.action,
      cdata: challenge.provider.cdata });
  } });
  ({ challenge } = await (await challenged(runtime, () => get("/login"))).json());
  const { response } = await runtime.check(post(challenge.submit,
    JSON.stringify({ token: challenge.token, provider_token: "t".repeat(2000) })), { ip });
  assert.equal(response.status, 200);
  assert.equal(sent.get("secret"), "a-provider-secret");
  assert.equal((await runtime.check(get("/login", { Cookie: cookieOf(response) }), { ip })).response, null);
});

// When Oluso itself fails

class BrokenStore {
  calls = 0;
  broken = true;
  inner = new MemoryStore();

  async run(ops, now) {
    this.calls++;
    if (this.broken) throw new Error("connection refused");
    return this.inner.run(ops, now);
  }
}

test("a store that's down lets requests through, and after three failures is left alone for a while", async () => {
  let now = NOW;
  const store = new BrokenStore(), runtime = runtimeWith({}, { store, clock: () => now });
  for (let i = 0; i < 5; i++) {
    const { decision, response } = await runtime.check(get("/"), { ip });
    assert.deepEqual([decision, response], [null, null]);
  }
  assert.equal(store.calls, 3);
  store.broken = false;
  now += 6;
  assert.equal((await runtime.check(get(ATTACK), { ip })).response.status, 403);
  assert.match(logged.join("\n"), /judging requests on what they carry alone for 5 seconds/);
});

test("while the store is down, a request that earns a block on what it carries is still blocked", async () => {
  let now = NOW;
  const store = new BrokenStore(), runtime = runtimeWith({}, { store, clock: () => now });
  const first = await runtime.check(get(ATTACK), { ip });
  assert.deepEqual([first.decision.verdict, first.decision.limits, first.response.status], ["block", [], 403]);
  assert.ok(first.decision.notes.includes(ALONE_NOTE));
  assert.match(logged.join("\n"), /the store failed; judging this request on what it carries alone/);
  assert.equal((await runtime.check(get("/.env"), { ip })).decision, null); // a challenge waits for the store
  await runtime.check(get("/"), { ip }); // the third failure starts the rest
  const calls = store.calls, resting = await runtime.check(get(ATTACK), { ip });
  assert.equal(resting.response.status, 403);
  assert.equal((await runtime.check(get("/"), { ip })).decision, null);
  assert.equal(store.calls, calls);
});

test("while the store is down, a block on content stands when a limit trips too", async () => {
  // With probe_limit 1, the attack's first try also trips the probe limit.
  const runtime = runtimeWith({ POLICY: { ...POLICY, probe_limit: 1 } }, { store: new BrokenStore() });
  const { decision, response } = await runtime.check(get(ATTACK), { ip });
  assert.deepEqual([decision.verdict, decision.limits, response.status], ["block", ["probe-limit"], 403]);
});

test("with FAIL_OPEN off, a failure is the caller's to handle, and one bad request never rests Oluso", async () => {
  const closed = runtimeWith({ FAIL_OPEN: false }, { store: new BrokenStore() });
  await assert.rejects(closed.check(get("/"), { ip }), { name: "StoreUnavailable" });

  const runtime = runtimeWith({ KEY_PROVIDER: () => { throw new Error("no database"); } });
  for (let i = 0; i < 5; i++) {
    const { req, decision, response } = await runtime.check(get("/"), { ip });
    assert.ok(req instanceof OlusoRequest);
    assert.deepEqual([decision, response], [null, null]);
    await runtime.record(req, decision, 200);
  }
  assert.equal(await runtime.check(await runtime.read(get("/"), { ip })).then((d) => d.verdict), "allow");
});

test("recording never throws, and an event is one line of JSON without the query or a person's data", async () => {
  const store = new BrokenStore();
  store.broken = false;
  const runtime = runtimeWith({ LOG_EVENTS: true }, { store });
  const request = post("/login?email=ann@example.com", '{"email": "ann@example.com"}');
  const { req, decision } = await runtime.check(request, { ip });
  store.broken = true;
  await runtime.record(req, decision, 401);
  assert.match(logged.join("\n"), /couldn't record the outcome/);
  store.broken = false;
  logged = [];
  await runtime.check(get(ATTACK), { ip });
  assert.equal(logged.length, 1);
  const event = JSON.parse(logged[0].slice("oluso ".length));
  assert.deepEqual([event.verdict, event.path, event.ip], ["block", "/", ip]);
  assert.ok(!logged[0].includes("UNION"));
});

test("a request from the web takes the store calls its decision does, and nothing more", async () => {
  const store = new CountingStore(), runtime = runtimeWith({}, { store });
  const { req, decision } = await runtime.check(post("/login", '{"email": "ann@example.com"}'), { ip });
  assert.equal(store.batches.length, 1);
  await runtime.record(req, decision, 401);
  assert.equal(store.batches.length, 2);
});
