// Challenge providers: Turnstile, hCaptcha, and reCAPTCHA checked against a stand-in for their siteverify endpoints.
import assert from "node:assert/strict";
import { after, before, beforeEach, test } from "node:test";
import {
  Engine, Expected, HCaptcha, PASS_COOKIE, PolicyError, Provider, Result, setLogger, solve, Turnstile
} from "../src/engine/index.js";
import { browserRequest, policy, rulepack, SECRET } from "./engine-helpers.js";

const NAMES = ["turnstile", "hcaptcha", "recaptcha_v2", "recaptcha_v3"];
const PROVIDER_SECRET = "a-provider-secret", HOST = "shop.example.com", NOW = 1_797_900_000;

let logged, console_;
before(() => {
  const keep = (...parts) => { logged.push(parts.map(String).join(" ")); };
  console_ = setLogger({ warning: keep, error: keep });
});
after(() => setLogger(console_));
beforeEach(() => { logged = []; });

/** A provider's endpoint. It answers with reply, and keeps the calls it was sent. */
class Siteverify {
  calls = [];
  reply = { success: true };
  status = 200;

  fetch = async (url, init) => {
    this.calls.push({ url: String(url), form: Object.fromEntries(new URLSearchParams(init.body)), init });
    const reply = typeof this.reply === "function" ? await this.reply(init) : this.reply;
    if (reply instanceof Response) return reply;
    return new Response(typeof reply === "string" ? reply : JSON.stringify(reply), { status: this.status });
  };
}

function engineFor(name, fake, { settings = {}, secret = PROVIDER_SECRET, ...options } = {}) {
  return new Engine(policy({ challenge: { difficulty: 8, provider: { name, site_key: "site-key", hosts: [HOST],
    max_checks_per_minute: 1000, max_checks_per_client_minute: 1000, ...settings } } }), rulepack,
  { clock: () => NOW, challenge_secret: SECRET, provider_secrets: { [name]: secret }, fetch: fake.fetch, ...options });
}

/** What the provider says of an answer to this challenge, given on the site itself. */
const good = (name, { provider }, changes = {}) => JSON.parse(JSON.stringify({ success: true, hostname: HOST,
  ...name === "turnstile" && { action: provider.action, cdata: provider.cdata },
  ...name === "recaptcha_v3" && { action: provider.action, score: 0.9 }, ...changes }));

/** The pass earned by one answer, when the provider's reply differs from a good one by changes. */
async function answered(name, changes = {}, options = {}) {
  const fake = new Siteverify(), engine = engineFor(name, fake, options), client = browserRequest();
  const challenge = await engine.issueChallenge(client);
  fake.reply = typeof changes === "function" ? changes : good(name, challenge, changes);
  const pass = await engine.submitChallenge(client, challenge.token, { provider_token: "a-widget-token" });
  return { pass, fake, engine, challenge, client };
}

test("a verified answer earns a pass, and the provider gets the secret, the token, and nothing about the person",
  async () => {
    for (const name of NAMES) {
      const { pass, fake, client } = await answered(name);
      assert.match(pass, /^v1\./, name);
      assert.equal(client.cookies(PASS_COOKIE).length, 0);
      const [{ url, form, init }] = fake.calls;
      assert.equal(new URL(url).protocol, "https:");
      assert.deepEqual(form, { secret: PROVIDER_SECRET, response: "a-widget-token",
        ...name === "hcaptcha" && { sitekey: "site-key" } });
      assert.equal(init.method, "POST");
      assert.notEqual(init.redirect, "follow");
      assert.ok(init.signal instanceof AbortSignal);
    }
    const { fake } = await answered("turnstile", {}, { settings: { send_ip: true } });
    assert.equal(fake.calls[0].form.remoteip, "192.0.2.10");
  });

test("a check and a challenge never call the provider", async () => {
  const fake = new Siteverify(), engine = engineFor("turnstile", fake);
  await engine.decide(browserRequest());
  await engine.issueChallenge(browserRequest());
  assert.equal(fake.calls.length, 0);
});

test("anything but a clear success earns nothing", async () => {
  for (const name of NAMES) {
    for (const changes of [{ success: false, "error-codes": ["timeout-or-duplicate"] }, { success: "true" },
      { success: 1 }, { success: null }, { hostname: "evil.example.net" }, { hostname: "" }, { hostname: null }]) {
      assert.equal((await answered(name, changes)).pass, null, `${name} ${JSON.stringify(changes)}`);
    }
  }
  assert.equal((await answered("turnstile", { action: "login" })).pass, null);
  assert.equal((await answered("turnstile", { cdata: "0".repeat(32) })).pass, null);
  assert.equal((await answered("turnstile", { cdata: null })).pass, null);
  assert.equal((await answered("recaptcha_v3", { action: "login" })).pass, null);
  for (const score of [0.49, null, true, "0.9"]) {
    assert.equal((await answered("recaptcha_v3", { score })).pass, null, `score ${score}`);
  }
  assert.equal((await answered("recaptcha_v2", { score: 0.9 })).pass, null);
  assert.match((await answered("hcaptcha", { hostname: "not-provided" })).pass, /^v1/);
});

test("an error, a redirect, a page, or an oversized answer earns nothing", async () => {
  const replies = {
    "a redirect": () => new Response(null, { status: 302, headers: { Location: "https://example.net/" } }),
    "a page": () => "<html>", "not an object": () => "[true]", "nothing": () => "",
    "an oversized answer": () => JSON.stringify({ success: true, hostname: HOST, pad: "x".repeat(70_000) }),
    "a server error": () => new Response('{"success": true}', { status: 503 }),
    "no connection": () => { throw new TypeError("fetch failed"); },
    "a timeout": () => { throw new DOMException("too slow", "TimeoutError"); } };
  for (const [what, reply] of Object.entries(replies)) {
    const { pass, fake } = await answered("hcaptcha", reply);
    assert.equal(pass, null, what);
    assert.equal(fake.calls.length, 1, what);
  }
});

test("a slow provider is given up on after the policy's timeout", async () => {
  const waiting = ({ signal }) => new Promise((resolve, reject) => {
    signal.addEventListener("abort", () => reject(signal.reason));
  });
  // AbortSignal.timeout doesn't keep Node running by itself, as a server's socket would.
  const awake = setInterval(() => {}, 50), started = Date.now();
  try {
    assert.equal((await answered("turnstile", waiting, { settings: { timeout: 1 } })).pass, null);
  } finally {
    clearInterval(awake);
  }
  assert.ok(Date.now() - started < 4000);
  assert.match(logged.join("\n"), /couldn't reach the provider \(TimeoutError\)/);
});

test("neither the secret nor the token is ever logged or printed", async () => {
  const quoting = ({ body }) => { throw new Error(`could not send ${body}`); };
  await answered("turnstile", quoting);
  await answered("turnstile", { success: false, "error-codes": [PROVIDER_SECRET, "a-widget-token", "bad-request"] });
  await answered("hcaptcha", { hostname: `${PROVIDER_SECRET}.example.net` });
  assert.ok(logged.length >= 3);
  const expected = new Expected({ secret: PROVIDER_SECRET, site_key: "k", hosts: [] });
  for (const text of [...logged, JSON.stringify(expected), Object.keys(expected).join()]) {
    assert.ok(!text.includes(PROVIDER_SECRET) && !text.includes("a-widget-token"), text);
  }
  assert.equal(expected.secret, PROVIDER_SECRET);
});

test("a provider's token is good once, and one Oluso token buys a few calls at most", async () => {
  const { engine, challenge, client, fake } = await answered("hcaptcha");
  const again = await engine.issueChallenge(client);
  const submit = (token, provider_token) => engine.submitChallenge(client, token, { provider_token });
  assert.equal(await submit(challenge.token, "another-token"), null);
  assert.equal(await submit(again.token, "a-widget-token"), null);
  assert.equal(fake.calls.length, 1);
  fake.reply = { success: false };
  for (let i = 0; i < 10; i++) assert.equal(await submit(again.token, `token-${i}`), null);
  assert.equal(fake.calls.length, 6);
});

test("tokens sent at the same moment earn one pass", async () => {
  const fake = new Siteverify(), engine = engineFor("hcaptcha", fake), client = browserRequest();
  fake.reply = { success: true, hostname: HOST };
  const challenges = await Promise.all(Array.from({ length: 6 }, () => engine.issueChallenge(client)));
  const passes = await Promise.all(challenges.map(({ token }) => engine.submitChallenge(client, token,
    { provider_token: "one-token" })));
  assert.equal(passes.filter(Boolean).length, 1);
  assert.equal(fake.calls.length, 1);
});

test("a Turnstile token can't move to another client or challenge, and junk never reaches the provider", async () => {
  const { engine, challenge, client, fake } = await answered("turnstile", { success: false });
  const other = await engine.issueChallenge(client);
  fake.reply = good("turnstile", challenge);
  const submit = (who, token, provider_token) => engine.submitChallenge(who, token, { provider_token });
  assert.equal(await submit(client, other.token, "moved-token"), null);
  const calls = fake.calls.length;
  assert.equal(await submit(browserRequest({ ip: "203.0.113.9" }), challenge.token, "stolen"), null);
  for (const junk of ["", "has space", "caf\u00e9", "x".repeat(2049), 5, ["a"], {}]) {
    assert.equal(await submit(client, challenge.token, junk), null);
  }
  assert.equal(fake.calls.length, calls);
});

test("checks are capped by client, by network, and by how many are open", async () => {
  const count = async (settings, clients) => {
    const fake = new Siteverify(), engine = engineFor("hcaptcha", fake, { settings });
    fake.reply = { success: true, hostname: HOST };
    for (const [i, client] of clients.entries()) {
      const { token } = await engine.issueChallenge(client);
      await engine.submitChallenge(client, token, { provider_token: `t${i}` });
    }
    return fake.calls.length;
  };
  const same = Array.from({ length: 8 }, () => browserRequest());
  const many = [..."abcdefgh"].map((letter) => browserRequest({ headers: { "User-Agent": `app${letter}/1` } }));
  assert.equal(await count({ max_checks_per_client_minute: 3 }, same), 3);
  assert.equal(await count({ max_checks_per_client_minute: 3 }, many), 8);
  assert.equal(await count({ max_checks_per_minute: 5 }, many), 5);
  const unknown = Array.from({ length: 8 }, () => browserRequest({ ip: "" }));
  assert.equal(await count({ max_checks_per_client_minute: 3, max_checks_per_minute: 5 }, unknown), 8);

  // Two may be open, and one network gets half of them.
  const fake = new Siteverify(), engine = engineFor("hcaptcha", fake, { settings: { max_concurrent_checks: 2 } });
  let release;
  const held = new Promise((resolve) => { release = resolve; });
  fake.reply = async () => { await held; return { success: true, hostname: HOST }; };
  const clients = ["192.0.2.1", "192.0.2.1", "198.51.100.1", "203.0.113.1"].map((ip) => browserRequest({ ip }));
  const submit = async (client, i) => engine.submitChallenge(client, (await engine.issueChallenge(client)).token,
    { provider_token: `open-${i}` });
  const open = clients.map(submit);
  await new Promise((resolve) => { setTimeout(resolve, 20); });
  release();
  assert.deepEqual((await Promise.all(open)).map(Boolean), [true, false, true, false]);
  assert.ok(await submit(clients[3], "later"), "a place is given back");
  assert.match(logged.join("\n"), /max_checks_per_client_minute[^]*max_checks_per_minute[^]*max_concurrent_checks/);
});

test("with a provider the puzzle is off, unless allow_puzzle keeps it", async () => {
  const client = browserRequest(), solveOn = async (engine) => {
    const plain = new Engine(policy({ challenge: { difficulty: 8 } }), rulepack,
      { store: engine.store, clock: () => NOW, challenge_secret: SECRET });
    const { token, difficulty } = await plain.issueChallenge(client);
    return engine.submitChallenge(client, token, { answer: solve(token, difficulty) });
  };
  const engine = engineFor("turnstile", new Siteverify());
  assert.ok(!("difficulty" in await engine.issueChallenge(client)));
  assert.equal(await solveOn(engine), null);
  const both = engineFor("turnstile", new Siteverify(), { settings: { allow_puzzle: true } });
  assert.equal((await both.issueChallenge(client)).difficulty, 8);
  assert.match(await solveOn(both), /^v1/);
});

test("a provider with no secret, an unknown one, or a published test secret stops the engine", async () => {
  const fake = new Siteverify(), test_secret = [...new Turnstile().test_secrets][0];
  assert.throws(() => engineFor("turnstile", fake, { provider_secrets: {} }), PolicyError);
  assert.throws(() => engineFor("acme", fake), (error) => error instanceof PolicyError && /acme/.test(error.message));
  assert.throws(() => engineFor("turnstile", fake, { secret: test_secret }), /test secret/);
  const { pass } = await answered("turnstile", { hostname: "example.com", action: null, cdata: null },
    { secret: test_secret, settings: { test_keys: true } });
  assert.match(pass, /^v1/);
  assert.match(logged.join("\n"), /published test secret/);

  const engine = new Engine(policy({}), rulepack, { challenge_secret: SECRET }), running = engine.policy;
  assert.throws(() => engine.swap({ policy: engineFor("turnstile", fake).policy }), PolicyError);
  assert.equal(engine.policy, running);
});

class Acme extends Provider {
  name = "acme";
  script = "https://widgets.example.com/acme.js?key={site_key}";
  csp = { "script-src": ["https://widgets.example.com"] };
  widget = "function (box, options, pass, fail) { acme(box, pass, fail); }";

  async verify(token) {
    if (token === "throws") throw new Error(`the token was ${token}`);
    return { yes: new Result(true), no: new Result(false, "no"), bare: true, lookalike: { ok: true },
      truthy: new Result(1) }[token];
  }
}

test("a business can add a provider, and only a true Result from it earns a pass", async () => {
  for (const given of [Acme, new Acme()]) {
    const engine = engineFor("acme", new Siteverify(), { providers: [given] }), client = browserRequest();
    const submit = async (provider_token) => engine.submitChallenge(client,
      (await engine.issueChallenge(client)).token, { provider_token });
    assert.match(await submit("yes"), /^v1/);
    for (const token of ["no", "bare", "lookalike", "truthy", "nothing", "throws"]) {
      assert.equal(await submit(token), null, token);
    }
  }
  assert.ok(!logged.join("\n").includes("the token was"));
  assert.throws(() => engineFor("acme", new Siteverify(), { providers: [{ name: "acme" }] }), /challenge provider/);
  assert.throws(() => engineFor("hcaptcha", new Siteverify(), { providers: [Provider] }), /challenge provider/);
  assert.ok(new HCaptcha() instanceof Provider);
});
