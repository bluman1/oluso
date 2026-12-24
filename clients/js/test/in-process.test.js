// Every adapter with the engine in the same process, given `runtime` in place of a sidecar's address.
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import http from "node:http";
import path from "node:path";
import { test } from "node:test";
import { Oluso } from "../src/client.js";
import { cloudflareEdge, withOluso as withOlusoWorker, workerSettings } from "../src/cloudflare/worker.js";
import { MemoryStore, Runtime } from "../src/engine/index.js";
import oluso from "../src/express.js";
import olusoFastify from "../src/fastify.js";
import { guard, stateOf } from "../src/fetch.js";
import { withOluso } from "../src/http.js";
import { olusoProxy, olusoRoute } from "../src/next.js";
import { BROWSER } from "./engine-helpers.js";

const POLICY = {
  version: "in-process-test", mode: "enforce",
  routes: [{ name: "sign-in", path_prefix: "/login", methods: ["POST"], action: "login" },
           { name: "old-admin", path_prefix: "/admin-old/", decoy: true }],
  actions: { login: { limits: [{ name: "login-failures", by: "ip", outcome: "failure", max: 3, window: 900,
                                 verdict: "challenge" }] } },
};
const SECRET = "a test secret of enough length";
const IP = "203.0.113.9";

const KEYED = { ...POLICY, keys: { card: {} },
  routes: [...POLICY.routes, { name: "pay", path_prefix: "/pay", methods: ["POST"], action: "pay" },
           { name: "hooks", path_prefix: "/webhooks/new", action: "hooks" }],
  actions: { ...POLICY.actions, hooks: { min_trust: 3 },
             pay: { limits: [{ name: "declines", by: "card", outcome: "failure", max: 2, window: 600,
                               verdict: "block" }] } } };

class DownStore extends MemoryStore {
  async run() { throw new Error("the store is down"); }
}

const runtime = (settings = {}) =>
  new Runtime({ POLICY, LOG_EVENTS: false, ...settings }, { store: new MemoryStore() });
const request = (path, { method = "GET", headers = {}, body } = {}) =>
  new Request(`https://shop.example.com${path}`, { method, headers: { ...BROWSER, ...headers }, body });
const signIn = () => request("/login", { method: "POST", body: '{"username": "ada"}',
                                        headers: { "Content-Type": "application/json" } });
const described = (path, fields = {}) => ({
  method: "GET", url: path, host: "shop.example.com", clientIp: IP, headers: Object.entries(BROWSER), ...fields });

test("the client asks the runtime, and sends what it says to send", async () => {
  const oluso = new Oluso({ runtime: runtime() });
  const allowed = await oluso.check(described("/"));
  assert.deepEqual([allowed.verdict, allowed.stop, allowed.record], ["allow", false, true]);
  assert.match(allowed.reference, /^ol_[0-9a-f]{12}$/);
  const decoy = await oluso.check(described("/admin-old/users"));
  assert.deepEqual([decoy.verdict, decoy.stop, decoy.answer.status], ["block", true, 403]);
  assert.match(decoy.answer.body, /Blocked/);
  assert.equal((await oluso.check(described("/"))).verdict, "block", "a decoy flags its sender");
});

test("failures the app reports count toward the policy's limits", async () => {
  const oluso = new Oluso({ runtime: runtime() });
  const login = () => described("/login", { method: "POST", headers: [...Object.entries(BROWSER),
    ["Content-Type", "application/json"]], body: '{"username": "ada"}' });
  let stopped = null;
  for (let i = 0; i < 6 && !stopped; i++) {
    const state = await oluso.inspect(null, login());
    if (state.decision.stop) stopped = i;
    else assert.equal(await oluso.finish(state, 401), true);
  }
  assert.equal(stopped, 3, "the fourth sign-in after three failures is stopped");
});

test("record takes the decision check returned, once", async () => {
  const errors = [];
  const oluso = new Oluso({ runtime: runtime(), onError: (error) => errors.push(error.kind) });
  const decision = await oluso.check(described("/"));
  assert.equal(await oluso.record(decision.reference, { status: 200 }), false);
  assert.deepEqual(errors, ["request"]);
  assert.equal(await oluso.record(decision, { status: 200 }), true);
  assert.equal(await oluso.record(decision, { status: 200 }), false);
  const odd = { toString() { throw new Error("no name"); } };
  const next = await oluso.check(described("/"));
  assert.equal(await oluso.record(next, { status: 200, outcome: odd }), false, "a bad outcome never throws");
  assert.deepEqual(errors, ["request", "engine"]);
});

test("a request the engine can't take fails open, or with a 503 when failOpen is off", async () => {
  const errors = [];
  const open = new Oluso({ runtime: runtime(), onError: (error) => errors.push(error.kind) });
  assert.deepEqual(await open.check(described("/", { clientIp: "" })),
    { reference: null, verdict: null, enforced: false, stop: false, record: false, answer: null });
  const shut = new Oluso({ runtime: runtime({ FAIL_OPEN: false }), onError: () => {} });
  assert.equal((await shut.check(described("/", { clientIp: "not an address" }))).answer.status, 503);
  assert.deepEqual(errors, ["request"]);
  const down = new Oluso({ runtime: new Runtime({ POLICY, LOG_EVENTS: false, FAIL_OPEN: false },
    { store: new DownStore() }), onError: (error) => errors.push(error.kind) });
  assert.equal((await down.check(described("/"))).answer.status, 503, "the runtime's FAIL_OPEN holds");
  assert.deepEqual(errors, ["request", "engine"]);
});

test("the client takes FAIL_OPEN and the outcome header from the runtime, and refuses options that disagree",
     async () => {
  assert.throws(() => new Oluso({ runtime: runtime(), outcomeHeader: "X-Other" }), /OUTCOME_HEADER/);
  assert.throws(() => new Oluso({ runtime: runtime(), failOpen: false }), /FAIL_OPEN/);
  assert.doesNotThrow(() => new Oluso({ runtime: runtime(), outcomeHeader: "x-oluso-outcome", failOpen: true }));
  const later = [];
  const handler = guard(async () => new Response("no", { headers: { "X-Login-Result": "failure" } }),
    { runtime: runtime({ OUTCOME_HEADER: "X-Login-Result" }), clientIp: () => IP, waitUntil: (p) => later.push(p) });
  for (let i = 0; i < 3; i++) assert.equal((await handler(signIn())).headers.get("x-login-result"), null);
  await Promise.all(later);
  assert.equal((await handler(signIn())).status, 429);
  const none = guard(async () => new Response("ok", { headers: { "X-Oluso-Outcome": "failure" } }),
    { runtime: runtime({ OUTCOME_HEADER: "" }), clientIp: () => IP });
  const response = await none(signIn());
  assert.deepEqual([response.status, response.headers.get("x-oluso-outcome")], [200, "failure"],
    "with no outcome header, the response goes as the app sent it");
});

test("guard: KEY_PROVIDER and TRUST_PROVIDER get the request guard got", async () => {
  const asked = [];
  const rt = new Runtime({ POLICY: KEYED, LOG_EVENTS: false,
    KEY_PROVIDER: async (req) => { asked.push(["keys", req]); return { card: req.headers.get("x-card") }; },
    TRUST_PROVIDER: async (req) => {
      asked.push(["trust", req]);
      return req.headers.get("cookie") === "user=ann" ? { approved: true } : null;
    } }, { store: new MemoryStore() });
  const later = [];
  const declined = () => new Response("declined", { status: 402, headers: { "X-Oluso-Outcome": "failure" } });
  const handler = guard(async () => declined(), { runtime: rt, clientIp: () => IP, waitUntil: (p) => later.push(p) });
  const pay = (card) => request("/pay", { method: "POST", body: "{}",
                                         headers: { "Content-Type": "application/json", "X-Card": card } });
  const first = pay("f1");
  assert.equal((await handler(first)).status, 402);
  assert.ok(asked.some(([kind, req]) => kind === "keys" && req === first), "KEY_PROVIDER got guard's Request");
  assert.equal((await handler(pay("f1"))).status, 402);
  await Promise.all(later);
  assert.equal((await handler(pay("f1"))).status, 403, "two declines on one card stop the card");
  assert.equal((await handler(pay("f2"))).status, 402, "another card from the same address goes on");
  assert.deepEqual(asked.filter(([kind]) => kind === "trust"), [], "TRUST_PROVIDER is asked only when needed");
  const hooks = guard(async () => new Response("ok"), { runtime: rt, clientIp: () => IP });
  const ann = request("/webhooks/new", { headers: { Cookie: "user=ann" } });
  assert.equal((await hooks(ann)).status, 200);
  assert.notEqual((await hooks(request("/webhooks/new"))).status, 200);
  const trusted = asked.filter(([kind]) => kind === "trust");
  assert.equal(trusted.length, 2);
  assert.equal(trusted[0][1], ann, "TRUST_PROVIDER got guard's Request");
  const told = new Oluso({ runtime: rt, account: () => ({ approved: true }) });
  assert.equal((await told.inspect(request("/webhooks/new"), described("/webhooks/new"))).decision.verdict, "allow");
  assert.equal(asked.filter(([kind]) => kind === "trust").length, 2, "an account hook's answer stands");
});

test("the challenge path is answered by the runtime", async () => {
  const oluso = new Oluso({ runtime: runtime({ CHALLENGE_SECRET: SECRET }) });
  const decision = await oluso.check(described("/.oluso/challenge"));
  assert.deepEqual([decision.stop, decision.answer.status], [true, 200]);
  assert.ok(JSON.parse(decision.answer.body).challenge.token);
});

test("maxBody follows the runtime's MAX_BODY, and a bigger body is unread", async () => {
  const oluso = new Oluso({ runtime: runtime({ MAX_BODY: 64 }) });
  assert.equal(oluso.options.maxBody, 64);
  const state = await oluso.inspect(null, described("/login", { method: "POST", body: "x".repeat(65) }));
  assert.equal(state.decision.stop, false);
  assert.equal(new Oluso({ runtime: runtime({ MAX_BODY: 64 }), maxBody: 10 }).options.maxBody, 10);
});

test("guard: the handler runs, its outcome header counts and never leaves", async () => {
  const later = [];
  const handler = guard(async (req, extra) => {
    assert.equal(extra, "rest");
    assert.equal(await req.text(), '{"username": "ada"}', "the handler still reads the body");
    return new Response("no", { status: 200, headers: { "X-Oluso-Outcome": "failure", "X-Kept": "yes" } });
  }, { runtime: runtime(), clientIp: () => IP, waitUntil: (promise, extra) => later.push([promise, extra]) });
  const login = () => request("/login", { method: "POST", body: '{"username": "ada"}',
                                         headers: { "Content-Type": "application/json" } });
  for (let i = 0; i < 3; i++) {
    const response = await handler(login(), "rest");
    assert.deepEqual([response.status, response.headers.get("x-oluso-outcome"), response.headers.get("x-kept")],
      [200, null, "yes"]);
  }
  assert.deepEqual(await Promise.all(later.map(([promise]) => promise)), [true, true, true]);
  assert.ok(later.every(([, extra]) => extra === "rest"));
  assert.equal((await handler(login(), "rest")).status, 429);
});

test("guard: stateOf lets a handler name the outcome, and a throw counts as a 500", async () => {
  const later = [];
  let seen;
  const handler = guard(async (req) => {
    seen = stateOf(req);
    if (req.headers.get("x-throw")) throw new Error("the app failed");
    seen.setOutcome("failure");
    return new Response("ok");
  }, { runtime: runtime(), clientIp: () => IP, waitUntil: (promise) => later.push(promise) });
  await handler(request("/login", { method: "POST" }));
  assert.equal(seen.verdict, "allow");
  await assert.rejects(handler(request("/login", { method: "POST", headers: { "X-Throw": "1" } })), /the app failed/);
  assert.equal(later.length, 2);
  assert.equal(stateOf(request("/")), undefined);
});

test("guard: a clientIp function that throws lets the request through as a failed check", async () => {
  const errors = [];
  const handler = guard(() => new Response("ok"), {
    runtime: runtime(), clientIp: () => { throw new Error("no address"); }, onError: (e) => errors.push(e.kind) });
  assert.equal((await handler(request("/admin-old/"))).status, 200);
  assert.deepEqual(errors, ["hook"]);
});

test("guard: hooks get the handler's other arguments, as Netlify's context", async () => {
  const seen = [];
  const context = { ip: IP, geo: { country: { code: "BR" } }, waitUntil: (promise) => seen.push(["wait", promise]) };
  const handler = guard(() => new Response("ok"), {
    runtime: runtime(), clientIp: (request, given) => given.ip, waitUntil: (promise, given) => given.waitUntil(promise),
    edge: (request, details, given) => {
      seen.push(["edge", given === context]);
      return { country: given.geo.country.code };
    },
    action: (request, details, given) => { seen.push(["action", given === context]); return null; } });
  assert.equal((await handler(request("/"), context)).status, 200);
  assert.deepEqual(seen.filter(([kind]) => kind !== "wait").sort(), [["action", true], ["edge", true]]);
  assert.equal(seen.filter(([kind]) => kind === "wait").length, 1);
});

test("Next.js: the proxy and the route handler run the engine in the process", async () => {
  const rt = runtime(), scheduled = [];
  const proxy = olusoProxy({ runtime: rt, clientIp: () => IP });
  assert.equal(await proxy(request("/")), undefined);
  const route = olusoRoute({ runtime: rt, clientIp: () => "203.0.113.20", after: (task) => scheduled.push(task) })(
    async (req, context, oluso) => {
      oluso.setOutcome("failure");
      return Response.json({ ok: false, context });
    });
  for (let i = 0; i < 3; i++) assert.equal((await route(request("/login", { method: "POST" }), "ctx")).status, 200);
  assert.deepEqual(await Promise.all(scheduled.map((task) => task())), [true, true, true]);
  assert.equal((await route(request("/login", { method: "POST" }), "ctx")).status, 429);
  assert.equal((await proxy(request("/admin-old/"))).status, 403);
  const plain = olusoRoute({ runtime: runtime({ OUTCOME_HEADER: "" }), clientIp: () => IP, after: () => {} })(
    async () => new Response("ok", { headers: { "X-Oluso-Outcome": "failure" } }));
  assert.equal((await plain(request("/"), "ctx")).headers.get("x-oluso-outcome"), "failure");
});

test("node:http: the wrapper runs the engine in the process", async () => {
  const listener = (req, res) => {
    res.statusCode = req.url === "/login" ? 401 : 200;
    res.end("ok");
  };
  const server = http.createServer(withOluso(listener, { runtime: runtime(), clientIp: () => IP }));
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const url = `http://127.0.0.1:${server.address().port}`;
  try {
    const statuses = [];
    for (let i = 0; i < 5; i++) {
      statuses.push((await fetch(`${url}/login`, { method: "POST", headers: BROWSER, body: "{}" })).status);
      await new Promise((resolve) => setTimeout(resolve, 20)); // the report goes after the response
    }
    assert.deepEqual(statuses, [401, 401, 401, 429, 429]);
    assert.equal((await fetch(`${url}/admin-old/`, { headers: BROWSER })).status, 403);
  } finally {
    server.close();
  }
});

// The real frameworks, from OLUSO_FRAMEWORKS as in servers.test.js.
const frameworks = process.env.OLUSO_FRAMEWORKS;
const load = (name) => createRequire(path.join(path.resolve(frameworks), "package.json"))(name);

/** Five failed sign-ins and then a decoy, through a server at url. */
async function signInsThenDecoy(url) {
  const statuses = [];
  for (let i = 0; i < 5; i++) {
    statuses.push((await fetch(`${url}/login`, { method: "POST", headers: BROWSER, body: "{}" })).status);
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  return [...statuses, (await fetch(`${url}/admin-old/`, { headers: BROWSER })).status];
}

test("Express: the middleware runs the engine in the process", { skip: !frameworks }, async () => {
  const app = load("express")();
  app.use(oluso({ runtime: runtime() }));
  app.use((req, res) => res.status(req.path === "/login" ? 401 : 200).send("ok"));
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    assert.deepEqual(await signInsThenDecoy(`http://127.0.0.1:${server.address().port}`),
      [401, 401, 401, 429, 429, 403]);
  } finally {
    server.close();
  }
});

test("Fastify: the plugin runs the engine in the process", { skip: !frameworks }, async () => {
  const app = load("fastify")();
  app.register(olusoFastify, { runtime: runtime() });
  app.all("/*", async (request, reply) => reply.code(request.url === "/login" ? 401 : 200).send("ok"));
  const url = await app.listen({ port: 0, host: "127.0.0.1" });
  try {
    assert.deepEqual(await signInsThenDecoy(url), [401, 401, 401, 429, 429, 403]);
  } finally {
    await app.close();
  }
});

test("Workers: settings come from env, and the record waits on ctx.waitUntil", async () => {
  const env = { OLUSO_POLICY: JSON.stringify(POLICY), OLUSO_TARGET_SALT: "salt", OLUSO_CHALLENGE_SECRET: SECRET,
                OLUSO_TURNSTILE_SECRET: "0xturnstile" };
  const settings = workerSettings({ LOG_EVENTS: false, STORE: "memory" }, env);
  assert.deepEqual(settings, { LOG_EVENTS: false, STORE: "memory", POLICY: env.OLUSO_POLICY, TARGET_SALT: "salt",
    CHALLENGE_SECRET: SECRET, PROVIDER_SECRETS: { turnstile: "0xturnstile" } });
  const kept = workerSettings((given) => ({ POLICY, TARGET_SALT: given.OLUSO_TARGET_SALT + "!" }), env);
  assert.equal(kept.TARGET_SALT, "salt!");

  const waits = [];
  const ctx = { waitUntil: (promise) => waits.push(promise) };
  const worker = withOlusoWorker({ kept: true, fetch(req) { return new Response(this.kept ? "kept" : "lost"); } },
    { settings: { LOG_EVENTS: false, STORE: "memory" } });
  assert.equal(worker.kept, true);
  const call = (path) => worker.fetch(request(path, { headers: { "CF-Connecting-IP": IP } }), env, ctx);
  assert.equal(await (await call("/")).text(), "kept");
  assert.equal(waits.length, 1);
  assert.equal((await call("/admin-old/")).status, 403);
  assert.equal((await call("/")).status, 403, "the address that touched the decoy stays blocked");
});

test("Workers: request.cf gives the country, ASN, and scheme", () => {
  const plain = new Request("https://shop.example.com/");
  assert.deepEqual(cloudflareEdge(plain), { country: null, asn: null, scheme: "https" });
  Object.defineProperty(plain, "cf", { value: { country: "KE", asn: 33771 } });
  assert.deepEqual(cloudflareEdge(plain), { country: "KE", asn: 33771, scheme: "https" });
  assert.throws(() => withOlusoWorker({}), /wraps a Worker/);
  assert.throws(() => withOlusoWorker(() => new Response(), { url: "http://127.0.0.1:9180" }), /own runtime/);
});

test("Workers: a typo or a bad policy in settings stops the Worker when it loads", () => {
  // The runtime is made at the first request, so without this a typo would turn every request into a 500 and
  // still deploy. Settings from a function of env can only be checked then.
  const app = () => new Response("app");
  assert.throws(() => withOlusoWorker(app, { settings: { POLICY, STOR: "memory" } }), /unknown Oluso settings: STOR/);
  assert.throws(() => withOlusoWorker(app, { settings: { POLICY: { version: "x", routes: "none" } } }),
    { name: "PolicyError" });
  withOlusoWorker(app, { settings: { STORE: "memory" } }); // the policy can still come from OLUSO_POLICY
  withOlusoWorker(app, { settings: () => ({ STOR: "checked at the first request" }) });
});
