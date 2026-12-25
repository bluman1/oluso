// Several Workers on one Durable Object namespace, each with its own policy and its own site: what one catches the
// others know, and nothing else is shared. tests/test_shared_sites.py has the same tests for the Python engine, and
// cloudflare-shared.test.js runs two Workers in Cloudflare's local runtime.
import assert from "node:assert/strict";
import { test } from "node:test";
import { loadPolicy, Runtime } from "../src/engine/index.js";
import { DurableObjectStore } from "../src/stores/durable-object.js";
import { MemoryStore } from "../src/stores/memory.js";
import { BROWSER } from "./engine-helpers.js";

const HOSTS = ["shop.example.com", "pay.example.com", "blog.example.com", "help.example.com"];
const [SHOP, PAY] = HOSTS;
const SCANNER = "198.51.100.66", VISITOR = "203.0.113.10";
const EVERY_SITE = "@every-site|caught|";
const LISTED = { known_paths: [{ paths: ["/", "/login", "/orders/{id}"] }] };

const policy = (host, fields = {}) => ({
  version: `${host}-1`, mode: "shadow", hosts: [host], caught_elsewhere: {}, session_keys: ["sid"],
  routes: [{ name: "sign-in", path_prefix: "/login", methods: ["POST"], action: "login" },
    { name: "old-admin", path_prefix: "/admin-old", decoy: true }],
  global_limits: [
    { name: "busy", by: "ip", max: 5, window: 600, verdict: "challenge", flag_ttl: 600 },
    { name: "missing", by: "ip", outcome: "not_found", max: 3, window: 600, verdict: "challenge", passable: true }],
  actions: { default: { challenge_at: 60, block_at: 100 }, login: { limits: [
    { name: "failures", by: "target", outcome: "failure", max: 3, window: 900 }] } }, ...fields });

/** A Durable Object binding whose objects keep their state in memory, as OlusoCounters keeps it in SQLite. */
function namespace() {
  const objects = new Map(), keys = new Set();
  return { keys, objects, getByName(name) {
    if (!objects.has(name)) objects.set(name, new MemoryStore());
    return { run: async (ops, now) => {
      for (const [, key] of ops) keys.add(key);
      return objects.get(name).run(ops, now);
    } };
  } };
}

/** A runtime for each site, each with a store of its own on binding(host), as each Worker makes one. */
class Sites {
  constructor(binding, hosts = HOSTS, fields = {}) {
    this.now = 1_800_000_000;
    this.runtimes = new Map(hosts.map((host) => [host, new Runtime({ POLICY: policy(host, fields),
      STORE: new DurableObjectStore(binding(host)), TARGET_SALT: "salt", LOG_EVENTS: false },
    { clock: () => this.now })]));
  }

  async visit(host, path = "/", { status = 200, ip = VISITOR, method = "GET", target = null, cookie } = {}) {
    this.now += 1;
    const { engine } = this.runtimes.get(host);
    const headers = { ...BROWSER, ...(cookie ? { Cookie: cookie } : {}) };
    const req = this.runtimes.get(host).request(method, host, path, "", headers, ip, { scheme: "https" });
    const decision = await engine.decide(req, { target });
    await engine.recordOutcome(req, decision, status);
    return decision;
  }
}

const onOne = (...rest) => {
  const binding = namespace();
  return [new Sites(() => binding, ...rest), binding];
};
const onOneEach = (...rest) => new Sites(namespace, ...rest);
const seen = ({ verdict, score, signals, limits }) => [verdict, score, signals.map((s) => [s.key, s.weight, s.reason]),
  limits];

/** Ordinary visitors on every site. Each comes from an address of its own, except that one person uses every site. */
async function busyDay(sites, hosts = HOSTS) {
  const out = [];
  for (const [n, host] of hosts.entries()) {
    const ip = `203.0.113.${20 + n}`, signIn = { ip, method: "POST", target: "ada@example.com" };
    out.push(await sites.visit(host, "/", { ip }), await sites.visit(host, "/login", { ...signIn, status: 401 }),
      await sites.visit(host, "/login", signIn), await sites.visit(host, "/gone", { ip, status: 404 }),
      await sites.visit(host, "/orders/7", { ip, cookie: "sid=a" }), await sites.visit(host),
      await sites.visit(host, "/orders/8", { cookie: "sid=b" }));
  }
  return out;
}

test("an address caught on one site is caught on the first request to each other", async () => {
  const [sites] = onOne();
  assert.notEqual((await sites.visit(SHOP, "/.env", { status: 404, ip: SCANNER })).verdict, "allow");
  for (const host of HOSTS.slice(1)) {
    const decision = await sites.visit(host, "/", { ip: SCANNER });
    assert.equal(decision.verdict, "challenge");
    assert.deepEqual(decision.signals.map((s) => [s.key, s.reason]),
      [["caught_elsewhere", `caught earlier on ${SHOP}`]]);
  }
});

test("with a namespace each, the same first request gets through", async () => {
  const sites = onOneEach();
  assert.notEqual((await sites.visit(SHOP, "/.env", { status: 404, ip: SCANNER })).verdict, "allow");
  for (const host of HOSTS.slice(1)) {
    assert.deepEqual(seen(await sites.visit(host, "/", { ip: SCANNER })), ["allow", 0, [], []]);
  }
});

test("each site counts its own requests", async () => {
  const [sites] = onOne();
  for (const host of HOSTS) { // 20 requests from one address, and no site has seen more than 5
    for (let i = 0; i < 5; i++) assert.equal((await sites.visit(host)).verdict, "allow");
  }
  assert.deepEqual((await sites.visit(SHOP)).limits, ["busy"]);
  assert.deepEqual((await sites.visit(HOSTS[2])).limits, ["busy"]);
});

test("one site's flag on an address is not a flag on another", async () => {
  const [sites] = onOne();
  assert.equal((await sites.visit(SHOP, "/admin-old", { status: 404, ip: SCANNER })).verdict, "block");
  assert.equal((await sites.visit(SHOP, "/", { ip: SCANNER })).verdict, "block");
  const decision = await sites.visit(PAY, "/", { ip: SCANNER });
  assert.deepEqual([decision.verdict, decision.signals.map((s) => s.key)], ["challenge", ["caught_elsewhere"]]);
});

test("ordinary visitors get the same answers as with a namespace each", async () => {
  const [shared] = onOne(), alone = onOneEach();
  for (const sites of [shared, alone]) { // a scan of the first site, from an address none of the visitors use
    for (const path of ["/.env", "/admin-old", "/wp-config.php"]) {
      await sites.visit(SHOP, path, { status: 404, ip: SCANNER });
    }
  }
  const mine = await busyDay(shared), theirs = await busyDay(alone);
  assert.deepEqual(mine.map(seen), theirs.map(seen));
  assert.deepEqual([...new Set(mine.map((d) => d.verdict))], ["allow"]);
});

test("a path missing from a site's known_paths is a catch for every site, even when the app answers it", async () => {
  // So a list has to have an endpoint before the site ships it. A catch shares what the site decided, and the answer
  // comes later: one customer who uses the new endpoint is challenged on every other site for the ttl.
  for (const [method, status] of [["GET", 200], ["OPTIONS", 204]]) {
    const [sites] = onOne(HOSTS, LISTED), first = await sites.visit(SHOP, "/just-shipped", { method, status });
    assert.deepEqual([first.verdict, first.signals.map((s) => s.key)], ["challenge", ["unknown_path"]]);
    for (const host of HOSTS.slice(1)) {
      const decision = await sites.visit(host);
      assert.deepEqual([decision.verdict, decision.signals.map((s) => s.key)], ["challenge", ["caught_elsewhere"]]);
    }
    assert.equal((await sites.visit(SHOP)).verdict, "allow"); // its own site holds nothing against the address
    assert.equal((await sites.visit(PAY, "/", { ip: "203.0.113.11" })).verdict, "allow");
  }
});

test("paths a site lists mark nobody, whatever the app answers", async () => {
  const [sites] = onOne(HOSTS, LISTED);
  for (const [path, status, method] of [["/orders/7", 200, "GET"], ["/orders/8", 404, "GET"],
    ["/orders/7", 204, "OPTIONS"], ["/login", 401, "POST"]]) {
    assert.deepEqual(seen(await sites.visit(SHOP, path, { status, method })), ["allow", 0, [], []]);
  }
  for (const host of HOSTS.slice(1)) assert.deepEqual(seen(await sites.visit(host)), ["allow", 0, [], []]);
});

test("only a limit that says the address is busy is kept to its site", async () => {
  // One that people can pass, that counts every request, and that flags nobody else at the address. An office trips
  // these by chance, and must not be challenged for a day on every other site.
  for (const [shared, limit] of [
    [false, { by: "ip", passable: true }], [false, { by: "session", passable: true }],
    [false, { by: "session", passable: true, flag_ttl: 600 }], [false, { by: "all", passable: true }],
    [true, { by: "ip", passable: true, flag_ttl: 600 }], [true, { by: "ip" }],
    [true, { by: "session", flag_ttl: 600 }], [true, { by: "ip", passable: true, outcome: "failure" }],
    [true, { by: "session", passable: true, outcome: "failure" }],
    [true, { by: "ip", passable: true, confirmed_by: "bought" }]]) {
    const [sites] = onOne([SHOP, PAY], { mode: "enforce", outcomes: { bought: "success" }, actions: { default: {
      limits: [{ name: "it", max: 2, window: 600, verdict: "challenge", ...limit }] } } });
    const visits = [];
    for (let i = 0; i < 4; i++) visits.push(await sites.visit(SHOP, "/", { status: 401, cookie: "sid=a" }));
    assert.deepEqual([visits[2].verdict, visits[2].limits, visits[3].verdict], ["challenge", ["it"], "challenge"]);
    for (const wait of [30, 3600, 80_000]) {
      sites.now += wait;
      assert.equal((await sites.visit(PAY)).verdict, shared ? "challenge" : "allow", JSON.stringify(limit));
    }
  }
});

test("every key names its site except the mark for a caught address, and all share 16 objects", async () => {
  const [sites, binding] = onOne(), used = new Map();
  for (const host of HOSTS) {
    binding.keys.clear();
    await busyDay(sites, [host]);
    for (const path of ["/.env", "/admin-old", "/items/1"]) {
      await sites.visit(host, path, { status: 404, ip: SCANNER });
    }
    for (let i = 0; i < 8; i++) await sites.visit(host, "/", { ip: "192.0.2.44" });
    const common = [...binding.keys].filter((key) => key.startsWith(EVERY_SITE));
    assert.ok(common.length);
    used.set(host, new Set([...binding.keys].filter((key) => !key.startsWith(EVERY_SITE))));
    for (const key of used.get(host)) assert.ok(key.split("|").slice(0, 2).includes(host), key);
  }
  const all = [...used.values()].flatMap((keys) => [...keys]);
  assert.equal(new Set(all).size, all.length);
  assert.ok(binding.objects.size <= 16, "every Worker names the same 16 objects");
});

test("policies that name no hosts count as one site, and loading them warns", async () => {
  const [sites] = onOne([SHOP, PAY], { hosts: [] });
  for (let i = 0; i < 5; i++) await sites.visit(SHOP);
  assert.deepEqual((await sites.visit(PAY)).limits, ["busy"]); // the shop's five and this one
  assert.ok(loadPolicy(policy(SHOP, { hosts: [] })).warnings().some((w) => w.includes("list each site in hosts")));
  assert.deepEqual(loadPolicy(policy(SHOP)).warnings(), []);
});

test("a shared namespace that fails is a store failure, which a Runtime lets through by default", async () => {
  const broken = { getByName: () => ({ run: async () => { throw new Error("overloaded"); } }) };
  const runtime = new Runtime({ POLICY: policy(PAY), STORE: new DurableObjectStore(broken), LOG_EVENTS: false });
  assert.equal(runtime.conf.FAIL_OPEN, true);
  const result = await runtime.check(new Request(`https://${PAY}/`, { headers: BROWSER }), { ip: VISITOR });
  assert.deepEqual([result.decision, result.response], [null, null]);
});
