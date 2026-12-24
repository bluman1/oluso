// How often the engine calls its store, which is a round trip each at the edge, and what the memory store keeps.
import assert from "node:assert/strict";
import { test } from "node:test";
import { Engine, flagRank, MemoryStore, Request, solve } from "../src/engine/index.js";
import { requestSignals } from "../src/engine/signals.js";
import { browserRequest, CountingStore, policy, rulepack, SECRET } from "./engine-helpers.js";

const NOW = 1_797_900_000;

function engineOn(fields, options = {}) {
  const store = new CountingStore();
  return { store, engine: new Engine(policy(fields), rulepack, { store, clock: () => NOW, ...options }) };
}

const calls = async (store, work) => {
  store.batches.length = 0;
  const result = await work();
  return [store.batches.length, result];
};

const LOGIN = { routes: [{ name: "login", path_prefix: "/login", action: "login" }] };

test("an allowed request takes one call, however many limits count it", async () => {
  const { store, engine } = engineOn({ ...LOGIN, actions: { login: { limits: [
    { name: "a", by: "ip", max: 50, window: 60 }, { name: "b", by: "fingerprint", max: 50, window: 60 },
    { name: "c", by: "ip", distinct: "target", max: 50, window: 60 },
    { name: "d", by: "ip", outcome: "failure", max: 50, window: 60, min_failure_ratio: 0.5 }] } } });
  const [made, decision] = await calls(store, () => engine.decide(browserRequest({ path: "/login" }), { target: "a" }));
  assert.equal(decision.verdict, "allow");
  assert.equal(made, 1);
  assert.ok(store.batches[0].length > 4);
});

test("a stopped request takes one call, or two when it leaves a flag", async () => {
  const { store, engine } = engineOn({ probe_limit: 2 }), attack = browserRequest({ query: "id=1 UNION SELECT 1,2--" });
  for (const expected of [1, 2]) {
    const [made, decision] = await calls(store, () => engine.decide(attack));
    assert.deepEqual([made, decision.verdict], [expected, "block"]);
  }
});

test("only a milder flag on the address of a sender past probe_limit takes a third", async () => {
  const { store, engine } = engineOn({ address_flag_verdict: "challenge", probe_limit: 2 });
  const made = [];
  for (let i = 0; i < 3; i++) {
    made.push((await calls(store, () => engine.decide(browserRequest({ query: "id=1 UNION SELECT 1,2--" }))))[0]);
  }
  assert.ok(Math.max(...made) === 3, `made ${made}`);
});

test("a request from a trusted network takes none", async () => {
  const { store, engine } = engineOn({ trusted_networks: ["192.0.2.0/24"] });
  const [made, decision] = await calls(store, () => engine.decide(browserRequest()));
  assert.deepEqual([made, decision.kind], [0, "trusted"]);
  assert.equal((await calls(store, () => engine.recordOutcome(browserRequest(), decision, 404)))[0], 0);
});

test("recording takes one call, or none when nothing counts the answer", async () => {
  const { store, engine } = engineOn({ ...LOGIN, actions: { login: { limits: [
    { name: "failed", by: "ip", outcome: "failure", max: 5, window: 60 }] } } });
  const req = browserRequest({ method: "POST", path: "/login" }), decision = await engine.decide(req);
  assert.equal((await calls(store, () => engine.recordOutcome(req, decision, 401)))[0], 1);
  assert.equal((await calls(store, () => engine.recordOutcome(req, decision, 200)))[0], 0);
});

test("a puzzle takes one call to issue and two to answer, and its pass is spent inside decide's", async () => {
  const { store, engine } = engineOn({ challenge: { difficulty: 8 }, ...LOGIN, actions: { login: {
    limits: [{ name: "many", by: "ip", max: 1, window: 60, verdict: "challenge", passable: true }] } } },
  { challenge_secret: SECRET });
  const req = browserRequest({ path: "/login" });
  await engine.decide(req);
  assert.equal((await engine.decide(req)).verdict, "challenge");
  const [issued, puzzle] = await calls(store, () => engine.issueChallenge(req));
  const answer = solve(puzzle.token, puzzle.difficulty);
  const [answered, pass] = await calls(store, () => engine.submitChallenge(req, puzzle.token, { answer }));
  assert.deepEqual([issued, answered], [1, 2]);
  const carrying = browserRequest({ path: "/login", headers: { Cookie: `oluso_pass=${pass}` } });
  const [made, decision] = await calls(store, () => engine.decide(carrying));
  assert.equal(decision.verdict, "allow");
  assert.ok(made <= 2);
});

/** A store that answers late, so calls made together overlap as they do over a network. */
class SlowStore extends MemoryStore {
  async run(ops, now) {
    const results = await super.run(ops, now);
    await new Promise((resolve) => { setTimeout(resolve, 2); });
    return results;
  }
}

test("requests that arrive together can't get more than a limit allows", async () => {
  const engine = new Engine(policy({ ...LOGIN, actions: { login: {
    limits: [{ name: "many", by: "ip", max: 5, window: 60, verdict: "block" }] } } }), rulepack,
  { store: new SlowStore(), clock: () => NOW });
  const req = browserRequest({ path: "/login" });
  const decisions = await Promise.all(Array.from({ length: 20 }, () => engine.decide(req)));
  assert.equal(decisions.filter((d) => d.verdict === "allow").length, 5);
});

test("a pass opens no more requests than it has uses, even when they arrive together", async () => {
  const fields = { challenge: { difficulty: 8, max_uses: 3 }, ...LOGIN, actions: { login: {
    limits: [{ name: "many", by: "ip", max: 1, window: 60, verdict: "challenge", passable: true }] } } };
  const engine = new Engine(policy(fields), rulepack,
    { store: new SlowStore(), clock: () => NOW, challenge_secret: SECRET });
  const req = browserRequest({ path: "/login" });
  await engine.decide(req);
  const puzzle = await engine.issueChallenge(req);
  const pass = await engine.submitChallenge(req, puzzle.token, { answer: solve(puzzle.token, puzzle.difficulty) });
  const carrying = browserRequest({ path: "/login", headers: { Cookie: `oluso_pass=${pass}` } });
  const decisions = await Promise.all(Array.from({ length: 10 }, () => engine.decide(carrying)));
  const allowed = decisions.filter((d) => d.verdict === "allow").length;
  assert.ok(allowed >= 1 && allowed <= 3, `${allowed} got through`);
});

test("one puzzle earns one pass, even when its answer is sent many times at once", async () => {
  const engine = new Engine(policy({ challenge: { difficulty: 8 } }), rulepack,
    { store: new SlowStore(), clock: () => NOW, challenge_secret: SECRET });
  const req = browserRequest(), { token, difficulty } = await engine.issueChallenge(req);
  const answer = solve(token, difficulty);
  const passes = await Promise.all(Array.from({ length: 8 }, () => engine.submitChallenge(req, token, { answer })));
  assert.equal(passes.filter(Boolean).length, 1);
});

test("a store that answers with the wrong number of results is an error, not a decision", async () => {
  const engine = new Engine(policy({ global_limits: [{ name: "a", by: "ip", max: 5, window: 60 }] }), rulepack,
    { store: { run: async () => [] }, clock: () => NOW });
  await assert.rejects(engine.decide(browserRequest()), /results/);
});

test("half of a surrogate pair in a header, a path, or a target doesn't break a check", async () => {
  const { engine } = engineOn({ ...LOGIN, session_keys: ["sid"], actions: { login: {
    limits: [{ name: "t", by: "target", max: 5, window: 60 }] } } });
  const req = Request.build("GET", "shop.example.com", "/login\ud800",
    { "User-Agent": "a\udc00b", Cookie: "sid=\ud800" }, { ip: "192.0.2.1", query: "q=\ud800" });
  assert.equal(req.user_agent, "a?b");
  const decision = await engine.decide(req, { target: "\ud800" });
  assert.match(decision.target_hash, /^[0-9a-f]{20}$/);
});

test("a body in bytes is read as UTF-8, as the adapters read it, and gets the body checks", () => {
  const utf8 = new TextEncoder().encode("caf\u00e9");
  for (const body of [utf8, utf8.buffer, Buffer.from(utf8)]) {
    assert.equal(Request.build("POST", "a.example.com", "/", {}, { body }).body, "caf\u00e9");
  }
  assert.equal(Request.build("POST", "a.example.com", "/", {}, { body: new Uint8Array([97, 255, 98]) }).body,
    "a\ufffdb");
  assert.equal(Request.build("POST", "a.example.com", "/", {}, { body: new Uint8Array([0xef, 0xbb, 0xbf, 97]) }).body,
    "\ufeffa"); // Python's bytes.decode keeps a byte order mark
  const req = browserRequest({ method: "POST", path: "/api/auth/login",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new TextEncoder().encode("username=admin&password=%27+or+1%3D1--") });
  assert.ok(requestSignals(req, rulepack).some((s) => s.key === "sql_injection"));
});

test("a salt or secret is text or bytes, and both give the same hashes", async () => {
  const bytes = new TextEncoder().encode(SECRET), seen = [];
  for (const salt of [SECRET, bytes, Buffer.from(bytes)]) {
    const { engine } = engineOn(LOGIN, { target_salt: salt, challenge_secret: salt, random: (n) => new Uint8Array(n) });
    const req = browserRequest({ path: "/login" });
    seen.push([(await engine.decide(req, { target: "ann" })).target_hash, (await engine.issueChallenge(req)).token]);
  }
  assert.deepEqual(seen[1], seen[0]);
  assert.deepEqual(seen[2], seen[0]);
});

// The memory store

test("a flood of keys used once can't push out an active counter or a flag", async () => {
  const store = new MemoryStore({ max_keys: 100 });
  await store.run([["flag", "caught", 3600, "block|decoy"], ["hit", "active", 3600], ["hit", "active", 3600]], NOW);
  for (let i = 0; i < 1000; i++) {
    await store.run([["hit", `h${i}`, 3600], ["add", `s${i}`, "m", 3600], ["reason", `f${i}`]], NOW);
  }
  assert.deepEqual(await store.run([["reason", "caught"], ["count", "active", 3600]], NOW), ["block|decoy", 2]);
  assert.ok(store.hits.size <= 100 && store.sets.size <= 100);
});

test("a flag gets stronger or lasts longer, and never the reverse", async () => {
  const store = new MemoryStore(), reason = async (at) => (await store.run([["reason", "k"]], at))[0];
  await store.run([["flag", "k", 100, "block|a"], ["flag", "k", 900, "challenge|b"]], NOW);
  assert.equal(await reason(NOW + 99), "block|a");
  assert.equal(await reason(NOW + 100), null);
  const later = NOW + 200;
  await store.run([["flag", "k", 100, "challenge|b|passable"], ["flag", "k", 50, "challenge|c"]], later);
  assert.equal(await reason(later), "challenge|c");
  assert.deepEqual(["block|x", "hold|x", "challenge|x", "challenge|x|passable", "x"].map(flagRank), [6, 4, 2, 1, 0]);
});

test("a window leaves out what's exactly as old as it, and an unknown operation is an error", async () => {
  const store = new MemoryStore();
  const reads = [["count", "k", 60], ["members", "s", 60], ["names", "s", 60]];
  await store.run([["hit", "k", 60], ["add", "s", "m", 60]], NOW);
  assert.deepEqual(await store.run(reads, NOW + 59), [1, 1, ["m"]]);
  assert.deepEqual(await store.run(reads, NOW + 60), [0, 0, []]);
  await assert.rejects(store.run([["drop", "k"]], NOW), /drop/);
});
