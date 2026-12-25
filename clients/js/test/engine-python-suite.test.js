// Repeats every engine call the Python tests make, and expects the same answer and the same counters and flags left in
// the store. fixtures/python-suite.json.gz holds the calls; scripts/record-python-suite.py writes it.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { after, before, test } from "node:test";
import { gunzipSync } from "node:zlib";

import {
  Challenges, Decision, Engine, loadPolicy, loadRulepack, MemoryStore, PolicyError, Request, RulepackError, Result,
  setLogger, Signal
} from "../src/engine/index.js";
import { requestSignals } from "../src/engine/signals.js";
import { bytesOfHex, plain } from "./engine-helpers.js";

const recorded = JSON.parse(gunzipSync(readFileSync(new URL("fixtures/python-suite.json.gz", import.meta.url))));
const packs = recorded.packs.map(([text]) => () => loadRulepack(text));
const policies = recorded.policies.map((text) => () => loadPolicy(text));
const once = (makers) => (i) => (typeof makers[i] === "function" ? makers[i] = makers[i]() : makers[i]);
const pack = once(packs), policy = once(policies), request = (i) => new Request(recorded.requests[i]);

const realNow = Date.now, logger = setLogger({ warning() {}, error() {} });
let now = 0;
before(() => { Date.now = () => (now ? now * 1000 : realNow()); });
after(() => { Date.now = realNow; setLogger(logger); });

test("a rule pack gets the label and digest Python gives it", () => {
  recorded.packs.forEach(([text, label, digest], i) => {
    assert.deepEqual([pack(i).label, pack(i).digest], [label, digest], text ?? "the default pack");
  });
});

test("a policy or rule pack Python refuses is refused, with the same message", () => {
  for (const [kind, text, message] of recorded.refusals) {
    const [load, Kind] = kind === "policy" ? [loadPolicy, PolicyError] : [loadRulepack, RulepackError];
    assert.throws(() => load(text), (error) => {
      assert.ok(error instanceof Kind, `${text}: ${error.stack}`);
      assert.equal(error.message, message, text);
      return true;
    });
  }
});

test("the request checks find what Python's find, in the same words", () => {
  for (const [req, rp, options, want] of recorded.signals) {
    assert.deepEqual(plain(requestSignals(request(req), pack(rp), options).map((s) => s.asDict())), want,
      JSON.stringify(recorded.requests[req]));
  }
});

const STORE_CALLS = { add_member: "addMember", member_names: "memberNames", flag_reason: "flagReason" };

/** Makes one recorded call. Its store.run calls are counted in batches, by the name of what was called. */
async function repeat(call, memory, batches) {
  if (call.on === "store") return memory[STORE_CALLS[call.call] ?? call.call](...call.args);
  now = call.now;
  let left = call.random, runs = 0;
  const vouched = [...call.vouched ?? []];
  const store = { run: (ops, at) => { runs++; return memory.run(ops, at); } };
  const options = { clock: () => call.now, provider_secrets: call.provider_secrets, random: (n) => {
    const [taken, rest] = [left.slice(0, 2 * n), left.slice(2 * n)];
    assert.equal(taken.length, 2 * n, "asked for more randomness than Python did");
    left = rest;
    return bytesOfHex(taken);
  } };
  const secret = call.secret ? bytesOfHex(call.secret) : null, req = request(call.req);
  let result;
  if (call.on === "challenges") {
    const challenges = answering(new Challenges(secret, store, options), vouched), { site, config } = call;
    challenges.ready(config);
    if (call.call === "redeem") {
      result = false;
      // asset as the call gave it; undefined leaves it to the path, as Python does when it's left out.
      for (const { key, other, window, uses } of challenges.passes(req, site, config, now, call.asset ?? undefined)) {
        result ||= uses(...await store.run([["hit", key, window], ["count", other, window]], now)) <= config.max_uses;
      }
      runs = 0;
    } else {
      result = await challenges[call.call](req, site, config, call.token, call.answer ?? call.provider_token);
    }
  } else {
    const engine = new Engine(policy(call.policy), pack(call.pack), { ...options, store,
      target_salt: bytesOfHex(call.salt), challenge_secret: secret });
    if (engine.challenges) answering(engine.challenges, vouched);
    const { action, target, account, keys, outcome, token, answer, provider_token } = call;
    switch (call.call) {
      case "decide": result = await engine.decide(req, { action, target, account, keys }); break;
      case "record_outcome": {
        const signals = call.decision.signals.map((s) => new Signal(s.key, s.weight, s.reason, s.hard));
        await engine.recordOutcome(req, new Decision({ ...call.decision, signals }), call.status, { outcome, keys });
        break;
      }
      case "needs_account": result = engine.needsAccount(req); break;
      case "issue_challenge": result = await engine.issueChallenge(req); break;
      default: result = await engine.submitChallenge(req, token, { answer, provider_token });
    }
  }
  (batches[call.call] ??= new Set()).add(runs);
  assert.equal(left, "", "used less randomness than Python did");
  assert.equal(vouched.length, 0, "asked the provider less often than Python did");
  return result;
}

/** The challenges, with each provider giving the answers Python got. */
function answering(challenges, vouched) {
  for (const provider of challenges.providers.values()) {
    provider.verify = async () => {
      assert.ok(vouched.length, "asked the provider when Python didn't");
      return new Result(vouched.shift());
    };
  }
  return challenges;
}

/** A table as Python left it. Writes that don't depend on each other can land in another order in a batch, so a table
 * too big to have evicted anything is compared without its order. */
function contents(tables, ordered) {
  return tables.map((parts) => parts.map((part) => (ordered ? part : Object.fromEntries(part.map(([key, value]) => [key,
    Array.isArray(value[0]) ? Object.fromEntries(value) : value])))));
}

test("a session of calls gets Python's answers and leaves Python's counters", async () => {
  const batches = {};
  for (const session of recorded.sessions) {
    const memory = new MemoryStore(session.max_keys);
    for (const [i, call] of session.calls.entries()) {
      const where = `${session.test}, call ${i} (${call.call})`;
      let result;
      try {
        result = await repeat(call, memory, batches);
      } catch (error) {
        assert.equal(error.message, call.error, `${where}: ${error.stack}`);
        continue;
      }
      assert.ok(!("error" in call), `${where} should have thrown: ${call.error}`);
      assert.deepEqual(plain(result), call.result ?? null, where);
    }
    if (!session.left) continue;
    const left = [memory.hits, memory.sets, memory.flags].map((table) => [table.probation, table.protected]
      .map((part) => [...part].map(([key, value]) => [key, value instanceof Map ? [...value] : value])));
    const small = session.max_keys < 1000;
    assert.deepEqual(contents(left, small), contents(session.left, small), session.test);
  }
  const most = Object.fromEntries(Object.entries(batches).map(([name, counts]) => [name, Math.max(...counts)]));
  assert.ok(most.decide <= 3 && most.record_outcome <= 2 && most.submit_challenge <= 3
    && most.issue_challenge <= 1, JSON.stringify(most));
});
