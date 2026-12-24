// Plays a conformance vector through the JavaScript engine and checks that it did what the Python engine did.
// tests/conformance/README.md in the repository describes the vectors.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

// What a decision holds when its step leaves the field out. record.py has the same list.
const QUIET = { verdict: "allow", enforced: true, score: 0, signals: [], limits: [], trust: null, action: "default",
                kind: "human", target_hash: "", notes: [], passable: false, key_hashes: {}, shadow_rules: [],
                sent: false };
const FIELDS = ["verdict", "enforced", "score", "limits", "trust", "route", "action", "kind", "policy", "rulepack",
                "rulepack_digest", "fingerprint", "target_hash", "notes", "passable", "key_hashes", "shadow_rules"];
const NOBODY = { email: "", email_verified: false, phone_verified: false, identity_verified: false,
                 payment_verified: false, age_days: 0, approved: false };
const REFERENCE = /ol_[0-9a-f]{12}/g;

/** A file's vectors, with every shared value back in its place. */
export function expand(file) {
  assert.equal(file.format, 1, "the vectors are in a format this runner doesn't read");
  const shared = [];
  const full = (value) => {
    if (Array.isArray(value)) return value.map(full);
    if (value === null || typeof value !== "object") return value;
    const keys = Object.keys(value);
    if (keys.length === 1 && keys[0] === "$") return structuredClone(shared[value.$]);
    const out = {};
    // defineProperty, because a plain assignment to __proto__ would set the prototype.
    for (const key of keys) {
      Object.defineProperty(out, key, { value: full(value[key]), enumerable: true, writable: true,
                                        configurable: true });
    }
    return out;
  };
  for (const item of file.shared) shared.push(full(item));
  return full(file.vectors);
}

/** A store that notes each write on its way to the MemoryStore, and fails while down is true. */
class Recorder {
  constructor(MemoryStore) {
    this.inner = new MemoryStore();
    this.writes = [];
    this.down = false;
  }

  async run(ops, now) {
    if (this.down) throw new Error("the store is down");
    for (const op of ops) if (["hit", "add", "flag"].includes(op[0])) this.writes.push([...op]);
    return this.inner.run(ops, now);
  }
}

const given = (values) => Object.fromEntries(Object.entries(values).filter(([, v]) => v !== undefined));
const plainJson = (value) => (value === undefined ? undefined : JSON.parse(JSON.stringify(value)));
const sorted = (rows) => rows.map((row) => JSON.stringify(row)).sort();

function zeroBits(token, answer) {
  let bits = 0;
  for (const byte of createHash("sha256").update(`${token}:${answer}`).digest()) {
    if (byte) return bits + Math.clz32(byte) - 24;
    bits += 8;
  }
  return bits;
}

/** The answer a step describes: {"solve": bits} is a right one, {"wrong": bits} a well-formed wrong one. */
function answerFor(token, answer) {
  if (answer === null || typeof answer !== "object") return answer;
  const [[kind, bits]] = Object.entries(answer);
  for (let n = 0; ; n++) if ((zeroBits(token, String(n)) >= bits) === (kind === "solve")) return String(n);
}

class Player {
  constructor(api) {
    Object.assign(this, { api, now: 0, saved: {}, names: new Map(), decisions: new Map(), engines: [],
                          runtimes: [], recorders: [], labels: [], stores: new Map(), events: [], calls: [],
                          reply: undefined });
    this.clock = () => this.now;
    this.fetch = (url, init) => this.answerFetch(url, init);
  }

  async build(spec, index) {
    const { Engine, Runtime, loadPolicy, loadRulepack, MemoryStore } = this.api;
    const name = spec.store ?? index;
    if (!this.stores.has(name)) this.stores.set(name, new Recorder(MemoryStore));
    const store = this.stores.get(name);
    this.recorders.push(store);
    this.labels.push(spec.labels);
    if (spec.settings) {
      const settings = { ...spec.settings, LOG_EVENTS: false };
      // Python's runtime reads these settings from files. The JavaScript one takes the JSON itself.
      for (const [setting, key] of [["POLICY", "policy"], ["RULEPACK", "rulepack"]]) {
        if (spec[key]) settings[setting] = JSON.stringify(spec[key]);
      }
      const runtime = new Runtime(settings, { clock: this.clock, store, fetch: this.fetch });
      runtime.engine.sink = (event) => this.events.push(event);
      this.runtimes.push(runtime);
      this.engines.push(runtime.engine);
      return;
    }
    const options = { ...spec.options };
    for (const key of ["target_salt", "challenge_secret"]) if (options[key]) options[key] = Buffer.from(options[key]);
    this.runtimes.push(null);
    this.engines.push(new Engine(await loadPolicy(spec.policy), await loadRulepack(spec.rulepack), {
      ...options, store, clock: this.clock, fetch: this.fetch, sink: (event) => this.events.push(event) }));
  }

  // Tokens, passes, and their random parts go by the names that steps give them.

  fill(value) {
    if (typeof value === "string") {
      return value.replace(/\{\{(\w+)(?:\.(\w+))?\}\}/g, (_, name, part) => {
        assert.ok(this.saved[name], `no earlier step got ${name}`);
        return this.saved[name][part ?? "value"];
      });
    }
    if (Array.isArray(value)) return value.map((v) => this.fill(v));
    if (value === null || typeof value !== "object") return value;
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, this.fill(v)]));
  }

  save(name, value, cdata = "") {
    if (!name || !value) return;
    const parts = value.split(".");
    const [nonce, run] = parts.length === 7 ? [parts[4], parts[5]] : [parts[3], parts[4]];
    this.saved[name] = { value, cdata };
    for (const [text, label] of [[value, name], [cdata, `${name}.cdata`], [nonce, `${name}.nonce`],
                                 [run, `${name}.run`]]) {
      if (text && !this.names.has(text)) this.names.set(text, `{{${label}}}`);
    }
  }

  plain(value) {
    if (typeof value === "string") {
      const names = [...this.names].sort((a, b) => b[0].length - a[0].length); // a token before its parts
      for (const [text, label] of names) value = value.replaceAll(text, label);
      return value.replace(REFERENCE, "{{reference}}");
    }
    if (Array.isArray(value)) return value.map((v) => this.plain(v));
    if (value === null || typeof value !== "object") return value;
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, this.plain(v)]));
  }

  async answerFetch(url, init = {}) {
    assert.notEqual(init.redirect ?? "follow", "follow", "a redirect would carry the provider's secret elsewhere");
    this.calls.push({ url: String(url), method: init.method, headers: Object.fromEntries(new Headers(init.headers)),
                      form: [...new URLSearchParams(String(init.body))] });
    const reply = this.fill(this.reply);
    if (reply === "unreachable") throw new TypeError("fetch failed");
    return new Response(reply.body, { status: reply.status });
  }

  checkCalls(expected = []) {
    const tidy = (calls) => calls.map((call) => ({ ...call, form: sorted(call.form) }));
    assert.deepEqual(this.plain(tidy(this.calls)), tidy(expected), "what the engine asked the provider");
  }

  // Steps

  request(req, at) {
    const { method = "GET", host = "app.example.com", path, headers = {}, options = {} } = this.fill(req);
    return this.api.Request.build(method, host, path, headers, { ts: at, ...options });
  }

  async step(step, index) {
    const which = step.engine ?? 0;
    const store = this.recorders[which];
    this.now = step.at;
    store.writes = [];
    store.down = Boolean(step.store_down);
    this.events.length = 0;
    this.calls.length = 0;
    this.reply = step.reply;
    assert.equal(typeof this[step.do], "function", `the runner has no step ${step.do}`);
    await this[step.do](step, index, this.engines[which], this.runtimes[which]);
    assert.deepEqual(sorted(this.plain(store.writes)), sorted(step.writes ?? []), "what the step wrote to the store");
  }

  checkDecision(expected, decision, req, which) {
    const actual = Object.fromEntries(FIELDS.map((field) => [field, decision[field]]));
    actual.signals = decision.signals.map((s) => [s.key, s.weight, s.reason, ...(s.hard ? [true] : [])]);
    actual.sent = this.events.length > 0;
    const { event, needs_account: _, ...fields } = expected;
    assert.deepEqual(plainJson(actual), { ...QUIET, ...this.labels[which], ...fields });
    assert.match(decision.reference, /^ol_[0-9a-f]{12}$/);
    const made = plainJson(decision.event(req));
    if (this.events.length) assert.deepEqual(plainJson(this.events), [made], "what the sink got");
    if (event) assert.deepEqual(made, { ...event, reference: decision.reference }, "the decision's event");
  }

  async decide(step, index, engine) {
    const req = this.request(step.request, step.at);
    const decision = await engine.decide(req, given({
      action: step.action, target: step.target, keys: step.keys,
      account: step.account && { ...NOBODY, ...step.account } }));
    this.decisions.set(index, [req, decision]);
    this.checkDecision(step.expect, decision, req, step.engine ?? 0);
    if ("needs_account" in step.expect) {
      assert.equal(await engine.needsAccount(req), step.expect.needs_account, "needsAccount");
    }
  }

  async record(step, index, engine, runtime) {
    let [req, decision] = this.decisions.get(step.of);
    if (step.request) req = this.request(step.request, step.at);
    const options = given({ outcome: step.outcome, keys: step.keys });
    const counted = async () => (runtime ? runtime.record(req, decision, step.status, options)
                                         : engine.recordOutcome(req, decision, step.status, options));
    if (step.expect?.refused) await assert.rejects(counted, "an outcome the policy doesn't declare is refused");
    else await counted();
  }

  async issue(step, index, engine) {
    const challenge = plainJson(await engine.issueChallenge(this.request(step.request, step.at)));
    if (challenge) this.save(step.save ?? `unnamed${index}`, challenge.token, challenge.provider?.cdata);
    assert.deepEqual(this.plain(challenge ?? null), step.expect.challenge);
  }

  async submit(step, index, engine) {
    const token = this.fill(step.token);
    const value = await engine.submitChallenge(this.request(step.request, step.at), token, given({
      answer: step.answer === undefined ? undefined : answerFor(token, step.answer),
      provider_token: step.provider_token }));
    this.save(step.save, value);
    assert.equal(value !== null && value !== undefined, step.expect.pass, "whether the answer earned a pass");
    this.checkCalls(step.expect.calls);
  }

  async swap(step, index, engine) {
    const { loadPolicy, loadRulepack } = this.api;
    const swapped = async () => engine.swap(given({
      policy: step.policy && await loadPolicy(step.policy),
      rulepack: step.rulepack && await loadRulepack(step.rulepack) }));
    if (step.expect.refused) return void await assert.rejects(swapped);
    await swapped();
    this.labels[step.engine ?? 0] = step.expect;
  }

  // The Runtime

  checkAnswer(expected, answer, name) {
    const headers = answer.headers.map(([k, v]) => [k, v]);
    if (expected.page) {
      const kept = headers.filter(([k]) => k !== "Content-Security-Policy"); // it names a random nonce
      return assert.deepEqual({ status: answer.status, headers: kept, page: true }, expected);
    }
    const json = JSON.parse(typeof answer.body === "string" ? answer.body : Buffer.from(answer.body).toString());
    if (json.challenge) this.save(name, json.challenge.token, json.challenge.provider?.cdata);
    for (const [key, value] of headers) if (key === "Set-Cookie") this.save(name, value.split(";")[0].split("=")[1]);
    assert.deepEqual(this.plain({ status: answer.status, headers, json }), expected, "what the client gets");
  }

  async handle(step, index, engine, runtime) {
    const { method = "GET", host = "app.example.com", path, query = "", headers = [], remote,
            options = {} } = this.fill(step.call);
    const name = step.save ?? `unnamed${index}`;
    if (options.body?.startsWith('{"token"')) {
      const data = JSON.parse(options.body);
      options.body = JSON.stringify({ ...data, answer: answerFor(data.token, data.answer) });
    }
    const req = await runtime.request(method, host, path, query, headers, remote, options);
    const seen = Object.fromEntries(Object.keys(step.expect.request).map((key) => [key, req[key]]));
    assert.deepEqual(plainJson(seen), step.expect.request, "the request as the Runtime reads it");
    const own = await runtime.isChallengePath(req);
    assert.equal(own, step.expect.is_challenge_path, "isChallengePath");
    const prefix = given({ prefix: step.prefix });
    if (own) {
      this.checkAnswer(step.expect.answer, await runtime.challengeEndpoint(req, prefix), name);
      return this.checkCalls(step.expect.calls);
    }
    const target = await runtime.target(req), keys = await runtime.keys(req);
    assert.deepEqual({ target: target ?? null, keys: plainJson(keys) },
                     { target: step.expect.target, keys: step.expect.keys }, "the target and keys");
    const decision = await runtime.check(req, given({
      target: target ?? undefined, keys, action: step.action,
      account: step.account && { ...NOBODY, ...step.account } }));
    this.decisions.set(index, [req, decision]);
    if (step.expect.decision === null) return assert.equal(decision ?? null, null, "the check failed open");
    assert.ok(decision, "the check failed open, and Python's didn't");
    this.checkDecision(step.expect.decision, decision, req, step.engine ?? 0);
    assert.equal(Boolean(decision.blocked), "answer" in step.expect, "whether the request stops here");
    if (step.expect.answer) this.checkAnswer(step.expect.answer, await runtime.answer(decision, req, prefix), name);
  }

  async take_outcome(step, index, engine, runtime) {
    const [outcome, headers] = await runtime.takeOutcome(step.headers);
    assert.deepEqual({ outcome: outcome ?? null, headers }, step.expect);
  }
}

/** Whether the loader takes a policy or a rule pack, and the digest it gives a rule pack. */
async function runLoading({ kind, data, expect }, { loadPolicy, loadRulepack }) {
  let made;
  try {
    made = await (kind === "policy" ? loadPolicy(data) : loadRulepack(data));
  } catch (error) {
    if (expect.accepted) throw new Error(`Python takes this ${kind}, and JavaScript refused it: ${error.message}`);
    return;
  }
  assert.ok(expect.accepted, `Python refuses this ${kind}, and JavaScript took it: ${JSON.stringify(data)}`);
  if (kind === "rulepack") {
    assert.deepEqual([made.label, made.digest], [expect.rulepack, expect.rulepack_digest]);
  }
}

/**
 * Runs one vector. api holds Engine, Request, Runtime, loadPolicy, loadRulepack, and MemoryStore. Throws at the first
 * step that differs, and says which it was.
 */
export async function runVector(vector, api) {
  if (!vector.steps) return runLoading(vector, api);
  const player = new Player(api);
  for (const [index, spec] of vector.engines.entries()) await player.build(spec, index);
  for (const [index, step] of vector.steps.entries()) {
    try {
      await player.step(step, index);
    } catch (error) {
      const { method = "GET", path = "" } = step.request ?? step.call ?? {};
      error.message = `step ${index} (${[step.do, method, path].filter(Boolean).join(" ")}): ${error.message}`;
      throw error;
    }
  }
}
