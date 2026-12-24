import assert from "node:assert/strict";
import { afterEach, beforeEach, test } from "node:test";
import { Oluso } from "../src/client.js";
import { ALLOW, BLOCK, pause, startSidecar } from "./fake-sidecar.js";

const REQUEST = { method: "POST", url: "/login?next=%2Fhome", host: "shop.example.com", clientIp: "203.0.113.7",
                  headers: [["User-Agent", "test"], ["Cookie", "a=1"], ["Cookie", "b=2"]] };
let sidecar;
beforeEach(async () => { sidecar = await startSidecar(); });
afterEach(async () => { await sidecar.close(); delete process.env.OLUSO_API_TOKEN; });

const client = (options = {}) => new Oluso({ url: sidecar.url, onError() {}, ...options });

test("a check carries the request as the contract names it, and returns the decision", async () => {
  const decision = await client().check({ ...REQUEST, body: Buffer.from("email=é"), action: "login",
                                          target: "ada@example.com", keys: { card: "c1" }, account: { age_days: 3 } });
  assert.deepEqual(sidecar.checks, [{
    method: "POST", url: "/login?next=%2Fhome", host: "shop.example.com", client_ip: "203.0.113.7",
    headers: [["User-Agent", "test"], ["Cookie", "a=1"], ["Cookie", "b=2"]], body: "email=é", action: "login",
    target: "ada@example.com", keys: { card: "c1" }, account: { age_days: 3 } }]);
  assert.deepEqual([decision.reference, decision.verdict, decision.enforced, decision.stop, decision.record],
                   ["ol_allow", "allow", true, false, true]);
});

test("optional fields that aren't set are left out", async () => {
  await client().check({ ...REQUEST, target: null, keys: undefined });
  assert.deepEqual(Object.keys(sidecar.checks[0]).sort(), ["client_ip", "headers", "host", "method", "url"]);
});

test("a body that isn't UTF-8 goes as base64", async () => {
  await client().check({ ...REQUEST, body: Uint8Array.of(0xff, 0x00, 0x80) });
  assert.equal(sidecar.checks[0].body_base64, "/wCA");
  assert.ok(!("body" in sidecar.checks[0]));
});

test("a body over the limit goes as an empty one, marked incomplete", async () => {
  await client({ maxBody: 4 }).check({ ...REQUEST, body: Buffer.from("12345") });
  await client().check({ ...REQUEST, body: null, bodyCut: true });
  assert.deepEqual(sidecar.checks.map((c) => [c.body, c.body_complete]), [["", false], ["", false]]);
});

test("an absolute request target is sent as a path, and a mapped IPv4 address as IPv4", async () => {
  await client().check({ ...REQUEST, url: "http://shop.example.com/a%2Fb?x=1", clientIp: "::ffff:203.0.113.7" });
  await client().check({ ...REQUEST, url: "http://shop.example.com?x=1" });
  assert.deepEqual(sidecar.checks.map((c) => c.url), ["/a%2Fb?x=1", "/?x=1"]);
  assert.equal(sidecar.checks[0].client_ip, "203.0.113.7");
});

test("a stop carries the answer to send", async () => {
  sidecar.answer = BLOCK;
  const decision = await client().check(REQUEST);
  assert.equal(decision.stop, true);
  assert.deepEqual(decision.answer, BLOCK.answer);
});

test("the token comes from the option or OLUSO_API_TOKEN", async () => {
  await sidecar.close();
  sidecar = await startSidecar({ token: "s3cret" });
  assert.equal((await client({ token: "s3cret" }).check(REQUEST)).verdict, "allow");
  process.env.OLUSO_API_TOKEN = "s3cret";
  assert.equal((await client().check(REQUEST)).verdict, "allow");
  assert.equal((await client({ token: "wrong" }).check(REQUEST)).verdict, null);
  assert.equal(sidecar.unauthorized, 1);
});

const failures = {
  "an error status": ["status", (body, res) => { res.writeHead(500).end("{}"); }],
  "a redirect": ["status", (body, res) => { res.writeHead(307, { Location: "/elsewhere" }).end(); }],
  "a body that isn't JSON": ["response", (body, res) => { res.writeHead(200).end("<html>"); }],
  "JSON that isn't a decision": ["response", () => []],
  "a stop with no answer": ["response", () => ({ ...BLOCK, answer: undefined })],
  "a stop with a broken answer": ["response", () => ({ ...BLOCK, answer: { status: 9000, headers: [], body: "" } })],
  "no response in time": ["timeout", () => undefined],
  "a dropped connection": ["network", (body, res) => { res.destroy(); }],
};
for (const [name, [kind, answer]] of Object.entries(failures)) {
  test(`${name} fails open by default, and closed when told to`, async () => {
    sidecar.answer = answer;
    const errors = [];
    const options = { timeout: 100, onError: (error) => errors.push(error) };
    const open = await client(options).check(REQUEST);
    assert.deepEqual([open.stop, open.reference, open.verdict, open.record], [false, null, null, false]);
    const closed = await client({ ...options, failOpen: false }).check(REQUEST);
    assert.deepEqual([closed.stop, closed.answer.status, closed.record], [true, 503, false]);
    assert.deepEqual(errors.map((e) => e.kind), [kind, kind]);
  });
}

test("a slow sidecar costs no more than the timeout, even when it stalls inside the body", async () => {
  sidecar.answer = (body, res) => { res.writeHead(200); res.write("{"); };
  const start = performance.now();
  await client({ timeout: 80 }).check(REQUEST);
  assert.ok(performance.now() - start < 1000);
});

test("an answer to a challenge gets longer, since the sidecar may ask a challenge provider about it", async () => {
  sidecar.answer = async () => { await pause(250); return BLOCK; };
  const patient = client({ timeout: 80 }), answer = { ...REQUEST, url: "/.oluso/challenge?x=1" };
  assert.equal((await patient.check(answer)).reference, "ol_block");
  for (const other of [{ ...answer, method: "GET" }, { ...answer, url: "/.oluso/challenges" }, REQUEST]) {
    assert.equal((await patient.check(other)).reference, null);
  }
});

test("the default log line says what failed and nothing from the request", async () => {
  sidecar.answer = (body, res) => { res.writeHead(200).end(JSON.stringify(body).slice(5)); };
  const lines = [], warn = console.warn;
  console.warn = (...args) => lines.push(args.join(" "));
  try {
    const quiet = client({ onError: undefined });
    await quiet.check({ ...REQUEST, body: "password=hunter2" });
    await quiet.check({ ...REQUEST, body: "password=hunter2" });
  } finally { console.warn = warn; }
  assert.equal(lines.length, 1); // one line in ten seconds, however many requests fail
  assert.match(lines[0], /^oluso: /);
  assert.doesNotMatch(lines[0], /hunter2|login|203\.0/);
});

test("an onError that throws doesn't stop a request", async () => {
  sidecar.answer = (body, res) => { res.writeHead(500).end(); };
  assert.equal((await client({ onError() { throw new Error("no"); } }).check(REQUEST)).stop, false);
});

test("record reports the status, outcome, and keys, and says whether it was taken", async () => {
  assert.equal(await client().record("ol_1", { status: 200, outcome: " Card_Declined ", keys: { card: "c" } }), true);
  assert.equal(await client().record("ol_2", { status: 401 }), true);
  assert.deepEqual(sidecar.records, [
    { reference: "ol_1", status: 200, outcome: "card_declined", keys: { card: "c" } },
    { reference: "ol_2", status: 401 }]);
  sidecar.recordStatus = 404;
  assert.equal(await client().record("ol_gone", { status: 200 }), false);
  assert.equal(await client().record(null, { status: 200 }), false);
  assert.equal(sidecar.records.length, 3);
});

test("record never throws", async () => {
  await sidecar.close();
  assert.equal(await client().record("ol_1", { status: 200, keys: { n: 1n } }), false);
  assert.equal(await client().record("ol_1", { status: 200 }), false);
  sidecar = await startSidecar();
});

test("a misspelled or invalid setting is refused at startup", () => {
  assert.throws(() => new Oluso({ failopen: false }), /unknown Oluso option: failopen/);
  assert.throws(() => new Oluso({ url: "127.0.0.1:9180" }), /url/);
  assert.throws(() => new Oluso({ timeout: 0 }), /timeout/);
  assert.throws(() => new Oluso({ maxBody: -1 }), /maxBody/);
  assert.throws(() => new Oluso({ action: "login" }), /action/);
  assert.throws(() => new Oluso({ failOpen: "false" }), /failOpen/);
});

test("the shadow mode verdict is exposed without a stop", async () => {
  sidecar.answer = { ...ALLOW, verdict: "block", enforced: false };
  const decision = await client().check(REQUEST);
  assert.deepEqual([decision.verdict, decision.enforced, decision.stop], ["block", false, false]);
  await pause(0);
});
