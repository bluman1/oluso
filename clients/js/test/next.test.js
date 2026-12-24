// The Next.js helpers with standard Request and Response objects, which is what NextRequest and NextResponse extend.
import assert from "node:assert/strict";
import { afterEach, beforeEach, test } from "node:test";
import { clientIpFromHeader, forwardedFor, olusoProxy, olusoRoute } from "../src/next.js";
import { BLOCK, pause, startSidecar } from "./fake-sidecar.js";

let sidecar;
beforeEach(async () => { sidecar = await startSidecar(); });
afterEach(() => sidecar.close());

const options = (extra = {}) => ({ url: sidecar.url, clientIp: forwardedFor(1), onError() {}, ...extra });
const request = (init = {}) => new Request("https://shop.example.com/api/login?next=%2Fhome", {
  method: "POST", body: "email=ada", ...init,
  headers: { Host: "shop.example.com", "X-Forwarded-For": "198.51.100.1, 203.0.113.7", ...init.headers } });

test("the proxy returns nothing for an allowed request, and leaves its body unread", async () => {
  const incoming = request(), seen = [];
  const result = await olusoProxy(options({ onDecision: (decision, r) => seen.push([decision.verdict, r]) }))(incoming);
  assert.equal(result, undefined);
  assert.equal(await incoming.text(), "email=ada");
  const [check] = sidecar.checks;
  assert.deepEqual([check.method, check.url, check.host, check.client_ip, check.body],
                   ["POST", "/api/login?next=%2Fhome", "shop.example.com", "203.0.113.7", "email=ada"]);
  assert.deepEqual(seen, [["allow", incoming]]);
  await pause(30);
  assert.equal(sidecar.records.length, 0);
});

test("the proxy answers a stopped request, repeated headers included", async () => {
  sidecar.answer = { ...BLOCK, answer: { ...BLOCK.answer, headers: [["Set-Cookie", "a=1"], ["Set-Cookie", "b=2"]] } };
  const response = await olusoProxy(options())(request());
  assert.equal(response.status, 403);
  assert.deepEqual(response.headers.getSetCookie(), ["a=1", "b=2"]);
  assert.equal(await response.text(), BLOCK.answer.body);
});

test("a body over the limit goes as an empty one and stays whole", async () => {
  const incoming = request({ body: "x".repeat(500_000) });
  await olusoProxy(options({ maxBody: 1000 }))(incoming);
  assert.deepEqual([sidecar.checks[0].body, sidecar.checks[0].body_complete], ["", false]);
  assert.equal((await incoming.text()).length, 500_000);
});

test("a route handler runs with its arguments and the state, and its answer is recorded", async () => {
  const context = { params: Promise.resolve({ id: "1" }) };
  const POST = olusoRoute(options())(async (req, ctx, oluso) => {
    assert.equal(ctx, context);
    assert.equal(oluso.verdict, "allow");
    oluso.addKeys({ card: "c1" });
    return new Response(await req.text(), { status: 401, headers: { "X-Oluso-Outcome": "failure", "X-Kept": "yes" } });
  });
  const response = await POST(request(), context);
  assert.deepEqual([response.status, await response.text()], [401, "email=ada"]);
  assert.deepEqual([response.headers.get("x-oluso-outcome"), response.headers.get("x-kept")], [null, "yes"]);
  assert.deepEqual(await sidecar.recorded(), { reference: "ol_allow", status: 401, outcome: "failure", keys: { card: "c1" } });
});

test("a response with locked headers still loses the outcome header", async () => {
  const locked = new Response("body", { status: 201, headers: { "X-Oluso-Outcome": "success" } });
  locked.headers.delete = () => { throw new TypeError("immutable"); };
  const response = await olusoRoute(options())(() => locked)(request());
  assert.deepEqual([response.status, response.headers.get("x-oluso-outcome"), await response.text()], [201, null, "body"]);
});

test("a stopped route handler never runs, and nothing is recorded", async () => {
  sidecar.answer = BLOCK;
  const response = await olusoRoute(options())(() => assert.fail("ran"))(request());
  assert.equal(response.status, 403);
  await pause(30);
  assert.equal(sidecar.records.length, 0);
});

test("the after option schedules the record", async () => {
  const scheduled = [];
  await olusoRoute(options({ after: (callback) => scheduled.push(callback) }))(() => new Response("ok"))(request());
  await pause(30);
  assert.equal(sidecar.records.length, 0);
  await scheduled[0]();
  assert.equal(sidecar.records.length, 1);
});

test("what a handler throws reaches Next.js, and its status is recorded", async () => {
  const thrown = (digest) => Object.assign(new Error("thrown"), { digest });
  const cases = [[new Error("bug"), 500], [thrown("NEXT_REDIRECT;replace;/home;307;"), 307],
                 [thrown("NEXT_REDIRECT;push;/a;b;303;"), 303], [thrown("NEXT_HTTP_ERROR_FALLBACK;404"), 404]];
  for (const [index, [error, status]] of cases.entries()) {
    await assert.rejects(olusoRoute(options())(() => { throw error; })(request()), error);
    assert.equal((await sidecar.recorded(index + 1)).status, status);
  }
});

test("the client's address comes from a header a trusted proxy sets", () => {
  const from = (value) => new Request("https://a.example", { headers: value ? { "X-Forwarded-For": value } : {} });
  assert.equal(forwardedFor(1)(from("evil, 203.0.113.7")), "203.0.113.7");
  assert.equal(forwardedFor(2)(from("evil, 203.0.113.7, 10.0.0.2")), "203.0.113.7");
  assert.equal(forwardedFor(2)(from("203.0.113.7")), ""); // fewer proxies than declared: don't trust it
  assert.equal(forwardedFor(1)(from(null)), "");
  assert.equal(clientIpFromHeader("X-Real-IP")(new Request("https://a.example", { headers: { "X-Real-IP": "203.0.113.8" } })),
               "203.0.113.8");
  assert.throws(() => forwardedFor(0), /proxies/);
  assert.throws(() => olusoProxy({ url: sidecar.url }), /clientIp/);
  assert.throws(() => olusoRoute({ url: sidecar.url, clientIp: () => "", after: true }), /after/);
});
