// One set of tests, run through every server adapter. The Express and Fastify runs need the real frameworks:
// set OLUSO_FRAMEWORKS to a directory whose node_modules holds them. Without it, those runs are skipped, and the
// Express middleware still runs as connect-style middleware over node:http.
import assert from "node:assert/strict";
import http from "node:http";
import http2 from "node:http2";
import net from "node:net";
import path from "node:path";
import { createRequire } from "node:module";
import { afterEach, beforeEach, describe, test } from "node:test";
import oluso from "../src/express.js";
import olusoFastify from "../src/fastify.js";
import { withOluso } from "../src/http.js";
import { ALLOW, BLOCK, close, listen, pause, startSidecar } from "./fake-sidecar.js";

const frameworks = process.env.OLUSO_FRAMEWORKS;
const load = (name) => createRequire(path.join(path.resolve(frameworks), "package.json"))(name);

async function readAll(req) {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  return Buffer.concat(chunks);
}

// The app every adapter runs. `x-app` on the request picks what it does.
function plainApp(seen) {
  return async (req, res) => {
    const body = await readAll(req);
    seen.push({ body, verdict: req.oluso?.verdict, reference: req.oluso?.reference });
    const mode = req.headers["x-app"];
    if (mode === "slow") await pause(150);
    if (mode === "setter") { req.oluso.setOutcome("card_declined"); req.oluso.addKeys({ card: "c1" }); }
    if (mode === "write-head") {
      res.writeHead(200, { "x-oluso-OUTCOME": "failure", "X-Kept": "yes" });
    } else if (mode === "write-head-array") {
      res.writeHead(200, "Fine", ["X-Oluso-Outcome", "failure", "X-Kept", "yes"]);
    } else {
      res.statusCode = mode === "denied" || mode === "slow" ? 401 : 200;
      if (["header", "setter", "slow"].includes(mode)) res.setHeader("X-Oluso-Outcome", "failure");
      res.setHeader("X-Kept", "yes");
    }
    res.end(String(body.length));
  };
}

const servers = {
  "node:http": async (options, seen) => {
    const server = http.createServer(withOluso(plainApp(seen), options));
    return { url: await listen(server), close: () => close(server) };
  },
  "connect-style middleware": async (options, seen) => {
    const middleware = oluso(options), app = plainApp(seen);
    const server = http.createServer((req, res) => {
      req.originalUrl = req.url;
      middleware(req, res, () => app(req, res));
    });
    return { url: await listen(server), close: () => close(server) };
  },
};
if (frameworks) {
  servers.express = async (options, seen) => {
    const express = load("express"), app = express();
    app.use(oluso(options));
    app.use(express.raw({ type: () => true, limit: "5mb" }));
    app.use((req, res) => {
      const body = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
      seen.push({ body, verdict: req.oluso.verdict, reference: req.oluso.reference });
      const mode = req.headers["x-app"];
      if (mode?.startsWith("write-head")) {
        res.writeHead(200, { "X-Oluso-Outcome": "failure", "X-Kept": "yes" }).end(String(body.length));
        return;
      }
      if (mode === "setter") { req.oluso.setOutcome("card_declined"); req.oluso.addKeys({ card: "c1" }); }
      if (["header", "setter", "slow"].includes(mode)) res.set("X-Oluso-Outcome", "failure");
      const send = () => res.status(mode === "denied" || mode === "slow" ? 401 : 200).set("X-Kept", "yes").send(String(body.length));
      if (mode === "slow") setTimeout(send, 150); else send();
    });
    const server = http.createServer(app);
    return { url: await listen(server), close: () => close(server) };
  };
  servers.fastify = async (options, seen) => {
    const app = load("fastify")({ bodyLimit: 5e6 });
    app.register(olusoFastify, options);
    app.addContentTypeParser("*", { parseAs: "buffer" }, (request, body, done) => done(null, body));
    app.removeContentTypeParser(["application/json", "text/plain"]);
    app.all("/*", async (request, reply) => {
      const body = Buffer.isBuffer(request.body) ? request.body : Buffer.alloc(0);
      seen.push({ body, verdict: request.oluso.verdict, reference: request.oluso.reference });
      const mode = request.headers["x-app"];
      if (mode === "slow") await pause(150);
      if (mode === "setter") { request.oluso.setOutcome("card_declined"); request.oluso.addKeys({ card: "c1" }); }
      if (["header", "setter", "slow", "write-head", "write-head-array"].includes(mode)) {
        reply.header("X-Oluso-Outcome", "failure");
      }
      return reply.code(mode === "denied" || mode === "slow" ? 401 : 200).header("X-Kept", "yes").send(String(body.length));
    });
    const url = await app.listen({ port: 0, host: "127.0.0.1" });
    return { url, close: () => { app.server.closeAllConnections(); return app.close(); } };
  };
}

for (const [name, start] of Object.entries(servers)) {
  describe(name, () => {
    let sidecar, server, seen;
    const run = async (options = {}) => {
      server = await start({ url: sidecar.url, onError() {}, ...options }, seen);
      return server.url;
    };
    beforeEach(async () => { sidecar = await startSidecar(); seen = []; server = null; });
    afterEach(async () => { await server?.close(); await sidecar.close(); });

    test("an allowed request reaches the app whole, and its status is recorded", async () => {
      const url = await run();
      const response = await fetch(`${url}/login?next=%2Fhome`, {
        method: "POST", body: '{"email":"ada@example.com"}', headers: { "Content-Type": "application/json", "X-App": "denied" } });
      assert.equal(response.status, 401);
      assert.equal(seen[0].body.toString(), '{"email":"ada@example.com"}');
      assert.deepEqual([seen[0].verdict, seen[0].reference], ["allow", "ol_allow"]);
      const [check] = sidecar.checks;
      assert.deepEqual([check.method, check.url, check.host, check.client_ip, check.body],
                       ["POST", "/login?next=%2Fhome", new URL(url).host, "127.0.0.1", '{"email":"ada@example.com"}']);
      assert.ok(check.headers.some(([k, v]) => k.toLowerCase() === "x-app" && v === "denied"));
      assert.deepEqual(await sidecar.recorded(), { reference: "ol_allow", status: 401 });
    });

    test("a stopped request gets the sidecar's answer, and the app never runs", async () => {
      sidecar.answer = { ...BLOCK, answer: { ...BLOCK.answer, headers: [...BLOCK.answer.headers,
                                                                        ["Set-Cookie", "a=1"], ["Set-Cookie", "b=2"]] } };
      const response = await fetch(`${await run()}/x`, { method: "POST", body: "a=1" });
      assert.equal(response.status, 403);
      assert.match(response.headers.get("content-type"), /^application\/json/); // Fastify adds a charset
      assert.equal(response.headers.get("cache-control"), "no-store");
      assert.deepEqual(response.headers.getSetCookie(), ["a=1", "b=2"]);
      assert.equal(await response.text(), BLOCK.answer.body);
      await pause(50);
      assert.deepEqual([seen.length, sidecar.records.length], [0, 0]);
    });

    test("a challenge page reaches the browser with its Content-Security-Policy", async () => {
      const policy = "default-src 'none'; script-src 'nonce-a' https://challenges.cloudflare.com; frame-src "
        + "https://challenges.cloudflare.com";
      sidecar.answer = { ...BLOCK, answer: { status: 429, body: "<!DOCTYPE html>", headers: [
        ["Content-Type", "text/html; charset=utf-8"], ["Content-Security-Policy", policy]] } };
      const response = await fetch(await run());
      assert.deepEqual([response.status, response.headers.get("content-security-policy"), await response.text()],
                       [429, policy, "<!DOCTYPE html>"]);
    });

    test("the challenge path is answered by the sidecar with no route in the app", async () => {
      sidecar.answer = (body) => (body.url.startsWith("/.oluso/challenge")
        ? { reference: null, verdict: "allow", enforced: true, stop: true, record: false,
            answer: { status: 200, headers: [["Content-Type", "application/json"], ["Set-Cookie", "oluso_pass=v1"]],
                      body: '{"ok":true}' } } : ALLOW);
      const response = await fetch(`${await run()}/.oluso/challenge`, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: '{"token":"t","answer":"1"}' });
      assert.deepEqual([response.status, await response.json()], [200, { ok: true }]);
      assert.equal(response.headers.get("set-cookie"), "oluso_pass=v1");
      assert.equal(sidecar.checks[0].body, '{"token":"t","answer":"1"}');
    });

    for (const mode of ["header", "write-head", "write-head-array"]) {
      test(`the outcome header is recorded and removed (${mode})`, async () => {
        const response = await fetch(`${await run()}/login`, { headers: { "X-App": mode } });
        assert.equal(response.headers.get("x-oluso-outcome"), null);
        assert.equal(response.headers.get("x-kept"), "yes");
        assert.deepEqual(await sidecar.recorded(), { reference: "ol_allow", status: 200, outcome: "failure" });
      });
    }

    test("the app's setters win over the header, and add keys", async () => {
      await fetch(`${await run()}/pay`, { headers: { "X-App": "setter" } });
      assert.deepEqual(await sidecar.recorded(),
                       { reference: "ol_allow", status: 200, outcome: "card_declined", keys: { card: "c1" } });
    });

    test("hooks name the action, target, keys, and account, and get the body", async () => {
      const url = await run({
        action: () => "checkout", target: async (req, { body }) => JSON.parse(Buffer.from(body)).email,
        keys: (req) => ({ api_key: req.headers["x-api-key"] }), account: () => ({ email_verified: true }) });
      await fetch(`${url}/pay`, { method: "POST", body: '{"email":"a@example.com"}', headers: { "X-API-Key": "k" } });
      const { action, target, keys, account } = sidecar.checks[0];
      assert.deepEqual({ action, target, keys, account },
                       { action: "checkout", target: "a@example.com", keys: { api_key: "k" }, account: { email_verified: true } });
    });

    test("the edge hook's country, asn, and scheme are sent when it returns them, and left out otherwise", async () => {
      const url = await run({ edge: (req) => (req.headers["x-edge"]
        ? { country: "BR", asn: 64500, scheme: "https", city: "ignored" } : { country: undefined }) });
      await fetch(url, { headers: { "X-Edge": "1" } });
      await fetch(url);
      await server.close();
      await fetch(await run());
      const [full, ...bare] = sidecar.checks;
      assert.deepEqual([full.country, full.asn, full.scheme, "city" in full], ["BR", 64500, "https", false]);
      for (const check of bare) assert.ok(!("country" in check || "asn" in check || "scheme" in check));
      assert.equal(bare.length, 2);
    });

    test("a hook that throws fails open", async () => {
      const url = await run({ keys() { throw new Error("no"); } });
      assert.equal((await fetch(url)).status, 200);
      assert.equal(sidecar.checks.length, 0);
    });

    test("a sidecar that's down lets requests through, or stops them when failOpen is false", async () => {
      const down = "http://127.0.0.1:1";
      let url = await run({ url: down });
      const response = await fetch(url, { method: "POST", body: "still here" });
      assert.deepEqual([response.status, await response.text()], [200, "10"]);
      assert.deepEqual([seen[0].verdict, seen[0].reference], [null, null]);
      await server.close();
      url = await run({ url: down, failOpen: false });
      assert.equal((await fetch(url)).status, 503);
    });

    test("a body near the limit is sent and still reaches the app; a bigger one reaches the app only", async () => {
      const url = await run({ maxBody: 300_000 });
      for (const size of [300_000, 300_001, 3_000_000]) {
        const response = await fetch(url, { method: "POST", body: "x".repeat(size) });
        assert.equal(await response.text(), String(size));
      }
      assert.deepEqual(sidecar.checks.map((c) => c.body?.length), [300_000, 0, 0]);
      assert.deepEqual(sidecar.checks.map((c) => c.body_complete), [undefined, false, false]);
      assert.ok(sidecar.checks[2].headers.some(([k, v]) => k.toLowerCase() === "content-length" && v === "3000000"));
    });

    test("a chunked body is read the same way: whole, empty, or over the limit", async () => {
      const url = await run({ maxBody: 200_000 });
      const send = (chunks) => fetch(url, { method: "POST", duplex: "half", body: new ReadableStream({
        async start(controller) {
          for (const chunk of chunks) { controller.enqueue(new TextEncoder().encode(chunk)); await pause(2); }
          controller.close();
        } }) }).then((r) => r.text());
      const big = "y".repeat(70_000);
      assert.equal(await send(["ab", "cd"]), "4");
      assert.equal(await send([]), "0");
      assert.equal(await send([big, big, big, big]), "280000");
      assert.deepEqual(sidecar.checks.map((c) => [c.body, c.body_complete]),
                       [["abcd", undefined], [undefined, undefined], ["", false]]);
      assert.ok(sidecar.checks[2].headers.every(([name]) => name.toLowerCase() !== "content-length"));
    });

    test("one connection carries many requests, stopped ones with unread bodies too", async () => {
      const url = await run({ maxBody: 1000 });
      const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
      sidecar.answer = (body) => (body.url === "/stop" ? BLOCK : ALLOW);
      const ports = new Set();
      try {
        for (const target of ["/stop", "/go", "/stop", "/go"]) {
          const status = await new Promise((resolve, reject) => {
            const req = http.request(url + target, { method: "POST", agent }, (res) => {
              ports.add(req.socket.localPort);
              res.resume().on("end", () => resolve(res.statusCode));
            });
            req.on("error", reject).end("z".repeat(200_000));
          });
          assert.equal(status, target === "/stop" ? 403 : 200);
        }
      } finally { agent.destroy(); }
      assert.equal(ports.size, 1);
    });

    test("an answer to a client that already left is still recorded", async () => {
      // Hanging up early mustn't hide a failed sign-in.
      const { port } = new URL(await run());
      const socket = net.connect(port, "127.0.0.1");
      socket.write("GET /login HTTP/1.1\r\nHost: shop.example.com\r\nX-App: slow\r\n\r\n");
      while (!seen.length) await pause(5);
      socket.destroy();
      assert.deepEqual(await sidecar.recorded(), { reference: "ol_allow", status: 401, outcome: "failure" });
      await pause(50);
      assert.equal(sidecar.records.length, 1);
    });

    test("a slow record doesn't hold the response", async () => {
      const url = await run();
      await sidecar.close();
      sidecar = await startSidecar();
      assert.equal((await fetch(url)).status, 200);
    });

    test("a misspelled setting is refused", async () => {
      await assert.rejects(async () => { await run({ failopen: true }); }, /unknown Oluso option/);
      server = null;
    });
  });
}

test("a body that arrived before the middleware ran is still read whole", async () => {
  const sidecar = await startSidecar(), seen = [];
  const middleware = oluso({ url: sidecar.url }), app = plainApp(seen);
  const server = http.createServer(async (req, res) => {
    await pause(30); // an earlier middleware that waits, such as a session lookup
    middleware(req, res, () => app(req, res));
  });
  const url = await listen(server);
  for (const size of [5, 250_000]) await fetch(url, { method: "POST", body: "w".repeat(size) });
  assert.deepEqual(sidecar.checks.map((c) => c.body.length), [5, 250_000]);
  assert.deepEqual(seen.map((s) => s.body.length), [5, 250_000]);
  await close(server);
  await sidecar.close();
});

test("after a body parser, the middleware uses rawBody, or the parsed JSON, or says the body is missing", async () => {
  const sidecar = await startSidecar();
  const middleware = oluso({ url: sidecar.url });
  const server = http.createServer(async (req, res) => {
    const raw = await readAll(req);
    if (req.url === "/raw") req.rawBody = raw;
    req.body = JSON.parse(raw);
    middleware(req, res, () => res.end());
  });
  const url = await listen(server);
  const headers = { "Content-Type": "application/json" };
  await fetch(`${url}/raw`, { method: "POST", headers, body: '{ "a": 1 }' });
  await fetch(`${url}/parsed`, { method: "POST", headers, body: '{ "a": 1 }' });
  await fetch(`${url}/gone`, { method: "POST", headers: { "Content-Type": "text/x" }, body: '{ "a": 1 }' });
  // Padded to the request's Content-Length, or the sidecar would take the shorter body for a cut one.
  assert.deepEqual(sidecar.checks.map((c) => [c.body, c.body_complete]),
                   [['{ "a": 1 }', undefined], ['{"a":1}   ', undefined], ["", false]]);
  await close(server);
  await sidecar.close();
});

test("the clientIp option names the client for node:http", async () => {
  const sidecar = await startSidecar();
  const server = http.createServer(withOluso((req, res) => res.end(), {
    url: sidecar.url, clientIp: (req) => req.headers["x-real-ip"] }));
  await fetch(await listen(server), { headers: { "X-Real-IP": "203.0.113.9" } });
  assert.equal(sidecar.checks[0].client_ip, "203.0.113.9");
  await close(server);
  await sidecar.close();
});

test("HTTP/2 requests work through node:http2's compatibility API", async () => {
  const sidecar = await startSidecar(), seen = [];
  const server = http2.createServer(withOluso(plainApp(seen), { url: sidecar.url }));
  const url = await listen(server);
  const session = http2.connect(url);
  const stream = session.request({ ":method": "POST", ":path": "/login?a=1", "x-app": "header" });
  stream.end("hello");
  const headers = await new Promise((resolve) => stream.on("response", resolve));
  stream.resume();
  assert.deepEqual([headers[":status"], headers["x-oluso-outcome"]], [200, undefined]);
  assert.deepEqual([sidecar.checks[0].url, sidecar.checks[0].body, sidecar.checks[0].host],
                   ["/login?a=1", "hello", new URL(url).host]);
  assert.ok(sidecar.checks[0].headers.every(([name]) => !name.startsWith(":")));
  assert.equal(seen[0].body.toString(), "hello");
  assert.equal((await sidecar.recorded()).outcome, "failure");
  session.close();
  server.close();
  await sidecar.close();
});

test("behind a trusted proxy, Express and Fastify name the client", { skip: !frameworks }, async () => {
  const sidecar = await startSidecar();
  const express = load("express")();
  express.set("trust proxy", "loopback");
  express.use("/shop", oluso({ url: sidecar.url }), (req, res) => res.end());
  const server = http.createServer(express);
  const headers = { "X-Forwarded-For": "198.51.100.1, 203.0.113.9" };
  await fetch(`${await listen(server)}/shop/cart?x=1`, { headers });
  const fastify = load("fastify")({ trustProxy: "loopback" });
  fastify.register(olusoFastify, { url: sidecar.url });
  fastify.get("/shop/cart", async () => "ok");
  await fetch(`${await fastify.listen({ port: 0, host: "127.0.0.1" })}/shop/cart?x=1`, { headers });
  assert.deepEqual(sidecar.checks.map((c) => [c.url, c.client_ip]),
                   [["/shop/cart?x=1", "203.0.113.9"], ["/shop/cart?x=1", "203.0.113.9"]]);
  await close(server);
  fastify.server.closeAllConnections();
  await fastify.close();
  await sidecar.close();
});

test("Fastify answers a path with no route from the sidecar too", { skip: !frameworks }, async () => {
  const sidecar = await startSidecar();
  sidecar.answer = BLOCK;
  const fastify = load("fastify")();
  fastify.register(olusoFastify, { url: sidecar.url });
  const url = await fastify.listen({ port: 0, host: "127.0.0.1" });
  assert.equal((await fetch(`${url}/.oluso/challenge`)).status, 403);
  fastify.server.closeAllConnections();
  await fastify.close();
  await sidecar.close();
});
