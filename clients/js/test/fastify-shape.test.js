// The plugin against the hook shapes in Fastify's docs, for a run without Fastify installed.
import assert from "node:assert/strict";
import http from "node:http";
import { test } from "node:test";
import olusoFastify from "../src/fastify.js";
import { BLOCK, close, listen, startSidecar } from "./fake-sidecar.js";

test("the plugin decorates the request and registers onRequest for the whole app", async () => {
  const sidecar = await startSidecar(), hooks = {}, decorated = [];
  await olusoFastify({ addHook: (name, fn) => { hooks[name] = fn; },
                       decorateRequest: (name, value) => decorated.push([name, value]) }, { url: sidecar.url });
  assert.deepEqual(Object.keys(hooks), ["onRequest"]);
  assert.deepEqual(decorated, [["oluso", null]]);
  assert.equal(olusoFastify[Symbol.for("skip-override")], true);

  const server = http.createServer(async (raw, res) => {
    const request = { raw, ip: "203.0.113.5", method: raw.method, originalUrl: raw.url, headers: raw.headers };
    const reply = { raw: res, sent: null, code(status) { res.statusCode = status; return this; },
                    header(name, value) { res.appendHeader(name, value); return this; },
                    send(body) { this.sent = body; res.end(body); return this; } };
    const result = await hooks.onRequest(request, reply);
    if (reply.sent !== null) { assert.equal(result, reply); return; }
    request.oluso.setOutcome("success");
    res.end("app");
  });
  const url = await listen(server);
  assert.equal(await (await fetch(url)).text(), "app");
  assert.deepEqual(await sidecar.recorded(), { reference: "ol_allow", status: 200, outcome: "success" });
  assert.equal(sidecar.checks[0].client_ip, "203.0.113.5");
  sidecar.answer = BLOCK;
  assert.equal((await fetch(url)).status, 403);
  await close(server);
  await sidecar.close();
});
