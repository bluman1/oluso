// Runs against a real sidecar when OLUSO_SIDECAR_URL names one (and OLUSO_API_TOKEN, if it wants a token). Its
// policy must let an ordinary GET / through.
import assert from "node:assert/strict";
import http from "node:http";
import { test } from "node:test";
import { Oluso } from "../src/client.js";
import { withOluso } from "../src/http.js";
import { close, listen } from "./fake-sidecar.js";

const url = process.env.OLUSO_SIDECAR_URL;
const BROWSER = [
  ["Host", "app.example.com"],
  ["User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"],
  ["Accept", "application/json, text/plain, */*"], ["Accept-Language", "en-US,en;q=0.9"],
  ["Accept-Encoding", "gzip, deflate, br, zstd"],
  ["Sec-Ch-Ua", '"Chromium";v="159", "Not:A-Brand";v="24", "Google Chrome";v="159"'], ["Sec-Ch-Ua-Mobile", "?0"],
  ["Sec-Ch-Ua-Platform", '"Windows"'], ["Sec-Fetch-Site", "same-origin"], ["Sec-Fetch-Mode", "cors"],
  ["Sec-Fetch-Dest", "empty"]];
const request = (extra) => ({ method: "GET", url: "/", host: "app.example.com", clientIp: "198.51.100.23",
                              headers: BROWSER, ...extra });

test("a real sidecar", { skip: !url && "set OLUSO_SIDECAR_URL to run this" }, async (t) => {
  const errors = [];
  const client = new Oluso({ url, timeout: 5000, onError: (error) => errors.push(error) });

  await t.test("allows an ordinary request and takes its record once named", async () => {
    const decision = await client.check(request());
    assert.deepEqual(errors, []);
    assert.deepEqual([decision.verdict, decision.stop], ["allow", false]);
    assert.match(decision.reference, /^ol_/);
    assert.equal(await client.record(decision.reference, { status: 200, outcome: "success" }), true);
    assert.equal(await client.record("ol_unknown", { status: 200 }), false);
  });

  await t.test("stops a scanner through an adapter", async () => {
    const server = http.createServer(withOluso((req, res) => res.end("app"), { url, timeout: 5000 }));
    const response = await fetch(`${await listen(server)}/.env`, { headers: { "User-Agent": "sqlmap/1.8" } });
    assert.equal(response.status, 403);
    assert.equal((await response.json()).error, "Blocked");
    await close(server);
  });

  await t.test("takes bodies as text and as base64", async () => {
    for (const body of ['{"note":"hello"}', Uint8Array.of(0xff, 0xfe, 0x00)]) {
      const decision = await client.check(request({ method: "POST", body }));
      assert.notEqual(decision.reference, null);
    }
    assert.deepEqual(errors, []);
  });
});
