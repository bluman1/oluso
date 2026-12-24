// The request checks take time in proportion to what they read. A check that takes the square of it lets one crafted
// request hold an isolate, or a Node.js process, for seconds.
import assert from "node:assert/strict";
import { test } from "node:test";
import { Request } from "../src/engine/index.js";
import { requestSignals } from "../src/engine/signals.js";
import { rulepack } from "./engine-helpers.js";

const LENGTH = 200_000; // the slowest of these takes about a tenth of a second on a 2023 laptop
const RUNS = ["/*!", "/*", "http://", "%0a", "))", "((", "'\"(", "' ", "\n", "eyJ", "eyJ.", "order by 1 ", "union ",
  "{{", "<a ", "`", "; ls ", "../", "\u3000", "\u212a", "[", "a=&"];

for (const run of RUNS) {
  test(`a long run of ${JSON.stringify(run)} is judged in well under a second`, () => {
    const text = run.repeat(LENGTH / run.length);
    const requests = [["/x", { query: `q=${text}` }], [`/${text}`, {}],
      ["/x", { body: JSON.stringify({ q: text }) }, "application/json"], ["/x", { body: text }, "application/json"],
      ["/x", { body: JSON.stringify(Array.from({ length: 48 }, () => text.slice(0, 4090))) }, "application/json"],
      ["/x", { body: `--x\r\nContent-Disposition: ${text}\r\n\r\n1\r\n--x--` }, "multipart/form-data; boundary=x"]];
    for (const [path, rest, type = ""] of requests) {
      const req = Request.build("POST", "shop.example.com", path, { "Content-Type": type }, rest);
      const started = performance.now();
      requestSignals(req, rulepack, { fetches_urls: true });
      const took = performance.now() - started;
      assert.ok(took < 1500, `${took.toFixed(0)} ms for ${type || "the path or query"}`);
    }
  });
}

test("bodies made to be slow to split, and many or nested URLs, are judged in well under a second", () => {
  const form = "multipart/form-data; boundary=x", part = '--x\r\nContent-Disposition: form-data; name="a"';
  const bodies = [["--x".repeat(60_000), form], ["--x\r\n".repeat(40_000), form], [`--x${" ".repeat(LENGTH)}`, form],
    [`${part}${"; a=\"b\"".repeat(25_000)}\r\n\r\n1\r\n--x--`, form],
    [`--x\r\n${"a".repeat(LENGTH)}\r\n\r\n1\r\n--x--`, form],
    [`${part}${" ;".repeat(LENGTH / 2)}\r\n\r\n1\r\n--x--`, form],
    ["1", `multipart/form-data${"; boundary".repeat(5000)}`],
    ["1", `multipart/form-data; boundary="${"a\\".repeat(20_000)}`], ["1", `multipart/form-data;${" ".repeat(50_000)}`],
    [JSON.stringify({ u: "http:\\\\".repeat(30_000) }), "application/json"],
    [JSON.stringify({ u: "see http:// ".repeat(20_000) }), "application/json"],
    [JSON.stringify({ u: Array.from({ length: 5000 }, (_, i) => `https://site${i}.example.com/`).join(" ") }),
      "application/json"],
    [JSON.stringify(Array.from({ length: 1900 }, () => "http://" + "a".repeat(500))), "application/json"],
    [`${part}; x="${"\\a".repeat(LENGTH / 2)}\r\n\r\n1\r\n--x--`, form],
    [`${part}${'"'.repeat(LENGTH)}\r\n\r\n1\r\n--x--`, form],
    ["1", `text/plain${"; charset=".repeat(5000)}`], [JSON.stringify({ u: "/".repeat(LENGTH) }), "application/json"],
    ...["%", "%09", "%2509", "%2f", "\u00ad", "\ufb01"].map((run) => [
      `${part}\r\n\r\nhttp://${run.repeat(2 * LENGTH / run.length)}\r\n--x--\r\n`, form]),
    [JSON.stringify(Array.from({ length: 1900 }, () => "//" + "a".repeat(500))), "application/json"],
    [JSON.stringify({ u: "\0".repeat(LENGTH) + "http://localhost/" }), "application/json"]];
  for (const [body, type] of bodies) {
    const req = Request.build("POST", "shop.example.com", "/x", { "Content-Type": type }, { body });
    const started = performance.now();
    requestSignals(req, rulepack, { fetches_urls: true });
    const took = performance.now() - started;
    assert.ok(took < 1500, `${took.toFixed(0)} ms for ${body.slice(0, 40)} as ${type.slice(0, 60)}`);
  }
});

test("a megabyte in one form value, or 2,000 URL fields, is judged in well under a second", () => {
  const megabyte = (run) => run.repeat(1_000_000 / run.length);
  const bodies = ["u=http://" + "\ufdfa".repeat(1_000_000), "u=" + "\ufdfa".repeat(1_000_000),
    ...["a", "/", "@", "//", "\uff0f", "%61", "%C2%AD", "\u00ad"].flatMap((run) =>
      [`u=http://${megabyte(run)}@127.0.0.1/`, `u=${megabyte(run)}`]),
    `u=//127.0.0.1:${megabyte("0")}80/`,
    Array.from({ length: 2000 }, (_, i) => `u${i}=http://${"a".repeat(480)}`).join("&")];
  for (const body of bodies) {
    const req = Request.build("POST", "shop.example.com", "/x",
      { "Content-Type": "application/x-www-form-urlencoded" }, { body });
    const started = performance.now();
    requestSignals(req, rulepack, { fetches_urls: true });
    const took = performance.now() - started;
    assert.ok(took < 1500, `${took.toFixed(0)} ms for ${body.slice(0, 40)}`);
  }
});
