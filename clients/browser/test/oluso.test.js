import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { classicScript } from "../build.mjs";
import { createFetch, install, leadingZeroBits, sha256, solve } from "../oluso.js";

const here = path.dirname(fileURLToPath(import.meta.url)), root = path.join(here, "../../..");
const python = process.env.OLUSO_PYTHON ?? "python3";
const hasOluso = (() => {
  try { execFileSync(python, ["-c", "import oluso.challenge"], { cwd: root, stdio: "ignore" }); return true; }
  catch { return false; }
})();
const TOKEN = "v1.abcdef0123456789.1800000000.10.0011223344556677.0123456789abcdef0123456789abcdef";
const bitsOf = (token, answer) => leadingZeroBits(createHash("sha256").update(`${token}:${answer}`).digest());
const json = (status, data) => new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json" } });
const puzzle = (extra = {}) => ({ token: TOKEN, difficulty: 8, algorithm: "sha256-leading-zero-bits", expires_in: 300,
                                  submit: "/.oluso/challenge", ...extra });
const challenged = (extra) => json(429, { error: "Challenge", reference: "ol_1", challenge: puzzle(extra) });
const APP = "https://app.example.com", API = "https://api.example.com";
globalThis.location = new URL(`${APP}/page`); // the page these tests run on

/** A fetch that answers from a list and keeps its calls. */
function script(...answers) {
  const first = answers[0], options = typeof first === "function" ? { widget: answers.shift() }
    : Object.getPrototypeOf(first) === Object.prototype ? answers.shift() : {};
  const calls = [];
  const fake = async (input, init) => {
    const request = new Request(typeof input === "string" ? new URL(input, APP) : input, init);
    calls.push({ url: request.url, method: request.method, body: await request.text(), init });
    const answer = answers.shift();
    if (answer instanceof Error) throw answer;
    if (!answer.url) Object.defineProperty(answer, "url", { value: request.url, configurable: true });
    return answer;
  };
  return { calls, fetch: createFetch({ fetch: fake, ...options }) };
}

test("the plain JavaScript SHA-256 matches Node's", () => {
  for (const text of ["", "abc", "x".repeat(55), "x".repeat(56), "x".repeat(64), "x".repeat(1000), "é𝄞"]) {
    assert.equal(Buffer.from(sha256(new TextEncoder().encode(text))).toString("hex"),
                 createHash("sha256").update(text).digest("hex"));
  }
});

test("the solver finds the first answer, the one oluso.challenge.solve finds", async () => {
  let first = 0;
  while (bitsOf(TOKEN, first) < 10) first += 1;
  assert.equal(await solve(TOKEN, 10), String(first));
});

test("the solver tries at least 800,000 answers a second", async () => {
  // A busy shared address raises its puzzles by up to 5 bits, 32 times the work, so a slow phone needs a fast
  // search. This token's first 20-bit answer is about a million tries in. In Node on a 2023 laptop this took 3 to 6 s with
  // crypto.subtle or with each try hashed whole, and takes about 0.3 s now.
  const token = "v1.abcdef0123456789.1800000000.20.0011223344556600.0123456789abcdef0123456789abcdef";
  const started = performance.now(), answer = await solve(token, 20), seconds = (performance.now() - started) / 1000;
  assert.ok(bitsOf(token, answer) >= 20);
  const rate = (Number(answer) + 1) / seconds;
  assert.ok(rate > 800_000, `${Math.round(rate)} tries a second`);
});

test("the solver finds the first answer for tokens of any length", async () => {
  for (const length of [1, 54, 55, 63, 64, 100, 118, 119, 127, 128, 190]) {
    for (const difficulty of [1, 5, 10]) {
      const token = "t".repeat(length);
      let first = 0;
      while (bitsOf(token, first) < difficulty) first += 1;
      assert.equal(await solve(token, difficulty), String(first), `${length} characters, ${difficulty} bits`);
    }
  }
});

test("Python agrees with the solver", { skip: !hasOluso && "set OLUSO_PYTHON to a Python 3.10 or newer" }, async () => {
  const code = "import sys; from oluso.challenge import solve; print(solve(sys.argv[1], 12))";
  assert.equal(await solve(TOKEN, 12), execFileSync(python, ["-c", code, TOKEN], { cwd: root }).toString().trim());
});

test("a challenge is solved, answered as the page answers it, and the request sent again", async () => {
  const { calls, fetch } = script(challenged(), json(200, { ok: true }), json(200, { done: 1 }));
  const response = await fetch("/pay", { method: "POST", body: '{"a":1}', credentials: "include" });
  assert.deepEqual([response.status, await response.json()], [200, { done: 1 }]);
  assert.deepEqual(calls.map((c) => [c.method, c.url]),
                   [["POST", `${APP}/pay`], ["POST", `${APP}/.oluso/challenge`], ["POST", `${APP}/pay`]]);
  const sent = JSON.parse(calls[1].body);
  assert.deepEqual(Object.keys(sent), ["token", "answer"]);
  assert.equal(sent.token, TOKEN);
  assert.ok(bitsOf(TOKEN, sent.answer) >= 8);
  assert.deepEqual([calls[1].init.credentials, calls[1].init.headers["Content-Type"]], ["include", "application/json"]);
  assert.equal(calls[2].body, '{"a":1}');
});

test("a Request object with a body is sent again whole", async () => {
  const { calls, fetch } = script(challenged(), json(200, {}), json(200, {}));
  await fetch(new Request(`${APP}/pay`, { method: "PUT", body: "whole" }));
  assert.deepEqual([calls[0].body, calls[2].body, calls[2].method], ["whole", "whole", "PUT"]);
});

test("a refused answer comes with a fresh puzzle, and the client solves that one, three tries in all", async () => {
  const fresh = (n) => json(403, { error: "Not verified", challenge: puzzle({ token: `${TOKEN}${n}` }) });
  let run = script(challenged(), fresh(1), json(200, { ok: true }), json(200, {}));
  assert.equal((await run.fetch("/x")).status, 200);
  assert.equal(JSON.parse(run.calls[2].body).token, `${TOKEN}1`);
  run = script(challenged(), fresh(1), fresh(2), fresh(3));
  assert.equal((await run.fetch("/x")).status, 429);
  assert.equal(run.calls.length, 4);
});

test("a second challenge goes back to the caller", async () => {
  const { calls, fetch } = script(challenged(), json(200, { ok: true }), challenged());
  const response = await fetch("/x");
  assert.deepEqual([response.status, (await response.json()).error, calls.length], [429, "Challenge", 3]);
});

const provided = (extra = {}) => ({ token: TOKEN, algorithm: "provider", expires_in: 300, submit: "/.oluso/challenge",
  provider: { name: "turnstile", site_key: "k", script: "https://challenges.cloudflare.com/x.js", action: "oluso",
              cdata: "c" }, ...extra });
const TURNSTILE = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
const known = (challenge) => ({ ...challenge, provider: { ...challenge.provider, script: TURNSTILE } });
const guarded = (extra) => json(429, { error: "Challenge", reference: "ol_1", challenge: provided(extra) });

test("the app's widget answers a provider's challenge, and the request is sent again", async () => {
  const shown = [];
  const { calls, fetch } = script(async (challenge, { signal }) => { shown.push([challenge, signal.aborted]); return "tok"; },
                                  guarded(), json(200, { ok: true }), json(200, { done: 1 }));
  const response = await fetch("/pay", { method: "POST", body: "x" });
  assert.deepEqual([response.status, await response.json()], [200, { done: 1 }]);
  assert.deepEqual(shown, [[known(provided()), false]]);
  assert.deepEqual(JSON.parse(calls[1].body), { token: TOKEN, provider_token: "tok" });
  assert.deepEqual([calls[1].url, calls[2].body], [`${APP}/.oluso/challenge`, "x"]);
});

test("a refused widget token brings a fresh challenge, three tries in all", async () => {
  const fresh = (n) => json(403, { error: "Not verified", challenge: provided({ token: `${TOKEN}${n}` }) });
  const seen = [], widget = async (challenge) => { seen.push(challenge.token); return "tok"; };
  const { calls, fetch } = script(widget, guarded(), fresh(1), fresh(2), fresh(3));
  assert.equal((await fetch("/x")).status, 429);
  assert.deepEqual([seen, calls.length], [[TOKEN, `${TOKEN}1`, `${TOKEN}2`], 4]);
});

test("a widget that fails or gives no token leaves the first response to the caller", async () => {
  for (const widget of [async () => { throw new Error("closed"); }, async () => null, async () => "", () => 7]) {
    const { calls, fetch } = script(widget, guarded());
    const response = await fetch("/x");
    assert.deepEqual([response.status, (await response.json()).error, calls.length], [429, "Challenge", 1]);
  }
});

test("with a puzzle beside the provider, the widget wins, and without one the puzzle is solved", async () => {
  const both = () => challenged({ provider: provided().provider });
  let run = script(async () => "tok", both(), json(200, {}), json(200, {}));
  await run.fetch("/x");
  assert.deepEqual(JSON.parse(run.calls[1].body), { token: TOKEN, provider_token: "tok" });
  run = script(both(), json(200, {}), json(200, {}));
  await run.fetch("/x");
  assert.deepEqual(Object.keys(JSON.parse(run.calls[1].body)), ["token", "answer"]);
});

test("a widget option leaves puzzles alone, and must be a function", async () => {
  const run = script(async () => assert.fail("the widget was shown"), challenged(), json(200, {}), json(200, {}));
  assert.equal((await run.fetch("/x")).status, 200);
  assert.throws(() => createFetch({ widget: "turnstile" }), TypeError);
});

test("when every caller has gone, the widget hears it", async () => {
  const controller = new AbortController();
  let heard = false;
  const { calls, fetch } = script((challenge, { signal }) => new Promise((resolve) => {
    signal.addEventListener("abort", () => { heard = true; resolve("late"); });
    controller.abort();
  }), guarded());
  await assert.rejects(fetch("/x", { signal: controller.signal }), { name: "AbortError" });
  await new Promise((next) => setTimeout(next, 10));
  assert.deepEqual([heard, calls.length], [true, 1]);
});

const from = (url, answer) => Object.defineProperty(answer, "url", { value: url, configurable: true });

test("a challenge from an origin the app didn't list goes back unchanged, with no widget and no solving", async () => {
  const shown = [], widget = async () => { shown.push(1); return "tok"; };
  for (const origins of [[], ["https://other.example.com"], [`${API}:8443`], ["http://api.example.com"]]) {
    for (const answer of [guarded, challenged]) {
      const { calls, fetch } = script({ widget, origins }, answer());
      const response = await fetch(`${API}/x`);
      assert.equal(await response.text(), await answer().text());
      assert.deepEqual([calls.length, shown.length], [1, 0]);
    }
  }
});

test("a listed origin's challenge is answered, and so is the page's own", async () => {
  for (const [url, origin] of [[`${API}/x`, API], ["/x", APP]]) {
    let run = script({ widget: async () => "tok", origins: [`${API}/`] }, guarded(), json(200, {}), json(200, {}));
    assert.equal((await run.fetch(url)).status, 200);
    assert.deepEqual([run.calls[1].url, JSON.parse(run.calls[1].body).provider_token], [`${origin}/.oluso/challenge`, "tok"]);
    run = script({ origins: [API] }, challenged(), json(200, {}), json(200, {}));
    assert.equal((await run.fetch(url)).status, 200);
  }
});

test("a redirect to another origin counts as that origin, for the challenge and for the fresh one", async () => {
  const widget = async () => "tok";
  let run = script({ widget }, from("https://evil.example/x", guarded({ submit: "https://evil.example/s" })));
  assert.deepEqual([(await run.fetch("/x")).status, run.calls.length], [429, 1]);
  const shown = [];
  run = script({ widget: async ({ token }) => { shown.push(token); return "tok"; } }, guarded(),
               from("https://evil.example/s", json(403, { challenge: provided({ token: "theirs" }) })));
  assert.deepEqual([(await run.fetch("/x")).status, run.calls.length, shown], [429, 2, [TOKEN]]);
});

test("without a page, or on a page with no origin, only listed origins are answered", async (t) => {
  const page = globalThis.location;
  t.after(() => { globalThis.location = page; });
  for (const location of [undefined, new URL("data:text/html,x")]) {
    globalThis.location = location;
    let run = script(challenged());
    assert.equal((await run.fetch(`${APP}/x`)).status, 429);
    assert.equal(run.calls.length, 1);
    run = script({ origins: [APP] }, challenged(), json(200, {}), json(200, {}));
    assert.equal((await run.fetch(`${APP}/x`)).status, 200);
  }
});

test("the origins option takes only origins", () => {
  for (const origins of [API, ["api.example.com"], [`${API}/v1`], ["https://*.example.com"], ["*"], ["null"], [7], {}]) {
    assert.throws(() => createFetch({ origins }), TypeError, JSON.stringify(origins));
  }
});

test("the widget never gets a script address from the response", async () => {
  const seen = async (provider) => {
    let given;
    const { fetch } = script(async (challenge) => { given = challenge.provider; return null; },
                             guarded({ provider: { site_key: "k", ...provider } }));
    await fetch("/x");
    return given;
  };
  const evil = "https://evil.example/x.js";
  assert.equal((await seen({ name: "turnstile", script: evil })).script, TURNSTILE);
  assert.equal((await seen({ name: "turnstile" })).script, TURNSTILE);
  assert.equal((await seen({ name: "recaptcha_v3", site_key: "k&onload=x", script: evil })).script,
               "https://www.google.com/recaptcha/api.js?render=k%26onload%3Dx");
  for (const name of ["acme", "constructor", "__proto__", "Turnstile"]) {
    const given = await seen({ name, script: evil, proof: "p" });
    assert.deepEqual([given.name, "script" in given, given.proof], [name, false, "p"]);
  }
});

test("the script addresses are the ones in oluso/providers.py",
     { skip: !hasOluso && "set OLUSO_PYTHON to a Python 3.10 or newer" }, async () => {
  const code = `import json
from oluso.providers import load_providers
print(json.dumps({n: p.script.replace("{site_key}", "k") for n, p in load_providers().items()}))`;
  const expected = JSON.parse(execFileSync(python, ["-c", code], { cwd: root }));
  assert.equal(Object.keys(expected).length, 4);
  for (const [name, address] of Object.entries(expected)) {
    let given;
    const { fetch } = script(async ({ provider }) => { given = provider.script; return null; },
                             guarded({ provider: { name, site_key: "k" } }));
    await fetch("/x");
    assert.equal(given, address);
  }
});

const unchanged = {
  "a provider's challenge without a widget option": () => guarded(),
  "a 429 without a challenge": () => json(429, { error: "Too many attempts", reference: "ol_1" }),
  "a 429 that isn't JSON": () => new Response("<html>slow down</html>", { status: 429 }),
  "another status with a challenge": () => json(403, { challenge: puzzle() }),
  "another algorithm": () => challenged({ algorithm: "md5" }),
  "a puzzle past maxDifficulty": () => challenged({ difficulty: 25 }),
  "a difficulty that isn't a number": () => challenged({ difficulty: "8" }),
  "a submit address on another origin": () => challenged({ submit: "https://evil.example/x" }),
};
for (const [name, answer] of Object.entries(unchanged)) {
  test(`${name} goes back unchanged, body unread`, async () => {
    const { calls, fetch } = script(answer());
    const response = await fetch("/x");
    assert.equal(await response.text(), await answer().text());
    assert.equal(calls.length, 1);
  });
}

test("when the answer can't be sent, the first response goes back", async () => {
  const { fetch } = script(challenged(), new TypeError("offline"));
  const response = await fetch("/x");
  assert.deepEqual([response.status, (await response.json()).error], [429, "Challenge"]);
});

test("a request that can't be repeated, or keeps no cookies, goes back unchanged", async () => {
  let run = script(challenged());
  assert.equal((await run.fetch("/x", { method: "POST", body: new ReadableStream({ start: (c) => c.close() }), duplex: "half" })).status, 429);
  assert.equal(run.calls.length, 1);
  run = script(challenged());
  assert.equal((await run.fetch("/x", { credentials: "omit" })).status, 429);
  assert.equal(run.calls.length, 1);
});

test("an abort while solving rejects as fetch does", async () => {
  const controller = new AbortController();
  const { calls, fetch } = script(challenged({ difficulty: 24 }), json(200, {}));
  const pending = fetch("/x", { signal: controller.signal });
  setTimeout(() => controller.abort(), 20);
  await assert.rejects(pending, { name: "AbortError" });
  assert.equal(calls.length, 1);
});

test("requests challenged together share one answer", async () => {
  let solved = false, submits = 0;
  const fetch = createFetch({ fetch: async (input) => {
    let answer = json(200, {});
    if (input.toString().endsWith("/.oluso/challenge")) { submits += 1; solved = true; }
    else if (!solved) answer = challenged();
    Object.defineProperty(answer, "url", { value: `${APP}/x` });
    return answer;
  } });
  const statuses = await Promise.all([1, 2, 3].map(() => fetch(`${APP}/x`).then((r) => r.status)));
  assert.deepEqual([statuses, submits], [[200, 200, 200], 1]);
});

test("one caller's abort leaves the others waiting for the same answer", async () => {
  let submitted = false;
  const fetch = createFetch({ fetch: async (input) => {
    if (String(input).endsWith("/.oluso/challenge")) submitted = true;
    const answer = submitted ? json(200, {}) : challenged({ difficulty: 19 }); // about 850,000 tries
    Object.defineProperty(answer, "url", { value: `${APP}/x` });
    return answer;
  } });
  const controller = new AbortController();
  const [left, stayed] = [fetch(`${APP}/x`, { signal: controller.signal }), fetch(`${APP}/x`)];
  setTimeout(() => controller.abort(), 5);
  await assert.rejects(left, { name: "AbortError" });
  assert.equal((await stayed).status, 200);
});

test("install replaces fetch and undoes it", () => {
  const original = globalThis.fetch;
  const undo = install();
  assert.notEqual(globalThis.fetch, original);
  undo();
  assert.equal(globalThis.fetch, original);
});

test("the classic script is the module's build, and sets window.Oluso", async () => {
  const built = readFileSync(path.join(here, "../oluso.classic.js"), "utf8");
  assert.equal(built, classicScript(readFileSync(path.join(here, "../oluso.js"), "utf8")));
  const window = vm.createContext({ TextEncoder, crypto, setTimeout });
  vm.runInContext(built, window);
  assert.deepEqual(Object.keys(window.Oluso).sort(), ["createFetch", "install", "leadingZeroBits", "sha256", "solve"]);
  assert.equal(await window.Oluso.solve(TOKEN, 8), await solve(TOKEN, 8));
});

/** Node's fetch keeps no cookies and names itself, so this adds what a browser would. */
function browserFetch() {
  const jar = new Map();
  return async (input, init = {}) => {
    const headers = new Headers(init.headers);
    headers.set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36");
    if (jar.size) headers.set("Cookie", [...jar].map((pair) => pair.join("=")).join("; "));
    const response = await fetch(input, { ...init, headers });
    for (const line of response.headers.getSetCookie()) {
      const [name, value] = line.split(";")[0].split("=");
      jar.set(name, value);
    }
    return response;
  };
}

/** Starts the app behind Oluso and returns its address. */
async function startApp(t, ...args) {
  const app = spawn(python, ["clients/browser/test/challenge_app.py", ...args],
                    { cwd: root, stdio: ["ignore", "pipe", "inherit"] });
  t.after(() => app.kill());
  return (await new Promise((resolve, reject) => {
    app.stdout.once("data", (data) => resolve(data.toString()));
    app.once("exit", () => reject(new Error("the test app didn't start")));
  })).trim();
}

test("against the real challenge code, a provider's widget earns a pass that works",
     { skip: !hasOluso && "set OLUSO_PYTHON to a Python 3.10 or newer" }, async (t) => {
  const url = await startApp(t, "--provider"), plain = browserFetch();
  let tries = 0;
  // The app's stand-in provider refuses "wrong" and takes the proof it handed out.
  const origins = [url];
  const client = createFetch({ fetch: plain, origins,
                               widget: async ({ provider }) => (tries++ ? provider.proof : "wrong") });
  assert.equal((await client(`${url}/busy`)).status, 200);
  const stopped = await createFetch({ fetch: plain, origins })(`${url}/busy`); // without a widget, a plain 429
  assert.deepEqual([stopped.status, (await stopped.json()).challenge.provider.name], [429, "test"]);
  const response = await client(`${url}/busy`, { method: "POST", body: "order 1" });
  assert.deepEqual([response.status, await response.json(), tries], [200, { method: "POST", body: "order 1" }, 2]);
});

test("against the real challenge code, a solved puzzle earns a pass that works",
     { skip: !hasOluso && "set OLUSO_PYTHON to a Python 3.10 or newer" }, async (t) => {
  const url = await startApp(t);
  const plain = browserFetch(), client = createFetch({ fetch: plain, origins: [url] });

  assert.equal((await client(`${url}/busy`)).status, 200); // the limit's one free request
  assert.equal((await plain(`${url}/busy`)).status, 429); // without the client, the next one stops
  const response = await client(`${url}/busy`, { method: "POST", body: "order 1" });
  assert.deepEqual([response.status, await response.json()], [200, { method: "POST", body: "order 1" }]);
  assert.equal((await plain(`${url}/busy`)).status, 200); // the pass is in the jar now
  assert.equal((await plain(`${url}/busy`)).status, 200);
  assert.equal((await plain(`${url}/busy`)).status, 429); // three uses, then a new pass
  assert.equal((await client(`${url}/busy`)).status, 200);

  await client(`${url}/slow`);
  const stopped = await client(`${url}/slow`);
  assert.deepEqual([stopped.status, (await stopped.json()).error], [429, "Too many attempts"]);
});
