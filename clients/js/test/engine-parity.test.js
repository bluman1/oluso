// The places where Python and JavaScript could differ: text, numbers, addresses, patterns, body parsing, hashes,
// tokens, and whole answers. fixtures/parity.json.gz says what Python does; scripts/make-parity-fixture.py writes it. A
// bigger one, written elsewhere, runs with PARITY_FIXTURE=file.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { after, test } from "node:test";
import { gunzipSync } from "node:zlib";

import { multipartFields } from "../src/engine/body.js";
import {
  clientId, Engine, fingerprint, loadPolicy, loadRulepack, MemoryStore, networkBlock, networkKey, objectIds,
  pagePolicy, passCookie, pickClientIp, Request, Runtime, setLogger, settingsFrom, solve, splitTarget
} from "../src/engine/index.js";
import { parseAddress, parseNetwork } from "../src/engine/ipaddress.js";
import { keyDigits, keyValue } from "../src/engine/policy.js";
import {
  floatRepr, len, nfkc, parseQsl, repr, round3, splitLines, strip, unquote, unquotePlus
} from "../src/engine/py.js";
import { regex, UntranslatableError } from "../src/engine/regex.js";
import { canonicalPath, cleanIp, hasDotSegments, segmentPath } from "../src/engine/request.js";
import { targetFrom } from "../src/engine/runtime.js";
import { hostsOf, requestSignals, serialized, tokensIn, urlsIn } from "../src/engine/signals.js";
import { bytesOfHex, plain } from "./engine-helpers.js";

const file = process.env.PARITY_FIXTURE ?? new URL("fixtures/parity.json.gz", import.meta.url);
const fixture = JSON.parse(gunzipSync(readFileSync(file)));
const logger = setLogger({ warning() {}, error() {} });
after(() => setLogger(logger));

/** Random bytes in the order Python drew them, as hex. */
function replay(hex) {
  let left = hex;
  return Object.assign((n) => {
    const taken = left.slice(0, 2 * n);
    assert.equal(taken.length, 2 * n, "asked for more randomness than Python did");
    left = left.slice(2 * n);
    return bytesOfHex(taken);
  }, { done: () => assert.equal(left, "", "used less randomness than Python did") });
}

test("text", () => {
  for (const { text, ...want } of fixture.texts) {
    assert.deepEqual({ unquote: unquote(text), unquote_plus: unquotePlus(text), pairs: parseQsl(text),
      blank_pairs: parseQsl(text, true), strip: strip(text), lines: splitLinesAsPython(text), lower: text.toLowerCase(),
      nfkc: nfkc(text), repr: repr(text), length: len(text), digits: keyValue(text, "digits"),
      key: keyValue(text, "text"), urls: urlsIn(text.toLowerCase()), serialized: serialized(text) }, want, repr(text));
  }
});

// str.splitlines drops the empty line after a last line break, which the engine's use of it never sees.
function splitLinesAsPython(text) {
  const lines = splitLines(text);
  if (lines.at(-1) === "") lines.pop();
  return lines;
}

test("numbers", () => {
  // JSON carries -0.0 and 1.0, which JSON.parse keeps as numbers.
  for (const [value, text, rounded] of fixture.floats) {
    assert.deepEqual([floatRepr(value), floatRepr(round3(value))], [text, rounded]);
  }
});

test("paths", () => {
  for (const [path, target, canonical, segments, dots] of fixture.paths) {
    assert.deepEqual([splitTarget(path), canonicalPath(path), segmentPath(path), hasDotSegments(path)],
      [target, canonical, segments, dots], repr(path));
  }
});

test("addresses", () => {
  for (const [text, about, clean, key, block, wide] of fixture.addresses) {
    const a = parseAddress(text);
    assert.deepEqual(a && { text: a.toString(), global: a.isGlobal, private: a.isPrivate, loopback: a.isLoopback,
      link_local: a.isLinkLocal, mapped: a.mapped?.toString() ?? null, sixtofour: a.sixToFour?.toString() ?? null },
    about, text);
    assert.deepEqual([cleanIp(text), networkKey(text), networkBlock(text), networkBlock(text, 20, 40)],
      [clean, key, block, wide], text);
  }
  for (const [text, kind, want] of fixture.networks) {
    let got;
    try {
      const network = parseNetwork(text);
      got = ["ok", [network.toString(), fixture.picked.filter((address) => parseAddress(address)?.in(network))]];
    } catch (error) {
      got = ["error", error.message];
    }
    assert.deepEqual(got, [kind, want], text);
  }
});

test("patterns", () => {
  const units = (text, at) => len(text.slice(0, at));
  for (const [source, flags, refused, found] of fixture.patterns) {
    let pattern;
    try {
      pattern = regex(source, flags);
    } catch (error) {
      if (error instanceof UntranslatableError) {
        // Rules refuse all of these in Python too, except a character's name, which oluso check warns about.
        assert.match(source, /\\N\{|\(\?\(|\(\?>|[+*]\+/);
        continue;
      }
      assert.equal(error.message, refused, source);
      continue;
    }
    assert.equal(refused, null, `Python refuses ${source}: ${refused}`);
    // The languages differ on what a repeated group last matched, and on whether it repeats an empty match, so for
    // those only where a match starts, and whether there is one, has to agree. A rule asks nothing else of a pattern.
    // They also go on from an empty match in different places, and the engine lists or replaces no match that can be
    // empty.
    const repeats = /\)[*+?{]/.test(source);
    fixture.subjects.forEach((text, i) => {
      const hit = pattern.search(text), start = hit && units(text, hit.index), whole = pattern.fullmatch(text) !== null;
      const where = `${source} (${flags}) on ${repr(text)}`, [first, full, all, swapped] = found[i];
      if (repeats) assert.deepEqual([start, whole], [first && first[0], full], where);
      else assert.deepEqual([hit && [start, ...hit].map((v) => v ?? null), whole], [first, full], where);
      if (!repeats && !all.includes("")) {
        assert.deepEqual([[...pattern.matches(text)].map((m) => m[0]), pattern.sub(() => "_", text)], [all, swapped],
          where);
      }
    });
  }
});

test("bodies", () => {
  for (const want of fixture.bodies) {
    const { type, body, query } = want;
    const req = Request.build("POST", "shop.example.com", "/x/5", { "Content-Type": type }, { query, body });
    const { values, names, pairs, query_names, body_names, data, complete, deep, unclear } = req.parsed;
    assert.deepEqual(plain({ values, names, pairs, query_names, body_names, complete, deep, unclear, data: repr(data),
      parts: multipartFields(body, type), objects: objectIds(req), target: targetFrom(body, type, ["a", "id"]) }),
    Object.fromEntries(Object.entries(want).filter(([k]) => !["type", "body", "query", "fields"].includes(k))),
    `${type}: ${repr(body.slice(0, 300))} ?${repr(query)}`);
  }
});

test("made-up attacks set off the same checks, in the same words", { timeout: 60_000 }, () => {
  const pack = loadRulepack(), kinds = new Set();
  for (const [path, query, body, type, fetches_urls, want] of fixture.attacks) {
    const req = Request.build("POST", "shop.example.com", path, { "Content-Type": type }, { query, body });
    const found = requestSignals(req, pack, { fetches_urls });
    assert.deepEqual(found.map((s) => [s.key, s.weight, s.reason, s.hard]), want, repr([path, query, body].join(" ")));
    for (const [key] of want) kinds.add(key);
  }
  for (const key of ["sql_injection", "sql_probe", "crlf_injection", "internal_url", "unread_input"]) {
    assert.ok(kinds.has(key), key);
  }
});

test("the scan for tokens finds exactly what the pattern does", () => {
  const pattern = /e[yw][A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*/g;
  const same = (text) => assert.deepEqual([...tokensIn(text)], text.match(pattern) ?? [], text);
  let texts = [""];
  for (let length = 0; length < 8; length++) {
    for (const text of texts) if (length < 7 || text.startsWith("e")) same(text);
    texts = texts.flatMap((text) => [..."eyw.a "].map((char) => text + char));
  }
  let seed = 5;
  const next = (n) => { seed = (seed * 48271) % 2147483647; return seed % n; };
  for (let i = 0; i < 20_000; i++) {
    same(Array.from({ length: 8 + next(53) }, () => "eyw.aA-_ e"[next(10)]).join(""));
  }
});

test("clients, keys, and hosts", () => {
  for (const [headers, whole, print, client] of fixture.clients) {
    const req = Request.build("GET", "shop.example.com", "/", headers, { headers_complete: whole });
    assert.deepEqual([fingerprint(req), clientId(req)], [print, client], JSON.stringify(headers));
  }
  for (const [value, digits, want] of fixture.key_digits) assert.equal(keyDigits(value, digits), want);
  for (const [url, want] of fixture.hosts) assert.deepEqual(hostsOf(url), want, url);
  const proxies = [parseNetwork("192.0.2.0/28")];
  for (const [remote, header, trusted, want] of fixture.client_ips) {
    assert.equal(pickClientIp(remote, header, proxies, trusted), want, `${remote} ${header} ${trusted}`);
  }
});

test("settings that Python refuses are refused, in the same words", () => {
  for (const [settings, , want] of fixture.settings) {
    if (!("POLICY" in settings)) assert.throws(() => settingsFrom(settings), /POLICY setting/);
    else assert.throws(() => settingsFrom(settings), (error) => error.message === want);
  }
});

test("a session made to reach every kind of limit gets Python's decisions, tokens, and counters", async () => {
  const most = { decide: 0, record: 0, issue: 0, submit: 0 }, verdicts = new Set();
  for (const { policy, calls, left } of fixture.sessions) {
    const memory = new MemoryStore();
    let now = 0, random = null, runs = 0;
    const store = { run: (ops, at) => { runs++; return memory.run(ops, at); } };
    const engine = new Engine(loadPolicy(policy), loadRulepack(fixture.pack), { store, clock: () => now,
      target_salt: "salt", challenge_secret: fixture.secret, random: (n) => random(n) });
    const counted = async (name, call) => {
      runs = 0;
      const result = await call();
      most[name] = Math.max(most[name], runs);
      return result;
    };
    for (const [i, call] of calls.entries()) {
      const { method, host, path, headers, query, ip } = call.request;
      const req = Request.build(method, host, path, headers, { query, ip });
      now = call.now;
      random = replay(call.random);
      const decision = await counted("decide", () => engine.decide(req,
        { target: call.target, keys: call.keys, account: call.account }));
      random.done();
      verdicts.add(decision.verdict);
      assert.deepEqual(plain(decision), call.decision, `call ${i}: ${JSON.stringify(call.request)}`);
      if (call.challenge) {
        const { puzzle, answer, pass } = call.challenge;
        random = replay(call.challenge.random);
        assert.deepEqual(await counted("issue", () => engine.issueChallenge(req)), puzzle);
        if (!["1", "x"].includes(answer)) assert.equal(solve(puzzle.token, puzzle.difficulty), answer);
        assert.equal(await counted("submit", () => engine.submitChallenge(req, puzzle.token, { answer })), pass);
        random.done();
      }
      if ("status" in call) {
        await counted("record", () => engine.recordOutcome(req, decision, call.status,
          { outcome: call.outcome, keys: call.later }));
      }
    }
    [memory.hits, memory.sets, memory.flags].forEach((table, i) => {
      assert.deepEqual(Object.fromEntries([...table.probation, ...table.protected].map(([key, value]) => [key,
        value instanceof Map ? Object.fromEntries(value) : value])),
      Object.fromEntries(Object.entries(left[i]).map(([key, value]) => [key,
        Array.isArray(value[0]) ? Object.fromEntries(value) : value])));
    });
  }
  assert.deepEqual([...verdicts].sort(), ["allow", "block", "challenge", "hold"]);
  assert.deepEqual(most, { decide: 3, record: 2, issue: 1, submit: 2 });
});

test("Oluso's own responses are Python's, page and all", async () => {
  let runtime = null, provider, random;
  for (const { settings, provider: name, method, path, headers, random: drawn, answer } of fixture.answers) {
    if (!runtime || name !== provider) {
      runtime = new Runtime(settings, { clock: () => 1_800_000_000.5, random: (n) => random(n) });
      provider = name;
    }
    random = replay(drawn);
    const req = runtime.request(method, "shop.example.com", path, "", headers, "192.0.2.1", { scheme: "https" });
    let got = null;
    if (runtime.isChallengePath(req)) got = await runtime.challengeEndpoint(req, { prefix: "/app" });
    else {
      const decision = await runtime.check(req);
      if (decision.blocked) got = await runtime.answer(decision, req, { prefix: "/app" });
    }
    random.done();
    assert.deepEqual(got && [got.status, got.headers.map(([k, v]) => [k.toLowerCase(), v]).sort(), got.body], answer,
      `${name} ${method} ${path}`);
  }
});

test("cookies and page policies", () => {
  const { challenge } = loadPolicy({ version: "1" });
  assert.deepEqual([true, false].map((secure) => passCookie("v", challenge, secure)), fixture.cookie);
  assert.equal(pagePolicy("n"), fixture.page_policy);
});
