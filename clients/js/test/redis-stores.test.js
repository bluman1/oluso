// Both Redis stores against a real Redis on this machine, and against Python's RedisStore sharing it.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { setTimeout as pause } from "node:timers/promises";
import tls from "node:tls";
import { fileURLToPath } from "node:url";
import { RedisRestStore } from "../src/stores/redis-rest.js";
import { RedisStore } from "../src/stores/redis-tcp.js";
import { hasRedis, onTraceClock, startRedis } from "./redis-server.js";
import { storeContract } from "./store-contract.js";
import { startShim } from "./upstash-shim.js";

const TOKEN = "test-token";
const NOW = 1_790_000_000.25;
const skip = !hasRedis && "redis-server isn't installed";
const fixture = (name) => fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));
const venv = fileURLToPath(new URL("../../../.venv/bin/python", import.meta.url));
const python = [process.env.OLUSO_PYTHON, venv, "python3"]
  .find((path) => path && spawnSync(path, ["-c", "import redis"]).status === 0);
const skipInterop = skip || (!python && "set OLUSO_PYTHON to a Python with redis-py to run this");

let redis, shim;
before(async () => {
  if (skip) return;
  redis = await startRedis();
  shim = await startShim({ port: redis.port, token: TOKEN });
});
after(async () => {
  await shim?.close();
  await redis?.stop();
});

const freshPrefix = () => `t${randomBytes(6).toString("hex")}:`;
const makers = {
  "Redis over REST": (options) => new RedisRestStore({ url: shim.url, token: TOKEN, timeout: 5000, ...options }),
  "Redis over TCP": (options) => new RedisStore({ url: redis.url, timeout: 5000, ...options }),
};

for (const [label, make] of Object.entries(makers)) {
  storeContract(label, (trace) => {
    const prefix = freshPrefix();
    const store = make({ prefix });
    const timed = trace?.clock === "grid" ? onTraceClock(redis, prefix, store) : { store, advance: () => {} };
    return { ...timed, close: () => store.close?.() };
  }, { skip });

  test(`${label}: runs that overlap don't mix up their answers`, { skip }, async () => {
    const store = make({ prefix: freshPrefix() });
    const runs = await Promise.all(Array.from({ length: 50 }, (_, i) => store.run(
      [["add", `k${i}`, `m${i}`, 60], ["names", `k${i}`, 60], ["hit", "all", 60]], NOW)));
    runs.forEach(([, names], i) => assert.deepEqual(names, [`m${i}`]));
    assert.deepEqual(runs.map((r) => r[2]).sort((a, b) => a - b), Array.from({ length: 50 }, (_, i) => i + 1));
    store.close?.();
  });

  test(`${label}: a shorter window never shortens a key's life`, { skip }, async () => {
    const prefix = freshPrefix();
    const store = make({ prefix });
    await store.run([["hit", "h", 3600], ["add", "m", "a", 3600]], NOW);
    await store.run([["hit", "h", 60], ["add", "m", "b", 60], ["count", "h", 3]], NOW + 1);
    for (const key of ["h", "m"]) assert.ok(Number(await redis.command("TTL", prefix + key)) > 3000, key);
    store.close?.();
  });

  test(`${label}: a script Redis has forgotten is sent again, and counts once`, { skip }, async () => {
    const store = make({ prefix: freshPrefix() });
    await redis.command("SCRIPT", "FLUSH");
    assert.deepEqual(await store.run([["hit", "k", 60]], NOW), [1]);
    assert.deepEqual(await store.run([["hit", "k", 60]], NOW), [2]);
    store.close?.();
  });

  test(`${label}: an error from Redis throws, and its text stays out of the message`, { skip }, async () => {
    const prefix = freshPrefix();
    const store = make({ prefix });
    await redis.command("SET", `${prefix}ada@example.com`, "text");
    await assert.rejects(store.run([["hit", "ada@example.com", 60]], NOW), (error) => {
      assert.deepEqual([error.name, error.kind], ["StoreError", "redis"]);
      assert.doesNotMatch(error.message, /ada/);
      assert.match(error.cause.message, /WRONGTYPE/);
      return true;
    });
    assert.deepEqual(await store.run([["count", "other", 60]], NOW), [0]);
    store.close?.();
  });

  test(`${label}: bad operations never leave`, { skip }, async () => {
    const store = make({ prefix: freshPrefix() });
    for (const [ops, now] of [[[["drop", "k"]], NOW], [[["hit", 7, 60]], NOW], [[["hit", "k", NaN]], NOW],
                              [[["hit", "k", 60]], undefined], [[["add", "k", null, 60]], NOW],
                              [[["flag", "k", 60]], NOW]]) {
      await assert.rejects(store.run(ops, now), { name: "StoreError", kind: "request" });
    }
    store.close?.();
  });

  test(`${label}: leaves what Python's RedisStore leaves`, { skip: skipInterop }, async () => {
    // The same steps through each, under its own prefix, with the same hex in both.
    const { traces } = JSON.parse(readFileSync(fixture("store-traces.json"), "utf8"));
    const [ours, theirs] = [freshPrefix(), freshPrefix()];
    const store = make({ prefix: ours, random: () => 0xabcdef01 / 2 ** 32 });
    for (const trace of traces.filter((t) => t.name.startsWith("random"))) {
      const steps = trace.steps.map(({ now, ops }) => ({ now, ops }));
      const started = Date.now();
      const expected = await inPython({ prefix: theirs, hex: "abcdef01", steps });
      for (const [i, { now, ops }] of steps.entries()) assert.deepEqual(await store.run(ops, now), expected[i]);
      const [mine, python] = [await dump(ours), await dump(theirs)];
      const between = Date.now() - started; // Python set its keys after the start, and ours before now
      assert.ok(Object.keys(python).length > 5);
      assert.deepEqual(Object.keys(mine).sort(), Object.keys(python).sort());
      for (const [key, value] of Object.entries(python)) {
        assert.deepEqual(mine[key].value, value.value, key);
        // Python ran first, and flags depend on the clock it saw, so allow for the time between them.
        assert.ok(Math.abs(mine[key].ttl - value.ttl) <= between + 50,
          `${key}: ${mine[key].ttl} and ${value.ttl} ms left, ${between} ms apart`);
      }
      for (const prefix of [ours, theirs]) {
        for (const key of await redis.command("KEYS", `${prefix}*`)) await redis.command("DEL", key);
      }
    }
    store.close?.();
  });

  test(`${label}: goes on from Python's counters, and Python from ours`, { skip: skipInterop }, async () => {
    const prefix = freshPrefix();
    const store = make({ prefix });
    const write = [["hit", "h|zürich", 60], ["hit", "h|zürich", 60], ["add", "m|鍵", "ada@example.com", 60],
                   ["flag", "f1", 60, "block|limit"], ["flag", "f2", 60, "challenge|limit|passable"],
                   ["flag", "f3", 30, "hold|limit"]];
    const go_on = [["count", "h|zürich", 60], ["hit", "h|zürich", 60], ["add", "m|鍵", "zoë@example.com", 60],
                   ["names", "m|鍵", 60], ["flag", "f1", 600, "hold|weaker"], ["flag", "f2", 60, "challenge|firm"],
                   ["flag", "f3", 60, "hold|longer"], ["reason", "f1"], ["reason", "f2"], ["reason", "f3"]];
    const later = NOW + 59;
    const expected = [2, 3, 2, ["ada@example.com", "zoë@example.com"], null, null, null, "block|limit",
                      "challenge|firm", "hold|longer"];
    assert.deepEqual(await inPython({ prefix, steps: [{ now: NOW, ops: write }] }), [[1, 2, 1, null, null, null]]);
    assert.deepEqual(await store.run(go_on, later), expected);
    // Past the first writer's window, only what the second wrote is left.
    assert.deepEqual(await inPython({ prefix, steps: [{ now: NOW + 60, ops: [["count", "h|zürich", 60],
      ["names", "m|鍵", 60], ["reason", "f2"]] }] }), [[1, ["zoë@example.com"], "challenge|firm"]]);

    const other = freshPrefix();
    const ours = make({ prefix: other });
    assert.deepEqual(await ours.run(write, NOW), [1, 2, 1, null, null, null]);
    assert.deepEqual(await inPython({ prefix: other, steps: [{ now: later, ops: go_on }] }), [expected]);
    store.close?.();
    ours.close?.();
  });
}

test("REST: one request for each run, with the token and every key declared", { skip }, async () => {
  const store = makers["Redis over REST"]({ prefix: "p:" + freshPrefix() });
  await store.run([["hit", "warm", 60]], NOW);
  shim.requests.length = 0;
  await store.run([["hit", "a", 60], ["count", "a", 60], ["reason", "b"], ["names", "c", 5]], NOW);
  assert.equal(shim.requests.length, 1);
  const [{ method, url, headers, body }] = shim.requests;
  assert.deepEqual([method, url, headers.authorization], ["POST", "/", `Bearer ${TOKEN}`]);
  const [command, sha, count, ...rest] = JSON.parse(body);
  assert.equal(command, "EVALSHA");
  assert.match(sha, /^[0-9a-f]{40}$/);
  assert.equal(count, 3);
  assert.deepEqual(rest.slice(0, 3).map((key) => key.slice(-1)), ["a", "b", "c"]);
});

test("REST: a wrong token throws", { skip }, async () => {
  const store = new RedisRestStore({ url: shim.url, token: "wrong" });
  await assert.rejects(store.run([["hit", "k", 60]], NOW), { kind: "status", message: /401/ });
});

test("TCP: signs in and picks a database", { skip }, async (t) => {
  const locked = await startRedis("--user", "oluso", "on", ">p@ss/word", "~*", "+@all", "--requirepass", "s3cret");
  t.after(() => locked.stop());
  const at = (credentials, db = "") => new RedisStore({ url: `redis://${credentials}127.0.0.1:${locked.port}${db}` });
  const stores = [at(":s3cret@", "/3"), at("oluso:p%40ss%2Fword@", "/3"), at(":s3cret@")];
  assert.deepEqual(await stores[0].run([["hit", "k", 60]], NOW), [1]);
  assert.deepEqual(await stores[1].run([["hit", "k", 60]], NOW), [2]);
  assert.deepEqual(await stores[2].run([["count", "k", 60]], NOW), [0]);
  for (const bad of [at(""), at(":wrong@"), at(":s3cret@", "/99")]) {
    await assert.rejects(bad.run([["hit", "k", 60]], NOW), { kind: "redis" });
    await assert.rejects(bad.run([["hit", "k", 60]], NOW), (error) => !/wrong|s3cret/.test(error.message));
  }
  for (const store of stores) store.close();
});

test("TCP: rediss:// checks the server's certificate", { skip }, async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "oluso-tls-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const made = spawnSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj",
    "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-keyout", join(dir, "key"),
    "-out", join(dir, "cert")]);
  if (made.status !== 0) return t.skip("openssl can't make a certificate here");
  const [key, cert] = await Promise.all([readFile(join(dir, "key")), readFile(join(dir, "cert"))]);
  const proxy = tls.createServer({ key, cert }, (socket) => {
    const upstream = net.connect(redis.port, "127.0.0.1");
    socket.on("error", () => upstream.destroy()).pipe(upstream).on("error", () => {}).pipe(socket);
  });
  proxy.on("tlsClientError", () => {});
  await new Promise((resolve) => proxy.listen(0, "localhost", resolve));
  t.after(() => proxy.close());
  const url = `rediss://localhost:${proxy.address().port}`;
  const trusted = new RedisStore({ url, prefix: freshPrefix(), tls: { ca: cert }, timeout: 5000 });
  assert.deepEqual(await trusted.run([["hit", "k", 60], ["hit", "k", 60]], NOW), [1, 2]);
  trusted.close();
  await assert.rejects(new RedisStore({ url, timeout: 5000 }).run([["hit", "k", 60]], NOW), { kind: "network" });
});

test("TCP: a dropped connection is replaced, and nothing counts twice", { skip }, async () => {
  const store = makers["Redis over TCP"]({ prefix: freshPrefix() });
  assert.deepEqual(await store.run([["hit", "k", 60]], NOW), [1]);
  await redis.command("CLIENT", "KILL", "TYPE", "normal", "SKIPME", "yes");
  assert.deepEqual(await store.run([["hit", "k", 60]], NOW), [2]);
  await redis.command("CLIENT", "KILL", "TYPE", "normal", "SKIPME", "yes");
  await pause(50); // this time the store has seen it close
  assert.deepEqual(await store.run([["hit", "k", 60]], NOW), [3]);
  store.close();
  await assert.rejects(store.run([["hit", "k", 60]], NOW), { kind: "network" });
});

test("TCP: an idle store doesn't keep the process alive", { skip }, async () => {
  const file = new URL("../src/stores/redis-tcp.js", import.meta.url).href;
  const code = `import { RedisStore } from ${JSON.stringify(file)};
    const store = new RedisStore({ url: ${JSON.stringify(redis.url)}, prefix: "idle:" });
    console.log(JSON.stringify([await store.run([["count", "k", 60]], 1), await store.run([["count", "k", 60]], 1)]));`;
  const child = spawn(process.execPath, ["--input-type=module", "-e", code], { stdio: ["ignore", "pipe", "inherit"] });
  let output = "";
  child.stdout.on("data", (chunk) => { output += chunk; });
  const timer = setTimeout(() => child.kill("SIGKILL"), 10_000);
  const status = await new Promise((resolve) => child.once("close", resolve));
  clearTimeout(timer);
  assert.deepEqual([status, output.trim()], [0, "[[0],[0]]"]);
});

async function inPython(job) {
  const child = spawn(python, [fixture("redis_interop.py")], { stdio: ["pipe", "pipe", "inherit"] });
  child.stdin.end(JSON.stringify({ url: redis.url, ...job }));
  const chunks = [];
  for await (const chunk of child.stdout) chunks.push(chunk);
  return JSON.parse(Buffer.concat(chunks).toString());
}

/** Every key under a prefix, without the prefix: its value with exact scores, and the ms it has left. */
async function dump(prefix) {
  const found = {};
  for (const key of await redis.command("KEYS", `${prefix}*`)) {
    const type = await redis.command("TYPE", key);
    found[key.slice(prefix.length)] = {
      value: await (type === "zset" ? redis.command("ZRANGE", key, 0, -1, "WITHSCORES") : redis.command("GET", key)),
      ttl: await redis.command("PTTL", key),
    };
  }
  return found;
}
