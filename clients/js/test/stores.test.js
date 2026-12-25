// What the stores do without a real server behind them: options, wire formats, sharding, and failures.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import { test } from "node:test";
import { DurableObjectStore, shardOf } from "../src/stores/durable-object.js";
import { MemoryStore } from "../src/stores/memory.js";
import { RedisRestStore } from "../src/stores/redis-rest.js";
import { encode, pyFloat } from "../src/stores/redis-script.js";
import { RedisStore } from "../src/stores/redis-tcp.js";
import { storeContract } from "./store-contract.js";

const NOW = 1_790_000_000;
const HIT = [["hit", "k", 60]];

storeContract("memory", () => ({ store: new MemoryStore() }));

test("a count in memory doesn't read every hit of a flood", () => {
  const store = new MemoryStore(), times = Array.from({ length: 100_000 }, (_, i) => i / 1000);
  let reads = 0;
  store.hits.set("k", new Proxy(times, { get: (target, name) => { reads++; return target[name]; } }));
  assert.deepEqual([0, 40, 60, 1000].map((window) => store.count("k", window, 100)), [0, 39_999, 59_999, 100_000]);
  assert.ok(reads < 100, `${reads} reads`);
});

test("a clock that steps back counts as in Python", () => {
  // Hits out of order can leave the count a little early or late. tests/test_fingerprint_store_trust.py expects the
  // same.
  const store = new MemoryStore();
  assert.deepEqual([100, 200, 150, 170].map((now) => store.hit("k", 60, now)), [1, 1, 2, 3]);
  assert.deepEqual([205, 215, 235].map((now) => store.count("k", 60, now)), [3, 1, 0]);
});

test("numbers are written the way Python writes them", () => {
  const { floats } = JSON.parse(readFileSync(new URL("./fixtures/store-traces.json", import.meta.url), "utf8"));
  for (const [value, text] of floats) assert.equal(pyFloat(value), text);
  assert.equal(pyFloat(-0), "-0.0");
});

test("each operation becomes the arguments the script reads", () => {
  const ops = [["hit", "a", 59.9], ["add", "b", "m", 10], ["count", "a", 0.5], ["members", "b", 10], ["names", "b", 10],
               ["flag", "f", 0.2, "block|x"], ["flag", "f", 90.7, "hold|x"], ["reason", "f"]];
  assert.deepEqual(encode(ops, NOW, "p:", () => 0.5), {
    keys: ["p:a", "p:b", "p:f"],
    argv: ["add", "1", "1790000000.0:80000000", "1790000000.0", "1789999940.1", "60", "1",
           "add", "2", "m", "1790000000.0", "1789999990.0", "11", "0", "count", "1", "1789999999.5",
           "count", "2", "1789999990.0", "names", "2", "1789999990.0", "flag", "3", "block|x", "1",
           "flag", "3", "hold|x", "90", "reason", "3"] });
  const members = Array.from({ length: 200 }, () => encode(HIT, NOW, "", undefined).argv[2]);
  assert.ok(members.every((m) => /^1790000000\.0:[0-9a-f]{8}$/.test(m)));
  assert.equal(new Set(members).size, 200);
});

test("only redis-tcp.js imports from node:, and nothing imports it or the Durable Object", () => {
  const src = new URL("../src/", import.meta.url);
  for (const file of readdirSync(new URL("stores/", src))) {
    const code = readFileSync(new URL(`stores/${file}`, src), "utf8").replace(/^\s*\/\/.*$/gm, "");
    if (file !== "redis-tcp.js") assert.doesNotMatch(code, /from "(node|cloudflare):|\bBuffer\b|\bprocess\b/, file);
  }
  for (const file of readdirSync(src, { recursive: true }).filter((name) => name.endsWith(".js"))) {
    assert.doesNotMatch(readFileSync(new URL(file, src), "utf8"), /from ".*(redis-tcp|counters)\.js"/, file);
  }
});

test("the package's exports lead to files, with types", async () => {
  const { exports } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  for (const { types, default: main } of Object.values(exports)) {
    for (const path of [types, main]) readFileSync(new URL(`../${path}`, import.meta.url));
  }
  assert.equal((await import("oluso-shield/stores/redis-rest")).RedisRestStore, RedisRestStore);
  assert.equal((await import("oluso-shield/stores/redis-tcp")).RedisStore, RedisStore);
  assert.equal((await import("oluso-shield/stores/durable-object")).DurableObjectStore, DurableObjectStore);
});

test("wrong options throw at startup, without quoting a password", () => {
  const rest = { url: "https://redis.example.com", token: "t" };
  for (const bad of [undefined, { token: "t" }, { ...rest, url: "redis.example.com" }, { ...rest, token: "" },
                     { ...rest, prefix: 1 }, { ...rest, timeout: 0 }, { ...rest, random: 1 }, { ...rest, fetch: 1 }]) {
    assert.throws(() => new RedisRestStore(bad), TypeError);
  }
  for (const url of [undefined, "127.0.0.1:6379", "http://127.0.0.1", "redis://:s3cret@h:99999", "redis://:s3cret@h/x",
                     "redis://:s3cret%@h"]) {
    assert.throws(() => new RedisStore({ url }),
                  (error) => error instanceof TypeError && !/s3cret/.test(error.message));
  }
  assert.throws(() => new DurableObjectStore(undefined), TypeError);
  assert.throws(() => new DurableObjectStore({ getByName() {} }, { shards: 0 }), TypeError);
});

// REST

const restWith = (answer, options) => new RedisRestStore({
  url: "https://redis.example.com", token: "t", fetch: async (...call) => answer(...call), ...options });
const json = (data, status = 200) => new Response(JSON.stringify(data), { status });

test("REST: fetch is called on its own, and EVAL follows NOSCRIPT with the same arguments", async () => {
  const calls = [];
  const store = new RedisRestStore({ url: "https://redis.example.com", token: "t", fetch: async function (url, init) {
    assert.equal(this, undefined);
    calls.push(JSON.parse(init.body));
    if (calls.length === 1) return json({ error: "NOSCRIPT No matching script. Please use EVAL." }, 400);
    return json({ result: [1] });
  } });
  assert.deepEqual(await store.run(HIT, NOW), [1]);
  assert.deepEqual(calls.map(([name]) => name), ["EVALSHA", "EVAL"]);
  assert.deepEqual(calls[0].slice(2), calls[1].slice(2));
});

test("REST: an answer that isn't one throws", async () => {
  for (const [answer, kind] of [
    [() => json({ result: null }), "response"], [() => json({ result: [1, 2] }), "response"],
    [() => json({ result: ["1"] }), "response"], [() => json({}), "response"], [() => json([1]), "response"],
    [() => new Response("hello"), "response"], [() => new Response("<h1>Bad gateway</h1>", { status: 502 }), "status"],
    [() => json({ error: "WRONGPASS" }, 401), "status"],
    [() => json({ error: "ERR max requests limit exceeded" }, 400), "redis"],
    [() => { throw new TypeError("fetch failed"); }, "network"]]) {
    await assert.rejects(restWith(answer).run(HIT, NOW), { name: "StoreError", kind });
  }
});

test("REST: a slow answer throws in time", async (t) => {
  const server = http.createServer(() => {});
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => { server.closeAllConnections(); server.close(); });
  const store = new RedisRestStore({ url: `http://127.0.0.1:${server.address().port}`, token: "t", timeout: 60 });
  const started = performance.now();
  await assert.rejects(store.run(HIT, NOW), { kind: "timeout" });
  assert.ok(performance.now() - started < 1000);
});

// TCP

async function fakeRedis(t, onData) {
  const sockets = [];
  const server = net.createServer((socket) => {
    sockets.push(socket);
    socket.on("error", () => {}).on("data", (data) => onData(socket, String(data), sockets.length));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => { sockets.forEach((socket) => socket.destroy()); server.close(); });
  return { url: `redis://127.0.0.1:${server.address().port}`, sockets };
}

test("TCP: a reply that arrives a byte at a time is put together", async (t) => {
  const { url } = await fakeRedis(t, async (socket) => {
    for (const byte of Buffer.from("*3\r\n:12\r\n*2\r\n$2\r\né\r\n$4\r\n\r\n\r\n\r\n$-1\r\n")) {
      socket.write(Buffer.of(byte));
      await new Promise(setImmediate);
    }
  });
  const store = new RedisStore({ url, timeout: 5000 });
  const ops = [["hit", "k", 60], ["names", "k", 60], ["reason", "k"]];
  assert.deepEqual(await store.run(ops, NOW), [12, ["é", "\r\n\r\n"], null]);
  store.close();
});

test("TCP: a server that stops answering times out, and the next run gets a new connection", async (t) => {
  const { url, sockets } = await fakeRedis(t, (socket, data, n) => { if (n > 1) socket.write("*1\r\n:7\r\n"); });
  const store = new RedisStore({ url, timeout: 80 });
  await assert.rejects(store.run(HIT, NOW), { kind: "timeout" });
  assert.deepEqual(await store.run(HIT, NOW), [7]);
  assert.equal(sockets.length, 2);
  store.close();
});

test("TCP: no server, or one that isn't Redis, throws", async (t) => {
  const { url } = await fakeRedis(t, (socket) => socket.write("HTTP/1.1 400 Bad Request\r\n\r\n"));
  await assert.rejects(new RedisStore({ url }).run(HIT, NOW), { kind: "response" });
  const closed = net.createServer();
  await new Promise((resolve) => closed.listen(0, "127.0.0.1", resolve));
  const { port } = closed.address();
  await new Promise((resolve) => closed.close(resolve));
  const store = new RedisStore({ url: `redis://127.0.0.1:${port}` });
  for (let i = 0; i < 2; i++) await assert.rejects(store.run(HIT, NOW), { kind: "network" });
});

test("TCP: a connection dropped with a run on it is tried again once, with the same member", async (t) => {
  const seen = [];
  const { url } = await fakeRedis(t, (socket, data, n) => {
    seen.push(data);
    if (seen.length === 2) socket.destroy();
    else socket.write("*1\r\n:1\r\n");
  });
  const store = new RedisStore({ url, timeout: 5000 });
  await store.run(HIT, NOW);
  await store.run(HIT, NOW);
  assert.equal(seen.length, 3);
  assert.equal(seen[1], seen[2]);
  store.close();
});

// Durable Objects

function fakeNamespace(run = async (name, ops) => ops.map((op) => `${name} ${op[1]}`)) {
  const calls = [];
  return { calls, getByName: (name, options) => ({
    run: (ops, now) => { calls.push({ name, options, ops, now }); return run(name, ops); } }) };
}

test("Durable Objects: one call for each shard, in order, and results back in place", async () => {
  const namespace = fakeNamespace();
  const store = new DurableObjectStore(namespace, { shards: 4, name: "shop", locationHint: "weur" });
  const ops = Array.from({ length: 60 }, (_, i) => ["count", `k${i % 20}`, i + 1]);
  const results = await store.run(ops, NOW);
  assert.deepEqual(results, ops.map(([, key]) => `shop:${shardOf(key, 4)} ${key}`));
  assert.equal(namespace.calls.length, 4);
  for (const { options, ops: sent, now } of namespace.calls) {
    assert.deepEqual([options, now], [{ locationHint: "weur" }, NOW]);
    assert.deepEqual(sent.map((op) => op[2]), sent.map((op) => op[2]).sort((a, b) => a - b));
  }
});

test("Durable Objects: a key's shard is fixed, and keys spread evenly", () => {
  // These may never change: a deployment that disagrees with the last one forgets every count.
  assert.deepEqual(["", "k", "login|ip|192.0.2.7", "鍵|🔑"].map((key) => shardOf(key, 16)), [11, 15, 12, 1]);
  const sizes = new Array(16).fill(0);
  for (let i = 0; i < 16_000; i++) sizes[shardOf(`login|ip|198.51.100.${i % 256}|${i}`, 16)]++;
  assert.ok(sizes.every((size) => size > 850 && size < 1150), String(sizes));
});

test("Durable Objects: a shard that fails or hangs throws", async () => {
  const failing = fakeNamespace(async () => { throw new Error("overloaded"); });
  await assert.rejects(new DurableObjectStore(failing).run(HIT, NOW), { name: "StoreError", kind: "network" });
  const hanging = fakeNamespace(() => new Promise(() => {}));
  await assert.rejects(new DurableObjectStore(hanging, { timeout: 40 }).run(HIT, NOW), { kind: "timeout" });
});
