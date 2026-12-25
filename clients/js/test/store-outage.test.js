// A real Redis, killed while requests are being decided. The JavaScript runtime follows docs/adapters.md ("Choosing a
// store"): a failed check judges its request on what it carries alone, so one that earns a block on that is blocked and
// the rest go through, three failures within ten seconds start a five-second rest, and then Oluso tries the store again. The numbers are written out here, so a change to the code without the docs fails.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, beforeEach, test } from "node:test";
import { setTimeout as pause } from "node:timers/promises";
import { Runtime, setLogger } from "../src/engine/index.js";
import { guard } from "../src/fetch.js";
import { RedisStore } from "../src/stores/redis-tcp.js";
import { BROWSER, SECRET } from "./engine-helpers.js";
import { connect, hasRedis } from "./redis-server.js";

const FAILURES = 3, WITHIN = 10, REST = 5; // the docs' failures, the seconds they fall within, and the rest's seconds
const START = 1_800_000_000, ip = "192.0.2.10";
const POLICY = { version: "outage", mode: "enforce",
  global_limits: [{ name: "two-a-minute", by: "ip", max: 2, window: 60, verdict: "challenge" },
    { name: "missing", by: "ip", outcome: "not_found", max: 20, window: 60, verdict: "challenge" }] };
const options = { skip: !hasRedis && "redis-server isn't installed", timeout: 10_000 };

let errors, logger;
before(() => { logger = setLogger({ warning: () => {}, error: (...parts) => { errors.push(parts.join(" ")); } }); });
after(() => setLogger(logger));
beforeEach(() => { errors = []; });

/** A throwaway Redis that a test can kill and start again on the same port. */
class RedisServer {
  #process = null;
  #exited = null;
  #kill = () => this.#process?.kill("SIGKILL");

  static async open() {
    const server = new RedisServer();
    server.dir = await mkdtemp(join(tmpdir(), "oluso-outage-"));
    process.once("exit", server.#kill);
    for (let i = 0; i < 20; i++) {
      // Below the range systems pick outgoing ports from. In that range, a client that retries a closed port can end
      // up connected to itself, or another process can take the port while Redis is down.
      server.port = 20_000 + Math.floor(Math.random() * 12_000);
      if (await isFree(server.port) && await server.start()) return server;
    }
    await server.close();
    throw new Error("redis-server didn't start");
  }

  /** Starts Redis and waits until it answers. False when it exits instead, as it does when the port is taken. */
  async start() {
    const child = this.#process = spawn(process.env.REDIS_SERVER ?? "redis-server", ["--port", String(this.port),
      "--bind", "127.0.0.1", "--save", "", "--appendonly", "no", "--dir", this.dir], { stdio: "ignore" });
    this.#exited = new Promise((resolve) => child.once("exit", resolve));
    for (const deadline = Date.now() + 5000; child.exitCode === null && Date.now() < deadline;) {
      if (await this.command("PING").catch(() => null) === "PONG") return true;
      await pause(10);
    }
    await this.kill();
    return false;
  }

  /** The answer to one command, over a connection of its own. */
  async command(...parts) {
    const client = await connect(this.port);
    try {
      return await client.command(...parts);
    } finally {
      client.close();
    }
  }

  /** SIGKILL, so Redis gets no chance to say goodbye. Resolves once the process is gone. */
  async kill() {
    this.#kill();
    await this.#exited;
    this.#process = null;
  }

  async close() {
    await this.kill();
    process.removeListener("exit", this.#kill);
    await rm(this.dir, { recursive: true, force: true });
  }
}

function isFree(port) {
  return new Promise((resolve) => {
    const probe = net.createServer().once("error", () => resolve(false));
    probe.listen(port, "127.0.0.1", () => probe.close(() => resolve(true)));
  });
}

/** A Redis, a clock that moves only when a test says so, and a runtime on both. The store's timeout is long, so a slow
 * machine isn't taken for an outage: a killed Redis refuses connections at once. */
async function setUp(t, settings = {}) {
  const redis = await RedisServer.open();
  t.after(() => redis.close());
  const store = new RedisStore({ url: `redis://127.0.0.1:${redis.port}`, timeout: 5000 });
  t.after(() => store.close());
  const clock = { now: START };
  const runtime = new Runtime({ POLICY, CHALLENGE_SECRET: SECRET, TARGET_SALT: "outage", LOG_EVENTS: false,
    ...settings }, { store, clock: () => clock.now });
  const check = () => runtime.check(new Request("https://app.example.com/", { headers: BROWSER }), { ip });
  /** The verdict on one more request from the same address, or null when it passed unchecked. */
  const verdict = async () => {
    const { decision, response } = await check();
    assert.equal(response === null, decision === null || decision.verdict === "allow");
    return decision && decision.verdict;
  };
  /** Checks that reach the dead store. Each one logs the failure, and a browser's request goes through. */
  const fail = async (times) => {
    errors = [];
    for (let i = 0; i < times; i++) assert.equal(await verdict(), null);
    assert.equal(errors.length, times);
    errors = [];
  };
  /** Redis came back empty, so the limit of two lets two through and stops the third. */
  const countsFromZero = async () => {
    assert.deepEqual([await verdict(), await verdict(), await verdict()], ["allow", "allow", "challenge"]);
  };
  return { redis, clock, runtime, check, verdict, fail, countsFromZero };
}

test("Redis dies: requests pass, Oluso rests, and then it counts again", options, async (t) => {
  const { redis, clock, verdict, fail, countsFromZero } = await setUp(t);
  await countsFromZero();
  await redis.kill();
  await fail(FAILURES);
  assert.ok(await redis.start());
  // Redis is back, but the rest isn't over, so no check goes near it.
  for (const passed of [0, REST - 0.001]) {
    clock.now = START + passed;
    assert.equal(await verdict(), null);
    assert.equal(await redis.command("DBSIZE"), 0);
  }
  clock.now = START + REST;
  await countsFromZero();
  assert.deepEqual(errors, []);
});

test("an outage that outlasts the rest starts another", options, async (t) => {
  const { redis, clock, verdict, fail, countsFromZero } = await setUp(t);
  await redis.kill();
  await fail(FAILURES);
  clock.now += REST;
  await fail(FAILURES);
  assert.equal(await verdict(), null);
  assert.deepEqual(errors, []);
  assert.ok(await redis.start());
  clock.now += REST;
  await countsFromZero();
});

test("failures spread over more than ten seconds start no rest", options, async (t) => {
  const { redis, clock, fail, countsFromZero } = await setUp(t);
  await redis.kill();
  await fail(FAILURES - 1);
  clock.now += WITHIN;
  await fail(1);
  assert.ok(await redis.start());
  await countsFromZero();
});

test("with FAIL_OPEN off, every check throws until Redis is back", options, async (t) => {
  const { redis, check, verdict, countsFromZero } = await setUp(t, { FAIL_OPEN: false });
  assert.equal(await verdict(), "allow");
  await redis.kill();
  for (let i = 0; i < FAILURES + 2; i++) await assert.rejects(check(), { name: "StoreUnavailable" });
  assert.ok(await redis.start());
  await countsFromZero();
});

test("an outage between a decision and its outcome never reaches the app", options, async (t) => {
  const { redis, runtime, check } = await setUp(t);
  const { req, decision } = await check();
  await redis.kill();
  await runtime.record(req, decision, 404);
  assert.match(errors.join("\n"), /couldn't record the outcome/);
});

test("an adapter serves the app, or answers 503 with FAIL_OPEN off", options, async (t) => {
  for (const [FAIL_OPEN, status] of [[true, 200], [false, 503]]) {
    const { redis, runtime } = await setUp(t, { FAIL_OPEN });
    const handler = guard(() => new Response("the app"), { runtime, clientIp: () => ip, onError: () => {} });
    const get = async () => (await handler(new Request("https://app.example.com/", { headers: BROWSER }))).status;
    assert.equal(await get(), 200);
    await redis.kill();
    assert.equal(await get(), status);
  }
});
