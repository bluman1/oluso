// A throwaway Redis for tests, and a small client of its own, so the tests don't lean on the code they test.
import { spawn, spawnSync } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as pause } from "node:timers/promises";

const BINARY = process.env.REDIS_SERVER ?? "redis-server";
export const hasRedis = spawnSync(BINARY, ["--version"]).status === 0;

/** Starts Redis on a loopback port: OLUSO_TEST_REDIS_PORT, or 6390, or any free one when that's taken. */
export async function startRedis(...extra) {
  const wanted = Number(process.env.OLUSO_TEST_REDIS_PORT ?? 6390);
  const port = await freePort(wanted).catch(() => freePort(0));
  const dir = await mkdtemp(join(tmpdir(), "oluso-redis-"));
  const server = spawn(BINARY, ["--port", String(port), "--bind", "127.0.0.1", "--save", "", "--appendonly", "no",
                                "--dir", dir, ...extra], { stdio: "ignore" });
  const exited = new Promise((resolve) => server.once("exit", resolve));
  const kill = () => server.kill("SIGKILL");
  process.once("exit", kill);
  let client;
  for (let i = 0; !client; i++) {
    client = await connect(port).catch(() => null);
    if (!client && i > 200) throw new Error("redis-server didn't start");
    if (!client) await pause(20);
  }
  return {
    port, url: `redis://127.0.0.1:${port}`, command: client.command,
    async stop() {
      client.close();
      server.kill();
      await exited;
      process.removeListener("exit", kill);
      await rm(dir, { recursive: true, force: true });
    },
  };
}

function freePort(port) {
  return new Promise((resolve, reject) => {
    const probe = net.createServer().once("error", reject);
    probe.listen(port, "127.0.0.1", () => {
      const { port: found } = probe.address();
      probe.close(() => resolve(found));
    });
  });
}

/** Sends one command at a time. An error reply is returned as { error }. */
export async function connect(port) {
  const socket = net.connect(port, "127.0.0.1");
  await new Promise((resolve, reject) => socket.once("connect", resolve).once("error", reject));
  let buffered = Buffer.alloc(0), wake = () => {}, last = Promise.resolve(), broken = null;
  socket.on("data", (chunk) => { buffered = Buffer.concat([buffered, chunk]); wake(); });
  socket.on("error", (error) => { broken = error; wake(); });
  socket.on("close", () => { broken ??= new Error("closed"); wake(); });
  const more = () => new Promise((resolve) => { wake = resolve; });
  const take = async (size) => {
    while (buffered.length < size) {
      if (broken) throw broken;
      await more();
    }
    const bytes = buffered.subarray(0, size);
    buffered = buffered.subarray(size);
    return bytes;
  };
  const line = async () => {
    while (buffered.indexOf("\r\n") < 0) {
      if (broken) throw broken;
      await more();
    }
    return (await take(buffered.indexOf("\r\n") + 2)).toString().slice(0, -2);
  };
  const reply = async () => {
    const head = await line();
    const rest = head.slice(1);
    if (head[0] === "+") return rest;
    if (head[0] === "-") return { error: rest };
    if (head[0] === ":") return Number(rest);
    if (rest === "-1") return null;
    if (head[0] === "$") return (await take(Number(rest) + 2)).toString().slice(0, -2);
    const items = [];
    for (let i = 0; i < Number(rest); i++) items.push(await reply());
    return items;
  };
  const command = (...parts) => {
    const run = async () => {
      socket.write(Buffer.concat([Buffer.from(`*${parts.length}\r\n`), ...parts.flatMap((part) => {
        const bytes = Buffer.from(String(part));
        return [Buffer.from(`$${bytes.length}\r\n`), bytes, Buffer.from("\r\n")];
      })]));
      return reply();
    };
    return (last = last.then(run, run));
  };
  return { command, close: () => socket.destroy() };
}

// Redis counts a key's time down by its own clock, while a trace's clock moves only when the trace says. Every time in
// a "grid" trace is a multiple of 250 ms, so every key's time left is one too. Right after a run, rounding each up to
// the next 250 ms takes back the moment since the run set it. Between runs, the test can take any time, on a busy
// machine too, so the server's own clock measures it and every key gets exactly that back. The script notes the
// server's time in ARGV[2] each time it runs.
const SETTLE = `
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local passed = now - (tonumber(redis.call('GET', ARGV[2])) or now)
for _, key in ipairs(redis.call('KEYS', ARGV[1] .. '*')) do
  local left = redis.call('PTTL', key)
  if left >= 0 then
    if ARGV[3] == 'run' then left = math.ceil(left / 250) * 250
    else left = math.floor((left + passed) / 250 + 0.5) * 250 end
    left = left - tonumber(ARGV[4])
    if left <= 0 then redis.call('DEL', key) else redis.call('PEXPIRE', key, left) end
  end
end
redis.call('SET', ARGV[2], now)`;

async function settle(redis, prefix, after, ms = 0) {
  const failed = await redis.command("EVAL", SETTLE, 0, prefix, `clock:${prefix}`, after, ms);
  if (failed?.error) throw new Error(failed.error);
}

/** A store whose keys keep the trace's clock: it gives each key back the time the test took between runs. */
export function onTraceClock(redis, prefix, store) {
  return {
    store: {
      async run(ops, now) {
        await settle(redis, prefix, "wait");
        const results = await store.run(ops, now);
        await settle(redis, prefix, "run");
        return results;
      },
    },
    /** Makes every key under the prefix expire that many seconds sooner, as if they had passed. */
    advance: (seconds) => settle(redis, prefix, "wait", seconds * 1000),
  };
}
