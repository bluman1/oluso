// What both Redis stores send: one Lua script that runs a whole list of operations in order. Keys, members, scores,
// expiry times, and flag values match RedisStore in oluso/store.py, so Python and JavaScript can share one Redis.
// Change them there and here together.
import { StoreError } from "./store-error.js";

// Numbers arrive as text and go to Redis as they came, because Lua would round a timestamp when it prints one.
// A hit drops old entries before it adds, so one in a window of 0 counts itself; a member drops them after. Counting
// deletes nothing, and a key's life only ever grows, because one key can be counted in a short window and a long one.
export const SCRIPT = `
local rank = {challenge = 2, hold = 4, block = 6}
local function level(reason)
  local r = rank[string.match(reason, '^[^|]*')] or 0
  if r > 0 and string.sub(reason, -9) == '|passable' then r = r - 1 end
  return r
end
local out, n, i = {}, 0, 1
while i <= #ARGV do
  local op, key = ARGV[i], KEYS[tonumber(ARGV[i + 1])]
  n = n + 1
  if op == 'add' then
    local cutoff, ttl, first = ARGV[i + 4], tonumber(ARGV[i + 5]), ARGV[i + 6] == '1'
    if first then redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff) end
    redis.call('ZADD', key, ARGV[i + 3], ARGV[i + 2])
    if not first then redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff) end
    out[n] = redis.call('ZCARD', key)
    if out[n] > 0 and redis.call('TTL', key) < ttl then redis.call('EXPIRE', key, ttl) end
    i = i + 7
  elseif op == 'count' then
    out[n] = redis.call('ZCOUNT', key, '(' .. ARGV[i + 2], '+inf')
    i = i + 3
  elseif op == 'names' then
    out[n] = redis.call('ZRANGEBYSCORE', key, '(' .. ARGV[i + 2], '+inf')
    i = i + 3
  elseif op == 'flag' then
    local reason, ttl = ARGV[i + 2], tonumber(ARGV[i + 3])
    local current, keep = redis.call('GET', key), false
    if current then
      local old, new = level(current), level(reason)
      keep = new < old or (new == old and redis.call('TTL', key) >= ttl)
    end
    if not keep then redis.call('SET', key, reason, 'EX', ARGV[i + 3]) end
    out[n] = false
    i = i + 4
  elseif op == 'reason' then
    out[n] = redis.call('GET', key)
    i = i + 2
  else
    return redis.error_reply('ERR unknown Oluso operation')
  end
end
return out
`;

/** A number the way Python's str(float) writes it: 1700000000.0, 1e-05, 1e+16. */
export function pyFloat(x) {
  if (Object.is(x, -0)) return "-0.0";
  const [digits, power] = x.toExponential().split("e");
  const exponent = Number(power);
  if (exponent >= -4 && exponent < 16) return Number.isInteger(x) ? `${x}.0` : String(x);
  return `${digits}e${exponent < 0 ? "-" : "+"}${String(Math.abs(exponent)).padStart(2, "0")}`;
}

function text(value, what) {
  if (typeof value !== "string") throw new StoreError("request", `${what} must be a string`);
  return value;
}

function number(value, what) {
  if (!Number.isFinite(value)) throw new StoreError("request", `${what} must be a finite number`);
  return value;
}

/** The script's KEYS and ARGV for a list of operations. Every key goes in KEYS, once. */
export function encode(ops, now, prefix, random) {
  number(now, "now");
  const keys = new Map();
  const argv = [];
  const keyIndex = (key) => {
    const name = prefix + text(key, "a key");
    if (!keys.has(name)) keys.set(name, keys.size + 1);
    return String(keys.get(name));
  };
  const cutoff = (window) => pyFloat(now - number(window, "a window"));
  const add = (key, member, window, first) => argv.push(
    "add", keyIndex(key), member, pyFloat(now), cutoff(window), String(Math.trunc(window) + 1), first ? "1" : "0");
  for (const [op, key, a, b] of ops) {
    if (op === "hit") add(key, `${pyFloat(now)}:${hex8(random)}`, a, true);
    else if (op === "add") add(key, text(a, "a member"), b, false);
    else if (op === "count" || op === "members") argv.push("count", keyIndex(key), cutoff(a));
    else if (op === "names") argv.push("names", keyIndex(key), cutoff(a));
    else if (op === "flag") {
      argv.push("flag", keyIndex(key), text(b, "a reason"), String(Math.max(1, Math.trunc(number(a, "a ttl")))));
    } else if (op === "reason") argv.push("reason", keyIndex(key));
    else throw new StoreError("request", "unknown operation");
  }
  return { keys: [...keys.keys()], argv };
}

function hex8(random) {
  const value = random ? Math.floor(random() * 2 ** 32) : crypto.getRandomValues(new Uint32Array(1))[0];
  return (value >>> 0).toString(16).padStart(8, "0");
}

/** The script's reply as the operations' results, or an error when it isn't one. */
export function decode(ops, reply) {
  const fits = (value, [op]) => {
    if (op === "names") return Array.isArray(value) && value.every((name) => typeof name === "string");
    if (op === "flag") return value === null;
    if (op === "reason") return value === null || typeof value === "string";
    return Number.isInteger(value);
  };
  if (!Array.isArray(reply) || reply.length !== ops.length || !reply.every((value, i) => fits(value, ops[i]))) {
    throw new StoreError("response", "Redis's answer doesn't fit the operations");
  }
  return reply;
}

export const isNoScript = (message) => /\bNOSCRIPT\b/.test(message);

/** An error Redis answered with. Only its code, such as WRONGTYPE, goes in the message. */
export function redisError(message) {
  const code = /^[A-Z][A-Z0-9]*(?=\s|$)/.exec(message)?.[0] ?? "ERR";
  return new StoreError("redis", `Redis answered with an error: ${code}`, new Error(message));
}

// The value is kept, and never the promise: a Worker can't wait on a promise that another request started.
let sha;
export async function scriptSha() {
  if (sha) return sha;
  const digest = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(SCRIPT));
  sha = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
  return sha;
}
