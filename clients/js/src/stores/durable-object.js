// The Worker's side of the Cloudflare store. The Durable Object itself is in ../cloudflare/counters.js, which only
// a Worker can load.
import { StoreError } from "./store-error.js";

export class DurableObjectStore {
  #namespace;
  #shards;
  #name;
  #options;
  #timeout;

  constructor(namespace, { shards = 16, name = "oluso", locationHint, timeout = 1000 } = {}) {
    if (typeof namespace?.getByName !== "function") {
      throw new TypeError("the first argument is a Durable Object binding, as in env.OLUSO_COUNTERS");
    }
    if (!(Number.isInteger(shards) && shards > 0)) throw new TypeError("the shards option is a whole number");
    if (typeof name !== "string") throw new TypeError("the name option is a string");
    if (!(Number.isFinite(timeout) && timeout > 0)) throw new TypeError("the timeout option is a number of ms");
    this.#namespace = namespace;
    this.#shards = shards;
    this.#name = name;
    this.#options = locationHint === undefined ? undefined : { locationHint };
    this.#timeout = timeout;
  }

  /** Runs each shard's operations in order, with one call to each shard, all at once. When a shard fails the run
   * throws, and what the other shards did stays done. */
  async run(ops, now) {
    const groups = new Map(); // shard -> the places of its operations in ops
    ops.forEach(([, key], i) => {
      const shard = shardOf(key, this.#shards);
      if (!groups.has(shard)) groups.set(shard, []);
      groups.get(shard).push(i);
    });
    const results = new Array(ops.length);
    const calls = Promise.all(Array.from(groups, async ([shard, places]) => {
      // A new stub each time: one that has thrown can stay broken.
      const stub = this.#namespace.getByName(`${this.#name}:${shard}`, this.#options);
      const answers = await stub.run(places.map((i) => ops[i]), now);
      places.forEach((place, i) => { results[place] = answers[i]; });
    }));
    let timer;
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new StoreError("timeout", `no answer in ${this.#timeout} ms`)), this.#timeout);
    });
    try {
      await Promise.race([calls, timeout]);
    } catch (error) {
      if (error instanceof StoreError) throw error;
      throw new StoreError("network", "a counter shard failed", error);
    } finally {
      clearTimeout(timer);
    }
    return results;
  }
}

/** Which shard keeps a key: 32-bit FNV-1a over the key's UTF-16 code units, then a mix, since a plain FNV's low bits
 * are weak. Every deployment must agree on it, so changing it, or the number of shards, forgets every count. */
export function shardOf(key, shards) {
  let hash = 0x811c9dc5;
  for (let i = 0; i < key.length; i++) hash = Math.imul(hash ^ key.charCodeAt(i), 0x01000193);
  hash = Math.imul(hash ^ (hash >>> 16), 0x85ebca6b);
  hash = Math.imul(hash ^ (hash >>> 13), 0xc2b2ae35);
  return ((hash ^ (hash >>> 16)) >>> 0) % shards;
}
