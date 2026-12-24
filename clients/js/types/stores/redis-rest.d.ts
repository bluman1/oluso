import type { Store, StoreOp, StoreResult } from "./store.js";

export type { Store, StoreError, StoreErrorKind, StoreOp, StoreResult } from "./store.js";

export interface RedisRestOptions {
  /** The database's REST address, as in https://example.upstash.io */
  url: string;
  /** The database's REST token. The read-only one can't count. */
  token: string;
  /** Put before every key. Python's RedisStore has the same default. Default: oluso: */
  prefix?: string;
  /** Default: the global fetch. */
  fetch?: typeof fetch;
  /** Returns a number from 0 up to 1, for telling apart hits at the same moment. Default: the platform's crypto. */
  random?: () => number;
  /** Milliseconds to wait for Redis. Default: 500 */
  timeout?: number;
}

/** Counters and flags in Redis, over the Upstash REST protocol. Runs anywhere fetch does. */
export class RedisRestStore implements Store {
  constructor(options: RedisRestOptions);
  run(ops: readonly StoreOp[], now: number): Promise<StoreResult[]>;
}
