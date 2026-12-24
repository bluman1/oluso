import type { ConnectionOptions } from "node:tls";
import type { Store, StoreOp, StoreResult } from "./store.js";

export type { Store, StoreError, StoreErrorKind, StoreOp, StoreResult } from "./store.js";

export interface RedisOptions {
  /** redis://[user][:password]@host[:port][/db], or rediss:// for TLS. */
  url: string;
  /** Put before every key. Python's RedisStore has the same default. Default: oluso: */
  prefix?: string;
  /** Milliseconds a run can take, connecting included. Default: 500 */
  timeout?: number;
  /** More options for tls.connect with a rediss:// address, such as { ca }. */
  tls?: ConnectionOptions;
  /** Returns a number from 0 up to 1, for telling apart hits at the same moment. Default: the platform's crypto. */
  random?: () => number;
}

/** Counters and flags in Redis, over TCP or TLS. Node.js only. */
export class RedisStore implements Store {
  constructor(options: RedisOptions);
  run(ops: readonly StoreOp[], now: number): Promise<StoreResult[]>;
  /** Closes the connection. Later runs fail. */
  close(): void;
}
