import type { Store, StoreOp, StoreResult } from "./store.js";

export type { Store, StoreError, StoreErrorKind, StoreOp, StoreResult } from "./store.js";

/** The parts of a Durable Object binding the store calls. */
export interface CountersNamespace {
  getByName(name: string, options?: any): { run(ops: any, now: number): Promise<any> };
}

export interface DurableObjectOptions {
  /** How many objects share the keys. Changing it forgets every count. Default: 16 */
  shards?: number;
  /** The start of each object's name. Default: oluso */
  name?: string;
  /** Where Cloudflare should create the objects, as in "weur". Only an object's first call counts. */
  locationHint?: string;
  /** Milliseconds to wait for the shards. Default: 1000 */
  timeout?: number;
}

/** Counters and flags in Cloudflare Durable Objects. */
export class DurableObjectStore implements Store {
  constructor(namespace: CountersNamespace, options?: DurableObjectOptions);
  run(ops: readonly StoreOp[], now: number): Promise<StoreResult[]>;
}

/** The shard a key belongs to. */
export function shardOf(key: string, shards: number): number;
