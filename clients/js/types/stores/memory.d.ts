import type { Store, StoreOp, StoreResult } from "./store.js";

export type { Store, StoreOp, StoreResult } from "./store.js";

/** Counters and flags in this isolate's or process's memory, capped at max_keys per table (200,000). */
export class MemoryStore implements Store {
  constructor(options?: number | { max_keys?: number });
  readonly max_keys: number;
  run(ops: readonly StoreOp[], now: number): Promise<StoreResult[]>;
}

/** How strong a flag's reason is. A flag can only get stronger or last longer, and every store ranks them this way. */
export function flagRank(reason: string): number;

/** What a reason ends in when a solved challenge can lift the flag. */
export const PASSABLE: "|passable";
