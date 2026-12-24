// cloudflare:workers gets its types from `wrangler types` or @cloudflare/workers-types.
import { DurableObject } from "cloudflare:workers";
import type { StoreOp, StoreResult } from "../stores/store.js";

/** Export this from the Worker's main module and declare it as a SQLite-backed Durable Object class. */
export class OlusoCounters extends DurableObject {
  /** Seconds between sweeps of expired rows. Default: 600 */
  sweepEvery: number;
  run(ops: readonly StoreOp[], now: number): Promise<StoreResult[]>;
  alarm(): Promise<void>;
  /** Deletes what expired before now, and says whether anything is left. */
  sweep(now: number): boolean;
}
