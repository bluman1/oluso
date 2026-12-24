/** One store operation. Windows and ttls are seconds. */
export type StoreOp =
  | readonly ["hit", key: string, window: number]
  | readonly ["count", key: string, window: number]
  | readonly ["add", key: string, member: string, window: number]
  | readonly ["members", key: string, window: number]
  | readonly ["names", key: string, window: number]
  | readonly ["flag", key: string, ttl: number, reason: string]
  | readonly ["reason", key: string];

export type StoreResult = number | string[] | string | null;

export interface Store {
  /** Runs the operations in order and returns one result for each: a number for hit, count, add, and members, the
   * members in any order for names, null for flag, and the reason or null for reason. now is seconds since 1970.
   * Throws when the store fails. */
  run(ops: readonly StoreOp[], now: number): Promise<StoreResult[]>;
}

export type StoreErrorKind = "timeout" | "network" | "status" | "redis" | "response" | "request";

export class StoreError extends Error {
  readonly kind: StoreErrorKind;
}
