// The Web-standard pieces that the engine takes from its host, each replaceable for tests.
import { hexOf } from "./py.js";

/** n random bytes from the runtime's secure generator. */
export function randomBytes(n) { return crypto.getRandomValues(new Uint8Array(n)); }

/** Unix time in seconds, as Python's time.time gives it. */
export const unixTime = () => Date.now() / 1000;

/** secrets.token_hex */
export const tokenHex = (random, n) => hexOf(random(n));

/** secrets.token_urlsafe */
export function tokenUrlSafe(random, n) {
  return btoa(String.fromCharCode(...random(n))).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

/** One batch of store operations. No call at all when there's nothing to do. */
export async function runOps(store, ops, now) {
  if (!ops.length) return [];
  const results = await store.run(ops, now);
  if (!Array.isArray(results) || results.length !== ops.length) {
    throw new Error(`the store gave ${Array.isArray(results) ? results.length : "no"} results for ${ops.length} `
      + "operations");
  }
  return results;
}

/** A secret or salt as bytes. Text is UTF-8. */
export const bytesOf = (value) => (typeof value === "string" ? new TextEncoder().encode(value) : value);
