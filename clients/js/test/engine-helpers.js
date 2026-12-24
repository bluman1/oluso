// Shared by the engine's tests.
import { loadPolicy, loadRulepack, MemoryStore, Request } from "../src/engine/index.js";

export const CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
  + "Chrome/159.0.0.0 Safari/537.36";

/** What Chrome sends with a fetch from the site's own page. */
export const BROWSER = {
  "User-Agent": CHROME, Accept: "application/json, text/plain, */*", "Accept-Language": "en-US,en;q=0.9",
  "Accept-Encoding": "gzip, deflate, br, zstd",
  "Sec-CH-UA": '"Chromium";v="159", "Not:A-Brand";v="24", "Google Chrome";v="159"', "Sec-CH-UA-Mobile": "?0",
  "Sec-CH-UA-Platform": '"Windows"', "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors",
  "Sec-Fetch-Dest": "empty" };

export const SECRET = "a test secret of enough length";

export const rulepack = loadRulepack();
export const policy = (fields = {}) => loadPolicy({ version: "test", mode: "enforce", ...fields });

export function browserRequest({ method = "GET", host = "shop.example.com", path = "/", headers = {}, ...rest } = {}) {
  return Request.build(method, host, path, { ...BROWSER, ...headers }, { ip: "192.0.2.10", scheme: "https", ...rest });
}

/** A memory store that keeps every batch it was asked to run. */
export class CountingStore extends MemoryStore {
  batches = [];

  run(ops, now) {
    this.batches.push(ops);
    return super.run(ops, now);
  }
}

export const bytesOfHex = (text) => Uint8Array.from(text.match(/../g) ?? [], (pair) => parseInt(pair, 16));

/** A value as JSON carries it, so it compares with what Python wrote down. */
export const plain = (value) => JSON.parse(JSON.stringify(value ?? null));
