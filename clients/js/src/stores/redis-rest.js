// Redis over HTTP, in the protocol of Upstash's REST API (https://upstash.com/docs/redis/features/restapi). It uses
// fetch and other web standards only, so it runs in Node.js and in edge runtimes.
import { decode, encode, isNoScript, redisError, SCRIPT, scriptSha } from "./redis-script.js";
import { StoreError } from "./store-error.js";

export class RedisRestStore {
  #url;
  #headers;
  #prefix;
  #fetch;
  #random;
  #timeout;
  #init;

  constructor({ url, token, prefix = "oluso:", fetch = globalThis.fetch, random, timeout = 500 } = {}) {
    if (typeof url !== "string" || !/^https?:\/\//.test(url) || !URL.canParse(url)) {
      throw new TypeError("the url option is the database's REST address, as in https://example.upstash.io");
    }
    if (typeof token !== "string" || !token) throw new TypeError("the token option is the database's REST token");
    if (typeof prefix !== "string") throw new TypeError("the prefix option is a string");
    if (typeof fetch !== "function") throw new TypeError("the fetch option is a function");
    if (random !== undefined && typeof random !== "function") throw new TypeError("the random option is a function");
    if (!(Number.isFinite(timeout) && timeout > 0)) throw new TypeError("the timeout option is a number of ms");
    this.#url = url;
    this.#headers = { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };
    this.#prefix = prefix;
    this.#fetch = fetch;
    this.#random = random;
    this.#timeout = timeout;
    this.#init = noStore(url);
  }

  /** Runs the operations in order, in one HTTP request. A second one follows only when the server doesn't have the
   * script yet; nothing ran in the first. */
  async run(ops, now) {
    if (ops.length === 0) return [];
    const { keys, argv } = encode(ops, now, this.#prefix, this.#random);
    const rest = [keys.length, ...keys, ...argv];
    const signal = AbortSignal.timeout(this.#timeout);
    let answer = await this.#send(["EVALSHA", await scriptSha(), ...rest], signal);
    if (answer.error !== undefined && isNoScript(answer.error)) {
      answer = await this.#send(["EVAL", SCRIPT, ...rest], signal);
    }
    if (answer.error !== undefined) throw redisError(answer.error);
    return decode(ops, answer.result);
  }

  async #send(command, signal) {
    let status, body;
    try {
      const fetch = this.#fetch; // called on its own: a Worker's fetch refuses to run as a method
      const response = await fetch(this.#url, {
        ...this.#init, method: "POST", headers: this.#headers, body: JSON.stringify(command), redirect: "manual",
        signal });
      status = response.status;
      body = await response.text();
    } catch (error) {
      if (signal.aborted) throw new StoreError("timeout", `no answer from Redis in ${this.#timeout} ms`, error);
      throw new StoreError("network", "couldn't reach Redis", error);
    }
    let answer = null;
    try {
      answer = JSON.parse(body);
    } catch {
      // Told apart below: a gateway's error page is a status, and a 200 that isn't JSON is a bad answer.
    }
    if (typeof answer?.error === "string" && status !== 401) return { error: answer.error };
    if (status !== 200) throw new StoreError("status", `Redis's REST API answered ${status}`);
    if (answer === null || typeof answer !== "object" || !("result" in answer)) {
      throw new StoreError("response", "the REST API's answer has no result");
    }
    return { result: answer.result };
  }
}

/** Next.js can cache a fetch, so ask it not to. An older Workers runtime throws at the cache option, and never
 * caches a POST. */
function noStore(url) {
  try {
    new Request(url, { method: "POST", cache: "no-store" });
    return { cache: "no-store" };
  } catch {
    return {};
  }
}
