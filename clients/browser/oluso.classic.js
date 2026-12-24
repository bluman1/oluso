// Built from oluso.js by build.mjs. Edit that file instead.
var Oluso = (function () {
"use strict";
// A fetch that answers Oluso's challenges. When a response is a 429 with a proof-of-work puzzle, it solves the
// puzzle, sends the answer, and repeats the request once with the pass cookie the browser now holds. When the site uses
// a challenge provider, such as Cloudflare Turnstile, the app's own widget function answers in the solver's place.
// Only the page's own origin, and the ones the app lists, get an answer: any other server that sends a 429 could
// otherwise put a widget on the page, or its own hashing work.

const ALGORITHM = "sha256-leading-zero-bits";
const TRIES = 3; // a refused answer comes back with a fresh puzzle; the challenge page also tries three
const SLICE = 50; // ms of solving between chances for the page to draw
// Where each provider's script lives, as in oluso/providers.py. An address in a response could be anybody's.
const SCRIPTS = new Map([
  ["turnstile", "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit"],
  ["hcaptcha", "https://js.hcaptcha.com/1/api.js?render=explicit&recaptchacompat=off"],
  ["recaptcha_v2", "https://www.google.com/recaptcha/api.js?render=explicit"],
  ["recaptcha_v3", "https://www.google.com/recaptcha/api.js?render={site_key}"],
]);

/** Returns a fetch that answers challenges. Options: fetch (the one to wrap), maxDifficulty (24 bits), origins (the
 * APIs on other origins whose challenges to answer), and widget, an async (challenge, { signal }) => token that shows a
 * challenge provider's widget. */
function createFetch({ fetch: send = globalThis.fetch.bind(globalThis), maxDifficulty = 24, widget,
                              origins = [] } = {}) {
  if (widget !== undefined && typeof widget !== "function") throw new TypeError("the widget option is a function");
  const limits = { maxDifficulty, widget, origins: originsIn(origins) };
  const answering = new Map(); // requests challenged together share one answer

  return async function olusoFetch(input, init) {
    const again = repeatable(input, init);
    const response = await send(input, init);
    if (response.status !== 429 || !again || credentialsOf(input, init) === "omit") return response;
    if (!answers(limits.origins, response, input)) return response;
    const puzzle = await puzzleIn(response.clone(), limits);
    const submit = puzzle && submitAddress(puzzle, response, input);
    if (!submit) return response;

    const credentials = credentialsOf(input, init), key = `${credentials} ${submit}`;
    return await shared(key, init?.signal ?? input?.signal,
                        (stop) => answer(send, puzzle, submit, credentials, limits, stop)) ? again() : response;
  };

  /** Waits for the answer under `key`, starting it if nobody has. One caller's abort leaves the others waiting;
   * when the last one goes, the solving stops. */
  async function shared(key, signal, start) {
    signal?.throwIfAborted();
    let work = answering.get(key);
    if (!work) {
      const stop = new AbortController();
      work = { stop, waiting: 0, passed: start(stop.signal).catch(() => false) };
      answering.set(key, work);
    }
    work.waiting += 1;
    let abort;
    const aborted = new Promise((_, reject) => { abort = () => reject(signal.reason); });
    signal?.addEventListener("abort", abort, { once: true });
    if (signal?.aborted) abort(); // it aborted while the widget was starting
    try {
      return await Promise.race([work.passed, aborted]);
    } finally {
      signal?.removeEventListener("abort", abort);
      work.waiting -= 1;
      if (work.waiting === 0) {
        work.stop.abort();
        if (answering.get(key) === work) answering.delete(key);
      }
    }
  }

  /** Copies a Request's body before it's spent. A body that streams can't be sent twice. */
  function repeatable(input, init) {
    if (typeof ReadableStream !== "undefined" && init?.body instanceof ReadableStream) return null;
    if (typeof Request === "undefined" || !(input instanceof Request) || input.bodyUsed) return () => send(input, init);
    const copy = input.clone();
    return () => send(copy, init);
  }
}

/** Replaces the page's fetch with one that answers challenges. Returns a function that puts the old one back. */
function install(options) {
  const original = globalThis.fetch;
  globalThis.fetch = createFetch(options);
  return () => { globalThis.fetch = original; };
}

/** The first whole number n, as text, for which SHA-256(token + ":" + n) starts with `difficulty` zero bits.
 * Plain JavaScript, in slices of 50 ms so the page stays responsive. On a 2023 laptop it tries about 3.4 million
 * numbers a second in Chrome, where crypto.subtle managed about 0.5 million, and it works on HTTP pages too. */
async function solve(token, difficulty, { signal } = {}) {
  const search = new Search(token, difficulty);
  for (;;) {
    signal?.throwIfAborted();
    const stop = Date.now() + SLICE;
    let answer;
    do answer = search.run(1024); while (answer === null && Date.now() < stop);
    if (answer !== null) return answer;
    await new Promise((next) => setTimeout(next, 0)); // let the page draw
  }
}

function leadingZeroBits(bytes) {
  let bits = 0;
  for (const byte of bytes) {
    if (byte) return bits + Math.clz32(byte) - 24;
    bits += 8;
  }
  return bits;
}

function credentialsOf(input, init) {
  return init?.credentials ?? input?.credentials ?? "same-origin";
}

/** The origins option as a set. A mistake here would leave challenges unanswered without a word, so it throws. */
function originsIn(origins) {
  if (!Array.isArray(origins)) throw new TypeError("the origins option is a list");
  return new Set(origins.map((origin) => {
    if (typeof origin !== "string" || !/^https?:\/\/[^/?#*@\s]+\/?$/i.test(origin)) {
      throw new TypeError(`origins takes entries such as https://api.example.com, and got ${origin}`);
    }
    return new URL(origin).origin;
  }));
}

/** The address a response came from, after any redirect. */
function sourceOf(response, input) {
  return new URL(response.url || input?.url || input, globalThis.location?.href);
}

/** Whether this client answers challenges from the origin that sent the response. */
function answers(origins, response, input) {
  try {
    const { origin } = sourceOf(response, input);
    return origin !== "null" && (origin === globalThis.location?.origin || origins.has(origin));
  } catch {
    return false;
  }
}

/** The challenge in a response, or null when there's none this client can answer. */
async function puzzleIn(response, { maxDifficulty, widget }) {
  try {
    const puzzle = (await response.json())?.challenge;
    if (!puzzle || typeof puzzle.token !== "string") return null;
    if (widget && typeof puzzle.provider?.name === "string") return puzzle;
    return Number.isInteger(puzzle.difficulty) && puzzle.difficulty <= maxDifficulty
      && puzzle.algorithm === ALGORITHM ? puzzle : null;
  } catch {
    return null;
  }
}

/** Where the answer goes: a path on the origin that sent the puzzle, and nowhere else. */
function submitAddress(puzzle, response, input) {
  try {
    const from = sourceOf(response, input);
    const to = new URL(puzzle.submit, from);
    return typeof puzzle.submit === "string" && to.origin === from.origin ? to.href : null;
  } catch {
    return null;
  }
}

async function answer(send, first, submit, credentials, limits, signal) {
  let puzzle = first;
  for (let tries = 0; puzzle && tries < TRIES; tries++) {
    const solved = await answerTo(puzzle, limits.widget, signal);
    if (!solved) return false;
    const response = await send(submit, {
      method: "POST", credentials, headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: puzzle.token, ...solved }) });
    if (response.ok) return true;
    puzzle = answers(limits.origins, response, submit) ? await puzzleIn(response, limits) : null;
  }
  return false;
}

/** The app's widget answers a provider's challenge, and the solver answers a puzzle. */
async function answerTo(puzzle, widget, signal) {
  if (!widget || !puzzle.provider) return { answer: await solve(puzzle.token, puzzle.difficulty, { signal }) };
  const token = await widget({ ...puzzle, provider: withKnownScript(puzzle.provider) }, { signal });
  signal.throwIfAborted();
  return typeof token === "string" && token ? { provider_token: token } : null;
}

/** A provider with its script's address from SCRIPTS, or with none when Oluso doesn't ship that provider. */
function withKnownScript({ script, ...provider }) {
  const known = SCRIPTS.get(provider.name);
  return known ? { ...provider, script: known.replace("{site_key}", () => encodeURIComponent(provider.site_key)) }
    : provider;
}

const K = new Int32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
  0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
  0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
  0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
  0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
  0xc67178f2]);

const H0 = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

/** One SHA-256 block: w[0..15] holds its words, and out gets state with the block's work added. */
function compress(state, w, out) {
  let a = state[0], b = state[1], c = state[2], d = state[3], e = state[4], f = state[5], g = state[6],
    h = state[7];
  for (let i = 16; i < 64; i++) {
    const x = w[i - 15], y = w[i - 2];
    w[i] = (((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3)) + w[i - 7]
      + (((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10)) + w[i - 16] | 0;
  }
  for (let i = 0; i < 64; i++) {
    const t1 = h + (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7)))
      + ((e & f) ^ (~e & g)) + K[i] + w[i] | 0;
    const t2 = (((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10)))
      + ((a & b) ^ (a & c) ^ (b & c)) | 0;
    h = g; g = f; f = e; e = d + t1 | 0; d = c; c = b; b = a; a = t1 + t2 | 0;
  }
  out[0] = state[0] + a | 0; out[1] = state[1] + b | 0; out[2] = state[2] + c | 0; out[3] = state[3] + d | 0;
  out[4] = state[4] + e | 0; out[5] = state[5] + f | 0; out[6] = state[6] + g | 0; out[7] = state[7] + h | 0;
}

function words(bytes, offset, w) {
  for (let i = 0; i < 16; i++, offset += 4) {
    w[i] = bytes[offset] << 24 | bytes[offset + 1] << 16 | bytes[offset + 2] << 8 | bytes[offset + 3];
  }
}

/** SHA-256 in plain JavaScript, as Oluso's challenge page computes it. Takes and returns bytes. */
function sha256(bytes) {
  const padded = new Uint8Array(((bytes.length + 72) >> 6) << 6);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  for (let i = 1, bits = bytes.length * 8; i <= 8; i++, bits = Math.floor(bits / 256)) {
    padded[padded.length - i] = bits % 256;
  }
  const h = new Int32Array(H0), w = new Int32Array(64);
  for (let offset = 0; offset < padded.length; offset += 64) {
    words(padded, offset, w);
    compress(h, w, h);
  }
  const digest = new DataView(new ArrayBuffer(32));
  h.forEach((word, i) => digest.setInt32(i * 4, word));
  return new Uint8Array(digest.buffer);
}

/** Tries n = 0, 1, 2, ... in order. The blocks of token + ":" that never change are hashed once, and each try
 * hashes only the block or two that hold its number. */
class Search {
  constructor(token, difficulty) {
    const prefix = new TextEncoder().encode(`${token}:`), fixed = prefix.length - prefix.length % 64;
    this.state = new Int32Array(H0);
    this.w = new Int32Array(64);
    for (let offset = 0; offset < fixed; offset += 64) {
      words(prefix, offset, this.w);
      compress(this.state, this.w, this.state);
    }
    this.tail = new Uint8Array(128);
    this.tail.set(prefix.subarray(fixed));
    this.rest = prefix.length - fixed;
    this.length = prefix.length;
    this.digits = [48];
    this.difficulty = difficulty;
    this.n = 0;
    this.out = new Int32Array(8);
  }

  /** Tries up to `count` more numbers. Returns the first answer as text, or null. */
  run(count) {
    const { tail, w, out, digits, rest, difficulty } = this, top = Math.min(difficulty, 32);
    for (let t = 0; t < count; t++) {
      const m = digits.length, used = rest + m, end = used + 9 > 64 ? 128 : 64, bits = (this.length + m) * 8;
      for (let i = 0; i < m; i++) tail[rest + i] = digits[i];
      tail[used] = 0x80;
      tail.fill(0, used + 1, end - 4);
      tail[end - 4] = bits >>> 24; tail[end - 3] = bits >>> 16; tail[end - 2] = bits >>> 8; tail[end - 1] = bits;
      words(tail, 0, w);
      compress(this.state, w, out);
      if (end === 128) {
        words(tail, 64, w);
        compress(out, w, out);
      }
      const found = Math.clz32(out[0]) >= top && zeroBits(out) >= difficulty, answer = this.n++;
      let i = m - 1;
      for (; i >= 0 && digits[i] === 57; i--) digits[i] = 48; // the next number's digits
      if (i >= 0) digits[i]++; else digits.unshift(49);
      if (found) return String(answer);
    }
    return null;
  }
}

function zeroBits(h) {
  for (let i = 0, bits = 0; i < 8; i++, bits += 32) if (h[i]) return bits + Math.clz32(h[i]);
  return 256;
}

return { createFetch, install, solve, leadingZeroBits, sha256 };
})();
