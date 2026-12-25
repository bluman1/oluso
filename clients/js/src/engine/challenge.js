// A challenge a person's browser can pass: a small proof of work.
//
// A challenge verdict stops a request until the client shows it spent some work. The page Oluso serves solves the
// puzzle in the browser; an API client gets the same puzzle as JSON. A correct answer earns a pass cookie, bound to the
// client's network and program, that lets a set number of challenged requests through for a set time.
//
// What it does and doesn't do: proof of work makes every pass cost CPU time, which slows a flood and makes passes
// expensive to farm at scale. An attacker who writes a solver passes it the way a browser does. So a pass lifts only a
// challenge that could be a person's bad luck: a high score, a flag on a shared address, or a limit the policy marks
// passable. Block and hold verdicts, other limits, and trust never accept one, and limits keep counting requests made
// with a pass, so a pass buys time, not trust.
//
// A policy can name an outside provider instead, such as Cloudflare Turnstile (see providers.js). Its widget takes the
// puzzle's place on the page and in the JSON, and an answer the provider verifies earns the same pass. The puzzle is
// then off, because a pass from either one opens the same routes.
//
// Tokens and passes are the Python engine's, byte for byte: with one challenge secret and one store, either engine
// takes what the other issued.
//
// Store batches. issue makes one: the run and address counts (none when a provider replaces the puzzle). solve makes
// two: every count it checks, then either the wrong answer's hit or the hits that earn the pass. verify makes three:
// every count, then the hits that must land before the provider is asked, then the hits that earn the pass. Python
// makes each hit only after the one before it came back under its cap, and so do these unless two requests race: then a
// hit Python would have skipped can land too, which only counts more.
import { clientId } from "./fingerprint.js";
import { dumpJson } from "./json.js";
import { log } from "./log.js";
import { PAGE_SCRIPT, RUN, RUN_PROVIDER } from "./page.js";
import { PolicyError } from "./policy.js";
import { Expected, loadProviders, Result, validToken } from "./providers.js";
import { dict, get, hexOf, isAsciiDigits, len, strip, utf8 } from "./py.js";
import { networkKey } from "./request.js";
import { bytesOf, randomBytes, runOps, tokenHex, unixTime } from "./runtime-env.js";
import { hmacSha256, sameText, sha256, sha256Hex } from "./sha256.js";
import { isPageAsset } from "./signals.js";

const VERSION = "v1";
export const PASS_COOKIE = "oluso_pass";
const ALGORITHM = "sha256-leading-zero-bits";
const PROVIDER_ALGORITHM = "provider"; // there's no puzzle to solve, so a client that only solves puzzles stops here
const PROVIDER_TOKEN_KEPT = 3600; // seconds a provider's token counts as used; the longest any of them lives is 300
const MAX_EXTRA_BITS = 8; // one client solving again and again raises its own puzzles by at most this much
const SOLVES_PER_EXTRA_BIT = 5; // an hour, in one client's run of passes
const NETWORK_MAX_EXTRA_BITS = 5; // solving from one address raises every puzzle there by at most this much
const NETWORK_SOLVES_PER_EXTRA_BIT = 50; // an hour, from one address
const ASSETS_PER_USE = 5; // page assets that use a pass once, so a page with 40 images uses 9 of its 30 and not 41
const MAX_WRONG_ANSWERS = 5; // per token; past this the token is spent and the client asks for a new one
const ANSWER = /^[0-9]{1,20}$/;
const HEX = /^[0-9a-f]+$/;
const RUN_ID = /^[0-9a-f]{16}$/;

export function leadingZeroBits(digest) {
  let bits = 0;
  for (const byte of digest) {
    if (byte) return bits + Math.clz32(byte) - 24;
    bits += 8;
  }
  return bits;
}

/** The first answer that meets the difficulty: what the page does, for tests and API clients. */
export function solve(token, difficulty) {
  let n = 0;
  while (leadingZeroBits(sha256(utf8(`${token}:${n}`))) < difficulty) n++;
  return String(n);
}

/** The client a token or pass belongs to: its network (IPv6 by /64) and its program, without versions. */
export function clientKey(req) { return sha256Hex(utf8(`${networkKey(req.ip)}\n${clientId(req)}`)).slice(0, 16); }

/** The calls to a provider one isolate or process may have open at once. One network may hold half of them, so a slow
 * provider and one busy sender can't refuse everybody else. */
class Places {
  #free;
  #held = new Map();

  constructor(size) {
    this.size = this.#free = size;
    this.share = Math.max(1, Math.floor(size / 2));
  }

  /** Take a place without waiting. network is empty when the client's address isn't known. */
  take(network) {
    const held = this.#held.get(network) ?? 0;
    if ((network && held >= this.share) || !this.#free) return false;
    this.#free--;
    this.#held.set(network, held + 1);
    return true;
  }

  giveBack(network) {
    const held = this.#held.get(network) - 1;
    if (held) this.#held.set(network, held); else this.#held.delete(network);
    this.#free++;
  }
}

/** Issues challenges, checks answers, and redeems passes. The secret signs tokens and passes; give every process
 * serving one site the same secret, or a pass from one won't open another.
 *
 * provider_secrets holds each provider's own secret by the provider's name, and providers adds to the ones that ship
 * with Oluso (see loadProviders). */
export class Challenges {
  #key;
  #providerSecrets;
  #places = null;
  #random;
  #fetch;

  constructor(secret, store, { clock = unixTime, provider_secrets = {}, providers = [], random = randomBytes, fetch
  } = {}) {
    const bytes = bytesOf(secret);
    if (!(bytes instanceof Uint8Array) || bytes.length < 16) {
      throw new Error("the challenge secret must be at least 16 bytes");
    }
    this.#key = hmacSha256(bytes, utf8("oluso challenge v1"));
    this.store = store;
    this.clock = clock;
    this.providers = loadProviders(providers);
    this.#providerSecrets = dict(Object.entries(provider_secrets ?? {}).map(([name, value]) => [name, strip(value)]));
    this.#random = random;
    this.#fetch = fetch;
  }

  /** Throws PolicyError when the config names a provider this process can't use. Carrying on without it would leave the
   * puzzle, which is weaker than what the policy asks for, or no way through at all. */
  ready(config) {
    if (!config.provider) return;
    const { name, test_keys: testKeys, max_concurrent_checks: most } = config.provider;
    if (!this.providers.has(name)) {
      throw new PolicyError(`challenge.provider: Oluso doesn't know ${name}. Use one of `
        + `${[...this.providers.keys()].join(", ")}, or list your own in CHALLENGE_PROVIDERS`);
    }
    const secret = this.#providerSecrets[name];
    if (!secret) {
      throw new PolicyError(`challenge.provider: ${name} needs its secret. Set the OLUSO_${name.toUpperCase()}_SECRET `
        + "environment variable, or PROVIDER_SECRETS in the adapter's settings");
    }
    if (this.providers.get(name).test_secrets.has(secret)) {
      if (!testKeys) {
        throw new PolicyError(`challenge.provider: ${name} has its published test secret, which lets anyone through. `
          + 'Use the real one, or for tests set "test_keys": true in challenge.provider');
      }
      log.warning(`oluso: ${name} has its published test secret, which lets anyone through. Use it for tests only.`);
    }
    if (this.#places?.size !== most) this.#places = new Places(most); // calls already open finish on the old one
  }

  /** The provider the config names, or null when the puzzle is the challenge. */
  provider(config) { return config.provider ? this.providers.get(config.provider.name) : null; }

  #mac(...parts) { return hexOf(hmacSha256(this.#key, utf8(parts.join("|")))).slice(0, 32); }

  #signed(mac, ...parts) { return HEX.test(mac) && sameText(mac, this.#mac(...parts)); }

  /** The parts of a pass that Oluso signed for this site, or null. */
  #passParts(value, site) {
    const parts = value.split(".");
    return parts.length === 6 && parts[0] === VERSION && isAsciiDigits(parts[2])
      && this.#signed(parts[5], site, "pass", parts.slice(0, 5).join(".")) ? parts : null;
  }

  /** The run of passes this client is on: the one its newest pass of its own names, used up or not. */
  #run(req, site) {
    const key = clientKey(req);
    for (const [, value] of req.cookies(PASS_COOKIE).slice(-3).reverse()) {
      const parts = this.#passParts(value, site);
      if (parts && parts[1] === key && RUN_ID.test(parts[4])) return parts[4];
    }
    return null;
  }

  // The bits for a client's next puzzle, in two steps so the counts can share a batch: the operations, then the result.
  //
  // A client that solves again and again, each time sending the pass it earned before, is one run, and its puzzles rise
  // fast. Every pass earned on an address also raises that address, a run's or not, but slowly and only a little: a
  // carrier or office address carries thousands of people, and nothing tells them from one client posing as many.
  // Anyone there can push the address to the top by solving, so the top is what the people on a busy address meet, and
  // it must stay within a slow phone's reach. A client that throws its passes away meets only the address's rise, and
  // the limits, which go on counting requests made with a pass. Counting only a run's first pass on the address would
  // let one client start many runs and renew each at the base difficulty.
  #difficultyOps(req, site, run) {
    const ops = [["count", `${site}|solves|${networkKey(req.ip)}`, 3600]];
    if (run) ops.push(["count", `${site}|run|${run}`, 3600]);
    return ops;
  }

  #difficulty(config, [onAddress, inRun = 0]) {
    const address = Math.floor(onAddress / NETWORK_SOLVES_PER_EXTRA_BIT);
    const own = Math.floor(inRun / SOLVES_PER_EXTRA_BIT);
    return Math.min(28, config.difficulty
      + Math.max(Math.min(NETWORK_MAX_EXTRA_BITS, address), Math.min(MAX_EXTRA_BITS, own)));
  }

  async issue(req, site, config) {
    const now = this.clock(), run = this.#run(req, site), provider = this.provider(config);
    const puzzle = !provider || config.provider.allow_puzzle;
    const difficulty = puzzle
      ? this.#difficulty(config, await runOps(this.store, this.#difficultyOps(req, site, run), now)) : 0;
    const nonce = tokenHex(this.#random, 8);
    const body = `${VERSION}.${clientKey(req)}.${Math.trunc(now)}.${difficulty}.${nonce}.`
      + (run || tokenHex(this.#random, 8));
    const token = `${body}.${this.#mac(site, body)}`;
    const challenge = puzzle ? { token, difficulty, algorithm: ALGORITHM, expires_in: config.token_ttl }
      : { token, algorithm: PROVIDER_ALGORITHM, expires_in: config.token_ttl };
    if (provider) challenge.provider = provider.describe(config.provider, this.#binding(site, token));
    return challenge;
  }

  /** What stands for this one token at the provider: 32 hex characters, which every provider's fields take. */
  #binding(site, token) { return this.#mac(site, "provider", token); }

  /** The parts of a token that is signed, current, and this client's, or null. */
  #open(req, site, config, token, now) {
    if (typeof token !== "string" || len(token) > 200) return null;
    const parts = token.split(".");
    if (parts.length !== 7 || parts[0] !== VERSION || !isAsciiDigits(parts[2]) || !isAsciiDigits(parts[3])
        || !RUN_ID.test(parts[5])) return null;
    if (!this.#signed(parts[6], site, parts.slice(0, 6).join(".")) || parts[1] !== clientKey(req)) return null;
    const issued = Number(parts[2]);
    return issued - 5 <= now && now <= issued + config.token_ttl ? parts : null;
  }

  /** The pass for a token whose answer was right. solved is how often the token had earned one before. */
  async #earn(req, site, config, parts, now, solved) {
    const nonce = parts[4], run = parts[5], ops = [["hit", `${site}|solved|${nonce}`, config.token_ttl + 5]];
    if (!solved) ops.push(["hit", `${site}|solves|${networkKey(req.ip)}`, 3600], ["hit", `${site}|run|${run}`, 3600]);
    if ((await runOps(this.store, ops, now))[0] > 1) return null; // each token earns one pass
    const body = `${VERSION}.${parts[1]}.${Math.trunc(now)}.${tokenHex(this.#random, 8)}.${run}`;
    return `${body}.${this.#mac(site, "pass", body)}`;
  }

  /** The pass cookie's value for a correct answer to a current token issued to this client, or null.
   *
   * Wrong answers count against the token, not the network: anyone can send junk from a shared address, and it mustn't
   * stop the people behind it. Unsigned junk costs one HMAC and counts for nothing. The answer must meet today's
   * difficulty as well as the one in the token, so tokens kept from a quiet hour can't skip a rise. */
  async solve(req, site, config, token, answer) {
    // A pass from the puzzle would open everything the provider guards.
    if (config.provider && !config.provider.allow_puzzle) return null;
    const now = this.clock(), parts = this.#open(req, site, config, token, now);
    if (!parts || typeof answer !== "string") return null;
    const wrong = `${site}|wrong|${parts[4]}`, kept = config.token_ttl + 5;
    const [wrongs, solved, ...counts] = await runOps(this.store, [["count", wrong, kept],
      ["count", `${site}|solved|${parts[4]}`, kept], ...this.#difficultyOps(req, site, parts[5])], now);
    if (wrongs >= MAX_WRONG_ANSWERS) return null;
    const difficulty = Math.max(Number(parts[3]), this.#difficulty(config, counts));
    if (!ANSWER.test(answer) || leadingZeroBits(sha256(utf8(`${token}:${answer}`))) < difficulty) {
      await runOps(this.store, [["hit", wrong, kept]], now);
      return null;
    }
    return this.#earn(req, site, config, parts, now, solved);
  }

  /** The pass cookie's value for a provider token the provider vouches for, sent with a current Oluso token issued to
   * this client, or null. This is the one place Oluso calls the provider, and it waits for the answer.
   *
   * Oluso's tokens are free, so the calls are capped: by client and by network over a minute, and by process at any
   * moment. The client's cap is the one a sender meets. Many people share a network, so its cap is high, and stops only
   * a flood that keeps changing its client. A client here is clientKey: people with the same browser on one address
   * share it. A client whose address isn't known skips both, since everyone like it would share one count.
   *
   * Everything that needs no call comes first, so a replay or junk costs the people on its address nothing. The
   * provider's token and the attempt are then counted before the call. So one Oluso token buys a few calls at most, and
   * of two requests that send the same provider token at once, one is refused, though the provider might verify both:
   * Cloudflare says its own check for reuse can miss tokens sent close together. */
  async verify(req, site, config, token, providerToken) {
    const provider = this.provider(config);
    if (!provider || !validToken(providerToken, provider)) return null;
    const now = this.clock(), conf = config.provider, kept = config.token_ttl + 5;
    const parts = this.#open(req, site, config, token, now);
    if (!parts) return null;
    const network = req.ip ? networkKey(req.ip) : "";
    // Each counter that caps this answer: its key, its window, and the most it may hold with this one counted.
    const wrong = { key: `${site}|wrong|${parts[4]}`, window: kept, most: MAX_WRONG_ANSWERS };
    const counters = [wrong];
    if (!provider.test_secrets.has(this.#providerSecrets[conf.name])) { // a test key's token never changes
      counters.unshift({ key: `provider|${conf.name}|${this.#mac("provider token", providerToken)}`,
        window: PROVIDER_TOKEN_KEPT, most: 1, reason: "its token was used before" });
    }
    if (network) {
      counters.push({ key: `${site}|provider checks|client|${parts[1]}`, window: 60,
        most: conf.max_checks_per_client_minute, reason: "one client reached max_checks_per_client_minute" },
      { key: `${site}|provider checks|network|${network}`, window: 60, most: conf.max_checks_per_minute,
        reason: "one network reached max_checks_per_minute" });
    }
    const [solved, ...counts] = await runOps(this.store, [["count", `${site}|solved|${parts[4]}`, kept],
      ...counters.map(({ key, window }) => ["count", key, window])], now);
    if (solved || counts[counters.indexOf(wrong)] >= wrong.most) return null;
    let over = counters.find(({ most }, i) => counts[i] >= most);
    if (over) return refusedUnasked(conf.name, over.reason);
    const places = this.#places;
    if (!places.take(network)) {
      return refusedUnasked(conf.name, "max_concurrent_checks calls are open, or one network has half of them");
    }
    try {
      // Requests sent together can all get this far, so each count is checked again as it's made.
      const made = await runOps(this.store, counters.map(({ key, window }) => ["hit", key, window]), now);
      over = counters.find(({ most }, i) => made[i] > most);
      if (over) return over.reason ? refusedUnasked(conf.name, over.reason) : null;
      if (!await this.#vouched(req, site, provider, conf, token, providerToken)) return null;
    } finally {
      places.giveBack(network);
    }
    return this.#earn(req, site, config, parts, now, 0);
  }

  /** Ask the provider about a token. */
  async #vouched(req, site, provider, conf, token, providerToken) {
    const expected = new Expected({ secret: this.#providerSecrets[conf.name], fetch: this.#fetch,
      site_key: conf.site_key, hosts: conf.hosts, binding: this.#binding(site, token), min_score: conf.min_score,
      send_ip: conf.send_ip, timeout: conf.timeout });
    let result;
    try {
      result = await provider.verify(providerToken, req, expected);
    } catch (error) { // its text could hold the secret or the token
      result = new Result(false, `the check failed (${error?.name ?? "Error"})`);
    }
    if (result instanceof Result && result.ok === true) return true;
    log.warning(`oluso: refused an answer from ${conf.name}: `
      + (result instanceof Result ? result.reason : "the provider gave no result"));
    return false;
  }

  /** The counters of each current pass this client carries, in the order they're tried, without using one. Page
   * assets have a counter of their own, and every ASSETS_PER_USE of them, or part of that many, are one use. key is
   * the counter this request adds to, other is the one beside it, and uses(key's count, other's count) is how many
   * uses the two make. asset says whether the request counts as a page asset; the engine says no for one on an action
   * with a rate limit that counts page assets in full, since an app's own route can answer /search/x.png with a page.
   * Left out, the path decides. */
  passes(req, site, config, now, asset = isPageAsset(req)) {
    const window = config.pass_ttl + 5;
    const uses = (mine, others) => (asset ? others + Math.ceil(mine / ASSETS_PER_USE)
      : mine + Math.ceil(others / ASSETS_PER_USE));
    return req.cookies(PASS_COOKIE).slice(-3).map(([, value]) => this.#passParts(value, site)).filter((parts) => {
      if (!parts || parts[1] !== clientKey(req)) return false;
      const issued = Number(parts[2]);
      return issued - 5 <= now && now <= issued + config.pass_ttl;
    }).map((parts) => [`${site}|pass|${parts[3]}`, `${site}|pass|${parts[3]}|assets`])
      .map(([pages, assets]) => (asset ? { key: assets, other: pages, window, uses }
        : { key: pages, other: assets, window, uses }));
  }
}

function refusedUnasked(name, reason) {
  log.warning(`oluso: refused an answer without asking ${name}: ${reason}`);
  return null;
}

/** The Set-Cookie header value for a pass. */
export function passCookie(value, config, secure) {
  return `${PASS_COOKIE}=${value}; Path=/; Max-Age=${config.pass_ttl}; HttpOnly; SameSite=Lax`
    + (secure ? "; Secure" : "");
}

const ENTITIES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#x27;" };
const escapeHtml = (text) => text.replace(/[&<>"']/g, (char) => ENTITIES[char]);

/** The HTML challenge page. reload is true for a GET, which the page repeats once it has a pass; after a POST it goes
 * back, so the person sends the form again. With a provider, the page shows its widget. */
export function page(puzzle, reference, submit, reload, nonce, provider = null) {
  let more = {}, style = "", widget = "", script = `${PAGE_SCRIPT}${RUN}`;
  if (provider) {
    let address = puzzle.provider.script;
    if (provider.calls_ready) address += (address.includes("?") ? "&" : "?") + "onload=olusoReady";
    more = { load: address, calls_ready: provider.calls_ready };
    style = "#oluso-widget{display:grid;justify-content:center}button{font:inherit;padding:8px 16px}";
    widget = '<div id="oluso-widget"></div><p><button id="oluso-again" type="button" hidden>Try again</button></p>';
    script = `var widget = ${provider.widget};\n${RUN_PROVIDER}`;
  }
  const data = dumpJson({ ...puzzle, submit, reload, ...more }).replaceAll("<", "\\u003c");
  return '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
    + '<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">'
    + `<title>Checking your browser</title><style nonce="${nonce}">body{margin:0;min-height:100vh;display:grid;`
    + "place-items:center;font:16px/1.5 system-ui,sans-serif;color:#1f2328;background:#f6f8fa}"
    + `main{text-align:center;padding:24px}small{color:#59636e}${style}</style></head><body><main>`
    + `<h1 id="oluso-status">Checking your browser</h1>${widget}`
    + `<p><small>Reference ${escapeHtml(reference)}</small></p><noscript>Turn on JavaScript to continue.</noscript>`
    + `</main><script nonce="${nonce}" id="oluso-challenge" type="application/json">${data}</script>`
    + `<script nonce="${nonce}">${script}</script></body></html>`;
}

/** The Content-Security-Policy for the page: its own nonced script and style, and a fetch to its own origin. A provider
 * adds the origins its widget needs, and nothing else. */
export function pagePolicy(nonce, provider = null) {
  const policy = { "default-src": ["'none'"], "script-src": [`'nonce-${nonce}'`], "style-src": [`'nonce-${nonce}'`],
    "connect-src": ["'self'"], "base-uri": ["'none'"], "form-action": ["'none'"], "frame-ancestors": ["'none'"] };
  for (const [directive, origins] of Object.entries(provider?.csp ?? {})) {
    policy[directive] = [...get(policy, directive, []), ...origins];
  }
  return Object.entries(policy).map(([directive, sources]) => `${directive} ${sources.join(" ")}`).join("; ");
}
