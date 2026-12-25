"""A challenge a person's browser can pass: a small proof of work.

A challenge verdict stops a request until the client shows it spent some work. The page Oluso serves solves the
puzzle in the browser. At the default difficulty of 16 bits that is about 65,000 hashes on average, which took
about 0.02 seconds in Chrome on a 2023 laptop; an API client gets the same puzzle as JSON. A correct answer earns a
pass cookie, bound to the client's network and program, that lets a set number of challenged requests through for
a set time.

What it does and doesn't do: proof of work makes every pass cost CPU time, which slows a flood and makes passes
expensive to farm at scale. An attacker who writes a solver passes it the way a browser does. So a pass lifts only
a challenge that could be a person's bad luck: a high score, a flag on a shared address, or a limit the policy marks
passable. Block and hold verdicts, other limits, and trust never accept one, and limits keep counting requests made
with a pass, so a pass buys time, not trust.

A policy can name an outside provider instead, such as Cloudflare Turnstile (see oluso.providers). Its widget takes the
puzzle's place on the page and in the JSON, and an answer the provider verifies earns the same pass. The puzzle is then
off, because a pass from either one opens the same routes.
"""
from __future__ import annotations

import hashlib
import hmac
import html
import json
import logging
import re
import secrets
import threading
import time
from collections import Counter
from typing import Callable, List, Mapping, Optional

from .fingerprint import client_id
from .policy import PolicyError
from .providers import Expected, Provider, Result, load_providers, valid_token
from .request import Request, network_key
from .signals import is_page_asset

log = logging.getLogger("oluso")

VERSION = "v1"
PASS_COOKIE = "oluso_pass"
ALGORITHM = "sha256-leading-zero-bits"
PROVIDER_ALGORITHM = "provider"  # there's no puzzle to solve, so a client that only solves puzzles stops here
PROVIDER_TOKEN_KEPT = 3600  # seconds a provider's token counts as used; the longest any of them lives is 300
MAX_EXTRA_BITS = 8  # one client solving again and again raises its own puzzles by at most this much
SOLVES_PER_EXTRA_BIT = 5  # an hour, in one client's run of passes
NETWORK_MAX_EXTRA_BITS = 5  # solving from one address raises every puzzle there by at most this much; see difficulty()
NETWORK_SOLVES_PER_EXTRA_BIT = 50  # an hour, from one address
ASSETS_PER_USE = 5  # page assets that use a pass once, so a page with 40 images uses 9 of its 30 and not 41
MAX_WRONG_ANSWERS = 5  # per token; past this the token is spent and the client asks for a new one
_ANSWER = re.compile(r"[0-9]{1,20}")
_HEX = re.compile(r"[0-9a-f]+")
_RUN_ID = re.compile(r"[0-9a-f]{16}")


def leading_zero_bits(digest: bytes) -> int:
    bits = 0
    for byte in digest:
        if byte:
            return bits + 8 - byte.bit_length()
        bits += 8
    return bits


def solve(token: str, difficulty: int) -> str:
    """The first answer that meets the difficulty: what the page does, for tests and API clients."""
    n = 0
    while leading_zero_bits(hashlib.sha256(f"{token}:{n}".encode()).digest()) < difficulty:
        n += 1
    return str(n)


def client_key(req: Request) -> str:
    """The client a token or pass belongs to: its network (IPv6 by /64) and its program, without versions."""
    return hashlib.sha256(f"{network_key(req.ip)}\n{client_id(req)}".encode()).hexdigest()[:16]


class _Places:
    """The calls to a provider one process may have open at once. One network may hold half of them, so a slow provider
    and one busy sender can't refuse everybody else."""

    def __init__(self, size: int):
        self.size = size
        self.share = max(1, size // 2)
        self._free = threading.BoundedSemaphore(size)
        self._held: Counter = Counter()
        self._lock = threading.Lock()

    def take(self, network: str) -> bool:
        """Take a place without waiting. network is empty when the client's address isn't known."""
        with self._lock:
            if (network and self._held[network] >= self.share) or not self._free.acquire(blocking=False):
                return False
            self._held[network] += 1
            return True

    def give_back(self, network: str) -> None:
        with self._lock:
            self._held[network] -= 1
            if not self._held[network]:
                del self._held[network]
            self._free.release()


class Challenges:
    """Issues challenges, checks answers, and redeems passes. The secret signs tokens and passes; give every process
    serving one site the same secret, or a pass from one won't open another.

    provider_secrets holds each provider's own secret by the provider's name, and providers adds to the ones that ship
    with Oluso (see oluso.providers.load_providers)."""

    def __init__(self, secret: bytes, store, clock: Callable[[], float] = time.time,
                 provider_secrets: Optional[Mapping[str, str]] = None, providers=()):
        if not isinstance(secret, bytes) or len(secret) < 16:
            raise ValueError("the challenge secret must be at least 16 bytes")
        self.key = hmac.new(secret, b"oluso challenge v1", hashlib.sha256).digest()
        self.store = store
        self.clock = clock
        self.providers = load_providers(providers)
        self._provider_secrets = {name: value.strip() for name, value in (provider_secrets or {}).items()}
        self._places: Optional[_Places] = None

    def ready(self, config) -> None:
        """Raises PolicyError when the config names a provider this process can't use. Carrying on without it would
        leave the puzzle, which is weaker than what the policy asks for, or no way through at all."""
        if config.provider is None:
            return
        name = config.provider.name
        if name not in self.providers:
            raise PolicyError(f"challenge.provider: Oluso doesn't know {name}. Use one of "
                              f"{', '.join(self.providers)}, or list your own in CHALLENGE_PROVIDERS")
        secret = self._provider_secrets.get(name)
        if not secret:
            raise PolicyError(f"challenge.provider: {name} needs its secret. Set the OLUSO_{name.upper()}_SECRET "
                              "environment variable, or PROVIDER_SECRETS in the adapter's settings")
        if secret in self.providers[name].test_secrets:
            if not config.provider.test_keys:
                raise PolicyError(f"challenge.provider: {name} has its published test secret, which lets anyone "
                                  'through. Use the real one, or for tests set "test_keys": true in challenge.provider')
            log.warning("oluso: %s has its published test secret, which lets anyone through. Use it for tests only.",
                        name)
        if self._places is None or self._places.size != config.provider.max_concurrent_checks:
            self._places = _Places(config.provider.max_concurrent_checks)  # calls already open finish on the old one

    def provider(self, config) -> Optional[Provider]:
        """The provider the config names, or None when the puzzle is the challenge."""
        return self.providers[config.provider.name] if config.provider is not None else None

    def _mac(self, *parts: str) -> str:
        return hmac.new(self.key, "|".join(parts).encode(), hashlib.sha256).hexdigest()[:32]

    def _signed(self, mac: str, *parts: str) -> bool:
        return bool(_HEX.fullmatch(mac)) and hmac.compare_digest(mac.encode(), self._mac(*parts).encode())

    def _run(self, req: Request, site: str) -> Optional[str]:
        """The run of passes this client is on: the one its newest pass of its own names, used up or not."""
        key = client_key(req)
        for _, value in reversed(req.cookies(PASS_COOKIE)[-3:]):
            parts = value.split(".")
            if (len(parts) == 6 and parts[0] == VERSION and parts[1] == key and _RUN_ID.fullmatch(parts[4])
                    and self._signed(parts[5], site, "pass", ".".join(parts[:5]))):
                return parts[4]
        return None

    def difficulty(self, req: Request, site: str, config, now: float, run: Optional[str] = None) -> int:
        """The bits for this client's next puzzle.

        A client that solves again and again, each time sending the pass it earned before, is one run, and its
        puzzles rise fast. Every pass earned on an address also raises that address, a run's or not, but slowly and
        only a little: a carrier or office address carries thousands of people, and nothing tells them from one
        client posing as many. Anyone there can push the address to the top by solving, so the top is what the
        people on a busy address meet, and it must stay within a slow phone's reach: 5 bits, about 0.7 s for the
        page in Chrome on a 2023 laptop at the default 16. A client that throws its passes away meets only the
        address's rise, and the limits, which go on counting requests made with a pass. Counting only a run's
        first pass on the address would let one client start many runs and renew each at the base difficulty."""
        address = self.store.count(f"{site}|solves|{network_key(req.ip)}", 3600, now) // NETWORK_SOLVES_PER_EXTRA_BIT
        own = self.store.count(f"{site}|run|{run}", 3600, now) // SOLVES_PER_EXTRA_BIT if run else 0
        return min(28, config.difficulty + max(min(NETWORK_MAX_EXTRA_BITS, address), min(MAX_EXTRA_BITS, own)))

    def issue(self, req: Request, site: str, config) -> dict:
        now = self.clock()
        run = self._run(req, site)
        provider = self.provider(config)
        puzzle = provider is None or config.provider.allow_puzzle
        difficulty = self.difficulty(req, site, config, now, run) if puzzle else 0
        body = (f"{VERSION}.{client_key(req)}.{int(now)}.{difficulty}.{secrets.token_hex(8)}."
                f"{run or secrets.token_hex(8)}")
        token = f"{body}.{self._mac(site, body)}"
        challenge = {"token": token, "difficulty": difficulty, "algorithm": ALGORITHM, "expires_in": config.token_ttl}
        if not puzzle:
            del challenge["difficulty"]
            challenge["algorithm"] = PROVIDER_ALGORITHM
        if provider is not None:
            challenge["provider"] = provider.describe(config.provider, self._binding(site, token))
        return challenge

    def _binding(self, site: str, token: str) -> str:
        """What stands for this one token at the provider: 32 hex characters, which every provider's fields take."""
        return self._mac(site, "provider", token)

    def _open(self, req: Request, site: str, config, token, now: float) -> Optional[List[str]]:
        """The parts of a token that is signed, current, and this client's, or None."""
        if not isinstance(token, str) or len(token) > 200:
            return None
        parts = token.split(".")
        if (len(parts) != 7 or parts[0] != VERSION or not parts[2].isdigit() or not parts[3].isdigit()
                or not _RUN_ID.fullmatch(parts[5])):
            return None
        if not self._signed(parts[6], site, ".".join(parts[:6])) or parts[1] != client_key(req):
            return None
        issued = int(parts[2])
        return parts if issued - 5 <= now <= issued + config.token_ttl else None

    def _earn(self, req: Request, site: str, config, parts: List[str], now: float) -> Optional[str]:
        """The pass for a token whose answer was right."""
        nonce, run = parts[4], parts[5]
        if self.store.hit(f"{site}|solved|{nonce}", config.token_ttl + 5, now) > 1:
            return None  # each token earns one pass
        self.store.hit(f"{site}|solves|{network_key(req.ip)}", 3600, now)
        self.store.hit(f"{site}|run|{run}", 3600, now)
        body = f"{VERSION}.{parts[1]}.{int(now)}.{secrets.token_hex(8)}.{run}"
        return f"{body}.{self._mac(site, 'pass', body)}"

    def solve(self, req: Request, site: str, config, token, answer) -> Optional[str]:
        """The pass cookie's value for a correct answer to a current token issued to this client, or None.

        Wrong answers count against the token, not the network: anyone can send junk from a shared address, and it
        mustn't stop the people behind it. Unsigned junk costs one HMAC and counts for nothing. The answer must meet
        today's difficulty as well as the one in the token, so tokens kept from a quiet hour can't skip a rise."""
        if config.provider is not None and not config.provider.allow_puzzle:
            return None  # a pass from the puzzle would open everything the provider guards
        now = self.clock()
        parts = self._open(req, site, config, token, now)
        if parts is None or not isinstance(answer, str):
            return None
        nonce, run = parts[4], parts[5]
        wrong = f"{site}|wrong|{nonce}"
        if self.store.count(wrong, config.token_ttl + 5, now) >= MAX_WRONG_ANSWERS:
            return None
        difficulty = max(int(parts[3]), self.difficulty(req, site, config, now, run))
        if not _ANSWER.fullmatch(answer) or leading_zero_bits(
                hashlib.sha256(f"{token}:{answer}".encode()).digest()) < difficulty:
            self.store.hit(wrong, config.token_ttl + 5, now)
            return None
        return self._earn(req, site, config, parts, now)

    def verify(self, req: Request, site: str, config, token, provider_token) -> Optional[str]:
        """The pass cookie's value for a provider token the provider vouches for, sent with a current Oluso token
        issued to this client, or None. This is the one place Oluso calls the provider, and it waits for the answer.

        Oluso's tokens are free, so the calls are capped: by client and by network over a minute, and by process at any
        moment. The client's cap is the one a sender meets. Many people share a network, so its cap is high, and stops
        only a flood that keeps changing its client. A client here is client_key: people with the same browser on one
        address share it. A client whose address isn't known skips both, since everyone like it would share one count.

        Everything that needs no call comes first, so a replay or junk costs the people on its address nothing. The
        provider's token and the attempt are then counted before the call. So one Oluso token buys a few calls at
        most, and of two requests that send the same provider token at once, one is refused, though the provider might
        verify both: Cloudflare says its own check for reuse can miss tokens sent close together."""
        provider = self.provider(config)
        if provider is None or not valid_token(provider_token, provider):
            return None
        now, conf = self.clock(), config.provider
        parts = self._open(req, site, config, token, now)
        if parts is None or self.store.count(f"{site}|solved|{parts[4]}", config.token_ttl + 5, now):
            return None
        wrong = f"{site}|wrong|{parts[4]}"
        if self.store.count(wrong, config.token_ttl + 5, now) >= MAX_WRONG_ANSWERS:
            return None
        used = None
        if self._provider_secrets[conf.name] not in provider.test_secrets:  # a test key's token never changes
            used = f"provider|{conf.name}|{self._mac('provider token', provider_token)}"
            if self.store.count(used, PROVIDER_TOKEN_KEPT, now):
                return self._refused(conf.name, "its token was used before")
        network = network_key(req.ip) if req.ip else ""
        caps = [(f"{site}|provider checks|client|{parts[1]}", conf.max_checks_per_client_minute,
                 "one client reached max_checks_per_client_minute"),
                (f"{site}|provider checks|network|{network}", conf.max_checks_per_minute,
                 "one network reached max_checks_per_minute")] if network else []
        for key, most, reason in caps:
            if self.store.count(key, 60, now) >= most:
                return self._refused(conf.name, reason)
        places = self._places
        if not places.take(network):
            return self._refused(conf.name, "max_concurrent_checks calls are open, or one network has half of them")
        try:
            # Requests sent together can all get this far, so each count is checked again as it's made.
            if used and self.store.hit(used, PROVIDER_TOKEN_KEPT, now) > 1:
                return self._refused(conf.name, "its token was used before")
            if self.store.hit(wrong, config.token_ttl + 5, now) > MAX_WRONG_ANSWERS:
                return None
            for key, most, reason in caps:
                if self.store.hit(key, 60, now) > most:
                    return self._refused(conf.name, reason)
            if not self._vouched(req, site, provider, conf, token, provider_token):
                return None
        finally:
            places.give_back(network)
        return self._earn(req, site, config, parts, now)

    @staticmethod
    def _refused(name: str, reason: str) -> None:
        log.warning("oluso: refused an answer without asking %s: %s", name, reason)

    def _vouched(self, req: Request, site: str, provider: Provider, conf, token: str, provider_token: str) -> bool:
        """Ask the provider about a token."""
        expected = Expected(secret=self._provider_secrets[conf.name], site_key=conf.site_key, hosts=conf.hosts,
                            binding=self._binding(site, token), min_score=conf.min_score, send_ip=conf.send_ip,
                            timeout=conf.timeout)
        try:
            result = provider.verify(provider_token, req, expected)
        except Exception as exc:  # its text could hold the secret or the token
            result = Result(False, f"the check failed ({type(exc).__name__})")
        if not isinstance(result, Result) or result.ok is not True:
            log.warning("oluso: refused an answer from %s: %s", conf.name,
                        result.reason if isinstance(result, Result) else "the provider gave no result")
            return False
        return True

    def redeem(self, req: Request, site: str, config, asset: Optional[bool] = None) -> bool:
        """True when the request carries a current pass for this client with uses left. Uses one, or for a page asset,
        a part of one: every ASSETS_PER_USE of them, or part of that many, are one use. asset says whether the request
        counts as a page asset; the engine says no for one on an action with a rate limit that counts page assets in full,
        since an app's own route can answer /search/x.png with a page. Left out, the path decides."""
        now = self.clock()
        asset = is_page_asset(req) if asset is None else asset
        for _, value in req.cookies(PASS_COOKIE)[-3:]:
            parts = value.split(".")
            if len(parts) != 6 or parts[0] != VERSION or not parts[2].isdigit():
                continue
            if not self._signed(parts[5], site, "pass", ".".join(parts[:5])) or parts[1] != client_key(req):
                continue
            issued = int(parts[2])
            if not issued - 5 <= now <= issued + config.pass_ttl:
                continue
            key, window = f"{site}|pass|{parts[3]}", config.pass_ttl + 5
            if asset:  # each adds to its own counter before it reads the other, so of two at once one sees both
                assets = self.store.hit(key + "|assets", window, now)
                others = self.store.count(key, window, now)
            else:
                others, assets = self.store.hit(key, window, now), self.store.count(key + "|assets", window, now)
            if others + -(-assets // ASSETS_PER_USE) <= config.max_uses:
                return True
        return False


def pass_cookie(value: str, config, secure: bool) -> str:
    """The Set-Cookie header value for a pass."""
    return (f"{PASS_COOKIE}={value}; Path=/; Max-Age={config.pass_ttl}; HttpOnly; SameSite=Lax"
            + ("; Secure" if secure else ""))


# The page's solver: SHA-256 in plain JavaScript. crypto.subtle exists only on HTTPS pages, and in Chrome on a 2023
# laptop it hashed about 0.5 million tries a second against 3.5 million for this search. The blocks of token + ":"
# that never change are hashed once, and each try hashes only the block or two that hold its number.
PAGE_SCRIPT = r"""
var K = new Int32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,
  0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,
  0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,
  0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,
  0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
var H0 = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
// One block: w[0..15] holds its words, and out gets state with the block's work added.
function compress(state, w, out) {
  var i, x, y, t1, t2, a = state[0], b = state[1], c = state[2], d = state[3], e = state[4], f = state[5],
    g = state[6], h = state[7];
  for (i = 16; i < 64; i++) {
    x = w[i - 15]; y = w[i - 2];
    w[i] = (((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3)) + w[i - 7]
      + (((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10)) + w[i - 16] | 0;
  }
  for (i = 0; i < 64; i++) {
    t1 = h + (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7)))
      + ((e & f) ^ (~e & g)) + K[i] + w[i] | 0;
    t2 = (((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10)))
      + ((a & b) ^ (a & c) ^ (b & c)) | 0;
    h = g; g = f; f = e; e = d + t1 | 0; d = c; c = b; b = a; a = t1 + t2 | 0;
  }
  out[0] = state[0] + a | 0; out[1] = state[1] + b | 0; out[2] = state[2] + c | 0; out[3] = state[3] + d | 0;
  out[4] = state[4] + e | 0; out[5] = state[5] + f | 0; out[6] = state[6] + g | 0; out[7] = state[7] + h | 0;
}
function words(bytes, offset, w) {
  for (var i = 0; i < 16; i++, offset += 4) {
    w[i] = bytes[offset] << 24 | bytes[offset + 1] << 16 | bytes[offset + 2] << 8 | bytes[offset + 3];
  }
}
function sha256hex(message) {
  var bytes = new TextEncoder().encode(message), padded = new Uint8Array(((bytes.length + 72) >> 6) << 6);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  for (var i = 1, bits = bytes.length * 8; i <= 8; i++, bits = Math.floor(bits / 256)) {
    padded[padded.length - i] = bits % 256;
  }
  var h = new Int32Array(H0), w = new Int32Array(64);
  for (var off = 0; off < padded.length; off += 64) { words(padded, off, w); compress(h, w, h); }
  return Array.prototype.map.call(h, function (x) { return ("0000000" + (x >>> 0).toString(16)).slice(-8); })
    .join("");
}
function zeroBits(h) {
  for (var i = 0, bits = 0; i < 8; i++, bits += 32) if (h[i]) return bits + Math.clz32(h[i]);
  return bits;
}
// Tries n = 0, 1, 2, ... in order, so it finds the first answer, as oluso.challenge.solve does.
function Search(token, difficulty) {
  var prefix = new TextEncoder().encode(token + ":"), fixed = prefix.length - prefix.length % 64;
  this.state = new Int32Array(H0);
  this.w = new Int32Array(64);
  for (var off = 0; off < fixed; off += 64) { words(prefix, off, this.w); compress(this.state, this.w, this.state); }
  this.tail = new Uint8Array(128);
  this.tail.set(prefix.subarray(fixed));
  this.rest = prefix.length - fixed;
  this.length = prefix.length;
  this.digits = [48];
  this.difficulty = difficulty;
  this.n = 0;
  this.out = new Int32Array(8);
}
// Tries up to count more numbers. Returns the first answer as text, or null.
Search.prototype.run = function (count) {
  var tail = this.tail, w = this.w, out = this.out, digits = this.digits, rest = this.rest, need = this.difficulty;
  var top = Math.min(need, 32);
  for (var t = 0; t < count; t++) {
    var m = digits.length, used = rest + m, end = used + 9 > 64 ? 128 : 64, bits = (this.length + m) * 8, i;
    for (i = 0; i < m; i++) tail[rest + i] = digits[i];
    tail[used] = 0x80;
    for (i = used + 1; i < end - 4; i++) tail[i] = 0;
    tail[end - 4] = bits >>> 24; tail[end - 3] = bits >>> 16; tail[end - 2] = bits >>> 8; tail[end - 1] = bits;
    words(tail, 0, w);
    compress(this.state, w, out);
    if (end === 128) { words(tail, 64, w); compress(out, w, out); }
    var found = Math.clz32(out[0]) >= top && zeroBits(out) >= need, answer = this.n++;
    for (i = m - 1; i >= 0 && digits[i] === 57; i--) digits[i] = 48;  // the next number's digits
    if (i >= 0) digits[i]++; else digits.unshift(49);
    if (found) return String(answer);
  }
  return null;
};
function solve(token, difficulty) {
  var search = new Search(token, difficulty), answer;
  while ((answer = search.run(65536)) === null);
  return answer;
}
// The same search in slices of 50 ms, so the page stays responsive. A hidden page's timers fire seldom, so there
// each slice runs a second.
function solveSoon(token, difficulty) {
  var search = new Search(token, difficulty);
  return new Promise(function (done) {
    (function slice() {
      var hidden = typeof document !== "undefined" && document.hidden, stop = Date.now() + (hidden ? 1000 : 50);
      var answer;
      do answer = search.run(1024); while (answer === null && Date.now() < stop);
      if (answer !== null) done(answer); else setTimeout(slice, 0);
    })();
  });
}
"""

_RUN = r"""
(function () {
  var data = JSON.parse(document.getElementById("oluso-challenge").textContent);
  var status = document.getElementById("oluso-status");
  // A refused answer comes back with a fresh puzzle (the difficulty may have risen meanwhile): solve that one.
  function attempt(puzzle, tries) {
    return solveSoon(puzzle.token, puzzle.difficulty).then(function (answer) {
      return fetch(data.submit, {method: "POST", credentials: "same-origin",
        headers: {"Content-Type": "application/json"}, body: JSON.stringify({token: puzzle.token, answer: answer})});
    }).then(function (response) {
      if (response.ok) return;
      return response.json().then(function (body) {
        var next = body && body.challenge;
        if (tries > 1 && next && typeof next.token === "string" && typeof next.difficulty === "number"
            && next.difficulty <= 32) return attempt(next, tries - 1);
        throw new Error("not verified");
      });
    });
  }
  attempt(data, 3).then(function () {
    status.textContent = "Verified";
    if (data.reload) location.reload(); else history.back();
  }).catch(function () { status.textContent = "Couldn't verify. Reload the page."; });
})();
"""


# The provider's page. It loads the provider's script, shows the widget, and posts the token the widget gives back. A
# refused answer comes with a fresh challenge, which gets a new widget. After three, or when the widget fails, a button
# starts over, since a widget that waits for a person can't repeat on its own.
_RUN_PROVIDER = r"""
(function () {
  var data = JSON.parse(document.getElementById("oluso-challenge").textContent);
  var status = document.getElementById("oluso-status"), box = document.getElementById("oluso-widget");
  var again = document.getElementById("oluso-again"), nonce = document.currentScript.nonce;
  var ready = false, turn = 0, clean = null;
  function show(text, retry) { status.textContent = text; again.hidden = !retry; }
  function failed() { show("Couldn't verify", true); }
  function attempt(challenge, tries) {
    var mine = ++turn, sent = false, target = document.createElement("div");
    if (clean) try { clean(); } catch (error) { /* the old widget is gone either way */ }
    clean = null;
    box.textContent = "";
    box.appendChild(target);
    show("Checking your browser", false);
    function fail() { if (mine === turn && !sent) failed(); }
    function pass(token) {
      if (mine !== turn || sent) return;
      sent = true;
      show("Checking your browser", false);
      fetch(data.submit, {method: "POST", credentials: "same-origin", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({token: challenge.token, provider_token: token})}).then(function (response) {
        if (response.ok) {
          show("Verified", false);
          if (data.reload) location.reload(); else history.back();
          return;
        }
        return response.json().then(function (body) {
          if (tries > 1 && usable(body)) attempt(body.challenge, tries - 1); else failed();
        });
      }).catch(failed);
    }
    try { clean = widget(target, challenge.provider, pass, fail); } catch (error) { fail(); }
  }
  function usable(body) {
    var next = body && body.challenge;
    return !!next && typeof next.token === "string" && !!next.provider && next.provider.name === data.provider.name;
  }
  function start(challenge) {
    if (ready) return attempt(challenge, 3);
    var script = document.createElement("script"), waiting = setTimeout(failed, 20000);
    function begin() {
      clearTimeout(waiting);
      if (!ready) { ready = true; attempt(challenge, 3); }
    }
    if (data.calls_ready) window.olusoReady = begin; else script.onload = begin;
    script.onerror = function () { clearTimeout(waiting); failed(); };
    script.nonce = nonce;
    script.src = data.load;
    document.head.appendChild(script);
  }
  again.addEventListener("click", function () {
    show("Checking your browser", false);
    fetch(data.submit, {credentials: "same-origin"}).then(function (response) {
      return response.json();
    }).then(function (body) { if (usable(body)) start(body.challenge); else failed(); }).catch(failed);
  });
  start(data);
})();
"""


def page(puzzle: dict, reference: str, submit: str, reload: bool, nonce: str,
         provider: Optional[Provider] = None) -> str:
    """The HTML challenge page. reload is True for a GET, which the page repeats once it has a pass; after a
    POST it goes back, so the person sends the form again. With a provider, the page shows its widget."""
    more, style, widget, script = {}, "", "", f"{PAGE_SCRIPT}{_RUN}"
    if provider is not None:
        address = puzzle["provider"]["script"]
        if provider.calls_ready:
            address += ("&" if "?" in address else "?") + "onload=olusoReady"
        more = {"load": address, "calls_ready": provider.calls_ready}
        style = "#oluso-widget{display:grid;justify-content:center}button{font:inherit;padding:8px 16px}"
        widget = '<div id="oluso-widget"></div><p><button id="oluso-again" type="button" hidden>Try again</button></p>'
        script = f"var widget = {provider.widget};\n{_RUN_PROVIDER}"
    data = json.dumps(dict(puzzle, submit=submit, reload=reload, **more)).replace("<", "\\u003c")
    return (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">'
        f'<title>Checking your browser</title><style nonce="{nonce}">body{{margin:0;min-height:100vh;display:grid;'
        'place-items:center;font:16px/1.5 system-ui,sans-serif;color:#1f2328;background:#f6f8fa}'
        f'main{{text-align:center;padding:24px}}small{{color:#59636e}}{style}</style></head><body><main>'
        f'<h1 id="oluso-status">Checking your browser</h1>{widget}'
        f'<p><small>Reference {html.escape(reference)}</small></p><noscript>Turn on JavaScript to continue.</noscript></main>'
        f'<script nonce="{nonce}" id="oluso-challenge" type="application/json">{data}</script>'
        f'<script nonce="{nonce}">{script}</script></body></html>'
    )


def page_policy(nonce: str, provider: Optional[Provider] = None) -> str:
    """The Content-Security-Policy for the page: its own nonced script and style, and a fetch to its own origin. A
    provider adds the origins its widget needs, and nothing else."""
    policy = {"default-src": ["'none'"], "script-src": [f"'nonce-{nonce}'"], "style-src": [f"'nonce-{nonce}'"],
              "connect-src": ["'self'"], "base-uri": ["'none'"], "form-action": ["'none'"],
              "frame-ancestors": ["'none'"]}
    for directive, origins in (provider.csp if provider is not None else {}).items():
        policy.setdefault(directive, []).extend(origins)
    return "; ".join(f"{directive} {' '.join(sources)}" for directive, sources in policy.items())
