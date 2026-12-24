// What the challenge page runs. This text is the Python engine's, character for character, so both serve one page:
// change oluso/challenge.py first. test/engine-parity.test.js compares the two through a fixture.
const raw = String.raw;

// The page's solver: SHA-256 in plain JavaScript. crypto.subtle exists only on HTTPS pages, and in Chrome on a 2023
// laptop it hashed about 0.5 million tries a second against 3.5 million for this search. The blocks of token + ":" that
// never change are hashed once, and each try hashes only the block or two that hold its number.
export const PAGE_SCRIPT = raw`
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
`;

export const RUN = raw`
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
`;

// The provider's page. It loads the provider's script, shows the widget, and posts the token the widget gives back. A
// refused answer comes with a fresh challenge, which gets a new widget. After three, or when the widget fails, a button
// starts over, since a widget that waits for a person can't repeat on its own.
export const RUN_PROVIDER = raw`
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
`;
