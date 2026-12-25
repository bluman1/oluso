// Starts the built app and sends it real requests. OLUSO_SIDECAR_URL names a sidecar that runs ci/sidecar/policy.json.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { setTimeout as pause } from "node:timers/promises";
import { fileURLToPath } from "node:url";

const PORT = 3123;
const BROWSER = {
  "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 "
    + "Safari/537.36",
  "Accept": "application/json, text/plain, */*", "Accept-Language": "en-US,en;q=0.9",
  "Accept-Encoding": "gzip, deflate, br, zstd",
  "Sec-Ch-Ua": '"Chromium";v="159", "Not:A-Brand";v="24", "Google Chrome";v="159"', "Sec-Ch-Ua-Mobile": "?0",
  "Sec-Ch-Ua-Platform": '"Windows"', "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors",
  "Sec-Fetch-Dest": "empty",
};
const send = (path, address, init = {}) => fetch(`http://127.0.0.1:${PORT}${path}`, {
  ...init, headers: { ...BROWSER, "X-Forwarded-For": address, ...init.headers } });

assert.ok(process.env.OLUSO_SIDECAR_URL, "set OLUSO_SIDECAR_URL");
const next = fileURLToPath(new URL("node_modules/next/dist/bin/next", import.meta.url));
const app = spawn(process.execPath, [next, "start", "--hostname", "127.0.0.1", "--port", String(PORT)],
  { cwd: fileURLToPath(new URL(".", import.meta.url)), stdio: "inherit" });
try {
  for (let i = 0; !(await send("/", "198.51.100.1").then(() => true, () => false)); i++) {
    if (app.exitCode !== null || i > 150) throw new Error("the app didn't start");
    await pause(200);
  }

  const page = await send("/", "198.51.100.2");
  assert.equal(page.status, 200);
  assert.match(await page.text(), /The app answered\./);

  const scanner = await send("/.env", "198.51.100.3", { headers: { "User-Agent": "sqlmap/1.8" } });
  assert.equal(scanner.status, 403);
  assert.equal((await scanner.json()).error, "Blocked");

  // Three failures reach the limit, so it only answers 429 if the route's reports arrive. They go after the response.
  const signIn = (password, address) => send("/api/login", address, { method: "POST",
    body: JSON.stringify({ password }), headers: { "Content-Type": "application/json" } });
  for (let i = 0; i < 3; i++) {
    assert.equal((await signIn("wrong", "198.51.100.4")).status, 200);
    await pause(500);
  }
  assert.equal((await signIn("wrong", "198.51.100.4")).status, 429);
  const other = await signIn("right", "198.51.100.5");
  assert.deepEqual([other.status, await other.json()], [200, { ok: true }]);

  // The challenge endpoint answers through the proxy: a bad answer is refused by the sidecar, not by Next.js.
  const refused = await send("/.oluso/challenge", "198.51.100.4", { method: "POST", body: "{}",
    headers: { "Content-Type": "application/json" } });
  assert.notEqual(refused.status, 404);
  assert.ok(refused.status >= 400 && refused.status < 500, `the challenge path answered ${refused.status}`);
  console.log("Next.js: every check passed");
} finally {
  app.kill();
}
