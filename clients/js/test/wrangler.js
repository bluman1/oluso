// Runs a Worker under wrangler dev --local, on this machine and with no Cloudflare account. It runs when wrangler is
// on the PATH, or WRANGLER names it.
import { spawn, spawnSync } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as pause } from "node:timers/promises";

const env = { ...process.env, WRANGLER_SEND_METRICS: "false", CLOUDFLARE_CF_FETCH_ENABLED: "false", CI: "1",
              CLOUDFLARE_API_TOKEN: "", CLOUDFLARE_LOAD_DEV_VARS_FROM_DOT_ENV: "false" };
const wrangler = process.env.WRANGLER ?? "wrangler";

/** A reason to skip, or false when wrangler is there. */
export const noWrangler = spawnSync(wrangler, ["--version"], { env }).status !== 0 && "wrangler isn't installed";

/** Starts the Worker in folder. Resolves once it answers, with its url, what wrangler printed so far, and stop. configs
 * names the config files of several Workers to run together, the one that takes requests first. */
export async function startWorker(folder, configs = []) {
  const dir = await mkdtemp(join(tmpdir(), "oluso-worker-"));
  const [port, inspector] = [await freePort(), await freePort()];
  const url = `http://127.0.0.1:${port}`;
  const child = spawn(wrangler, ["dev", "--local", "--ip", "127.0.0.1", "--port", String(port), "--inspector-port",
    String(inspector), "--persist-to", dir, "--show-interactive-dev-session=false",
    ...configs.flatMap((config) => ["--config", config])],
    { cwd: folder, env, stdio: ["ignore", "pipe", "pipe"], detached: true });
  let output = "";
  for (const stream of [child.stdout, child.stderr]) stream.on("data", (chunk) => { output += chunk; });
  // wrangler runs the Workers runtime as a child of its own, so stop the whole group.
  const kill = () => {
    try {
      process.kill(-child.pid, "SIGTERM");
    } catch {
      // It's gone already.
    }
  };
  process.once("exit", kill);
  const stop = async () => {
    const exited = child.exitCode === null && new Promise((resolve) => child.once("exit", resolve));
    kill();
    await exited;
    await rm(dir, { recursive: true, force: true, maxRetries: 5 });
  };
  for (let i = 0; ; i++) {
    if (await fetch(url).then((response) => response.status > 0, () => false)) break;
    if (child.exitCode !== null || i > 300) {
      await stop();
      throw new Error(`wrangler dev didn't start:\n${output}`);
    }
    await pause(200);
  }
  return { url, output: () => output, stop };
}

async function freePort() {
  const probe = net.createServer();
  await new Promise((resolve) => probe.listen(0, "127.0.0.1", resolve));
  const { port } = probe.address();
  await new Promise((resolve) => probe.close(resolve));
  return port;
}
