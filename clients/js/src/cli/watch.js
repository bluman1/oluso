// Two commands that read Oluso's event lines, off the request path. They do what python -m oluso alert and blocklist
// do (oluso/watch.py), with the same options and the same output.
//
// alert says how many requests Oluso flagged in a window and exits 3 when the blocks reach a level, so a scheduled job
// can tell someone while a policy is still in shadow mode. blocklist turns the networks Oluso blocked most into a list
// an edge firewall loads, so a sender that keeps trying is stopped before it reaches the app.
//
//     npx oluso-shield alert app.log [--since 15m] [--min 100] [--hooks alerts.json]
//     npx oluso-shield alert --test --hooks alerts.json [--hook NAME]
//     docker logs --since 15m web 2>&1 | npx oluso-shield alert - --min 100 || send-the-alert
//     npx oluso-shield blocklist app.log [--min-blocks 50] [--format plain|cloudflare|nginx|ipset]
import { parseAddress, parseNetwork } from "../engine/ipaddress.js";
import { compareText, head, iterate, SPACES, sortedText, strip, toInt } from "../engine/py.js";
import { networkKey } from "../engine/request.js";
import { Alerter, attackKey, loadAlerts } from "../engine/alerts.js";
import { gather } from "./dashboard.js";

const ALERT = 3;
const FLAGGED = ["block", "hold", "challenge"];
const UNITS = { s: 1, m: 60, h: 3600, d: 86400 };
const SINCE = new RegExp(`^([0-9]+(?:\\.[0-9]+)?)[${SPACES}]*([smhd]?)$`);
const FORMATS = ["plain", "cloudflare", "nginx", "ipset"];

export const ALERT_USAGE = `usage: oluso-shield alert LOG [LOG ...] [--since TIME] [--min N] [--top N] [--hooks FILE]
                          [--hook NAME]
       oluso-shield alert --test --hooks FILE [--hook NAME]

Says how many requests Oluso flagged, and exits 3 when the blocks reach a level.

  LOG           a log with Oluso's event lines, or - for standard input
  --since TIME  only events this recent: 90s, 15m, 2h, or 1d; the whole log when left out
  --min N       blocks that raise the alert (exit status 3); 100 by default
  --top N       how many networks, hosts, and reasons to list; 5 by default
  --hooks FILE  send the alert through these hooks when it's raised: a JSON file in the ALERTS format
  --hook NAME   only the hook with this name
  --test        send a test alert through the hooks, and exit
`;

export const BLOCKLIST_USAGE = `usage: oluso-shield blocklist LOG [LOG ...] [--since TIME] [--min-blocks N]
                              [--format {plain,cloudflare,nginx,ipset}] [--set-name NAME] [--limit N]

Lists the networks Oluso blocked most, for a firewall.

  LOG              a log with Oluso's event lines, or - for standard input
  --since TIME     only events this recent: 90s, 15m, 2h, or 1d; the whole log when left out
  --min-blocks N   list a network Oluso blocked at least this many times; 50 by default
  --format FORMAT  plain (one per line), cloudflare (a rule expression), nginx (deny lines), or ipset
  --set-name NAME  the ipset set, oluso-block by default; IPv6 networks go to the same name with -v6
  --limit N        the most networks to list, busiest first; 500 by default
`;

// Each command's options, with their defaults. One whose default is a number takes a whole number.
const ALERT_OPTIONS = { "--since": null, "--min": 100, "--top": 5, "--hooks": null, "--hook": null, "--test": false };
const BLOCKLIST_OPTIONS = { "--since": null, "--min-blocks": 50, "--format": "plain", "--set-name": "oluso-block",
  "--limit": 500 };

const number = new Intl.NumberFormat("en-US");
const comma = (n) => number.format(n);
const now = () => Date.now() / 1000;

/** The options in argv by name, with logs and help, or a message that says what's wrong with them. */
export function parse(argv, defaults) {
  const args = { ...defaults, logs: [], help: false };
  for (let at = 0; at < argv.length; at++) {
    const arg = argv[at];
    if (arg === "-" || !arg.startsWith("-")) {
      args.logs.push(arg);
      continue;
    }
    if (arg === "--help" || arg === "-h") {
      args.help = true;
      continue;
    }
    const [name, given] = arg.startsWith("--") && arg.includes("=")
      ? [arg.slice(0, arg.indexOf("=")), arg.slice(arg.indexOf("=") + 1)] : [arg, null];
    if (!Object.hasOwn(defaults, name)) return { error: `unknown option ${arg}` };
    if (typeof defaults[name] === "boolean") {
      if (given !== null) return { error: `${name} takes no value` };
      args[name] = true;
      continue;
    }
    const value = given ?? argv[++at];
    if (value === undefined) return { error: `${name} needs a value` };
    if (typeof defaults[name] === "number") {
      try {
        args[name] = toInt(value);
      } catch {
        return { error: `${name} takes a whole number, not ${value}` };
      }
    } else if (name === "--format" && !FORMATS.includes(value)) {
      return { error: `--format takes ${FORMATS.slice(0, -1).join(", ")}, or ${FORMATS.at(-1)}, not ${value}` };
    } else {
      args[name] = value;
    }
  }
  if (!args.help && !args.logs.length && !args["--test"]) return { error: "name at least one log" };
  return args;
}

/** 15m, 2h, 1d, 90s, or a number of seconds, as seconds. */
export function seconds(text) {
  if (text === null) return null;
  const match = SINCE.exec(strip(text));
  if (!match || Number(match[1]) <= 0) {
    throw new Error(`--since ${text}: give a time such as 90s, 15m, 2h, or 1d`);
  }
  return Number(match[1]) * UNITS[match[2] || "s"];
}

async function events(args, stdin, clock) {
  const apps = await gather(args.logs, [], [], stdin);
  const window = seconds(args["--since"]);
  const start = window === null ? -Infinity : clock() - window;
  return apps.flatMap((app) => app.log.events)
    .filter((item) => FLAGGED.includes(item.verdict) && typeof item.ts === "number" && item.ts >= start);
}

const text = (value) => (typeof value === "string" ? head(value, 120) : "?");

/** How many times each value comes up, in the order they first do. */
function tally(values) {
  const counts = new Map();
  for (const value of values) counts.set(value, (counts.get(value) ?? 0) + 1);
  return counts;
}

/** The count entries that come up most, as [value, times]. Of equals, the one seen first comes first. */
function most(counts, count) {
  return [...counts].sort(([, a], [, b]) => b - a).slice(0, Math.max(0, count));
}

async function hooksOf(args) {
  const { readFile } = await import("node:fs/promises");
  let text;
  try {
    text = await readFile(args["--hooks"], "utf8");
  } catch (error) {
    throw new Error(`ALERTS: can't read ${args["--hooks"]}: ${error.code === "ENOENT" ? "No such file or directory"
      : error.message}`);
  }
  let hooks = loadAlerts(text, (name) => process.env[name]);
  if (args["--hook"]) {
    hooks = hooks.filter((hook) => hook.name === args["--hook"]);
    if (!hooks.length) throw new Error(`--hook ${args["--hook"]}: ${args["--hooks"]} has no hook with that name`);
  }
  return hooks;
}

/** One alert for the blocks the command counted, in the same shape as the app's own alerts. */
function summaryAlert(blocks, hookName) {
  const keys = tally(blocks.map((item) => JSON.stringify(attackKey(item))));
  const [host, route, reason] = JSON.parse(most(keys, 1)[0][0]);
  const stamps = blocks.map((item) => Number(item.ts));
  const latest = blocks.reduce((best, item) => (item.ts > best.ts ? item : best));
  return {
    type: "oluso.alert", version: 1, hook: hookName, site: host, host, route, reason, verdict: "block",
    enforced: blocks.every((item) => item.enforced === true), requests: blocks.length,
    addresses: new Set(blocks.filter((item) => typeof item.ip === "string").map((item) => item.ip)).size,
    first_seen: stamps.reduce((a, b) => Math.min(a, b)), last_seen: stamps.reduce((a, b) => Math.max(a, b)),
    held_back: 0, also: [], event: { ...latest },
  };
}

async function alert(args, out, err, stdin, clock) {
  if ((args["--test"] || args["--hook"]) && !args["--hooks"]) {
    throw new Error(`${args["--test"] ? "--test" : "--hook"} needs --hooks FILE`);
  }
  if (args["--test"]) {
    const alerter = new Alerter(await hooksOf(args), { clock });
    let failed = 0;
    for (const [name, ok] of Object.entries(await alerter.test())) {
      out(`${name}: ${ok ? "sent" : "failed"}\n`);
      failed += ok ? 0 : 1;
    }
    return failed ? 1 : 0;
  }
  const hooks = args["--hooks"] ? await hooksOf(args) : [];
  const found = await events(args, stdin, clock);
  const verdicts = tally(found.map((item) => item.verdict));
  const [blocks, held, challenged] = FLAGGED.map((verdict) => verdicts.get(verdict) ?? 0);
  const enforced = found.filter((item) => item.verdict === "block" && item.enforced === true).length;
  const [level, top] = [args["--min"], args["--top"]];
  const window = args["--since"] ? ` in the last ${args["--since"]}` : "";
  out(`Oluso flagged ${comma(found.length)} requests${window}: ${comma(blocks)} would be blocked or were blocked `
    + `(${comma(enforced)} enforced), ${comma(held)} held, ${comma(challenged)} challenged.\n`);
  if (found.length) {
    const networks = tally(found.map((item) => networkKey(text(item.ip))));
    const reasons = tally(found.flatMap((item) => iterate(item.signals || []))
      .filter((signal) => typeof signal === "string"));
    const hosts = tally(found.map((item) => text(item.host)));
    out(`Networks: ${most(networks, top).map(([net, n]) => `${net}: ${comma(n)}`).join(", ")}\n`);
    out(`Hosts: ${most(hosts, top).map(([host, n]) => `${host}: ${comma(n)}`).join(", ")}\n`);
    out(`Reasons: ${most(reasons, top).map(([reason, n]) => `${reason} ${comma(n)}`).join(", ")}\n`);
  }
  if (blocks >= level) {
    out(`Alert: ${comma(blocks)} blocks reach the alert level of ${comma(level)}.\n`);
    const alerter = new Alerter(hooks, { clock });
    const blocked = found.filter((item) => item.verdict === "block");
    for (const hook of blocked.length ? hooks : []) {
      const ok = await alerter.deliver(hook, summaryAlert(blocked, hook.name));
      out(ok ? `Sent the alert to ${hook.name}.\n` : `Couldn't send the alert to ${hook.name}.\n`);
    }
    return ALERT;
  }
  out(`That is below the alert level of ${comma(level)} blocks.\n`);
  return 0;
}

// Addresses no client on the internet has. One in a block means the app reads the address of its proxy or a
// private network, and listing it would block everyone behind that proxy.
const NOT_PUBLIC = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
  "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128", "::ffff:0:0/96", "fc00::/7", "fe80::/10",
  "ff00::/8"].map(parseNetwork);

/** Checked on the address, not its /64: ::1 sits in ::/64. */
function isPublic(ip) {
  const address = parseAddress(strip(ip));
  return address !== null && !NOT_PUBLIC.some((network) => address.in(network));
}

/** IPv6 before IPv4, then by address, so the same blocks always come out in the same order. */
function inOrder(nets) {
  return nets.map((net) => [net, parseNetwork(net)])
    .sort(([, a], [, b]) => b.version - a.version
      || (a.address.value < b.address.value ? -1 : a.address.value > b.address.value ? 1 : 0))
    .map(([net]) => net);
}

function entry(net, args) {
  if (args["--format"] === "nginx") return `deny ${net};`;
  if (args["--format"] === "ipset") {
    return `add ${args["--set-name"]}${parseNetwork(net).version === 6 ? "-v6" : ""} ${net}`;
  }
  return net;
}

async function blocklist(args, out, err, stdin, clock) {
  const blocked = (await events(args, stdin, clock))
    .filter((item) => item.verdict === "block" && typeof item.ip === "string");
  const counts = tally(blocked.filter((item) => isPublic(item.ip)).map((item) => networkKey(item.ip)));
  const skipped = new Set(blocked.filter((item) => !isPublic(item.ip)).map((item) => networkKey(item.ip)));
  const [least, limit] = [args["--min-blocks"], args["--limit"]];
  const busiest = [...counts].filter(([, n]) => n >= least)
    .sort(([netA, a], [netB, b]) => b - a || compareText(netA, netB)).map(([net]) => net);
  const leftOut = busiest.slice(limit).length;
  const listed = inOrder(busiest.slice(0, limit));
  if (skipped.size) {
    err(`skipped ${comma(skipped.size)} addresses that aren't public, such as ${sortedText(skipped)[0]}. If that is a `
      + "proxy, the app isn't reading the client address from the right header.\n");
  }
  if (!listed.length) {
    err(`no network was blocked ${comma(least)} times\n`);
    return 0;
  }
  err(`${comma(listed.length)} networks blocked at least ${comma(least)} times`
    + (leftOut ? `; left out ${comma(leftOut)} past --limit` : "") + "\n");
  if (args["--format"] === "cloudflare") out(`(ip.src in {${listed.join(" ")}})\n`);
  else out(listed.map((net) => `${entry(net, args)}\n`).join(""));
  return 0;
}

const COMMANDS = {
  alert: { run: alert, options: ALERT_OPTIONS, usage: ALERT_USAGE },
  blocklist: { run: blocklist, options: BLOCKLIST_OPTIONS, usage: BLOCKLIST_USAGE },
};

/** Runs alert or blocklist. out and err take text, and clock gives the time in seconds; the result is the exit code. */
export async function main(command, argv, out, err, stdin = process.stdin, clock = now) {
  const { run, options, usage } = COMMANDS[command];
  const args = parse(argv, options);
  if (args.error) {
    err(`${command}: ${args.error}\n`);
    return 2;
  }
  if (args.help) {
    out(usage);
    return 0;
  }
  try {
    return await run(args, out, err, stdin, clock);
  } catch (error) {
    err(`${command} failed: ${error.message}\n`);
    return 1;
  }
}
