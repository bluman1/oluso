// The oluso-shield command. init writes a starter policy from the app's routes or from a template, and three commands
// read Oluso's logs: dashboard writes a page that shows what Oluso decided, alert says how many requests it flagged,
// and blocklist lists the networks it blocked most. They do what the same commands of python -m oluso do, with the
// same options. The other commands (check, test, update, contribute, paths) need the Python package.
//
//     npx oluso-shield init [--dir .] [--out oluso-policy.json] [--json] [--dry-run] [--force]
//     npx oluso-shield init --list
//     npx oluso-shield init --template store [--out policy.json] [--rulepack rulepack.json] [--force]
//     npx oluso-shield dashboard app.log [--policy policy.json] [--before old-policy.json] [--out oluso-dashboard.html]
//     npx oluso-shield alert app.log [--since 15m] [--min 100]
//     npx oluso-shield blocklist app.log [--min-blocks 50] [--format plain|cloudflare|nginx|ipset]
import { existsSync, statSync, writeFileSync } from "node:fs";
import { main as dashboard } from "./dashboard.js";
import { NEW_PACK, TEMPLATES } from "./data.js";
import { policy, report, scan } from "./discover.js";
import { main as watch } from "./watch.js";

const INIT_USAGE = `usage: oluso-shield init [--dir DIR] [--template NAME] [--list] [--out FILE] [--rulepack FILE]
                         [--json] [--dry-run] [--force]

Writes a starter policy from the app's routes, or from a template.

  --dir DIR        the app's folder; the current one when left out
  --template NAME  start from this template instead of the app
  --list           list the templates
  --out FILE       file to write: oluso-policy.json for an app, standard output for a template
  --rulepack FILE  also write a rule pack for your own rules to this file
  --json           print what init found as JSON
  --dry-run        print what init finds, and write nothing
  --force          replace the files if they exist
`;

const FLAGS = new Set(["--list", "--json", "--dry-run", "--force", "--help", "-h"]);
const VALUES = new Set(["--dir", "--template", "--out", "--rulepack"]);

/** The options in argv, or a message that says what's wrong with them. */
export function parse(argv) {
  const args = { dir: ".", template: null, list: false, out: null, rulepack: null, json: false, dryRun: false,
    force: false, help: false };
  for (let at = 0; at < argv.length; at++) {
    const [name, given] = argv[at].startsWith("--") && argv[at].includes("=")
      ? [argv[at].slice(0, argv[at].indexOf("=")), argv[at].slice(argv[at].indexOf("=") + 1)] : [argv[at], null];
    if (FLAGS.has(name) && given === null) {
      const key = { "--list": "list", "--json": "json", "--dry-run": "dryRun", "--force": "force", "--help": "help",
        "-h": "help" }[name];
      args[key] = true;
    } else if (VALUES.has(name)) {
      const value = given ?? argv[++at];
      if (value === undefined) return { error: `${name} needs a value` };
      args[name.slice(2)] = value;
    } else {
      return { error: `unknown option ${argv[at]}` };
    }
  }
  if (args.template !== null && !TEMPLATES.some(([name]) => name === args.template)) {
    return { error: `no template named ${args.template}; init --list shows them` };
  }
  return args;
}

function json(value) {
  return JSON.stringify(value, null, 2) + "\n";
}

function isFolder(path) {
  try {
    return statSync(path).isDirectory();
  } catch {
    return false;
  }
}

const USAGE = `usage: oluso-shield {init,dashboard,alert,blocklist} ...

  init       write a starter policy from the app's routes, or from a template
  dashboard  write a page that shows what Oluso decided, from its logs
  alert      say how many requests Oluso flagged, and exit 3 past a level
  blocklist  list the networks Oluso blocked most, for a firewall

The other commands (check, test, update, contribute, paths) need the Python package: pip install oluso-shield.
`;

/** Runs the command. out and err take text; the result is the exit code, or a promise of it for the
 *  commands that read logs. clock gives the time in seconds, for the ones that take --since. */
export function main(argv, out = (text) => process.stdout.write(text), err = (text) => process.stderr.write(text),
  stdin = process.stdin, clock = undefined) {
  const [command, ...rest] = argv;
  if (command === undefined) {
    err(USAGE);
    return 2;
  }
  if (command === "--help" || command === "-h") {
    out(USAGE);
    return 0;
  }
  if (command === "dashboard") return dashboard(rest, out, err, stdin);
  if (command === "alert" || command === "blocklist") return watch(command, rest, out, err, stdin, clock);
  if (command !== "init") {
    err(`oluso-shield: ${command} needs the Python package (pip install oluso-shield); this one has init, `
      + "dashboard, alert, and blocklist only\n");
    return 2;
  }
  const args = parse(rest);
  if (args.error) {
    err(`init: ${args.error}\n`);
    return 2;
  }
  if (args.help) {
    out(INIT_USAGE);
    return 0;
  }
  if (args.list) {
    const width = Math.max(...TEMPLATES.map(([name]) => name.length));
    out(TEMPLATES.map(([name, summary]) => `${name.padEnd(width)}  ${summary}\n`).join(""));
    return 0;
  }
  if (args.template === null) return fromApp(args, out, err);
  for (const path of [args.out, args.rulepack]) {
    if (path && existsSync(path) && !args.force) {
      err(`init: ${path} already exists; add --force to replace it\n`);
      return 1;
    }
  }
  const [, , data] = TEMPLATES.find(([name]) => name === args.template);
  if (args.out) {
    writeFileSync(args.out, json(data));
    out(`wrote the ${args.template} template to ${args.out}, in shadow mode\n`);
  } else {
    out(json(data));
  }
  if (args.rulepack) {
    writeFileSync(args.rulepack, json(NEW_PACK));
    // A policy may be going to standard output, so this doesn't when it is.
    (args.out ? out : err)(`wrote a rule pack for your own rules to ${args.rulepack}\n`);
  }
  return 0;
}

/** Reads the app in --dir, and writes a policy for the routes it found. */
function fromApp(args, out, err) {
  if (!isFolder(args.dir)) {
    err(`init: no folder at ${args.dir}\n`);
    return 1;
  }
  const file = args.out || "oluso-policy.json";
  if (!args.dryRun) {
    for (const path of [file, args.rulepack]) {
      if (path && existsSync(path) && !args.force) {
        err(`init: ${path} already exists; add --force to replace it\n`);
        return 1;
      }
    }
  }
  const found = scan(args.dir);
  const data = policy(found);
  if (!args.dryRun) {
    writeFileSync(file, json(data));
    if (args.rulepack) writeFileSync(args.rulepack, json(NEW_PACK));
  }
  const wrote = args.dryRun ? null : file;
  if (args.json) {
    out(json({ ...found, policy: data, wrote, rulepack: args.dryRun ? null : args.rulepack }));
  } else {
    out(report(found, data, wrote, wrote ? args.rulepack : null));
  }
  return 0;
}
