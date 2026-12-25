// The oluso-shield command. What init finds in each app is held to the Python command in cli-discover.test.js; this
// file covers the options, the files init writes, and the bin.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { TEMPLATES } from "../src/cli/data.js";
import { main } from "../src/cli/index.js";

const APPS = fileURLToPath(new URL("../../../tests/discover/apps/", import.meta.url));
const skip = existsSync(APPS) ? false : "the sample apps are in the repository, not the package";
const BIN = fileURLToPath(new URL("../bin/oluso-shield.js", import.meta.url));

function run(...argv) {
  let out = "";
  let err = "";
  const code = main(argv, (text) => { out += text; }, (text) => { err += text; });
  return { code, out, err };
}

function folder(t) {
  const dir = mkdtempSync(join(tmpdir(), "oluso-cli-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test("init writes the policy and says what it found", { skip }, (t) => {
  const out = join(folder(t), "oluso-policy.json");
  const result = run("init", "--dir", join(APPS, "express"), "--out", out);
  assert.equal(result.code, 0);
  const data = JSON.parse(readFileSync(out, "utf8"));
  assert.equal(data.mode, "shadow");
  assert.match(result.out, /Express/);
  assert.match(result.out, /\/auth\/login/);
  assert.match(result.out, /src\/routes\/admin\.js:4/);
  assert.match(result.out, /clients\/js\/README\.md#express/);
});

test("init refuses to replace a file without --force", { skip }, (t) => {
  const out = join(folder(t), "oluso-policy.json");
  const app = join(APPS, "flask");
  assert.equal(run("init", "--dir", app, "--out", out).code, 0);
  const again = run("init", "--dir", app, "--out", out);
  assert.equal(again.code, 1);
  assert.match(again.err, /--force/);
  assert.equal(run("init", "--dir", app, "--out", out, "--force").code, 0);
});

test("init --json prints everything for an agent, and the file it wrote", { skip }, (t) => {
  const out = join(folder(t), "p.json");
  const result = run("init", "--dir", join(APPS, "django"), "--out", out, "--json");
  assert.equal(result.code, 0);
  const report = JSON.parse(result.out);
  assert.equal(report.wrote, out);
  assert.deepEqual(report.found.frameworks, ["django"]);
  assert.deepEqual(JSON.parse(readFileSync(out, "utf8")), report.policy);
});

test("init --dry-run writes nothing", { skip }, (t) => {
  const out = join(folder(t), "p.json");
  const result = run("init", "--dir", join(APPS, "flask"), "--out", out, "--dry-run");
  assert.equal(result.code, 0);
  assert.equal(existsSync(out), false);
  assert.match(result.out, /\/account\/login/);
});

test("init on a folder that isn't there", (t) => {
  const result = run("init", "--dir", join(folder(t), "missing"), "--dry-run");
  assert.equal(result.code, 1);
  assert.match(result.err, /missing/);
});

test("init --list lists the templates", () => {
  const result = run("init", "--list");
  assert.equal(result.code, 0);
  assert.deepEqual(result.out.trim().split("\n").map((line) => line.split(" ")[0]),
    TEMPLATES.map(([name]) => name));
});

test("init --template writes the template, and a rule pack beside it", (t) => {
  const dir = folder(t);
  const result = run("init", "--template", "store", "--out", join(dir, "policy.json"), "--rulepack",
    join(dir, "rulepack.json"));
  assert.equal(result.code, 0);
  assert.equal(JSON.parse(readFileSync(join(dir, "policy.json"), "utf8")).version, "store-template-1");
  assert.equal(JSON.parse(readFileSync(join(dir, "rulepack.json"), "utf8")).name, "my-business");
  const printed = run("init", "--template", "basic");
  assert.equal(JSON.parse(printed.out).version, "basic-template-1");
});

test("an unknown template, option, or command is refused", () => {
  assert.equal(run("init", "--template", "casino").code, 2);
  assert.equal(run("init", "--colour").code, 2);
  const other = run("check", "--policy", "p.json");
  assert.equal(other.code, 2);
  assert.match(other.err, /pip install oluso-shield/);
});

test("the bin runs the command", () => {
  const out = execFileSync(process.execPath, [BIN, "init", "--list"], { encoding: "utf8" });
  assert.match(out, /^basic /);
});
