// What ships: the rule packs match the Python package's, and the engine keeps to what every runtime has.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { basename } from "node:path";
import { test } from "node:test";
import { loadRulepack } from "../src/engine/index.js";
import { parseJson, toPlain } from "../src/engine/json.js";
import { regex } from "../src/engine/regex.js";
import { PACKS } from "../src/engine/rulepacks.js";
import { COPY, moduleText, MODULE, NOTICES, readPacks, SOURCE } from "../scripts/sync-rulepacks.js";

const src = new URL("../src/", import.meta.url);
const files = [...readdirSync(new URL("engine/", src)).map((name) => `engine/${name}`), "stores/memory.js"]
  .filter((name) => name.endsWith(".js"));

test("the rule packs are the Python package's (if not, run node scripts/sync-rulepacks.js)", () => {
  const packs = readPacks(SOURCE);
  assert.ok(packs.length > 0);
  assert.deepEqual(readPacks(COPY), packs);
  assert.equal(readFileSync(MODULE, "utf8"), moduleText(packs));
});

test("the package carries the repository's license and notice (if not, run node scripts/sync-rulepacks.js)", () => {
  const { files: shipped } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  for (const [source, copy] of NOTICES) {
    assert.equal(readFileSync(copy, "utf8"), readFileSync(source, "utf8"));
    assert.ok(shipped.includes(basename(copy)), copy);
  }
});

test("every pattern in every pack that ships compiles, and every pack loads", () => {
  const walk = (value) => {
    if (Array.isArray(value)) return value.forEach(walk);
    if (value === null || typeof value !== "object") return;
    for (const [key, inner] of Object.entries(value)) {
      if (typeof inner === "string" && (key === "pattern" || (key === "value" && value.op === "matches"))) {
        regex(inner).search("a");
      } else walk(inner);
    }
  };
  for (const [name, text] of Object.entries(PACKS)) {
    const pack = toPlain(parseJson(text));
    walk(pack);
    if (!pack.name) continue; // part of another pack, which extends it
    assert.match(loadRulepack(`oluso:${name}`).digest, /^[0-9a-f]{64}$/);
  }
  // No rule that ships uses matches so far. These patterns are the ones a pack's lists are made into.
  const pack = loadRulepack();
  assert.equal(pack.crawlerClaim("192.0.2.1", "Googlebot/2.1")[0].name, "googlebot");
});

test("a pack leaves out entries of the pack it extends, and says which it didn't find", () => {
  const mine = (remove) => ({ name: "mine", version: "1", extends: "oluso:default", remove });
  const pack = loadRulepack(mine({
    scanner_paths: ["/.ENV", "/nothing-lists-this"], bad_user_agents: ["ZmEu", "zmeu"] }));
  assert.ok(loadRulepack().scanner_paths.includes("/.env") && !pack.scanner_paths.includes("/.env"));
  assert.ok(loadRulepack().bad_user_agents.has("ZmEu") && !pack.bad_user_agents.has("ZmEu"));
  // The same words as in tests/test_rulepack.py.
  assert.deepEqual(pack.warnings().filter((text) => text.startsWith("remove")), [
    "remove: no pack this one extends lists '/nothing-lists-this' in scanner_paths, so nothing was removed",
    "remove: no pack this one extends lists 'zmeu' in bad_user_agents, so nothing was removed"]);
  for (const [bad, message] of [
    [["/.env"], "remove must map a list, such as scanner_paths, to the entries to leave out"],
    [null, "remove must map a list, such as scanner_paths, to the entries to leave out"],
    [{ scanner_path: ["/.env"] }, "remove: unknown list: scanner_path"],
    [{ scanner_paths: "/.env" }, "remove: scanner_paths must be a list of strings"]]) {
    assert.throws(() => loadRulepack(mine(bad)), { name: "RulepackError", message });
  }
  assert.throws(() => loadRulepack({ name: "a", version: "1", remove: {} }),
    { message: "remove leaves entries out of the pack this one extends, and this one extends none" });
  assert.throws(() => loadRulepack({ name: "a", version: "1", tool_headers: ["Two Words"] }),
    { message: "tool_headers: 'two words' isn't a header name, or a name, a colon, and a value" });
});

test("a pattern JavaScript can't express is refused with the rule's place in the pack", () => {
  const rule = { id: "acme_bad", description: "x", weight: 10, category: "abuse",
    when: { field: "path", op: "matches", value: "\\N{DIGIT ONE}" },
    examples: { stops: [{ path: "/1" }], passes: [] } };
  assert.throws(() => loadRulepack({ extends: "oluso:default", version: "1", name: "acme", rules: [rule] }),
    (error) => error.name === "RulepackError" && /acme_bad|rules\[0\]/.test(error.message));
});

test("the engine uses Web-standard APIs and nothing of Node's", () => {
  for (const name of files) {
    if (name === "engine/rulepacks.js" || name === "engine/page.js") continue; // text, not code that runs here
    const code = readFileSync(new URL(name, src), "utf8");
    for (const [, from] of code.matchAll(/^(?:import\b|\}|export\b)[^;"]*\bfrom "([^"]+)"/gm)) {
      assert.match(from, /^\.\.?\//, name);
    }
    assert.doesNotMatch(code, /\bnode:|\bBuffer\b|\brequire\(|\beval\(|new Function|\b__dirname\b/, name);
    for (const line of code.split("\n")
      .filter((text) => !text.startsWith("//") && /\bprocess\b(?=\.|\s*===)/.test(text))) {
      assert.match(line, /typeof process === "undefined"/, `${name}: ${line}`);
    }
    assert.doesNotMatch(code, /^(?:await|(?:const|let) [^\n=]*= await)\b/m, `${name}: awaits as it loads`);
  }
});

test("the package exports the engine and the memory store, with types", async () => {
  const { exports, files: shipped } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  for (const path of ["./engine", "./stores/memory"]) {
    const { types, default: main } = exports[path];
    const module = await import(new URL(`../${main}`, import.meta.url));
    const text = readFileSync(new URL(`../${types}`, import.meta.url), "utf8");
    const typed = [...text.matchAll(/^export (?:class|function|const) (\w+)/gm)].map(([, name]) => name);
    for (const [, names] of text.matchAll(/^export \{([^}]*)\}/gm)) {
      typed.push(...names.split(",").map((name) => name.trim()));
    }
    assert.deepEqual([...new Set(typed)].sort(), Object.keys(module).sort(), path);
  }
  for (const folder of ["src", "types", "rulepacks"]) assert.ok(shipped.includes(folder));
});
