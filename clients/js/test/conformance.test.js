// The JavaScript engine decides exactly what the Python engine decides, request by request. The vectors come from
// the Python engine: see tests/conformance/README.md in the repository.
import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { expand, runVector } from "./conformance/run.js";

const ENGINE = new URL("../src/engine/index.js", import.meta.url);
const STORE = new URL("../src/stores/memory.js", import.meta.url);
const VECTORS = new URL("../../../tests/conformance/vectors/", import.meta.url);

if (!existsSync(ENGINE)) {
  const skip = "there is no JavaScript engine at src/engine/index.js";
  test("conformance with the Python engine", { skip }, () => {});
} else {
  const { Engine, Request, Runtime, loadPolicy, loadRulepack } = await import(ENGINE);
  const { MemoryStore } = await import(STORE);
  const api = { Engine, Request, Runtime, loadPolicy, loadRulepack, MemoryStore };
  const files = readdirSync(VECTORS).filter((name) => name.endsWith(".json")).sort();

  test("there are vectors to run", () => assert.ok(files.length > 0));
  for (const name of files) {
    const file = JSON.parse(readFileSync(new URL(name, VECTORS), "utf8"));
    test(`conformance: ${file.group}`, async (t) => {
      for (const [index, vector] of expand(file).entries()) {
        await t.test(vector.name ?? `${vector.kind} ${index}`, () => runVector(vector, api));
      }
    });
  }
}
