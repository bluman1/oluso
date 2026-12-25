// Copies the rule packs that ship with the Python package into this one: to rulepacks/, for people, and into
// src/engine/rulepacks.js, for the engine. The engine can't read files at the edge, and not every runtime and bundler
// takes a JSON import, so the packs travel as a module that holds each file's text. The repository's LICENSE and NOTICE
// come along, because the packs hold entries from lists whose licenses ask for their notice in every copy.
//
//     node scripts/sync-rulepacks.js
import { copyFileSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
export const SOURCE = join(root, "..", "..", "oluso", "rulepacks");
export const COPY = join(root, "rulepacks");
export const MODULE = join(root, "src", "engine", "rulepacks.js");
/** Each notice in the repository, and its copy in this package. */
export const NOTICES = ["LICENSE", "NOTICE"].map((name) => [join(root, "..", "..", name), join(root, name)]);

/** Each pack's name, such as incidents/2026-12, and its file's text. */
export function readPacks(directory) {
  return readdirSync(directory, { recursive: true }).filter((name) => name.endsWith(".json")).sort()
    .map((name) => [relative(directory, join(directory, name)).replaceAll("\\", "/").slice(0, -5),
      readFileSync(join(directory, name), "utf8")]);
}

export function moduleText(packs) {
  return "// Written by scripts/sync-rulepacks.js from oluso/rulepacks: change those files, not this one.\n"
    + "export const PACKS = {\n"
    + packs.map(([name, text]) => `  ${JSON.stringify(name)}: ${JSON.stringify(text)},\n`).join("") + "};\n";
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const packs = readPacks(SOURCE);
  rmSync(COPY, { recursive: true, force: true });
  for (const [name, text] of packs) {
    const file = join(COPY, `${name}.json`);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, text);
  }
  writeFileSync(MODULE, moduleText(packs));
  for (const [from, to] of NOTICES) copyFileSync(from, to);
  console.log(`copied ${packs.map(([name]) => name).join(", ")}, LICENSE, and NOTICE`);
}
