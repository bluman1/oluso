// Writes oluso.classic.js, the module as a plain <script> that sets window.Oluso. Run: npm run build
import { readFileSync, writeFileSync } from "node:fs";

export function classicScript(source) {
  const names = [...source.matchAll(/^export (?:async )?function (\w+)/gm)].map((match) => match[1]);
  return `// Built from oluso.js by build.mjs. Edit that file instead.\nvar Oluso = (function () {\n"use strict";\n`
    + `${source.replace(/^export /gm, "")}\nreturn { ${names.join(", ")} };\n})();\n`;
}

if (import.meta.main) {
  const file = (name) => new URL(name, import.meta.url);
  writeFileSync(file("oluso.classic.js"), classicScript(readFileSync(file("oluso.js"), "utf8")));
}
