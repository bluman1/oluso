// The JavaScript setup command finds exactly what the Python one finds. The apps and what to expect from each are in
// tests/discover/ in the repository, and python -m tests.discover.record writes the expected files.
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync,
  writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";
import { DATA } from "../src/cli/data.js";
import { catalog, policy, record, report, scan } from "../src/cli/discover.js";

const APPS = new URL("../../../tests/discover/apps/", import.meta.url);
const EXPECTED = new URL("../../../tests/discover/expected/", import.meta.url);

if (!existsSync(APPS)) {
  test("the same answers as the Python command", { skip: "there are no apps at tests/discover/apps" }, () => {});
} else {
  const apps = readdirSync(APPS, { withFileTypes: true }).filter((entry) => entry.isDirectory())
    .map((entry) => entry.name).sort();
  const pathOf = (name) => fileURLToPath(new URL(name, APPS));

  test("there is an app for each expected file", () => {
    const expected = readdirSync(EXPECTED).filter((name) => name.endsWith(".json")).sort();
    assert.ok(apps.length > 0);
    assert.deepStrictEqual(apps.map((name) => name + ".json").sort(), expected);
  });

  for (const name of apps) {
    test(`the same answer as the Python command: ${name}`, () => {
      const expected = JSON.parse(readFileSync(new URL(name + ".json", EXPECTED), "utf8"));
      assert.deepStrictEqual(record(pathOf(name)), expected);
    });

    test(`the same answer every time: ${name}`, () => {
      assert.equal(JSON.stringify(record(pathOf(name))), JSON.stringify(record(pathOf(name))));
    });
  }
}

/** A new folder that is removed when the test ends. */
function folder(t) {
  const path = mkdtempSync(join(tmpdir(), "oluso-discover-"));
  t.after(() => rmSync(path, { recursive: true, force: true }));
  return path;
}

function write(root, rel, content) {
  const path = join(root, rel);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, content);
}

const EXPRESS = '{"dependencies": {"express": "5"}}';
const SERVER = 'const app = express();\napp.post("/login", () => {});\n';

describe("reading a folder safely", () => {
  test("links are not followed", (t) => {
    const [root, outside] = [folder(t), folder(t)];
    write(outside, "server.js", SERVER);
    write(root, "app/package.json", EXPRESS);
    symlinkSync(outside, join(root, "app", "linked"));
    symlinkSync(join(outside, "server.js"), join(root, "app", "server.js"));
    assert.deepStrictEqual(scan(join(root, "app")).routes, []);
  });

  test("a file past the size cap is skipped", (t) => {
    const root = folder(t);
    write(root, "package.json", EXPRESS);
    write(root, "big.js", SERVER + "//" + "x".repeat(1_000_001));
    assert.deepStrictEqual(scan(root).routes, []);
  });

  test("a file at the size cap is read", (t) => {
    const root = folder(t);
    write(root, "package.json", EXPRESS);
    write(root, "big.js", (SERVER + "//").padEnd(1_000_000, "x"));
    assert.deepStrictEqual(scan(root).routes.map((route) => route.path), ["/login"]);
  });

  test("text that is not UTF-8 is read anyway", (t) => {
    const root = folder(t);
    write(root, "package.json", EXPRESS);
    write(root, "server.js", Buffer.concat([Buffer.from("const app = express(); // "), Buffer.from([0xff, 0xfe]),
      Buffer.from('\napp.post("/login", () => {});\n')]));
    assert.deepStrictEqual(scan(root).routes.map((route) => [route.use, route.path]), [["sign-in", "/login"]]);
  });

  test("a broken package.json is skipped", (t) => {
    const root = folder(t);
    write(root, "package.json", "{not json");
    assert.deepStrictEqual(scan(root).found.frameworks, []);
  });

  test("a package.json nested too deep is skipped", (t) => {
    const root = folder(t);
    write(root, "package.json", "[".repeat(200_000));
    assert.deepStrictEqual(scan(root).found.frameworks, []);
  });

  test("a package.json with a value JSON does not allow is skipped", (t) => {
    const root = folder(t);
    write(root, "package.json", '{"dependencies": {"express": NaN}}');
    assert.deepStrictEqual(scan(root).found.frameworks, []);
  });

  test("folders past the depth cap are left out", (t) => {
    const root = folder(t);
    const depth = DATA.limits.depth;
    write(root, "package.json", EXPRESS);
    write(root, Array(depth).fill("a").join("/") + "/server.js", SERVER);
    write(root, Array(depth + 1).fill("a").join("/") + "/server.js",
      'const app = express();\napp.post("/signup", h);\n');
    const found = scan(root);
    assert.deepStrictEqual(found.routes.map((route) => [route.use, route.path]), [["sign-in", "/login"]]);
    assert.equal(found.truncated, true);
    assert.match(report(found, policy(found), null), /^Stopped {4}folder too large or too deep;/m);
  });

  test("a router mounted many ways gets at most the cap", (t) => {
    const root = folder(t);
    write(root, "package.json", EXPRESS);
    write(root, "r0.js", 'const r = express.Router();\nr.post("/login", h);\nmodule.exports = r;\n');
    for (let level = 1; level <= 12; level++) {
      write(root, `r${level}.js`, `const prev = require("./r${level - 1}");\nconst r = express.Router();\n`
        + 'r.use("/a", prev);\nr.use("/b", prev);\nmodule.exports = r;\n');
    }
    write(root, "server.js", 'const top = require("./r12");\nconst app = express();\napp.use("/x", top);\n');
    const { routes } = scan(root);
    assert.equal(routes.length, DATA.limits.mounts);
    assert.equal(routes[0].path, "/x" + "/a".repeat(12) + "/login");
  });

  test("Django include lists past the cap are named", (t) => {
    const root = folder(t);
    const cap = DATA.limits.includes;
    write(root, "requirements.txt", "Django>=5.0\n");
    const conf = (levels) => "from django.urls import include, path\n\nurlpatterns = [\n    "
      + 'path("a/", include(['.repeat(levels) + 'path("login/", views.login)' + "]))".repeat(levels) + ",\n]\n";
    write(root, "urls.py", conf(cap));
    assert.deepStrictEqual(scan(root).routes.map((route) => [route.use, route.path]),
      [["sign-in", "/" + "a/".repeat(cap) + "login"]]);
    write(root, "urls.py", conf(cap + 1));
    const found = scan(root);
    assert.deepStrictEqual(found.routes, []);
    assert.deepStrictEqual(found.unresolved.map((item) => item.path), ["/" + Array(cap + 1).fill("a").join("/")]);
  });
});

test("the catalog is a copy", () => {
  catalog().base.mode = "changed";
  assert.notEqual(catalog().base.mode, "changed");
});
