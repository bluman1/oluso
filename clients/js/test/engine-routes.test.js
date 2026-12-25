// Which route a path reaches when it ends in characters that an app's own router looks past.
import assert from "node:assert/strict";
import { test } from "node:test";
import { Engine, MemoryStore } from "../src/engine/index.js";
import { browserRequest, policy, rulepack } from "./engine-helpers.js";

// $ in a regular expression also matches before a final newline, so a Django route or WordPress's REST API answers
// /login%0a as it answers /login.
const TRAILING = ["%0a", "%0A", "%0d%0a", "%09", "%20", "%00", "%0b", "%1f", "%7f", "%250a", "\n", " ", "%20%0a%09",
  "%0a/", "/%0a", "/%0a/%20//", "%0a;x", ";x%0a", "%2f%0a", "%0a%2f"];

const routeOf = (rules, path, method = "POST") => rules.routeFor(browserRequest({ method, path })).name;
const ending = (end) => policy({ routes: [{ name: "x", path_ends: [end] }] });

test("whitespace and control characters after an ending don't count", () => {
  for (const [end, path] of [["login", "/api/login"], ["/api/login", "/api/login"], ["api/login", "/api/v1/login"],
    ["login", "/a/login.php"], ["login.php", "/a/login.php"], ["login/*", "/a/login"], ["login/*", "/a/login/1"],
    ["/a/login/*", "/a/login"]]) {
    for (const after of TRAILING) assert.equal(routeOf(ending(end), path + after), "x", `${end} at ${path}${after}`);
  }
  for (const path of ["/api/%0alogin", "/api/log%0ain", "/api/login%0ax", "/api/login%0a/x", "/api/x%0a", "/%0a", "/%00",
    "/api/login%21", "/api/login/.%0a"]) assert.equal(routeOf(ending("login"), path), "default", path);
  assert.equal(routeOf(ending("login"), "/api/login.%0a"), "x"); // the newline can be a format, as in /login.xyz
});

test("a character at the end of a path moves it to no other route", () => {
  // Of two readings that reach different routes the stricter wins, and the default action is the stricter one here.
  const rules = policy({ actions: { login: { challenge_at: 50 }, default: { challenge_at: 20 } }, routes: [
    { name: "guess", path_ends: ["login"], methods: ["POST"], action: "login" },
    { name: "order", path_prefix: "/orders/{id}" }, { name: "shop", path_prefix: "/shop" }] });
  for (const after of ["", ...TRAILING]) assert.equal(routeOf(rules, `/api/login${after}`), "guess", after);
  for (const [path, name] of [["/orders/%20", "order"], ["/orders/5%0a", "order"], ["/shop%0a", "shop"],
    ["/shop/login%0a", "shop"], ["/other%0a", "default"]]) assert.equal(routeOf(rules, path), name, path);
});

test("a character at the end of a path doesn't dodge the route's limits", async () => {
  const rules = policy({ routes: [{ name: "login", methods: ["POST"], path_ends: ["login"], action: "login" }],
    actions: { login: { limits: [{ name: "tries", by: "ip", max: 5, window: 600, verdict: "challenge" }] } } });
  const engine = new Engine(rules, rulepack, { store: new MemoryStore(), clock: () => 1_797_900_000 });
  const verdicts = [];
  for (const after of ["", "%0a", "%0d%0a", "%09", "%20", "%0a", "%0d%0a", "%09"]) {
    verdicts.push((await engine.decide(browserRequest({ method: "POST", path: `/api/login${after}` }))).verdict);
  }
  assert.deepEqual(verdicts, [...Array(5).fill("allow"), ...Array(3).fill("challenge")]);
});

test("a long run of characters at the end of a path is read quickly", () => {
  const rules = ending("nothing"), started = performance.now();
  for (const path of [`/${" ".repeat(100_000)}x`, `/login${"\n".repeat(100_000)}`]) routeOf(rules, path);
  assert.ok(performance.now() - started < 1500);
});
