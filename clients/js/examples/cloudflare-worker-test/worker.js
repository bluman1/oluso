// For local tests only: test/cloudflare-worker.test.js runs it under wrangler dev. docs/platforms.md shows a real one.
import { withOluso } from "../../src/cloudflare/worker.js";

export { OlusoCounters } from "../../src/cloudflare/counters.js";

const POLICY = {
  version: "worker-test", mode: "enforce",
  routes: [{ name: "sign-in", path_prefix: "/login", methods: ["POST"], action: "login" },
           { name: "old-admin", path_prefix: "/admin-old/", decoy: true }],
  actions: { login: { limits: [{ name: "login-failures", by: "ip", outcome: "failure", max: 3, window: 900,
                                 verdict: "challenge" }] } },
};

export default withOluso({
  async fetch(request) {
    const { pathname } = new URL(request.url);
    if (pathname === "/login") return new Response("Wrong password", { status: 401 });
    if (pathname === "/where") return Response.json({ ip: request.headers.get("cf-connecting-ip") });
    return new Response("Hello");
  },
}, { settings: { POLICY } });
