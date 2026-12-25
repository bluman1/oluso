// For local tests only: the payment site, which binds the shop's Durable Objects. Its own class was in use before it
// shared the shop's, so it stays exported and in migrations.
import { withOluso } from "../../../src/cloudflare/worker.js";
import { policyFor } from "../policy.js";

export { OlusoCounters } from "../../../src/cloudflare/counters.js";

export default withOluso(() => new Response("Pay"), { settings: { POLICY: policyFor("pay.example.com") } });
