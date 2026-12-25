// For local tests only: the shop, whose Durable Objects keep the counters of both sites.
import { withOluso } from "../../../src/cloudflare/worker.js";
import { policyFor } from "../policy.js";

export { OlusoCounters } from "../../../src/cloudflare/counters.js";

export default withOluso(() => new Response("Shop"), { settings: { POLICY: policyFor("shop.example.com") } });
