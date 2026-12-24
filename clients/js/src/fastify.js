// A Fastify plugin. An onRequest hook asks the sidecar. The report follows the raw response's own events, because
// onResponse doesn't run for a client that hangs up before the app answers.
import { Oluso } from "./client.js";
import { describe, groupHeaders, watch } from "./node-request.js";

export default async function olusoFastify(fastify, options) {
  const client = new Oluso(options);
  fastify.decorateRequest("oluso", null);

  fastify.addHook("onRequest", async (request, reply) => {
    const { raw } = request;
    const state = await client.inspect(request, await describe(raw, {
      url: request.originalUrl ?? raw.url, clientIp: request.ip, maxBody: client.options.maxBody }));
    request.oluso = state;
    watch(raw, reply.raw, client.outcomeHeader, (status, outcome) => { client.finish(state, status, outcome); });
    const { stop, answer } = state.decision;
    if (!stop) return;
    reply.code(answer.status);
    for (const [name, value] of groupHeaders(answer.headers)) reply.header(name, value);
    reply.send(answer.body);
    return reply;
  });
}

// Fastify gives each plugin its own scope. This marks the hooks for the whole app, as fastify-plugin does.
olusoFastify[Symbol.for("skip-override")] = true;
olusoFastify[Symbol.for("fastify.display-name")] = "oluso";

export { Oluso, OlusoError } from "./client.js";
