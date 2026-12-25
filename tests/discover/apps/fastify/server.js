import Fastify from "fastify";

const fastify = Fastify();
fastify.register(import("./routes/accounts.js"), { prefix: "/v1" });
fastify.route({
  method: "POST",
  url: "/webhooks/paystack",
  handler: async () => ({}),
});
fastify.route({ method: ["GET", "HEAD"], url: "/search", handler: async () => [] });
