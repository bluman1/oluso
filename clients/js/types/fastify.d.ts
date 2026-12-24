import type { OlusoOptions } from "./client.js";

/** Register it with fastify.register(olusoFastify, options). To type request.oluso, add this to your app:
 *
 *     declare module "fastify" { interface FastifyRequest { oluso: import("oluso").RequestState } }
 */
export default function olusoFastify(fastify: any, options: OlusoOptions): Promise<void>;
export * from "./client.js";
