import type { Decision, Edge, OlusoOptions } from "../client.js";
import type { Settings } from "../engine.js";
import type { RestHooks } from "../fetch.js";

export { stateOf } from "../fetch.js";

export interface Worker<Env = any, Ctx = any> {
  fetch(request: Request, env: Env, ctx: Ctx): Response | Promise<Response>;
  [handler: string]: unknown;
}

export interface WorkerOptions<Env = any, Ctx = any>
  extends Omit<OlusoOptions<Request>, "runtime" | "url" | "token" | "timeout" | keyof RestHooks<[]>>,
    RestHooks<[env: Env, ctx: Ctx]> {
  /** The engine's settings, or a function of env that returns them. */
  settings?: Settings | ((env: Env) => Settings);
  /** The Durable Object binding for the counters. Default: OLUSO_COUNTERS */
  counters?: string;
  /** How many objects the counters spread over. Default: 16 */
  shards?: number;
  onDecision?: (decision: Decision, request: Request) => void;
}

/** The Worker with Oluso in front of its fetch handler. */
export function withOluso<Env, Ctx, W extends Worker<Env, Ctx>>(worker: W, options?: WorkerOptions<Env, Ctx>): W;
export function withOluso<Env, Ctx>(
  worker: (request: Request, env: Env, ctx: Ctx) => Response | Promise<Response>, options?: WorkerOptions<Env, Ctx>):
  Worker<Env, Ctx>;

/** request.cf's country and ASN, and the request's scheme. */
export function cloudflareEdge(request: Request): Edge;
/** CF-Connecting-IP. */
export function cloudflareClientIp(request: Request): string;
/** The settings with the Worker's variables and secrets filled in. */
export function workerSettings<Env>(settings: Settings | ((env: Env) => Settings), env: Env, counters?: string,
  shards?: number): Settings;
