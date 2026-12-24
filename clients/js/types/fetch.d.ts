import type { Account, Decision, Edge, HookDetails, Keys, Oluso, OlusoOptions, RequestState } from "./client.js";

export type FetchHandler<Rest extends unknown[]> = (request: Request, ...rest: Rest) => Response | Promise<Response>;

/** A client hook that also gets the handler's arguments after the request. */
export type RestHook<Rest extends unknown[], Value> = (request: Request, details: HookDetails, ...rest: Rest) =>
  Value | null | undefined | Promise<Value | null | undefined>;

export interface RestHooks<Rest extends unknown[]> {
  action?: RestHook<Rest, string>;
  target?: RestHook<Rest, string>;
  keys?: RestHook<Rest, Keys>;
  account?: RestHook<Rest, Account>;
  edge?: RestHook<Rest, Edge>;
}

export interface GuardOptions<Rest extends unknown[]>
  extends Omit<OlusoOptions<Request>, keyof RestHooks<Rest>>, RestHooks<Rest> {
  /** The client's address, from a place the client can't write to. */
  clientIp: (request: Request, ...rest: Rest) => string | Promise<string>;
  /** Keeps the platform running until the report is done, such as ctx.waitUntil or context.waitUntil. */
  waitUntil?: (promise: Promise<unknown>, ...rest: Rest) => void;
  onDecision?: (decision: Decision, request: Request) => void;
  /** A client to share, in place of the client's options, or a function that makes one at the first request. */
  client?: Oluso<Request> | ((request: Request, ...rest: Rest) => Oluso<Request>);
}

/** Oluso in front of a fetch handler. */
export function guard<Rest extends unknown[]>(handler: FetchHandler<Rest>, options: GuardOptions<Rest>):
  (request: Request, ...rest: Rest) => Promise<Response>;

/** The RequestState for a request guard let through. */
export function stateOf(request: Request): RequestState | undefined;

export * from "./client.js";
