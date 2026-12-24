import type { Decision, OlusoOptions, RequestState } from "./client.js";

export interface NextOptions<Req extends Request = any> extends OlusoOptions<Req> {
  /** Where the client's address is: forwardedFor(1), clientIpFromHeader("X-Real-IP"), or your own function. */
  clientIp: (request: Req) => string;
}

export interface ProxyOptions<Req extends Request = any> extends NextOptions<Req> {
  onDecision?: (decision: Decision, request: Req) => void;
}

export interface RouteOptions<Req extends Request = any> extends NextOptions<Req> {
  /** The after function from next/server. */
  after?: (callback: () => Promise<unknown>) => void;
}

/** For proxy.js or middleware.js. Undefined means the request goes on. */
export function olusoProxy<Req extends Request = any>(options: ProxyOptions<Req>):
  (request: Req) => Promise<Response | undefined>;

export function olusoRoute<Req extends Request = any>(options: RouteOptions<Req>):
  <Context>(handler: (request: Req, context: Context, oluso: RequestState) => Response | Promise<Response>) =>
    (request: Req, context: Context) => Promise<Response>;

export function forwardedFor(proxies: number): (request: Request) => string;
export function clientIpFromHeader(name: string): (request: Request) => string;
export * from "./client.js";
