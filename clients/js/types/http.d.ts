import type { IncomingMessage, ServerResponse } from "node:http";
import type { OlusoOptions, RequestState } from "./client.js";

export type OlusoRequest = IncomingMessage & { oluso: RequestState };

export interface HttpOptions extends OlusoOptions<IncomingMessage> {
  /** The client's address. Default: the socket's. */
  clientIp?: (request: IncomingMessage) => string | undefined;
}

export function withOluso(listener: (req: OlusoRequest, res: ServerResponse) => unknown, options?: HttpOptions):
  (req: IncomingMessage, res: ServerResponse) => Promise<unknown>;
export * from "./client.js";
