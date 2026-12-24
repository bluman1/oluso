import type { IncomingMessage, ServerResponse } from "node:http";
import type { OlusoOptions, RequestState } from "./client.js";

declare module "node:http" {
  interface IncomingMessage {
    /** Set by the Oluso middleware. */
    oluso?: RequestState;
  }
}

export default function oluso<Req extends IncomingMessage = any>(options?: OlusoOptions<Req>):
  (req: Req, res: ServerResponse, next: (error?: any) => void) => void;
export * from "./client.js";
