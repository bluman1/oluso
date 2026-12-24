// Middleware for Express, Connect, and anything else that calls (req, res, next).
import { Oluso } from "./client.js";
import { guard } from "./node-request.js";

/** Express middleware. Mount it at the root and before the body parsers. The app reads req.oluso. */
export default function oluso(options) {
  const client = new Oluso(options);
  return function olusoMiddleware(req, res, next) {
    guard(client, req, res, { url: req.originalUrl ?? req.url, clientIp: req.ip ?? req.socket.remoteAddress })
      .then((stopped) => { if (!stopped) next(); }, next);
  };
}

export { Oluso, OlusoError } from "./client.js";
