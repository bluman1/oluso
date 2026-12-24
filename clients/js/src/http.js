// A wrapper for a plain node:http (or node:http2 compatibility API) request listener.
import { Oluso } from "./client.js";
import { guard } from "./node-request.js";

/** Wraps a (req, res) listener. The clientIp option names the client; the socket's address is the default. */
export function withOluso(listener, { clientIp = (req) => req.socket.remoteAddress, ...options } = {}) {
  const client = new Oluso(options);
  return async function olusoListener(req, res) {
    const stopped = await guard(client, req, res, { url: req.url, clientIp: clientIp(req) });
    if (!stopped) return listener.call(this, req, res);
  };
}

export { Oluso, OlusoError } from "./client.js";
