// Standard Request and Response objects, for the adapters built on them: Next.js, fetch handlers, and Workers.
import { OlusoError, RequestState } from "./client.js";

const BODY_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const HOOKS = ["action", "target", "keys", "account", "edge"];
const rests = new WeakMap(); // a request -> the arguments its handler got after it

/** The client's options, with each hook given the handler's other arguments after its own, as in
 * edge(request, { body }, env, ctx). keep(request, rest) records them for a request. */
export function hooksWithRest(options) {
  const out = { ...options };
  for (const name of HOOKS) {
    const hook = options[name];
    if (typeof hook !== "function") continue;
    out[name] = (request, details) => hook(request, details, ...rests.get(request) ?? []);
  }
  return out;
}

export function keep(request, rest) {
  if (rest.length) rests.set(request, rest);
}

/** Runs the client's check on a standard Request. clientIp is called for the client's address; when it throws, the
 * request is treated as a failed check. */
export async function inspect(client, request, clientIp) {
  let ip;
  try {
    ip = await clientIp();
  } catch (error) {
    return new RequestState(client.failed(new OlusoError("hook", "the clientIp function failed", error)));
  }
  const url = new URL(request.url);
  const { body, bodyCut } = BODY_METHODS.has(request.method)
    ? await readBody(request, client.options.maxBody) : { body: null };
  return client.inspect(request, {
    method: request.method, url: url.pathname + url.search, host: request.headers.get("host") ?? url.host,
    clientIp: ip, headers: [...request.headers], body, bodyCut });
}

/** The body, read from a copy so the handler can still read the original. bodyCut means it's over the limit
 * or can't be read whole. */
async function readBody(request, limit) {
  if (!request.body) return { body: null };
  if (request.bodyUsed || Number(request.headers.get("content-length")) > limit) return { body: null, bodyCut: true };
  const chunks = [];
  let size = 0;
  try {
    const reader = request.clone().body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > limit) {
        reader.cancel().catch(() => {}); // settles only when the original is read too, so nothing waits for it
        return { body: null, bodyCut: true };
      }
      chunks.push(value);
    }
  } catch {
    return { body: null, bodyCut: true }; // the client left partway
  }
  const body = new Uint8Array(size);
  let at = 0;
  for (const chunk of chunks) { body.set(chunk, at); at += chunk.byteLength; }
  return { body };
}

export function answerFrom({ status, headers, body }) {
  return new Response([204, 205, 304].includes(status) ? null : body, { status, headers });
}

export function withoutHeader(response, name) {
  try {
    response.headers.delete(name);
    return response;
  } catch { // a response from fetch has locked headers
    const headers = [...response.headers].filter(([key]) => key !== name);
    return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
  }
}
