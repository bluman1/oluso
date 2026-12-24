// Reading a Node.js request without taking its body from the app, and watching its response.

const BODY_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const CUT = Symbol("a body over the limit, or one that can't be read whole");

/** The request as Oluso.check takes it. */
export async function describe(req, { url, clientIp, maxBody }) {
  const headers = [];
  for (let i = 0; i < req.rawHeaders.length; i += 2) {
    if (!req.rawHeaders[i].startsWith(":")) headers.push([req.rawHeaders[i], req.rawHeaders[i + 1]]);
  }
  const body = BODY_METHODS.has(req.method) ? await readBody(req, maxBody) : null;
  return { method: req.method, url, host: req.headers.host ?? req.headers[":authority"] ?? "", clientIp, headers,
           body: body === CUT ? null : body, bodyCut: body === CUT };
}

/** The body, CUT when it's over the limit or can't be read whole, or null when there's none. The bytes stay in the
 * stream's own buffer, so the app reads the whole body as if nobody had looked. */
function readBody(req, limit) {
  const length = Number(req.headers["content-length"]);
  if (length > limit) return CUT;
  if (req.httpVersionMajor < 2 && !req.headers["transfer-encoding"] && !(length > 0)) return null;
  const parsed = parsedBody(req, length);
  if (parsed !== undefined) return parsed.length > limit ? CUT : parsed;
  if (req.readableFlowing || req.destroyed) return CUT;

  const chunks = [];
  let size = 0;
  const collect = (chunk, encoding) => {
    const bytes = typeof chunk === "string" ? Buffer.from(chunk, encoding) : chunk;
    size += bytes.length;
    chunks.push(bytes);
  };
  if (req.readableLength > 0) {
    // Putting the chunk back in the same tick keeps a finished stream from ending before the app reads it.
    const early = req.read();
    req.unshift(early, req.readableEncoding ?? undefined);
    collect(early, req.readableEncoding);
  }
  const taken = () => (size > limit ? CUT : size > 0 ? Buffer.concat(chunks) : null);
  if (req.complete || size > limit) return taken();

  return new Promise((resolve) => {
    const push = req.push, own = Object.hasOwn(req, "push");
    const finish = (body) => {
      if (own) req.push = push; else delete req.push;
      req.off("close", gone);
      resolve(body);
    };
    const gone = () => finish(CUT);
    req.on("close", gone);
    req.push = function (chunk, encoding) {
      if (chunk === null) {
        finish(taken());
        return push.call(this, chunk);
      }
      collect(chunk, encoding);
      const more = push.call(this, chunk, encoding);
      if (size > limit) {
        finish(CUT);
        return more;
      }
      return true; // keep the body coming past the stream's own mark, up to the limit
    };
    if (req.httpVersionMajor >= 2) req.read(0); // an HTTP/2 stream sends nothing until it's asked
  });
}

/** The body a parser or a hosting platform already read: undefined when the stream is still there to read, and CUT
 * when nothing kept it. */
function parsedBody(req, length) {
  if (typeof req.rawBody === "string" || req.rawBody instanceof Uint8Array) return Buffer.from(req.rawBody);
  if (!req.readableEnded) return undefined;
  if (typeof req.body === "string" || req.body instanceof Uint8Array) return Buffer.from(req.body);
  if (req.body && typeof req.body === "object" && /\bjson\b/i.test(req.headers["content-type"] ?? "")) {
    // The parsed value can be shorter than what was sent. Spaces after it keep the length the request declared.
    const json = Buffer.from(JSON.stringify(req.body));
    return Buffer.concat([json, Buffer.alloc(Math.max(0, (length || 0) - json.length), " ")]);
  }
  return CUT;
}

/** Takes the outcome header off the response before it leaves, and calls done(status, outcome) once, when the
 * response has gone out. When the client leaves first, it waits for the app's answer, so hanging up early doesn't
 * hide a failed sign-in. */
export function watch(req, res, headerName, done) {
  const { writeHead, end } = res;
  let outcome = null, over = false, reported = false;
  const report = () => {
    if (!over || reported || !(res.headersSent || res.writableEnded)) return;
    reported = true;
    done(res.statusCode, outcome);
  };
  const take = () => {
    const set = res.headersSent ? undefined : res.getHeader(headerName);
    if (set === undefined) return;
    outcome = String(set);
    res.removeHeader(headerName);
  };
  res.writeHead = function (status, ...rest) {
    take();
    const last = rest.length - 1;
    if (rest[last] !== null && typeof rest[last] === "object") {
      rest[last] = without(rest[last], headerName, (value) => { outcome = String(value); });
    }
    return writeHead.call(this, status, ...rest);
  };
  res.end = function (...args) {
    take(); // after the client left, Node.js ends the response without writing a head
    const result = end.apply(this, args);
    report();
    return result;
  };
  const settle = () => {
    over = true;
    report();
    drain(req);
  };
  res.once("finish", settle);
  res.once("close", settle);
}

/** Reads what's left of a body nobody asked for, so the connection can carry the next request. */
function drain(req) {
  if (req.readableFlowing === null && !req.readableEnded) req.resume();
}

function without(headers, name, found) {
  const matches = (key) => String(key).toLowerCase() === name;
  if (!Array.isArray(headers)) {
    return Object.fromEntries(Object.entries(headers).filter(([key, value]) => !matches(key) || found(value)));
  }
  if (Array.isArray(headers[0])) return headers.filter(([key, value]) => !matches(key) || found(value));
  const kept = [];
  for (let i = 0; i < headers.length; i += 2) {
    if (matches(headers[i])) found(headers[i + 1]); else kept.push(headers[i], headers[i + 1]);
  }
  return kept;
}

/** An answer's headers with repeated names grouped, in order. Node.js sets the length and connection itself. */
export function groupHeaders(headers) {
  const grouped = new Map();
  for (const [name, value] of headers) {
    const key = name.toLowerCase();
    if (["content-length", "transfer-encoding", "connection", "keep-alive"].includes(key)) continue;
    if (grouped.has(key)) grouped.get(key)[1].push(value); else grouped.set(key, [name, [value]]);
  }
  return [...grouped.values()].map(([name, values]) => [name, values.length > 1 ? values : values[0]]);
}

/** Checks one request. True means the sidecar's answer went out and the app must not run. */
export async function guard(client, req, res, details) {
  const state = await client.inspect(req, await describe(req, { ...details, maxBody: client.options.maxBody }));
  req.oluso = state;
  const { stop, answer } = state.decision;
  watch(req, res, client.outcomeHeader, (status, outcome) => { client.finish(state, status, outcome); });
  if (!stop) return false;
  const body = Buffer.from(answer.body);
  res.statusCode = answer.status;
  for (const [name, value] of groupHeaders(answer.headers)) res.setHeader(name, value);
  res.setHeader("Content-Length", body.length);
  res.end(body);
  return true;
}
