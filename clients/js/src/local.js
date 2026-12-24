// The sidecar's check and record, run in this process by a Runtime from oluso/engine. The client uses it when it gets
// `runtime` in place of a sidecar's `url`, so every adapter can run without a sidecar. It takes and gives what the
// sidecar's API does (see check-and-record in docs/adapters.md), and keeps each checked request in memory only while
// the app holds the decision.
import { parseAddress } from "./engine/ipaddress.js";
import { decodeUtf8, head } from "./engine/py.js";
import { splitTarget } from "./engine/request.js";

export class LocalChecks {
  #checked = new WeakMap(); // decision -> [the Oluso request, the engine's decision]

  constructor(runtime) {
    if (typeof runtime?.check !== "function" || typeof runtime?.request !== "function") {
      throw new TypeError("the runtime option is a Runtime from oluso/engine");
    }
    this.runtime = runtime;
  }

  /** The decision on a request the client describes, as the sidecar would give it. native is the request the app
   * got, which the runtime's KEY_PROVIDER and TRUST_PROVIDER are called with; without it they aren't asked. Throws
   * when the description can't be checked, when a provider fails, or when the check fails and FAIL_OPEN is off. */
  async check(request, native = null) {
    const rt = this.runtime;
    const client = String(request.clientIp ?? "").replace(/^::ffff:(?=\d+\.\d+\.\d+\.\d+$)/i, "").replace(/%.*$/, "");
    if (!parseAddress(client)) throw new LocalError("clientIp must be an IP address, without a port");
    const headers = pairs(request.headers);
    const ownHost = headers.find(([name]) => name.toLowerCase() === "host")?.[1];
    const host = request.host || ownHost || "";
    if (ownHost === undefined && host) headers.push(["host", host]);
    const [body, complete] = bodyText(request, headers, rt.conf.MAX_BODY);
    const [path, query, fragment] = splitTarget(target(request.url));
    const req = rt.request(request.method || "GET", host, path, query, headers, client,
      { body, body_complete: complete, named_client: true, edge_headers: false, fragment });
    if (request.country != null) req.country = head(String(request.country), 8);
    if (Number.isInteger(request.asn) && request.asn >= 0) req.asn = request.asn;
    if (request.scheme === "http" || request.scheme === "https") req.scheme = request.scheme;
    if (rt.isChallengePath(req)) return verdict(null, "challenge", true, { answer: await rt.challengeEndpoint(req) });
    let account = request.account, keys;
    try {
      if (account === undefined) account = native && rt.needsAccount(req) ? await rt.conf.TRUST_PROVIDER(native) : null;
      keys = { ...await rt.keys(req, native), ...request.keys };
    } catch (error) {
      throw new LocalError("the runtime's KEY_PROVIDER or TRUST_PROVIDER failed", "hook", error);
    }
    const decision = await rt.check(req, {
      target: request.target || rt.target(req), account, action: request.action || null, keys });
    if (decision === null) return verdict(null, "allow", false);
    if (decision.blocked) {
      return verdict(decision.reference, decision.verdict, true, { answer: await rt.answer(decision, req) });
    }
    const record = decision.kind !== "trusted"; // the engine counts nothing for a trusted network
    const summary = verdict(decision.reference, decision.verdict, decision.enforced, { record });
    if (record) this.#checked.set(summary, [req, decision]);
    return summary;
  }

  /** Counts the app's answer to a request check described. False when there's nothing to count for it. Each
   * decision counts once. */
  async record(decision, { status, outcome, keys }) {
    const found = decision !== null && typeof decision === "object" ? this.#checked.get(decision) : undefined;
    if (!found) return false;
    this.#checked.delete(decision);
    await this.runtime.record(...found, status, { outcome: outcome ?? null, keys: keys ?? null });
    return true;
  }
}

/** A request the client can't describe to the engine ("request"), or a provider that failed ("hook"). */
export class LocalError extends Error {
  constructor(message, kind = "request", cause = undefined) {
    super(message, cause === undefined ? undefined : { cause });
    this.name = "LocalError";
    this.kind = kind;
  }
}

function verdict(reference, verdict, enforced, { record = false, answer = null } = {}) {
  return { reference, verdict, enforced, stop: answer !== null, record,
           answer: answer && { status: answer.status, headers: answer.headers.map(([k, v]) => [k, v]),
                               body: answer.body } };
}

function pairs(headers) {
  const list = Array.isArray(headers) ? headers : Object.entries(headers ?? {});
  return list.map(([name, value]) => [String(name), String(value)]);
}

/** The path and query as received. An absolute request target ("GET http://host/path") loses its origin. */
function target(url) {
  const text = String(url || "/").replace(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i, "");
  return text.startsWith("/") || text === "*" ? text : `/${text}`;
}

/** The body as text, and false when it isn't whole: cut by the adapter, over the limit, or shorter than its
 * Content-Length. The part that fits is still checked, as the sidecar does. */
function bodyText({ body, bodyCut }, headers, limit) {
  if (bodyCut) return ["", false];
  if (body == null || body.length === 0) return ["", true];
  const bytes = typeof body === "string" ? new TextEncoder().encode(body) : body;
  if (bytes.byteLength > limit) return ["", false];
  const declared = headers.filter(([name]) => name.toLowerCase() === "content-length").map(([, v]) => v.trim());
  const cut = declared.some((value) => /^[0-9]{1,18}$/.test(value) && Number(value) > bytes.byteLength);
  return [decodeUtf8(bytes), !cut];
}
