// A sidecar that follows the HTTP API's contract and answers what a test tells it to.
import http from "node:http";
import { once } from "node:events";

export const ALLOW = { reference: "ol_allow", verdict: "allow", enforced: true, stop: false, record: true };
export const BLOCK = {
  reference: "ol_block", verdict: "block", enforced: true, stop: true, record: false,
  answer: { status: 403, headers: [["Content-Type", "application/json"], ["Cache-Control", "no-store"]],
            body: '{"error":"Blocked","reference":"ol_block"}' },
};

export async function listen(server) {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return `http://127.0.0.1:${server.address().port}`;
}

export async function close(server) {
  server.closeAllConnections?.();
  server.close();
  await once(server, "close");
}

/** Starts a sidecar. `sidecar.answer` is the check response, or a function (body, res) that returns one. */
export async function startSidecar({ token = null } = {}) {
  const waiting = [];
  const sidecar = { answer: ALLOW, checks: [], records: [], recordStatus: 204, unauthorized: 0 };
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    if (token !== null && req.headers.authorization !== `Bearer ${token}`) {
      sidecar.unauthorized += 1;
      res.writeHead(401).end();
      return;
    }
    const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    if (req.method === "POST" && req.url === "/.oluso/api/check") {
      sidecar.checks.push(body);
      const answer = typeof sidecar.answer === "function" ? await sidecar.answer(body, res) : sidecar.answer;
      if (answer === undefined) return; // the test answered, or wants no answer
      res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify(answer));
    } else if (req.method === "POST" && req.url === "/.oluso/api/record") {
      sidecar.records.push(body);
      res.writeHead(sidecar.recordStatus).end();
      waiting.splice(0).forEach((wake) => wake());
    } else {
      res.writeHead(404).end();
    }
  });
  sidecar.url = await listen(server);
  sidecar.close = () => close(server);
  /** Waits for the nth record, since clients send it after the response. */
  sidecar.recorded = async (count = 1, timeout = 2000) => {
    const deadline = Date.now() + timeout;
    while (sidecar.records.length < count) {
      if (Date.now() > deadline) throw new Error(`only ${sidecar.records.length} of ${count} records arrived`);
      await new Promise((wake) => { waiting.push(wake); setTimeout(wake, 50); });
    }
    return sidecar.records[count - 1];
  };
  return sidecar;
}

export const pause = (ms) => new Promise((done) => setTimeout(done, ms));
