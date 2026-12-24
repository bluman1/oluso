// Upstash's Redis REST API in front of a local Redis, as https://upstash.com/docs/redis/features/restapi describes it:
// a command as a JSON array POSTed to /, lists of them to /pipeline and /multi-exec, a bearer token, { result } or
// { error }, and 200, 400, 401, or 405. For tests only.
import http from "node:http";
import { connect } from "./redis-server.js";

export async function startShim({ port, token }) {
  const { command, close } = await connect(port);
  const requests = [];
  const run = async (parts) => {
    const reply = await command(...parts);
    return reply?.error === undefined ? { result: reply } : { error: reply.error };
  };
  const valid = (parts) => Array.isArray(parts) && parts.length > 0
    && parts.every((part) => typeof part === "string" || typeof part === "number");

  async function answer(request, body) {
    if (!["HEAD", "GET", "POST", "PUT"].includes(request.method)) return [405, { error: "ERR method not allowed" }];
    if (request.headers.authorization !== `Bearer ${token}`) return [401, { error: "WRONGPASS invalid password" }];
    let data;
    try {
      data = JSON.parse(body);
    } catch {
      return [400, { error: "ERR failed to parse command" }];
    }
    if (request.url === "/") {
      if (!valid(data)) return [400, { error: "ERR failed to parse command" }];
      const reply = await run(data);
      return [reply.error === undefined ? 200 : 400, reply];
    }
    if (request.url === "/pipeline" || request.url === "/multi-exec") {
      if (!Array.isArray(data) || !data.every(valid)) return [400, { error: "ERR failed to parse pipeline" }];
      const replies = [];
      if (request.url === "/pipeline") {
        for (const parts of data) replies.push(await run(parts));
        return [200, replies];
      }
      await command("MULTI");
      for (const parts of data) await command(...parts);
      const done = await command("EXEC");
      if (done?.error !== undefined) return [400, done];
      return [200, done.map((reply) => (reply?.error === undefined ? { result: reply } : reply))];
    }
    return [400, { error: "ERR unsupported path" }];
  }

  const server = http.createServer(async (request, response) => {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    const body = Buffer.concat(chunks).toString();
    requests.push({ method: request.method, url: request.url, headers: request.headers, body });
    const [status, data] = await answer(request, body).catch((error) => [500, { error: `ERR ${error.message}` }]);
    response.writeHead(status, { "Content-Type": "application/json" });
    response.end(JSON.stringify(data));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    url: `http://127.0.0.1:${server.address().port}`, requests,
    async close() {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
      close();
    },
  };
}
