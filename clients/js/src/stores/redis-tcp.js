// Redis over TCP or TLS, for Node.js servers and functions. This is the one file that imports from node:, so nothing
// else may import it.
import net from "node:net";
import tls from "node:tls";
import { decode, encode, isNoScript, redisError, SCRIPT, scriptSha } from "./redis-script.js";
import { StoreError } from "./store-error.js";

const KEEP_ALIVE = 30_000; // ms

export class RedisStore {
  #target;
  #prefix;
  #timeout;
  #random;
  #connection = null;
  #closed = false;

  constructor({ url, prefix = "oluso:", timeout = 500, tls: tlsOptions, random } = {}) {
    this.#target = parseUrl(url, tlsOptions);
    if (typeof prefix !== "string") throw new TypeError("the prefix option is a string");
    if (!(Number.isFinite(timeout) && timeout > 0)) throw new TypeError("the timeout option is a number of ms");
    if (random !== undefined && typeof random !== "function") throw new TypeError("the random option is a function");
    this.#prefix = prefix;
    this.#timeout = timeout;
    this.#random = random;
  }

  /** Runs the operations in order, in one round trip. The timeout covers connecting too. Runs that overlap share one
   * connection. */
  async run(ops, now) {
    if (ops.length === 0) return [];
    const { keys, argv } = encode(ops, now, this.#prefix, this.#random);
    const rest = [String(keys.length), ...keys, ...argv];
    const sha = await scriptSha();
    const attempt = { connection: null, expired: false };
    let timer;
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => {
        attempt.expired = true;
        reject(new StoreError("timeout", `no answer from Redis in ${this.#timeout} ms`));
        // Replies come in order, so one that never came would hold up all the later ones.
        attempt.connection?.destroy(new StoreError("network", "dropped a connection that stopped answering"));
      }, this.#timeout);
    });
    try {
      const reply = await Promise.race([this.#evaluate(sha, rest, attempt), timeout]);
      return decode(ops, reply);
    } finally {
      clearTimeout(timer);
    }
  }

  /** Closes the connection. Later runs fail. */
  close() {
    this.#closed = true;
    this.#connection?.destroy(new StoreError("network", "the store is closed"));
  }

  async #evaluate(sha, rest, attempt) {
    let reply = await this.#send(["EVALSHA", sha, ...rest], attempt);
    if (reply instanceof Error && isNoScript(reply.message)) {
      reply = await this.#send(["EVAL", SCRIPT, ...rest], attempt);
    }
    if (reply instanceof Error) throw redisError(reply.message);
    return reply;
  }

  async #send(command, attempt) {
    for (let retry = false; ; retry = true) {
      if (this.#closed) throw new StoreError("network", "the store is closed");
      const reused = this.#connection?.isReady === true;
      const connection = attempt.connection = this.#connection ?? this.#connect();
      try {
        await connection.ready;
        return await connection.send(command);
      } catch (error) {
        // The server, or a function's freeze, can drop an idle connection between runs, so try a new one once. It's
        // safe even if the script ran: the same command again adds the same members and the same flags.
        if (!reused || retry || attempt.expired || this.#closed || error.kind !== "network") throw error;
      }
    }
  }

  #connect() {
    const connection = new Connection(this.#target, () => {
      if (this.#connection === connection) this.#connection = null;
    });
    this.#connection = connection;
    return connection;
  }
}

/** One socket. Commands are written as they come, and replies are matched to them in order. */
class Connection {
  isReady = false;
  #socket;
  #waiting = [];
  #buffered = null;
  #failure = null;
  #onEnd;

  constructor({ connect, secure, hello }, onEnd) {
    this.#onEnd = onEnd;
    this.#socket = secure ? tls.connect(connect) : net.connect(connect);
    this.#socket.setNoDelay(true);
    this.#socket.setKeepAlive(true, KEEP_ALIVE);
    this.#socket.on("data", (chunk) => this.#read(chunk));
    this.#socket.on("error", (error) => this.destroy(new StoreError("network", "couldn't reach Redis", error)));
    this.#socket.on("close", () => this.destroy(new StoreError("network", "Redis closed the connection")));
    this.ready = this.#greet(hello, secure ? "secureConnect" : "connect");
    this.ready.catch(() => {}); // the runs waiting on it report it
  }

  send(command) {
    return new Promise((resolve, reject) => {
      if (this.#failure) return void reject(this.#failure);
      this.#waiting.push({ resolve, reject });
      this.#socket.ref();
      this.#socket.write(encodeCommand(command));
    });
  }

  destroy(error) {
    if (this.#failure) return;
    this.#failure = error;
    this.#onEnd();
    this.#socket.destroy();
    for (const { reject } of this.#waiting.splice(0)) reject(error);
  }

  async #greet(hello, event) {
    await new Promise((resolve, reject) => {
      this.#socket.once(event, resolve);
      this.#socket.once("close", () => reject(this.#failure));
    });
    const replies = await Promise.all(hello.map((command) => this.send(command)));
    const refusal = replies.find((reply) => reply instanceof Error);
    if (refusal) {
      const error = redisError(refusal.message);
      this.destroy(error);
      throw error;
    }
    this.isReady = true;
  }

  #read(chunk) {
    const data = this.#buffered ? Buffer.concat([this.#buffered, chunk]) : chunk;
    let at = 0;
    try {
      while (at < data.length) {
        const parsed = parseReply(data, at);
        if (!parsed) break;
        at = parsed.next;
        const waiting = this.#waiting.shift();
        if (!waiting) throw new StoreError("response", "Redis sent a reply nobody asked for");
        waiting.resolve(parsed.value);
      }
    } catch (error) {
      return this.destroy(error);
    }
    this.#buffered = at < data.length ? data.subarray(at) : null;
    if (this.#waiting.length === 0 && this.isReady) this.#socket.unref(); // an idle connection keeps no process alive
  }
}

function encodeCommand(parts) {
  const out = [Buffer.from(`*${parts.length}\r\n`)];
  for (const part of parts) {
    const bytes = Buffer.from(part, "utf8");
    out.push(Buffer.from(`$${bytes.length}\r\n`), bytes, Buffer.from("\r\n"));
  }
  return Buffer.concat(out);
}

/** One RESP2 reply and where the next one starts, or null when it hasn't all arrived. An error reply is an Error. */
function parseReply(data, start) {
  const end = data.indexOf("\r\n", start);
  if (end < 0) return null;
  const kind = String.fromCharCode(data[start]);
  const line = data.toString("utf8", start + 1, end);
  let next = end + 2;
  if (kind === "+") return { value: line, next };
  if (kind === "-") return { value: new Error(line), next };
  const size = Number(line);
  if (!"$:*".includes(kind) || !Number.isInteger(size)) {
    throw new StoreError("response", "the server doesn't speak Redis's protocol");
  }
  if (kind === ":") return { value: size, next };
  if (size < 0) return { value: null, next };
  if (kind === "$") {
    if (data.length < next + size + 2) return null;
    return { value: data.toString("utf8", next, next + size), next: next + size + 2 };
  }
  const items = [];
  for (let i = 0; i < size; i++) {
    const item = parseReply(data, next);
    if (!item) return null;
    items.push(item.value);
    next = item.next;
  }
  return { value: items, next };
}

/** redis[s]://[user][:password]@host[:port][/db]. Errors never quote the address, since it can hold a password. */
function parseUrl(url, tlsOptions) {
  const usage = "the url option is Redis's address, as in redis://127.0.0.1:6379/0 or rediss://...";
  if (typeof url !== "string" || !/^rediss?:\/\//i.test(url) || !URL.canParse(url)) throw new TypeError(usage);
  const parsed = new URL(url);
  const secure = parsed.protocol === "rediss:";
  const host = parsed.hostname.replace(/^\[(.*)\]$/, "$1") || "localhost";
  const db = parsed.searchParams.get("db") ?? (parsed.pathname.replace(/^\//, "") || "0");
  if (!/^\d+$/.test(db)) throw new TypeError("the database in the url option is a number, as in redis://host:6379/0");
  const hello = [];
  let user, password;
  try {
    [user, password] = [decodeURIComponent(parsed.username), decodeURIComponent(parsed.password)];
  } catch {
    throw new TypeError("the user or password in the url option isn't percent-encoded");
  }
  if (user || password) hello.push(user ? ["AUTH", user, password] : ["AUTH", password]);
  if (Number(db) !== 0) hello.push(["SELECT", db]);
  const connect = { host, port: Number(parsed.port || 6379) };
  if (secure) Object.assign(connect, net.isIP(host) ? {} : { servername: host }, tlsOptions);
  return { connect, secure, hello };
}
