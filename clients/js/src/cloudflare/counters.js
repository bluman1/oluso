// The Durable Object that keeps counters and flags on Cloudflare. Export it from the Worker's main module, and call it
// through DurableObjectStore. Results match MemoryStore in oluso/store.py.
import { DurableObject } from "cloudflare:workers";

const RANK = new Map([["challenge", 2], ["hold", 4], ["block", 6]]);
const SWEEP_EVERY = 10 * 60; // seconds
const SWEEP_MARGIN = 60; // seconds a row outlives its window, in case callers' clocks differ

/** How strong a flag is. A reason starts with its verdict; one a solved challenge can lift ranks just below. */
function rank(reason) {
  const value = RANK.get(reason.split("|", 1)[0]) ?? 0;
  return value && reason.endsWith("|passable") ? value - 1 : value;
}

export class OlusoCounters extends DurableObject {
  #sweeping = false; // whether this instance knows an alarm is set
  sweepEvery = SWEEP_EVERY;

  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    // Each write to an index is billed as a row, so there is none on expires. The sweep reads the whole table
    // instead, and a row read costs a thousandth of a row written.
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS hits (key TEXT NOT NULL, ts REAL NOT NULL, n INTEGER NOT NULL,
        expires REAL NOT NULL, PRIMARY KEY (key, ts, n)) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS members (key TEXT NOT NULL, member TEXT NOT NULL, ts REAL NOT NULL,
        expires REAL NOT NULL, PRIMARY KEY (key, member)) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS flags (key TEXT PRIMARY KEY, expires REAL NOT NULL, reason TEXT NOT NULL)
        WITHOUT ROWID;
    `);
  }

  /** Runs the operations in order, all or none, and returns one result for each. now is seconds since 1970. */
  async run(ops, now) {
    const results = this.ctx.storage.transactionSync(() => ops.map((op) => this.#one(op, now)));
    if (!this.#sweeping && ops.some(([op]) => op === "hit" || op === "add" || op === "flag")) {
      if (await this.ctx.storage.getAlarm() === null) await this.#schedule();
      this.#sweeping = true;
    }
    return results;
  }

  async alarm() {
    this.#sweeping = false;
    if (this.sweep(Date.now() / 1000)) {
      await this.#schedule();
      this.#sweeping = true;
    }
  }

  /** Deletes what expired before now, and says whether anything is left. */
  sweep(now) {
    const tables = ["hits", "members", "flags"];
    for (const table of tables) this.sql.exec(`DELETE FROM ${table} WHERE expires <= ?`, now - SWEEP_MARGIN);
    return tables.some((table) => this.sql.exec(`SELECT 1 FROM ${table} LIMIT 1`).toArray().length > 0);
  }

  #schedule() {
    return this.ctx.storage.setAlarm(Date.now() + this.sweepEvery * 1000);
  }

  #one([op, key, a, b], now) {
    const { sql } = this;
    const count = (table, window) => sql.exec(
      `SELECT COUNT(*) AS n FROM ${table} WHERE key = ? AND ts > ?`, key, now - window).one().n;
    switch (op) {
      case "hit":
        sql.exec("DELETE FROM hits WHERE key = ? AND ts <= ?", key, now - a);
        // n tells apart hits at the same moment.
        sql.exec("INSERT INTO hits (key, ts, n, expires) SELECT ?, ?, COALESCE(MAX(n), -1) + 1, ? FROM hits "
                 + "WHERE key = ? AND ts = ?", key, now, now + a, key, now);
        return sql.exec("SELECT COUNT(*) AS n FROM hits WHERE key = ?", key).one().n;
      case "count":
        return count("hits", a);
      case "add":
        sql.exec("INSERT INTO members (key, member, ts, expires) VALUES (?, ?, ?, ?) ON CONFLICT (key, member) "
                 + "DO UPDATE SET ts = excluded.ts, expires = excluded.expires", key, a, now, now + b);
        sql.exec("DELETE FROM members WHERE key = ? AND ts <= ?", key, now - b);
        return sql.exec("SELECT COUNT(*) AS n FROM members WHERE key = ?", key).one().n;
      case "members":
        return count("members", a);
      case "names":
        return sql.exec("SELECT member FROM members WHERE key = ? AND ts > ?", key, now - a).toArray()
          .map((row) => row.member);
      case "flag": {
        const [old] = sql.exec("SELECT expires, reason FROM flags WHERE key = ? AND expires > ?", key, now).toArray();
        const keep = old && (rank(b) < rank(old.reason)
                             || (rank(b) === rank(old.reason) && old.expires >= now + a));
        if (!keep) {
          sql.exec("INSERT OR REPLACE INTO flags (key, expires, reason) VALUES (?, ?, ?)", key, now + a, b);
        }
        return null;
      }
      case "reason":
        return sql.exec("SELECT reason FROM flags WHERE key = ? AND expires > ?", key, now).toArray()[0]?.reason
          ?? null;
      default:
        throw new TypeError("unknown operation");
    }
  }
}
