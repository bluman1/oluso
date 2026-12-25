// Counters and flags in this isolate's or process's memory. Each one counts on its own, so an app that runs in many
// places at once needs a store they share. See the store protocol in the README.
//
// A flag's reason starts with its verdict ("block|decoy /admin-old/"). A flag can only get stronger or last longer, so
// a sender can't lift its own block by tripping a milder limit on purpose. A milder flag that would have outlasted a
// stronger one is dropped with it. A reason ending in |passable is one a solved challenge can lift, so it ranks just
// below the same verdict without the suffix: a firm challenge is never swapped for one a pass opens.
const RANK = new Map([["challenge", 2], ["hold", 4], ["block", 6]]);
export const PASSABLE = "|passable";

/** How strong a flag's reason is. Every store ranks flags this way. */
export function flagRank(reason) {
  const rank = RANK.get(reason.split("|", 1)[0]) ?? 0;
  return rank && reason.endsWith(PASSABLE) ? rank - 1 : rank;
}

const oldest = (map) => map.keys().next().value;

/** A size-capped table in two parts. A new key starts on probation, and moves to the protected part when it's used
 * again. Eviction takes the oldest probation key first, so a flood of keys used once (a new address per request) can't
 * push out an active counter or a flag. */
class Table {
  constructor(maxKeys) {
    this.maxProtected = Math.max(1, Math.floor(maxKeys * 4 / 5));
    this.maxProbation = Math.max(1, maxKeys - this.maxProtected);
    this.probation = new Map();
    this.protected = new Map();
  }

  get size() { return this.probation.size + this.protected.size; }

  get(key) { return this.protected.get(key) ?? this.probation.get(key); }

  #onProbation(key, value) {
    this.probation.delete(key);
    this.probation.set(key, value);
    while (this.probation.size > this.maxProbation) this.probation.delete(oldest(this.probation));
  }

  /** The key's value, made if it's new, with the key now the latest used. */
  touch(key, make) {
    let value = this.protected.get(key);
    if (value !== undefined) {
      this.protected.delete(key);
      this.protected.set(key, value);
      return value;
    }
    value = this.probation.get(key);
    if (value !== undefined) {
      this.probation.delete(key);
      this.protected.set(key, value);
      while (this.protected.size > this.maxProtected) {
        const old = oldest(this.protected), oldValue = this.protected.get(old);
        this.protected.delete(old);
        this.#onProbation(old, oldValue);
      }
      return value;
    }
    value = make();
    this.#onProbation(key, value);
    return value;
  }

  set(key, value) {
    this.touch(key, () => value);
    (this.protected.has(key) ? this.protected : this.probation).set(key, value);
  }
}

/** Sliding-window counters, capped at max_keys per table. Keys used only once go first when a table is full. */
export class MemoryStore {
  constructor(options = {}) {
    const maxKeys = typeof options === "number" ? options : options.max_keys ?? 200_000;
    if (!Number.isInteger(maxKeys) || maxKeys < 1) throw new Error("max_keys must be a whole number from 1");
    this.max_keys = maxKeys;
    this.hits = new Table(maxKeys);
    this.sets = new Table(maxKeys);
    this.flags = new Table(maxKeys);
  }

  /** Every operation in ops, in order, as at now (a Unix time in seconds). One result for each. */
  async run(ops, now) {
    return ops.map(([op, key, ...rest]) => {
      switch (op) {
        case "hit": return this.hit(key, rest[0], now);
        case "count": return this.count(key, rest[0], now);
        case "add": return this.addMember(key, rest[0], rest[1], now);
        case "members": return this.members(key, rest[0], now);
        case "names": return this.memberNames(key, rest[0], now);
        case "flag": return this.flag(key, rest[0], rest[1], now);
        case "reason": return this.flagReason(key, now);
        default: throw new Error(`a store doesn't know the operation ${op}`);
      }
    });
  }

  hit(key, window, now) {
    const times = this.hits.touch(key, () => []);
    let old = 0;
    while (old < times.length && times[old] <= now - window) old++;
    if (old) times.splice(0, old);
    return times.push(now);
  }

  /** Hits are kept in the order they came, so the ones in the window are found without reading a flood of them. The
   * steps are those of Python's bisect_right, so both give one answer even when a clock steps back between two hits. */
  count(key, window, now) {
    const times = this.hits.get(key) ?? [], cutoff = now - window;
    let low = 0, high = times.length;
    while (low < high) {
      const middle = Math.floor((low + high) / 2);
      if (cutoff < times[middle]) high = middle;
      else low = middle + 1;
    }
    return times.length - low;
  }

  addMember(key, member, window, now) {
    const seen = this.sets.touch(key, () => new Map());
    seen.set(member, now);
    for (const [name, time] of seen) if (time <= now - window) seen.delete(name);
    return seen.size;
  }

  members(key, window, now) { return this.memberNames(key, window, now).length; }

  memberNames(key, window, now) {
    return [...this.sets.get(key) ?? []].filter(([, time]) => time > now - window).map(([name]) => name);
  }

  flag(key, ttl, reason, now) {
    const entry = this.flags.get(key);
    if (entry && entry[0] > now) {
      const old = flagRank(entry[1]), given = flagRank(reason);
      if (given < old || (given === old && entry[0] >= now + ttl)) return null;
    }
    // A flag is never on probation: one decoy hit is enough to keep it.
    this.flags.set(key, [now + ttl, reason]);
    this.flags.touch(key, () => null);
    return null;
  }

  flagReason(key, now) {
    const entry = this.flags.get(key);
    return entry && entry[0] > now ? entry[1] : null;
  }

  flagReasons(keys, now) { return keys.map((key) => this.flagReason(key, now)); }
}
