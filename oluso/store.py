"""Counters and flags. MemoryStore serves one process, SQLiteStore the processes of one host, and RedisStore
shares state across hosts."""
from __future__ import annotations

import os
import sqlite3
import threading
import time
import uuid
from bisect import bisect_right
from collections import OrderedDict, deque
from typing import List, Optional

# A flag's reason starts with its verdict ("block|decoy /admin-old/"). A flag can only get stronger or last longer,
# so a sender can't lift its own block by tripping a milder limit on purpose. A milder flag that would have outlasted
# a stronger one is dropped with it. A reason ending in |passable is one a solved challenge can lift, so it ranks
# just below the same verdict without the suffix: a firm challenge is never swapped for one a pass opens.
_RANK = {"challenge": 2, "hold": 4, "block": 6}
PASSABLE = "|passable"


def _rank(reason: str) -> int:
    rank = _RANK.get(reason.partition("|")[0], 0)
    return rank - 1 if rank and reason.endswith(PASSABLE) else rank


# The same rule, run inside Redis so two processes can't interleave a read and a write.
# KEYS[1]: a sorted set. ARGV: the member, its score (now), the cutoff (now - window), the key's life in seconds,
# and 1 to drop old entries before adding, for a hit, so one in a window of 0 counts itself as in MemoryStore, or 0
# to drop them after, for a member. The key's life only ever grows: one key can be counted in a short window and a
# long one, and the short one mustn't expire what the long one still counts.
_ADD_SCRIPT = """
local key, cutoff, ttl = KEYS[1], ARGV[3], tonumber(ARGV[4])
if ARGV[5] == '1' then redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff) end
redis.call('ZADD', key, ARGV[2], ARGV[1])
if ARGV[5] ~= '1' then redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff) end
local n = redis.call('ZCARD', key)
if n > 0 and redis.call('TTL', key) < ttl then redis.call('EXPIRE', key, ttl) end
return n
"""

_FLAG_SCRIPT = """
local rank = {challenge = 2, hold = 4, block = 6}
local function level(reason)
  local r = rank[string.match(reason, '^[^|]*')] or 0
  if r > 0 and string.sub(reason, -9) == '|passable' then r = r - 1 end
  return r
end
local ttl = tonumber(ARGV[2])
local current = redis.call('GET', KEYS[1])
if current then
  local old, new = level(current), level(ARGV[1])
  if new < old or (new == old and redis.call('TTL', KEYS[1]) >= ttl) then return 0 end
end
redis.call('SET', KEYS[1], ARGV[1], 'EX', ttl)
return 1
"""


class _Table:
    """A size-capped table in two parts. A new key starts on probation, and moves to the protected part when it's
    used again. Eviction takes the oldest probation key first, so a flood of keys used once (a new address per
    request) can't push out an active counter or a flag."""

    def __init__(self, max_keys: int):
        self.max_protected = max(1, max_keys * 4 // 5)
        self.max_probation = max(1, max_keys - self.max_protected)
        self.probation: OrderedDict = OrderedDict()
        self.protected: OrderedDict = OrderedDict()

    def __len__(self) -> int:
        return len(self.probation) + len(self.protected)

    def get(self, key: str):
        if key in self.protected:
            return self.protected[key]
        return self.probation.get(key)

    def _on_probation(self, key: str, value) -> None:
        self.probation[key] = value
        self.probation.move_to_end(key)
        while len(self.probation) > self.max_probation:
            self.probation.popitem(last=False)

    def touch(self, key: str, factory):
        if key in self.protected:
            self.protected.move_to_end(key)
            return self.protected[key]
        if key in self.probation:
            value = self.probation.pop(key)
            self.protected[key] = value
            while len(self.protected) > self.max_protected:
                old_key, old_value = self.protected.popitem(last=False)
                self._on_probation(old_key, old_value)
            return value
        value = factory()
        self._on_probation(key, value)
        return value

    def set(self, key: str, value) -> None:
        self.touch(key, lambda: value)
        if key in self.protected:
            self.protected[key] = value
        else:
            self.probation[key] = value


class MemoryStore:
    """Sliding-window counters in memory, capped at max_keys per table. Keys used only once go first when a table
    is full; see _Table."""

    def __init__(self, max_keys: int = 200_000):
        self.max_keys = max_keys
        self._hits = _Table(max_keys)
        self._members = _Table(max_keys)
        self._flags = _Table(max_keys)
        self._lock = threading.Lock()

    @staticmethod
    def _prune(times: deque, cutoff: float) -> None:
        while times and times[0] <= cutoff:
            times.popleft()

    def hit(self, key: str, window: float, now: float) -> int:
        with self._lock:
            times = self._hits.touch(key, deque)
            self._prune(times, now - window)
            times.append(now)
            return len(times)

    def count(self, key: str, window: float, now: float) -> int:
        with self._lock:
            # Hits are kept in the order they came, so the ones in the window are found without reading a flood of them.
            times = self._hits.get(key)
            return len(times) - bisect_right(times, now - window) if times else 0

    def add_member(self, key: str, member: str, window: float, now: float) -> int:
        with self._lock:
            seen = self._members.touch(key, dict)
            seen[member] = now
            for m in [m for m, t in seen.items() if t <= now - window]:
                del seen[m]
            return len(seen)

    def members(self, key: str, window: float, now: float) -> int:
        with self._lock:
            seen = self._members.get(key)
            return sum(1 for t in seen.values() if t > now - window) if seen else 0

    def member_names(self, key: str, window: float, now: float) -> List[str]:
        with self._lock:
            return [m for m, t in (self._members.get(key) or {}).items() if t > now - window]

    def flag(self, key: str, ttl: float, reason: str, now: float) -> None:
        with self._lock:
            entry = self._flags.get(key)
            if entry and entry[0] > now:
                old, new = _rank(entry[1]), _rank(reason)
                if new < old or (new == old and entry[0] >= now + ttl):
                    return
            # A flag is never on probation: one decoy hit is enough to keep it.
            self._flags.set(key, (now + ttl, reason))
            self._flags.touch(key, tuple)

    def flag_reason(self, key: str, now: float) -> Optional[str]:
        with self._lock:
            entry = self._flags.get(key)
            if not entry or entry[0] <= now:
                return None
            return entry[1]

    def flag_reasons(self, keys: List[str], now: float) -> List[Optional[str]]:
        return [self.flag_reason(key, now) for key in keys]


class RedisStore:
    """The same counters in Redis sorted sets. Pass a redis-py client (or anything with the same calls). Writes and
    flags use short Lua scripts, so the server must allow EVAL. Counts read with ZCOUNT and change nothing, so a
    key counted in a short window keeps what a longer one counts, as in MemoryStore."""

    def __init__(self, client, prefix: str = "oluso:"):
        self.r = client
        self.prefix = prefix

    def _k(self, key: str) -> str:
        return self.prefix + key

    def _window_add(self, key: str, member: str, window: float, now: float, prune_first: bool) -> int:
        return int(self.r.eval(_ADD_SCRIPT, 1, self._k(key), member, now, now - window, int(window) + 1,
                               1 if prune_first else 0))

    def _window_count(self, key: str, window: float, now: float) -> int:
        return int(self.r.zcount(self._k(key), f"({now - window}", "+inf"))

    def hit(self, key: str, window: float, now: float) -> int:
        return self._window_add(key, f"{now}:{uuid.uuid4().hex[:8]}", window, now, prune_first=True)

    def count(self, key: str, window: float, now: float) -> int:
        return self._window_count(key, window, now)

    def add_member(self, key: str, member: str, window: float, now: float) -> int:
        return self._window_add(key, member, window, now, prune_first=False)

    def members(self, key: str, window: float, now: float) -> int:
        return self._window_count(key, window, now)

    def member_names(self, key: str, window: float, now: float) -> List[str]:
        found = self.r.zrangebyscore(self._k(key), f"({now - window}", "+inf")
        return [m.decode() if isinstance(m, bytes) else str(m) for m in found]

    def flag(self, key: str, ttl: float, reason: str, now: float) -> None:
        self.r.eval(_FLAG_SCRIPT, 1, self._k(key), reason, max(1, int(ttl)))

    def flag_reason(self, key: str, now: float) -> Optional[str]:
        return self.flag_reasons([key], now)[0]

    def flag_reasons(self, keys: List[str], now: float) -> List[Optional[str]]:
        """Every flag a request could carry, in one round trip."""
        if not keys:
            return []
        values = self.r.mget([self._k(k) for k in keys])
        return [None if v is None else (v.decode() if isinstance(v, bytes) else str(v)) for v in values]


class SQLiteStore:
    """The same counters in a SQLite file, shared by every process on one host that opens it: several workers of one
    app, say, without running Redis. Writes take the file's lock in turn, so this suits a site doing up to a few
    hundred requests a second; past that, or across hosts, use RedisStore. Rows past their window are swept now
    and then by whichever process is writing.

    The file holds network keys, fingerprints, and salted hashes, so it is created readable by its owner only."""

    SWEEP_EVERY = 1000  # writes
    SWEEP_SECONDS = 60

    def __init__(self, path: str, timeout: float = 5.0):
        self.path = path
        self.timeout = timeout
        self._local = threading.local()
        self._lock = threading.Lock()
        self._writes = 0
        self._last_sweep: Optional[float] = None
        if path != ":memory:" and not os.path.exists(path):
            os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))
        db = self._db()
        self._use_wal(db)
        db.executescript("""
            CREATE TABLE IF NOT EXISTS hits (key TEXT NOT NULL, ts REAL NOT NULL, expires REAL NOT NULL);
            CREATE INDEX IF NOT EXISTS hits_key ON hits (key, ts);
            CREATE INDEX IF NOT EXISTS hits_expires ON hits (expires);
            CREATE TABLE IF NOT EXISTS members (key TEXT NOT NULL, member TEXT NOT NULL, ts REAL NOT NULL,
                expires REAL NOT NULL, PRIMARY KEY (key, member)) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS members_expires ON members (expires);
            CREATE TABLE IF NOT EXISTS flags (key TEXT PRIMARY KEY, expires REAL NOT NULL, reason TEXT NOT NULL)
                WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS flags_expires ON flags (expires);
        """)

    def _db(self) -> sqlite3.Connection:
        """This thread's connection. A forked worker opens its own instead of sharing its parent's."""
        conn = getattr(self._local, "conn", None)
        if conn is None or self._local.pid != os.getpid():
            conn = sqlite3.connect(self.path, timeout=self.timeout, isolation_level=None)
            conn.execute(f"PRAGMA busy_timeout = {int(self.timeout * 1000)}")
            conn.execute("PRAGMA synchronous = NORMAL")
            self._local.conn, self._local.pid = conn, os.getpid()
        return conn

    def _use_wal(self, db: sqlite3.Connection) -> None:
        """Switch the file to WAL, once: it stays switched. The switch doesn't wait for a busy file the way other
        statements do, so workers starting together retry it until the timeout."""
        deadline = time.monotonic() + self.timeout
        while True:
            try:
                if db.execute("PRAGMA journal_mode").fetchone()[0].lower() != "wal":
                    db.execute("PRAGMA journal_mode = WAL")
                return
            except sqlite3.OperationalError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.02)

    def _write(self, now: float, *statements) -> list:
        """Run statements in one write transaction and return the last one's first row."""
        db = self._db()
        db.execute("BEGIN IMMEDIATE")
        try:
            row = None
            for sql, args in statements:
                row = db.execute(sql, args).fetchone()
            db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        self._maybe_sweep(now)
        return row

    def _maybe_sweep(self, now: float) -> None:
        with self._lock:
            self._writes += 1
            due = (self._writes >= self.SWEEP_EVERY or self._last_sweep is None
                   or now - self._last_sweep >= self.SWEEP_SECONDS)
            if not due:
                return
            self._writes, self._last_sweep = 0, now
        db = self._db()
        try:
            db.execute("BEGIN IMMEDIATE")
            for table in ("hits", "members", "flags"):
                db.execute(f"DELETE FROM {table} WHERE expires <= ?", (now,))
            db.execute("COMMIT")
        except sqlite3.OperationalError:
            # Busy: the next sweep takes these rows. A count never depends on a sweep.
            if db.in_transaction:
                db.execute("ROLLBACK")
            with self._lock:
                self._last_sweep = None

    def hit(self, key: str, window: float, now: float) -> int:
        return self._write(now,
                           ("DELETE FROM hits WHERE key = ? AND ts <= ?", (key, now - window)),
                           ("INSERT INTO hits (key, ts, expires) VALUES (?, ?, ?)", (key, now, now + window)),
                           ("SELECT COUNT(*) FROM hits WHERE key = ?", (key,)))[0]

    def count(self, key: str, window: float, now: float) -> int:
        return self._db().execute("SELECT COUNT(*) FROM hits WHERE key = ? AND ts > ?",
                                  (key, now - window)).fetchone()[0]

    def add_member(self, key: str, member: str, window: float, now: float) -> int:
        return self._write(now,
                           ("INSERT INTO members (key, member, ts, expires) VALUES (?, ?, ?, ?) "
                            "ON CONFLICT (key, member) DO UPDATE SET ts = excluded.ts, expires = excluded.expires",
                            (key, member, now, now + window)),
                           ("DELETE FROM members WHERE key = ? AND ts <= ?", (key, now - window)),
                           ("SELECT COUNT(*) FROM members WHERE key = ?", (key,)))[0]

    def members(self, key: str, window: float, now: float) -> int:
        return self._db().execute("SELECT COUNT(*) FROM members WHERE key = ? AND ts > ?",
                                  (key, now - window)).fetchone()[0]

    def member_names(self, key: str, window: float, now: float) -> List[str]:
        return [row[0] for row in self._db().execute("SELECT member FROM members WHERE key = ? AND ts > ?",
                                                     (key, now - window)).fetchall()]

    def flag(self, key: str, ttl: float, reason: str, now: float) -> None:
        db = self._db()
        db.execute("BEGIN IMMEDIATE")
        try:
            row = db.execute("SELECT expires, reason FROM flags WHERE key = ? AND expires > ?", (key, now)).fetchone()
            keep = row and (_rank(reason) < _rank(row[1]) or (_rank(reason) == _rank(row[1]) and row[0] >= now + ttl))
            if not keep:
                db.execute("INSERT OR REPLACE INTO flags (key, expires, reason) VALUES (?, ?, ?)",
                           (key, now + ttl, reason))
            db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        self._maybe_sweep(now)

    def flag_reason(self, key: str, now: float) -> Optional[str]:
        return self.flag_reasons([key], now)[0]

    def flag_reasons(self, keys: List[str], now: float) -> List[Optional[str]]:
        if not keys:
            return []
        marks = ",".join("?" * len(keys))
        rows = dict(self._db().execute(f"SELECT key, reason FROM flags WHERE key IN ({marks}) AND expires > ?",
                                       (*keys, now)).fetchall())
        return [rows.get(key) for key in keys]
