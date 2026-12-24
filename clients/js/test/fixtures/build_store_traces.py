"""Writes store-traces.json: operations, and what Python's MemoryStore answers to each. Every JavaScript store must
answer the same (see ../store-contract.js). Run it from the repository's root after changing oluso/store.py:

    python clients/js/test/fixtures/build_store_traces.py

Each trace says which stores can replay it:
  counters  hits and members only, at any times.
  grid      flags too, with every time a multiple of 0.25 seconds and every ttl a whole number. Redis expires flags by
            its own clock, in whole seconds, so a test has to move that clock along.
  caller    what only a store that goes by the caller's clock, and keeps hits, members, and flags apart, gets right:
            flags with fractional ttls, and one key used for hits, members, and a flag."""
import json
import os
import random
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), *[os.pardir] * 4))
sys.path.insert(0, ROOT)
from oluso.store import MemoryStore  # noqa: E402

START = 1_790_000_000.0
METHODS = {"hit": "hit", "count": "count", "add": "add_member", "members": "members", "names": "member_names",
           "flag": "flag", "reason": "flag_reason"}
KEYS = ["login|ip|192.0.2.7", "login|ip|2001:db8::/64", "", "konto|zürich@example.com", "鍵|🔑", "a b\tc\n", "{x}|1",
        "nul|\x00|end", "x" * 80]
MEMBERS = ["ada@example.com", "bob@example.com", "", "zoë@example.com", "会員", "🧪", "10", "1e3", "null", "a\r\nb",
           "nul\x00", "-inf", "m" * 80]
REASONS = ["block|limit", "block|decoy /admin-old/", "hold|limit", "challenge|limit", "challenge|limit|passable",
           "hold|limit|passable", "block|limit|passable", "challenge", "block", "other|limit", "", "|passable",
           "blocks|limit", "constructor|limit", "__proto__|passable", "block|größe 🔒", "Block|limit"]


class Trace:
    def __init__(self, name, clock):
        self.name, self.clock, self.steps, self.store = name, clock, [], MemoryStore()

    def step(self, now, *ops):
        results = []
        for op, *args in ops:
            result = getattr(self.store, METHODS[op])(*args, now)
            results.append(sorted(result) if op == "names" else result)
        self.steps.append({"now": now, "ops": [list(op) for op in ops], "results": results})

    def data(self):
        return {"name": self.name, "clock": self.clock, "steps": self.steps}


def window_edges():
    for name, start, window in [("whole seconds", START, 60), ("fractions", START + 0.1, 0.3),
                                ("microseconds", START + 0.123457, 59.999999)]:
        trace = Trace(f"window edges, {name}", "counters")
        reads = [("count", "k", window), ("members", "k2", window), ("names", "k2", window)]
        trace.step(start, ("hit", "k", window), ("add", "k2", "a", window), *reads)
        for now in (start + window * 0.5, start + window * (1 - 1e-9), start + window, start + window * 1.5,
                    start + window * 1.5 + 1e-6, start + window * 2.5, start + window * 4):
            trace.step(now, *reads)
            trace.step(now, ("hit", "k", window), ("add", "k2", str(now), window), *reads)
        yield trace


def same_moment():
    trace = Trace("many hits at one moment", "counters")
    trace.step(START, *[("hit", "k", 10)] * 40, ("count", "k", 10))
    trace.step(START, ("hit", "k", 10), ("count", "k", 10))
    trace.step(START + 10, ("count", "k", 10), ("hit", "k", 10))
    yield trace


def many_members():
    trace = Trace("many members", "counters")
    for batch in range(5):
        now = START + batch * 10
        trace.step(now, *[("add", "k", f"user{batch * 60 + i}@example.com", 35) for i in range(100)],
                   ("members", "k", 35))
    trace.step(START + 45, ("names", "k", 35), ("members", "k", 35))
    yield trace


def refreshed_member():
    trace = Trace("a member seen again stays", "counters")
    trace.step(START, ("add", "k", "a", 60), ("add", "k", "b", 60))
    trace.step(START + 30, ("add", "k", "a", 60))
    trace.step(START + 60, ("names", "k", 60), ("members", "k", 60))
    trace.step(START + 90, ("names", "k", 60), ("members", "k", 60), ("add", "k", "a", 60))
    yield trace


def nothing_there():
    trace = Trace("keys nobody wrote", "counters")
    trace.step(START, ("count", "k", 60), ("members", "k", 60), ("names", "k", 60), ("reason", "k"), ("reason", ""))
    yield trace


def shorter_look():
    trace = Trace("names over a shorter window drops nothing", "counters")
    trace.step(START, ("add", "k", "a", 600))
    trace.step(START + 100, ("add", "k", "b", 600), ("names", "k", 50), ("names", "k", 600), ("members", "k", 600))
    yield trace


def shorter_count():
    """One key read over a shorter window than it was written with, as when two rules share it."""
    trace = Trace("a shorter count drops nothing", "counters")
    trace.step(START, ("hit", "h", 3600), ("add", "m", "a", 3600))
    trace.step(START + 100, ("hit", "h", 3600), ("add", "m", "b", 3600))
    trace.step(START + 105, ("count", "h", 3), ("members", "m", 3), ("names", "m", 3),
               ("count", "h", 3600), ("members", "m", 3600), ("names", "m", 3600))
    trace.step(START + 106, ("hit", "h", 3), ("add", "m", "c", 3), ("count", "h", 3600), ("members", "m", 3600))
    yield trace


def zero_window():
    trace = Trace("a window of zero", "counters")
    trace.step(START, ("hit", "k", 0), ("hit", "k", 0), ("count", "k", 0), ("add", "m", "a", 0), ("members", "m", 0))
    trace.step(START + 1, ("hit", "k", 0), ("count", "k", 60), ("add", "m", "b", 60), ("members", "m", 60))
    yield trace


def flag_pairs():
    """Every reason over every other, with a shorter, an equal, and a longer ttl."""
    trace = Trace("every flag over every other", "grid")
    pairs = [(a, b, ttl) for a in REASONS for b in REASONS for ttl in (30, 60, 90)]
    for at in range(0, len(pairs), 60):
        chunk = list(enumerate(pairs[at:at + 60], at))
        trace.step(START, *[op for i, (a, b, ttl) in chunk for op in (
            ("flag", f"f{i}", 60, a), ("flag", f"f{i}", ttl, b), ("reason", f"f{i}"))])
    for later in (29.75, 30, 59.75, 60, 89.75, 90):
        # A pair is told apart by when its flag goes, so look again just before and at each end.
        trace.step(START + later, *[("reason", f"f{i}") for i in range(len(pairs)) if i % 7 == 0])
    yield trace


def flag_times():
    trace = Trace("a flag outlasts and is outlasted", "grid")
    trace.step(START, ("flag", "f", 60, "hold|a"), ("reason", "f"))
    trace.step(START + 20, ("flag", "f", 40, "hold|same end"), ("reason", "f"))
    trace.step(START + 20, ("flag", "f", 41, "hold|later end"), ("reason", "f"))
    trace.step(START + 30, ("flag", "f", 5, "block|short"), ("reason", "f"))
    trace.step(START + 34.75, ("reason", "f"), ("flag", "f", 600, "hold|long"), ("reason", "f"))
    trace.step(START + 35, ("reason", "f"), ("flag", "f", 1, "challenge|x"), ("reason", "f"))
    trace.step(START + 36, ("reason", "f"))
    yield trace


def random_trace(name, clock, seed, steps):
    rng = random.Random(seed)
    trace, now = Trace(name, clock), START + (rng.random() if clock != "grid" else 0)
    windows = {}  # one window for each key, as the engine has it

    def window(kind, key):
        choices = (1, 5, 60, 600) if clock == "grid" else (0.5, 1, 7.3, 60, 599.999)
        return windows.setdefault((kind, key), rng.choice(choices))

    def op():
        kind = rng.choice(["hit"] * 4 + ["count", "add", "add", "add", "members", "names"]
                          + ([] if clock == "counters" else ["flag"] * 3 + ["reason"] * 3))
        key = rng.choice(KEYS)
        if kind in ("hit", "count"):
            key = f"h{key}"
            return kind, key, window("h", key)
        if kind == "add":
            key = f"m{key}"
            return kind, key, rng.choice(MEMBERS), window("m", key)
        if kind in ("members", "names"):
            key = f"m{key}"
            return kind, key, window("m", key)
        if kind == "flag":
            ttl = rng.choice((1, 2, 5, 30, 60)) if clock == "grid" else rng.choice((0.25, 0.7, 1.5, 5, 29.9, 60))
            return kind, key and f"f{key}", ttl, rng.choice(REASONS)
        return kind, key and f"f{key}"

    for _ in range(steps):
        trace.step(now, *[op() for _ in range(rng.choice((1, 2, 3, 5, 8, 13)))])
        if clock == "grid":
            now += rng.choice((0, 0, 0.25, 0.75, 1, 1, 1.25, 4.75, 5, 5.25, 29, 30, 60))
        else:
            now += rng.choice((0, 0, rng.random() / 1000, rng.random(), 1, 7.3, rng.random() * 30, 60))
    return trace


def caller_only():
    trace = Trace("one key, several windows", "caller")
    trace.step(START, ("hit", "k", 600), ("add", "k", "a", 600))
    trace.step(START + 100, ("count", "k", 50), ("members", "k", 50), ("count", "k", 600), ("members", "k", 600))
    trace.step(START + 100, ("add", "k", "b", 200), ("hit", "k", 200))
    trace.step(START + 350, ("count", "k", 600), ("names", "k", 600))
    trace.step(START + 350, ("add", "k", "c", 10), ("hit", "k", 10), ("count", "k", 600), ("names", "k", 600))
    yield trace
    trace = Trace("one key for hits, members, and a flag", "caller")
    trace.step(START, ("hit", "k", 60), ("add", "k", "a", 60), ("flag", "k", 60, "block|x"))
    trace.step(START, ("count", "k", 60), ("members", "k", 60), ("reason", "k"), ("hit", "k", 60))
    yield trace


def main():
    traces = [*window_edges(), *same_moment(), *many_members(), *refreshed_member(), *nothing_there(),
              *shorter_look(), *shorter_count(), *zero_window(), *flag_pairs(), *flag_times(), *caller_only()]
    for clock, seeds in (("counters", 6), ("grid", 8), ("caller", 6)):
        traces += [random_trace(f"random {clock} {seed}", clock, f"{clock}{seed}", 50) for seed in range(seeds)]
    rng = random.Random("floats")
    floats = [0.0, 1.0, 0.1, 1e-4, 1e-5, 1.5e-7, 123456789.125, 1e15, 1e16, 1.5e16, 1e21, 1e22, 1e100, -1.5, START,
              START + 0.1, *[START + rng.random() * 1e6 for _ in range(200)]]
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "store-traces.json")
    with open(out, "w", encoding="ascii") as f:
        f.write('{"floats": ' + json.dumps([[x, str(x)] for x in floats]) + ',\n"traces": [\n')
        f.write(",\n".join(json.dumps(trace.data(), separators=(",", ":")) for trace in traces))
        f.write("\n]}\n")
    print(f"{len(traces)} traces, {sum(len(s['ops']) for t in traces for s in t.steps)} operations, "
          f"{os.path.getsize(out)} bytes")


if __name__ == "__main__":
    main()
