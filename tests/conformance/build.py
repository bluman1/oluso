"""Records what the Python engine decides, for the JavaScript engine to be held to.

    python -m tests.conformance.build                      rebuild every file in tests/conformance/vectors
    python -m tests.conformance.build --check              say which files would change, and change nothing
    python -m tests.conformance.build --show flags decoy   print one vector in full

README.md describes the files.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Dict, List, Optional

from . import captured, scenarios, traffic
from .record import loads, play

VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors")
FORMAT = 1
WORTH_SHARING = 24  # characters; a reference takes about 10
_text = json.JSONEncoder(ensure_ascii=False, separators=(",", ":")).encode


class _Sharer:
    """Writes each value that a file repeats once, in shared, with {"$": index} wherever it was."""

    def __init__(self, vectors: list):
        self.counts: Dict[str, int] = {}
        self.places: Dict[str, int] = {}
        self.shared: list = []
        self._count(vectors)

    def _count(self, value) -> None:
        if not isinstance(value, (str, list, dict)):
            return
        text = _text(value)
        if len(text) < WORTH_SHARING:
            return
        self.counts[text] = self.counts.get(text, 0) + 1
        if self.counts[text] == 1 and not isinstance(value, str):
            for item in value.values() if isinstance(value, dict) else value:
                self._count(item)

    def write(self, value):
        if not isinstance(value, (str, list, dict)):
            return value
        text = _text(value)
        if self.counts.get(text, 0) < 2:
            return self._inside(value)
        if text not in self.places:
            inside = self._inside(value)
            self.places[text] = len(self.shared)
            self.shared.append(inside)
        return {"$": self.places[text]}

    def _inside(self, value):
        if isinstance(value, dict):
            if set(value) == {"$"}:
                raise ValueError('a value that is {"$": ...} reads as a reference')
            return {k: self.write(v) for k, v in value.items()}
        return [self.write(v) for v in value] if isinstance(value, list) else value


def expand(data: dict) -> List[dict]:
    """A file's vectors, with every shared value back in its place."""
    shared: list = []

    def full(value):
        if isinstance(value, dict):
            return shared[value["$"]] if set(value) == {"$"} else {k: full(v) for k, v in value.items()}
        return [full(v) for v in value] if isinstance(value, list) else value
    for item in data["shared"]:
        shared.append(full(item))
    return full(data["vectors"])


def render(group: str, vectors: List[dict]) -> str:
    """A file's text: one line for each shared value and each step, so a diff shows which steps changed."""
    sharer = _Sharer(vectors)
    lines = []
    for vector in vectors:
        head = {k: sharer.write(v) for k, v in vector.items() if k != "steps"}
        if "steps" not in vector:
            lines.append(_text(head))
            continue
        steps = ",\n".join(_text(sharer.write(step)) for step in vector["steps"])
        lines.append(_text(head)[:-1] + ',"steps":[\n' + steps + "\n]}")
    shared = ",\n".join(_text(item) for item in sharer.shared)
    return (f'{{"format":{FORMAT},"group":{_text(group)},\n"shared":[\n{shared}\n],\n"vectors":[\n' + ",\n".join(lines)
            + "\n]}\n")


def vectors(skipped: Optional[Dict[str, int]] = None) -> Dict[str, List[dict]]:
    """Every group of vectors, made afresh from the Python engine."""
    found = {name: [play(s) for s in group] for name, group in scenarios.groups().items()}
    found["loading"] = [{**item, "expect": loads(item["kind"], item["data"])} for item in scenarios.loading()]
    found.update({f"tests-{name.replace('_', '-')}": [play(s) for s in group]
                  for name, group in captured.scenarios(skipped).items()})
    found.update({f"traffic-{name}": [play(s) for s in group] for name, group in traffic.groups().items()})
    return found


def files(made: Dict[str, List[dict]]) -> Dict[str, str]:
    return {f"{name}.json": render(name, group) for name, group in made.items()}


def on_disk() -> Dict[str, str]:
    found = {}
    for name in sorted(os.listdir(VECTORS)) if os.path.isdir(VECTORS) else []:
        if name.endswith(".json"):
            with open(os.path.join(VECTORS, name), encoding="utf-8") as fh:
                found[name] = fh.read()
    return found


def first_difference(old: str, new: str) -> str:
    """Where two versions of a file part ways: the vector, the step, and what Python did before and does now."""
    before, after = expand(json.loads(old)), expand(json.loads(new))
    for index, vector in enumerate(after):
        if index >= len(before):
            return f"the vector {vector.get('name', index)} is new"
        was = before[index]
        if was == vector:
            continue
        name = f"vector {vector.get('name', index)}"
        if was.get("name") != vector.get("name"):
            return f"{name} is where {was.get('name', index)} was"
        for number, (a, b) in enumerate(zip(was.get("steps", []), vector.get("steps", []))):
            if a != b:
                keys = [k for k in {**a, **b} if a.get(k) != b.get(k)]
                return f"{name}, step {number}: " + "; ".join(
                    f"{k} was {_text(a.get(k))[:600]} and is now {_text(b.get(k))[:600]}" for k in keys)
        return f"{name}: its engines, its steps, or its result changed"
    return "fewer vectors than before" if len(before) > len(after) else "only the layout of the file changed"


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tests.conformance.build", description=__doc__.split("\n")[0])
    parser.add_argument("--check", action="store_true", help="say what would change, and change nothing")
    parser.add_argument("--show", nargs=2, metavar=("GROUP", "VECTOR"), help="print one vector from the files in full")
    args = parser.parse_args(argv)
    old = on_disk()
    if args.show:
        group, name = args.show
        if f"{group}.json" not in old:
            parser.error(f"no group {group}; there are {', '.join(n[:-5] for n in old)}")
        found = [v for v in expand(json.loads(old[f"{group}.json"])) if v.get("name") == name]
        if not found:
            parser.error(f"no vector {name} in {group}")
        print(json.dumps(found[0], indent=1, ensure_ascii=False))
        return 0
    skipped: Dict[str, int] = {}
    made = vectors(skipped)
    new = files(made)
    changed = [name for name in sorted({*old, *new}) if old.get(name) != new.get(name)]
    if not args.check:
        os.makedirs(VECTORS, exist_ok=True)
        for name in changed:
            path = os.path.join(VECTORS, name)
            if name in new:
                with open(path, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(new[name])
            else:
                os.remove(path)
    for name, group in made.items():
        print(f"{name:26} {len(group):4} vectors {sum(len(v.get('steps', [1])) for v in group):6} steps "
              f"{len(new[name + '.json'].encode()) // 1024:6} KB")
    print(f"{'total':26} {sum(len(g) for g in made.values()):4} vectors "
          f"{sum(len(v.get('steps', [1])) for g in made.values() for v in g):6} steps "
          f"{sum(len(t.encode()) for t in new.values()) // 1024:6} KB")
    for reason, count in sorted(skipped.items()):
        print(f"left out of the captured tests: {count} for {reason}")
    print(("would change: " if args.check else "changed: ") + (", ".join(changed) or "nothing"))
    return 1 if args.check and changed else 0


if __name__ == "__main__":
    sys.exit(main())
