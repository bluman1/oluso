"""Suggest a policy's known_paths from access logs.

    python -m oluso paths learn access.log [more logs] --host shop.example.com

The suggestion holds each path that answered with anything but a 404, with IDs turned into {id}. A person reviews it
and puts it in the policy. Oluso never adds a path by itself while it runs, because whoever sends the requests could
then teach it theirs.
"""
from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set, Tuple

from .engine import _id_segment
from .replay import Entry, read_logs
from .request import canonical_path

# Browsers, phones, and crawlers ask for these on their own, whether or not the site has them.
BROWSER_PATHS = ("/favicon.ico", "/robots.txt", "/sitemap.xml", "/apple-touch-icon.png",
                 "/apple-touch-icon{variant}.png", "/.well-known/*")
MAX_NAMES = 20
WEEK = 7 * 86400  # less than this misses pages people visit once a week or less
_TEMPLATE_CHARACTERS = frozenset("{}*?#")  # a policy path can't hold these as themselves


@dataclass
class Learned:
    path: str
    requests: int = 0
    ips: Set[str] = field(default_factory=set)
    succeeded: bool = False  # it answered 2xx or 3xx at least once

    @property
    def addresses(self) -> int:
        return len(self.ips)


@dataclass
class Suggestion:
    paths: List[Learned]
    skipped: int  # different paths that can't be written in a policy
    not_found: int  # requests that answered 404


def _segment_shape(segment: str) -> str:
    found = _id_segment(segment)
    return segment if found is None else "{id}" + segment[len(found):]


def shape(path: str) -> str:
    """A path in canonical form, with each segment that looks like an ID as {id}."""
    return "/".join(_segment_shape(s) for s in canonical_path(path).split("/"))


def _name_segments(shapes: Iterable[str], max_names: int) -> Dict[str, str]:
    """Each shape, with {name} where more than max_names different names share one place, such as product or article
    names. The first segment stays as it is, because /{name} would cover every one-part path."""
    current: Dict[str, Tuple[str, ...]] = {s: tuple(s.split("/")[1:]) for s in shapes}
    for depth in range(1, max((len(parts) for parts in current.values()), default=0)):
        names = defaultdict(set)
        for parts in current.values():
            if len(parts) > depth and "{" not in parts[depth]:
                names[parts[:depth]].add(parts[depth])
        for s, parts in current.items():
            if len(parts) > depth and "{" not in parts[depth] and len(names[parts[:depth]]) > max_names:
                current[s] = parts[:depth] + ("{name}",) + parts[depth + 1:]
    return {s: "/" + "/".join(parts) for s, parts in current.items()}


def learn(entries: Iterable[Entry], host: str, max_names: int = MAX_NAMES) -> Suggestion:
    by_shape: Dict[str, Learned] = {}
    skipped, not_found = set(), 0
    for entry in entries:
        if entry.req.host != host or entry.status < 100:  # 0: the client left before an answer
            continue
        if entry.status == 404:
            not_found += 1
            continue
        path = entry.req.canonical_path
        if _TEMPLATE_CHARACTERS & set(path) or not path.isprintable() or canonical_path(path) != path:
            skipped.add(path)
            continue
        item = by_shape.setdefault(shape(path), Learned(""))
        item.requests += 1
        item.ips.add(entry.req.ip)
        item.succeeded |= 200 <= entry.status < 400
    merged: Dict[str, Learned] = {}
    for old, new in _name_segments(by_shape, max_names).items():
        item, part = merged.setdefault(new, Learned(new)), by_shape[old]
        item.requests += part.requests
        item.ips |= part.ips
        item.succeeded |= part.succeeded
    return Suggestion([merged[path] for path in sorted(merged)], len(skipped), not_found)


def add_options(parser) -> None:
    parser.add_argument("logs", nargs="+")
    parser.add_argument("--host", required=True, help="the site to list; nginx logs don't record it, so theirs are "
                                                      "taken as this host's")
    parser.add_argument("--format", choices=("auto", "caddy", "nginx"), default="auto")
    parser.add_argument("--max-names", type=int, default=MAX_NAMES,
                        help="more different names than this in one place become {name} (default %(default)s)")


def learn_command(args) -> int:
    """The policy field goes to standard output, and what to look at in it to standard error."""
    def note(text: str) -> None:
        print(text, file=sys.stderr)

    host = args.host.strip().lower().rstrip(".")
    if args.max_names < 1:
        raise ValueError("--max-names must be 1 or more")
    entries = read_logs(args.logs, fmt=args.format, host=host)
    found = learn(entries, host, args.max_names)
    if not found.paths:
        hosts = ", ".join(name or "(no host)" for name, _ in Counter(e.req.host for e in entries).most_common(5))
        note(f"no answered requests for {host}; the logs have: {hosts or 'no requests'}")
        return 1
    learned = [item.path for item in found.paths]
    added = [path for path in BROWSER_PATHS if path not in learned]
    json.dump({"known_paths": [{"hosts": [host], "paths": learned + added}]}, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")
    note(f"{len(learned)} paths on {host}. Delete the ones the site doesn't have, and add the ones nobody visited.")
    for item in found.paths:
        note(f"  {item.path}  requests: {item.requests}, addresses: {item.addresses}"
             + ("" if item.succeeded else ", never succeeded"))
    note(f"Added {len(added)} paths that browsers, phones, and crawlers ask for on their own.")
    if found.skipped:
        note(f"Left out {found.skipped} paths with characters a policy can't list, such as braces.")
    times = [e.ts for e in entries if e.req.host == host]
    span = max(times) - min(times)
    if span < WEEK:
        took = f"{span / 3600:.1f} hours" if span < 2 * 86400 else f"{span / 86400:.1f} days"
        note(f"warning: these logs cover {took} of {host}. Pages people visit less often are missing from so short "
             "a stretch, and Oluso would challenge everyone who asks for them. Learn from a week of logs or more.")
    if not found.not_found:
        note(f"warning: {host} has no 404 in these logs. If it answers 200 for paths it doesn't have, as many "
             "single-page apps do, the list holds whatever anyone asked for, so don't use known_paths there.")
    return 0
