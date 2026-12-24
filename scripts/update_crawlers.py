#!/usr/bin/env python3
"""Refresh oluso/rulepacks/crawlers.json from the address lists that crawler operators publish.

    python3 scripts/update_crawlers.py             download each list and rewrite the file
    python3 scripts/update_crawlers.py --from DIR  build from lists already saved in DIR as <name>.json

Every list is checked the way the rule pack loader checks it: public networks only, none wider than /16 (IPv4)
or /32 (IPv6), and at most 5,000 per crawler. A list that can't be downloaded or fails a check keeps the crawler's
entry from the current file, so one bad answer can't drop a crawler. The script then exits with status 1.

It uses only the standard library and never runs what it downloads; the lists are read as JSON data.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.request
from typing import Dict, List, Tuple, Union

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from oluso.rulepack import MAX_CRAWLER_NETWORKS, RulepackError, crawler_network, load_rulepack  # noqa: E402

OUTPUT = os.path.join(ROOT, "oluso", "rulepacks", "crawlers.json")
MAX_BYTES = 2_000_000
DESCRIPTION = ("Networks that search and AI crawler operators publish for their crawlers. Written by "
               "scripts/update_crawlers.py: change that script, not this file.")

# Name, the user agent words that name the crawler, and the list its operator publishes.
CRAWLERS = (
    ("googlebot", ("googlebot", "googleother", "google-inspectiontool", "storebot-google"),
     "https://developers.google.com/static/search/apis/ipranges/googlebot.json"),
    ("bingbot", ("bingbot",), "https://www.bing.com/toolbox/bingbot.json"),
    ("applebot", ("applebot",), "https://search.developer.apple.com/applebot.json"),
    ("gptbot", ("gptbot",), "https://openai.com/gptbot.json"),
    ("oai-searchbot", ("oai-searchbot",), "https://openai.com/searchbot.json"),
    ("duckduckbot", ("duckduckbot",), "https://duckduckgo.com/duckduckbot.json"),
)

Raw = Dict[str, Union[bytes, Exception]]


def fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "oluso-update-crawlers",
                                                   "Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=20) as response:  # https only: every URL above is https
        if response.status != 200:
            raise ValueError(f"HTTP {response.status}")
        data = response.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("the list is over 2 MB")
    return data


def download_all() -> Raw:
    raw: Raw = {}
    for name, _, url in CRAWLERS:
        try:
            raw[name] = fetch(url)
        except Exception as exc:  # one list failing mustn't stop the others
            raw[name] = exc
    return raw


def read_saved(folder: str) -> Raw:
    raw: Raw = {}
    for name, _, _ in CRAWLERS:
        path = os.path.join(folder, f"{name}.json")
        if os.path.isfile(path):
            with open(path, "rb") as fh:
                raw[name] = fh.read(MAX_BYTES + 1)
    return raw


def parse(data: bytes, name: str) -> Tuple[List[str], str]:
    """The networks in one published list, in its own order, and the time it says it was made."""
    if len(data) > MAX_BYTES:
        raise ValueError("the list is over 2 MB")
    doc = json.loads(data)
    prefixes = doc.get("prefixes") if isinstance(doc, dict) else None
    if not isinstance(prefixes, list) or not prefixes:
        raise ValueError("no prefixes in the list")
    if len(prefixes) > MAX_CRAWLER_NETWORKS:
        raise ValueError(f"more than {MAX_CRAWLER_NETWORKS} networks")
    networks = []
    for entry in prefixes:
        value = (entry.get("ipv4Prefix") or entry.get("ipv6Prefix")) if isinstance(entry, dict) else None
        networks.append(str(crawler_network(value, name)))
    published = doc.get("creationTime", "")
    return list(dict.fromkeys(networks)), published if isinstance(published, str) else ""


def build(raw: Raw, previous: dict, today: str = "") -> Tuple[dict, List[str]]:
    """The new file's contents, and a line for each crawler whose list couldn't be used. A list read today gets
    today's date as checked; an entry kept from before keeps its own date, so check can say it is getting old."""
    today = today or time.strftime("%Y-%m-%d", time.gmtime())
    before = {c.get("name"): c for c in previous.get("verified_crawlers", []) if isinstance(c, dict)}
    crawlers, problems = [], []
    for name, markers, url in CRAWLERS:
        entry = None
        data = raw.get(name)
        try:
            if data is None:
                raise ValueError("no list")
            if isinstance(data, Exception):
                raise data
            networks, published = parse(data, name)
            entry = {"name": name, "markers": list(markers), "source": url, "published": published,
                     "checked": today, "networks": networks}
        except (ValueError, RulepackError, OSError) as exc:
            problems.append(f"{name}: {exc}; kept the current entry" if name in before else f"{name}: {exc}")
            if name in before:
                entry = dict(before[name], markers=list(markers))
        if entry is not None:
            crawlers.append(entry)
    return {"description": DESCRIPTION, "verified_crawlers": crawlers}, problems


def render(pack: dict) -> str:
    return json.dumps(pack, indent=2, ensure_ascii=False) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--from", dest="folder", help="build from lists saved in this folder as <name>.json")
    parser.add_argument("--output", default=OUTPUT, help="the file to write (default: the shipped crawlers.json)")
    args = parser.parse_args(argv)
    previous = {}
    if os.path.exists(args.output):
        with open(args.output, encoding="utf-8") as fh:
            previous = json.load(fh)
    raw = read_saved(args.folder) if args.folder else download_all()
    pack, problems = build(raw, previous)
    load_rulepack(dict(pack, name="check", version="0"))  # refuse to write anything the loader would refuse
    temp = args.output + ".tmp"
    with open(temp, "w", encoding="utf-8") as fh:
        fh.write(render(pack))
    os.replace(temp, args.output)
    for crawler in pack["verified_crawlers"]:
        print(f"{crawler['name']}: {len(crawler['networks'])} networks, published {crawler.get('published') or '?'}")
    for problem in problems:
        print(f"warning: {problem}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
