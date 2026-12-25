"""Builds and decides a fixed set of requests with one copy of the oluso package, for check.py to compare two copies.

    python3 -I scripts/guard/replay.py build CODE CORPUS OUT PACK [PACK ...]
    python3 -I scripts/guard/replay.py decide CODE REQUESTS PACK [PACK ...]

CODE is a folder that holds an oluso package, and each PACK a shipped pack's name, such as community or
incidents/2026-12. build writes the requests to OUT: real traffic from CORPUS (scripts/guard/corpus.json) and the
shared rules' passes examples, and attacks made from every entry in the pack's lists and the rules' stops examples.
decide prints, for each pack and request, the verdict's rank, the score, and the signals, and lists the shared rules
whose own examples fail. Each request gets an engine of its own, so only what one request carries moves its verdict.

check.py runs this file from main: the code it imports is main's, and only the rule packs in CODE come from the pull
request. It builds the requests from main's packs, so an entry the pull request removes shows up as an attack that
gets through."""
from __future__ import annotations

import json
import sys
from urllib.parse import quote

RANK = {"allow": 0, "challenge": 1, "hold": 2, "block": 3}
HOST = "app.example.com"
ADDRESS = "203.0.113.50"
CLOCK = 1_800_000_000.0
PLATFORMS = {
    "Windows": "Windows NT 10.0; Win64; x64", "macOS": "Macintosh; Intel Mac OS X 10_15_7", "Linux": "X11; Linux x86_64",
    "Android": "Linux; Android 10; K", "ChromeOS": "X11; CrOS x86_64 14541.0.0",
}


def policy() -> dict:
    """Routes for the places the checks look: pages, a sign-up, and an action whose server fetches the URLs it's sent."""
    return {
        "version": "guard-1",
        "mode": "enforce",
        "routes": [
            {"name": "sign-up", "path_prefix": "/signup", "action": "signup", "methods": ["POST"]},
            {"name": "webhooks", "path_prefix": "/integrations/webhooks", "action": "outbound", "methods": ["POST"]},
        ],
        "actions": {"default": {"limits": []}, "signup": {"limits": []},
                    "outbound": {"limits": [], "fetches_urls": True}},
    }


def chrome(version: int, platform: str, mobile: bool = False) -> dict:
    tail = " Mobile Safari/537.36" if mobile else " Safari/537.36"
    return {
        "user-agent": f"Mozilla/5.0 ({PLATFORMS[platform]}) AppleWebKit/537.36 (KHTML, like Gecko) "
                      f"Chrome/{version}.0.0.0{tail}",
        "sec-ch-ua": f'"Chromium";v="{version}", "Not.A/Brand";v="24", "Google Chrome";v="{version}"',
        "sec-ch-ua-mobile": "?1" if mobile else "?0", "sec-ch-ua-platform": f'"{platform}"',
        "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "accept-language": "en-US,en;q=0.9", "accept-encoding": "gzip, deflate, br, zstd",
        "sec-fetch-site": "none", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document", "sec-fetch-user": "?1",
        "upgrade-insecure-requests": "1",
    }


def browser(entry: dict) -> dict:
    """The headers one of the corpus's browsers sends for a page."""
    kind = entry["browser"]
    if kind == "chrome":
        return chrome(entry["version"], entry["platform"], entry.get("mobile", False))
    if kind == "edge":
        version = entry["version"]
        headers = chrome(version, entry["platform"])
        headers["user-agent"] += f" Edg/{version}.0.0.0"
        headers["sec-ch-ua"] = f'"Microsoft Edge";v="{version}", "Chromium";v="{version}", "Not.A/Brand";v="24"'
        return headers
    headers = {"user-agent": entry["user_agent"], "accept": "text/html,application/xhtml+xml,*/*;q=0.8",
               "accept-language": "en-GB,en;q=0.9", "accept-encoding": "gzip, deflate, br",
               "sec-fetch-site": "none", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document"}
    if kind == "firefox":
        headers["sec-fetch-user"] = "?1"
    return headers


def sent(headers: dict) -> dict:
    """The same browser's headers for a fetch from the site's own page."""
    return dict(headers, **{"content-type": "application/json", "accept": "application/json",
                            "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "sec-fetch-dest": "empty",
                            "origin": f"https://{HOST}"})


def request(method: str, path: str, headers: dict, **fields) -> dict:
    return dict({"method": method, "host": HOST, "path": path, "headers": headers, "ip": ADDRESS}, **fields)


def benign(corpus: dict) -> list:
    """Real traffic: each browser on two pages, each path, sign-ups at each mail provider, each home or mobile network,
    plain text in a search and a review, webhooks to well-known hosts, and a page and a fetch with each set of the
    other headers that browsers, apps, and proxies send."""
    out = []
    first = browser(corpus["browsers"][0])
    for i, entry in enumerate(corpus["browsers"]):
        out.append((f"browser {i}", request("GET", "/", browser(entry))))
        out.append((f"browser {i} on a product", request("GET", "/products/blue-shirt", browser(entry))))
    for i, path in enumerate(corpus["paths"]):
        page, _, query = path.partition("?")
        out.append((f"path {i}", request("GET", page, first, query=query)))
    for i, domain in enumerate(corpus["mail_domains"]):
        out.append((f"mail {i}", request("POST", "/signup", sent(first),
                                         body=json.dumps({"email": f"sam.lee@{domain}", "name": "Sam Lee"}))))
    for asn in corpus["networks"]:
        out.append((f"network {asn}", request("GET", "/", first, asn=asn)))
    for i, text in enumerate(corpus["texts"]):
        out.append((f"text {i} in a search", request("GET", "/search", first, query="q=" + quote(text))))
        out.append((f"text {i} in a review", request("POST", "/reviews", sent(first),
                                                     body=json.dumps({"review": text, "rating": 4}))))
    for i, host in enumerate(corpus["hosts"]):
        out.append((f"host {i}", request("POST", "/integrations/webhooks", sent(first),
                                         body=json.dumps({"url": f"https://{host}/hooks/orders"}))))
    for i, extra in enumerate(corpus["headers"]):
        out.append((f"headers {i} on a page", request("GET", "/products/blue-shirt", dict(first, **extra))))
        out.append((f"headers {i} on a fetch", request("POST", "/reviews", dict(sent(first), **extra),
                                                       body=json.dumps({"review": "Great", "rating": 5}))))
    return out


def attacks(pack, first: dict) -> list:
    """A request for each entry in the pack's lists."""
    out = []

    def page(name: str, **fields) -> None:
        out.append((name, request("GET", fields.pop("path", "/"), fields.pop("headers", first), **fields)))

    def hook(name: str, url: str) -> None:
        out.append((name, request("POST", "/integrations/webhooks", sent(first), body=json.dumps({"url": url}))))

    for entry in pack.scanner_paths:
        page(f"scanner path {entry}", path=entry if entry.startswith("/") else "/" + entry)
    for entry in sorted(pack.bad_user_agents):
        page(f"bad user agent {entry}", headers={"user-agent": entry})
    for entry in pack.bad_user_agent_markers:
        page(f"bad user agent marker {entry}", headers={"user-agent": f"Mozilla/5.0 (compatible; {entry})"})
    for entry in pack.scanner_user_agent_markers:
        page(f"scanner user agent marker {entry}", headers={"user-agent": f"Mozilla/5.0 (compatible; {entry})"})
    for name, value in pack.tool_headers:
        page(f"tool header {name} {value}".rstrip(), headers=dict(first, **{name: value or "1"}))
    for entry in pack.automation_markers:
        page(f"automation marker {entry}", headers=dict(first, **{"user-agent": first["user-agent"] + " " + entry}))
    for entry in pack.tool_user_agent_prefixes:
        page(f"tool prefix {entry}", headers={"user-agent": entry + "1.0"})
    for name, version in sorted(pack.min_browser_versions.items()):
        if name == "chrome":
            page("old chrome", headers=chrome(version - 1, "Windows"))
        elif name == "firefox":
            agent = (f"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{version - 1}.0) Gecko/20100101 "
                     f"Firefox/{version - 1}.0")
            page("old firefox", headers=browser({"browser": "firefox", "user_agent": agent}))
    for asn in sorted(pack.datacenter_asns):
        page(f"hosting network {asn}", asn=asn)
    for entry in pack.blocked_networks:
        network = entry.network
        page(f"blocked network {network}", ip=str(network[1] if network.num_addresses > 2 else network[0]))
    for entry in sorted(pack.tor_exit_ips):
        page(f"tor exit {entry}", ip=entry)
    for entry in pack.injection_markers:
        page(f"injection marker {entry}", path="/search", query="q=" + quote(entry))
    for entry in pack.header_markers:
        page(f"header marker {entry}", headers=dict(first, **{"x-forwarded-host": entry}))
    for entry in pack.oob_domains:
        hook(f"callback domain {entry}", f"http://a1b2c3.{entry.lstrip('.')}/x")
    for entry in sorted(pack.internal_hostnames):
        hook(f"internal host {entry}", f"http://{entry}/latest/meta-data/")
    for entry in pack.internal_host_suffixes:
        hook(f"internal suffix {entry}", f"http://service.{entry.lstrip('.')}/")
    for entry in pack.wildcard_dns_suffixes:
        hook(f"wildcard dns {entry}", f"http://169.254.169.254.{entry.lstrip('.')}/")
    for entry in pack.open_redirectors:
        hook(f"open redirector {entry}", f"https://{entry}/?url=http://169.254.169.254/")
    return out


def load(name: str):
    from oluso.rulepack import load_rulepack
    return load_rulepack({"name": "guard", "version": "1", "extends": f"oluso:{name}"})


def build(corpus_path: str, out_path: str, names: list) -> None:
    with open(corpus_path, encoding="utf-8") as fh:
        corpus = json.load(fh)
    first = browser(corpus["browsers"][0])
    built = {}
    for name in names:
        pack = load(name)
        stops = [(f"rule {r.id} stops {i}", e) for r in pack.rules for i, e in enumerate(r.examples("stops"))]
        passes = [(f"rule {r.id} passes {i}", e) for r in pack.rules for i, e in enumerate(r.examples("passes"))]
        built[name] = {"benign": benign(corpus) + passes, "attack": attacks(pack, first) + stops}
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(built, fh)


def decide(requests_path: str, names: list) -> dict:
    from oluso.customize import example_request, run_examples
    from oluso.engine import Engine
    from oluso.policy import load_policy
    from oluso.store import MemoryStore

    with open(requests_path, encoding="utf-8") as fh:
        built = json.load(fh)
    judge = load_policy(policy())
    out = {}
    for name in names:
        try:
            pack = load(name)
        except Exception as exc:  # the pull request's pack doesn't load; check.py reports it
            out[name] = {"error": str(exc)[:300]}
            continue
        result = {}
        for group, requests in built.get(name, {}).items():
            result[group] = {}
            for rid, example in requests:
                d = Engine(judge, pack, store=MemoryStore(), clock=lambda: CLOCK).decide(example_request(example))
                result[group][rid] = [RANK[d.verdict], d.score, sorted({s.key for s in d.signals})]
        result["failing_examples"] = sorted(f"{item['rule']} {item['example']}" for item in run_examples(pack)["failed"])
        out[name] = result
    return out


def main(argv: list) -> int:
    mode, code = argv[0], argv[1]
    sys.path.insert(0, code)
    import oluso

    if not oluso.__file__.startswith(code):
        raise SystemExit(f"imported oluso from {oluso.__file__}, not from {code}")
    if mode == "build":
        build(argv[2], argv[3], argv[4:])
    elif mode == "decide":
        json.dump(decide(argv[2], argv[3:]), sys.stdout, sort_keys=True)
    else:
        raise SystemExit(__doc__)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
