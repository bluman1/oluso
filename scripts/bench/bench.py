"""Times Oluso's Python adapter with each store. run.sh runs it, and docs/benchmarks.md explains the numbers.

    python scripts/bench/bench.py workload FILE    writes the requests and the policy, which bench.mjs reads too
    python scripts/bench/bench.py run FILE         times them and prints a table

It needs the redis package and redis-server for the Redis rows, and leaves those rows out without them."""
from __future__ import annotations

import io
import json
import math
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlencode

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from oluso.contrib.common import Runtime  # noqa: E402
from oluso.contrib.wsgi import OlusoWSGI  # noqa: E402
from oluso.templates import template  # noqa: E402

CLIENTS = 5000  # addresses, each with its own account and session
WARM_UP = 600  # seconds on the clock the engine sees: the policy's longest site-wide window
FAIL_EVERY = 19  # one sign-in in this many gets a 401
JSON_BYTES = 100 * 1024
HOST = "shop.example.com"
WORDS = ("soft cotton shirt with a round neck and short sleeves made for warm days it keeps its shape after many "
         "washes and comes in blue green and grey").split()


# The requests


def browser(version: int) -> dict:
    """What Chrome sends with a fetch from the site's own page."""
    return {
        "user-agent": f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
                      f"Chrome/{version}.0.0.0 Safari/537.36",
        "accept": "application/json, text/plain, */*", "accept-language": "en-US,en;q=0.9",
        "accept-encoding": "gzip, deflate, br, zstd",
        "sec-ch-ua": f'"Chromium";v="{version}", "Not:A-Brand";v="24", "Google Chrome";v="{version}"',
        "sec-ch-ua-mobile": "?0", "sec-ch-ua-platform": '"Windows"',
        "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "sec-fetch-dest": "empty"}


def product_list(number: int) -> str:
    """JSON_BYTES of JSON: 100 products with seven fields each."""
    def text(seed: int, length: int) -> str:
        words = (WORDS[(seed + i * 5) % len(WORDS)] for i in range(length))
        return " ".join(words)[:length]

    products = [{"sku": f"SKU-{number:02d}-{i:04d}", "name": text(i, 24), "price": 1999 + i, "stock": i % 50,
                 "colour": WORDS[-1], "active": True, "description": ""} for i in range(100)]
    spare = JSON_BYTES - len(json.dumps({"products": products}))
    for i, product in enumerate(products):
        product["description"] = text(number + i, spare // 100 + (i < spare % 100))
    body = json.dumps({"products": products})
    assert len(body) == JSON_BYTES
    return body


def workload() -> dict:
    """The policy, and for each kind of request, one from each client, how many the site gets a second on the clock the
    engine sees, and how many to time."""
    policy = dict(template("store"), mode="enforce")
    kinds = {
        "Sign-in POST": {"bodies": [json.dumps({"email": f"shopper{n}@example.com", "password": f"blue-kettle-{n}"})
                                    for n in range(CLIENTS)], "fails": True, "per_second": 10,
                         "measured": 10_000, "requests": []},
        "Search GET": {"bodies": [], "fails": False, "per_second": 10, "measured": 10_000, "requests": []},
        "100 KB JSON POST": {"bodies": [product_list(n) for n in range(16)], "fails": False, "per_second": 1,
                             "measured": 2000, "requests": []},
    }
    for n in range(CLIENTS):
        # 198.18.0.0/15 is set aside for benchmarks.
        client = {"ip": f"198.18.{n // 250}.{n % 250 + 1}", "headers": {"host": HOST, **browser(152 + n % 8)}}
        cookie = {"cookie": f"sessionid=bench{n:027d}"}
        for name, method, path, query, body in (
                ("Sign-in POST", "POST", "/login", "", n),
                ("Search GET", "GET", "/search", urlencode({"q": f"{WORDS[n % 10]} shirt", "page": n % 5 + 1}), None),
                ("100 KB JSON POST", "POST", "/api/products", "", n % 16)):
            headers = dict(client["headers"])
            if name != "Sign-in POST":
                headers.update(cookie)
            if body is not None:
                headers.update({"content-type": "application/json",
                                "content-length": str(len(kinds[name]["bodies"][body]))})
            kinds[name]["requests"].append({"method": method, "path": path, "query": query, "ip": client["ip"],
                                            "headers": headers, "body": body})
    for kind in kinds.values():
        kind["warm_up"] = WARM_UP * kind["per_second"]
    return {"policy": policy, "fail_every": FAIL_EVERY, "kinds": kinds}


# The timing


def percentile(times: list, share: float) -> float:
    """The nearest-rank percentile of a sorted list."""
    return times[math.ceil(share * len(times)) - 1]


def environ_for(request: dict, body: bytes) -> dict:
    """What a WSGI server hands the app for the request."""
    environ = {"REQUEST_METHOD": request["method"], "SCRIPT_NAME": "", "PATH_INFO": request["path"],
               "QUERY_STRING": request["query"], "REMOTE_ADDR": request["ip"], "wsgi.url_scheme": "https",
               "wsgi.input": io.BytesIO(body)}
    for name, value in request["headers"].items():
        key = name.upper().replace("-", "_")
        environ[key if key in ("CONTENT_TYPE", "CONTENT_LENGTH") else "HTTP_" + key] = value
    return environ


def measure(work: dict, kind: dict, policy_path: str, store: str) -> tuple:
    """Milliseconds until the app runs, and in all, for each measured request."""
    index = 0
    started = time.time()
    runtime = Runtime({"POLICY": policy_path, "STORE": store, "TARGET_SALT": "bench", "FAIL_OPEN": False,
                       "CHALLENGE_SECRET": "a secret for benchmarks"},
                      clock=lambda: started + index / kind["per_second"])
    reached = 0
    status = ""

    def app(environ, start_response):
        nonlocal reached
        reached = time.perf_counter_ns()
        decision = environ["oluso.decision"]
        assert decision.verdict == "allow" and decision.score == 0, decision
        start_response(status, [("Content-Type", "text/plain")])
        return [b"ok"]

    guarded = OlusoWSGI(app, {}, runtime=runtime)
    bodies = [body.encode() for body in kind["bodies"]]
    before, whole = [], []
    for index in range(kind["warm_up"] + kind["measured"]):
        request = kind["requests"][index % len(kind["requests"])]
        environ = environ_for(request, b"" if request["body"] is None else bodies[request["body"]])
        status = "401 Unauthorized" if kind["fails"] and index % work["fail_every"] == 0 else "200 OK"
        start = time.perf_counter_ns()
        response = guarded(environ, lambda *args: None)
        if reached < start:
            raise RuntimeError(f"Oluso stopped request {index}, so the workload isn't ordinary traffic")
        for _ in response:
            pass
        response.close()  # the server calls this once the response is sent, and Oluso records the outcome then
        end = time.perf_counter_ns()
        if index >= kind["warm_up"]:
            before.append((reached - start) / 1e6)
            whole.append((end - start) / 1e6)
    return before, whole


def start_redis(folder: str):
    """A redis-server of our own on a free port, and its address. None without redis-server or the redis package."""
    try:
        import redis
    except ImportError:
        return None, None
    if not shutil.which("redis-server"):
        return None, None
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    process = subprocess.Popen(["redis-server", "--port", str(port), "--bind", "127.0.0.1", "--save", "",
                                "--appendonly", "no", "--dir", folder], stdout=subprocess.DEVNULL)
    client = redis.Redis(port=port)
    for _ in range(500):
        try:
            client.ping()
            return process, f"redis://127.0.0.1:{port}/"
        except redis.ConnectionError:
            time.sleep(0.01)
    process.kill()
    raise RuntimeError("redis-server didn't start")


def run(path: str) -> None:
    with open(path, encoding="utf-8") as f:
        work = json.load(f)
    folder = tempfile.mkdtemp(prefix="oluso-bench-")
    process = None
    try:
        policy_path = os.path.join(folder, "policy.json")
        with open(policy_path, "w", encoding="utf-8") as f:
            json.dump(work["policy"], f)
        process, redis_url = start_redis(folder)
        print("| Store | Request | Before the app, p50 | p50 | p95 | p99 | Requests per second |")
        print("|---|---|---|---|---|---|---|")
        for store in ("MemoryStore", "SQLiteStore", "RedisStore"):
            if store == "RedisStore" and redis_url is None:
                continue
            for number, (name, kind) in enumerate(work["kinds"].items()):
                # A fresh store for each row.
                url = {"MemoryStore": "memory", "SQLiteStore": f"sqlite://{folder}/{number}.db",
                       "RedisStore": f"{redis_url}{number}"}[store]
                before, whole = measure(work, kind, policy_path, url)
                rate = 1000 * len(whole) / sum(whole)
                before.sort()
                whole.sort()
                cells = [percentile(before, 0.5), *(percentile(whole, p) for p in (0.5, 0.95, 0.99))]
                print(f"| `{store}` | {name} | " + " | ".join(f"{ms:.2f} ms" for ms in cells) + f" | {rate:,.0f} |",
                      flush=True)
    finally:
        if process is not None:
            process.terminate()
            process.wait()
        shutil.rmtree(folder, ignore_errors=True)


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("workload", "run"):
        sys.exit(__doc__)
    if sys.argv[1] == "workload":
        with open(sys.argv[2], "w", encoding="utf-8") as out:
            json.dump(workload(), out)
    else:
        run(sys.argv[2])
