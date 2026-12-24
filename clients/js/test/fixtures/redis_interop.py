"""Runs store operations through Python's own RedisStore and redis-py, for the JavaScript interop tests. Reads
{"url", "prefix", "hex", "steps": [{"now", "ops"}]} on stdin and writes the results of each step. hex is what follows
the time in a hit's name, so both languages can be made to write the same member."""
import json
import os
import sys
import types

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), *[os.pardir] * 4))
sys.path.insert(0, ROOT)
import redis  # noqa: E402
import oluso.store  # noqa: E402

METHODS = {"hit": "hit", "count": "count", "add": "add_member", "members": "members", "names": "member_names",
           "flag": "flag", "reason": "flag_reason"}


def main():
    job = json.load(sys.stdin)
    if job.get("hex"):
        fixed = types.SimpleNamespace(hex=job["hex"] + "0" * 24)
        oluso.store.uuid = types.SimpleNamespace(uuid4=lambda: fixed)
    store = oluso.store.RedisStore(redis.Redis.from_url(job["url"]), job["prefix"])
    json.dump([[getattr(store, METHODS[op])(*args, float(step["now"])) for op, *args in step["ops"]]
               for step in job["steps"]], sys.stdout)


if __name__ == "__main__":
    main()
