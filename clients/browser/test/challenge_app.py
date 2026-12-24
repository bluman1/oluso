"""An app behind OlusoWSGI whose policy challenges, for the browser and mobile clients' tests.

Run it from the repository's root, so it can import oluso: python clients/browser/test/challenge_app.py
It prints its address, then serves until it's stopped.

/busy  allows one request a minute, then asks for a proof of work that solving lifts
/slow  allows one request a minute, then answers a plain 429
Both answer with the method and body they got.

With --provider, a stand-in challenge provider takes the puzzle's place, which takes the proof it handed out.
"""
import json
import logging
import os
import sys
import tempfile
from wsgiref.simple_server import WSGIRequestHandler, make_server

sys.path.insert(0, os.getcwd())

from oluso.contrib.wsgi import OlusoWSGI  # noqa: E402
from oluso.providers import Provider, Result  # noqa: E402

LIMIT = {"by": "ip", "max": 1, "window": 60, "verdict": "challenge"}
POLICY = {
    "version": "client-test", "mode": "enforce", "challenge": {"difficulty": 10, "max_uses": 3},
    "routes": [{"name": "busy", "path_prefix": "/busy", "action": "busy"},
               {"name": "slow", "path_prefix": "/slow", "action": "slow"}],
    "actions": {
        "default": {"challenge_at": 1000, "block_at": 1000},
        "busy": {"challenge_at": 1000, "block_at": 1000, "limits": [dict(LIMIT, name="busy-ip", passable=True)]},
        "slow": {"challenge_at": 1000, "block_at": 1000, "limits": [dict(LIMIT, name="slow-ip")]},
    },
}


class TestProvider(Provider):
    name = "test"
    script = "https://provider.example/widget.js"

    def options(self, config, binding):
        return {"proof": binding}

    def verify(self, token, request, expected):
        return Result(token == expected.binding, "wrong proof")


class Quiet(WSGIRequestHandler):
    def log_message(self, *args):
        pass


def app(environ, start_response):
    body = environ["wsgi.input"].read(int(environ.get("CONTENT_LENGTH") or 0)).decode()
    start_response("200 OK", [("Content-Type", "application/json")])
    return [json.dumps({"method": environ["REQUEST_METHOD"], "body": body}).encode()]


def main():
    settings = {"CHALLENGE_SECRET": "a test secret that is long enough", "LOG_EVENTS": False, "STORE": "memory"}
    if "--provider" in sys.argv[1:]:
        POLICY["challenge"]["provider"] = {"name": "test", "site_key": "test", "hosts": ["127.0.0.1"]}
        settings.update(CHALLENGE_PROVIDERS=[TestProvider], PROVIDER_SECRETS={"test": "test"})
        logging.getLogger("oluso").addHandler(logging.NullHandler())  # a refusal is part of the test
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "policy.json")
        with open(path, "w") as fh:
            json.dump(POLICY, fh)
        guarded = OlusoWSGI(app, dict(settings, POLICY=path))
        with make_server("127.0.0.1", 0, guarded, handler_class=Quiet) as server:
            print(f"http://127.0.0.1:{server.server_port}", flush=True)
            server.serve_forever()


if __name__ == "__main__":
    main()
