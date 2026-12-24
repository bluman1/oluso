"""WSGI middleware, for Flask, Bottle, Pyramid, Falcon, or any WSGI app.

    from oluso.contrib.wsgi import OlusoWSGI
    app.wsgi_app = OlusoWSGI(app.wsgi_app, {"POLICY": "/etc/oluso/policy.json",
                                            "STORE": "sqlite:///var/lib/oluso/state.db"})

Settings are described in oluso.contrib.common. TRUST_PROVIDER, when set, is called with the WSGI environ and
returns an oluso.trust.Account or None. KEY_PROVIDER is called with the environ too. The decision is in
environ["oluso.decision"]; an app that knows a sign-in failed without saying so in the status sets
environ["oluso.outcome"] = "failure" (or an outcome the policy declares, such as "declined"), or the X-Oluso-Outcome
response header, which Oluso removes before the response leaves. Keys the app learns while answering, such as a
declined card's fingerprint, go in environ["oluso.keys"].
"""
from __future__ import annotations

import io
import logging
from typing import Iterable, Mapping, Optional, Tuple

from ..request import split_target
from .common import BODY_METHODS, Answer, Runtime

log = logging.getLogger("oluso")

_STATUS_TEXT = {200: "OK", 403: "Forbidden", 405: "Method Not Allowed", 429: "Too Many Requests"}


def raw_target(environ: Mapping) -> Tuple[str, bool]:
    """The path as the client sent it, before decoding, where the server keeps it (gunicorn's RAW_URI, uWSGI's and
    mod_wsgi's REQUEST_URI), and whether that target held a #. Otherwise SCRIPT_NAME and PATH_INFO, which the server
    already decoded, so a # there may have been an encoded %23 and doesn't count."""
    raw = environ.get("RAW_URI") or environ.get("REQUEST_URI")
    if raw:
        path, _, fragment = split_target(raw)
        return path or "/", fragment
    return (environ.get("SCRIPT_NAME", "") + environ.get("PATH_INFO", "")) or "/", False


def raw_path(environ: Mapping) -> str:
    return raw_target(environ)[0]


class _Replay(io.RawIOBase):
    """The body Oluso read, then whatever is left of the original stream, so the app reads the whole body."""

    def __init__(self, head: bytes, rest):
        self.head, self.rest = io.BytesIO(head), rest

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        data = self.head.read(len(buffer))
        if not data and self.rest is not None:
            data = self.rest.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)


def read_body(environ: dict, limit: int) -> Tuple[str, bool]:
    """Up to limit bytes of body, and False when there was more. The stream is put back for the app."""
    if environ.get("REQUEST_METHOD", "GET").upper() not in BODY_METHODS:
        return "", True
    stream = environ.get("wsgi.input")
    if stream is None:
        return "", True
    try:
        length = int(environ.get("CONTENT_LENGTH") or 0)
    except ValueError:
        length = 0
    if length <= 0 and not environ.get("wsgi.input_terminated"):
        return "", True  # without a length, PEP 3333 gives the app no body either
    if length > limit:
        return "", False
    data = stream.read(length) if length > 0 else stream.read(limit + 1)
    complete = len(data) <= limit
    environ["wsgi.input"] = io.BufferedReader(_Replay(data, stream))
    return (data[:limit].decode("utf-8", "replace") if complete else ""), complete


def _send(answer: Answer, start_response) -> Iterable[bytes]:
    status = f"{answer.status} {_STATUS_TEXT.get(answer.status, 'Error')}"
    start_response(status, answer.headers + [("Content-Length", str(len(answer.body)))])
    return [answer.body]


class _Recorded:
    """The app's response, recording the outcome once the server has sent it."""

    def __init__(self, body, done):
        self.body, self.done = body, done

    def __iter__(self):
        return iter(self.body)

    def close(self):
        try:
            if hasattr(self.body, "close"):
                self.body.close()
        finally:
            self.done()


class OlusoWSGI:
    def __init__(self, app, settings: Mapping, runtime: Optional[Runtime] = None):
        self.app = app
        self.runtime = runtime or Runtime(settings)

    def to_request(self, environ: dict):
        rt = self.runtime
        headers = [(k[5:].replace("_", "-").lower(), v) for k, v in environ.items() if k.startswith("HTTP_")]
        for key, name in (("CONTENT_TYPE", "content-type"), ("CONTENT_LENGTH", "content-length")):
            if environ.get(key):
                headers.append((name, str(environ[key])))
        body, complete = read_body(environ, rt.conf["MAX_BODY"])
        host = environ.get("HTTP_HOST") or environ.get("SERVER_NAME", "")
        path, fragment = raw_target(environ)
        return rt.request(environ.get("REQUEST_METHOD", "GET"), host, path,
                          environ.get("QUERY_STRING", ""), headers, environ.get("REMOTE_ADDR", ""), body=body,
                          body_complete=complete, scheme=environ.get("wsgi.url_scheme", ""), fragment=fragment)

    def __call__(self, environ, start_response):
        rt = self.runtime
        try:
            req = self.to_request(environ)
            prefix = environ.get("SCRIPT_NAME", "")
            if rt.is_challenge_path(req):
                return _send(rt.challenge_endpoint(req, prefix), start_response)
            account = rt.trust(environ) if rt.needs_account(req) else None
            keys = rt.keys(req, environ)
        except Exception:
            if not rt.conf["FAIL_OPEN"]:
                raise
            log.exception("oluso: couldn't read the request; letting it through")
            return self.app(environ, start_response)
        decision = rt.check(req, target=rt.target(req), account=account, keys=keys)
        if decision is None:
            return self.app(environ, start_response)
        environ["oluso.decision"] = decision
        if decision.blocked:
            return _send(rt.answer(decision, req, prefix), start_response)

        seen = {}

        def start(status, headers, exc_info=None):
            outcome, kept = rt.take_outcome(headers)
            seen.update(status=status, outcome=outcome)
            return start_response(status, kept, exc_info)

        def done():
            try:
                status = int(str(seen.get("status", "500")).split(" ", 1)[0])
            except ValueError:
                status = 500
            rt.record(req, decision, status, environ.get("oluso.outcome") or seen.get("outcome"),
                      keys=environ.get("oluso.keys"))

        return _Recorded(self.app(environ, start), done)
