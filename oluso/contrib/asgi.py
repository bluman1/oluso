"""ASGI middleware, for FastAPI, Starlette, Litestar, Quart, or any ASGI app.

    from oluso.contrib.asgi import OlusoASGI
    app = OlusoASGI(app, {"POLICY": "/etc/oluso/policy.json", "STORE": "redis://redis:6379/3"})

Settings are described in oluso.contrib.common. TRUST_PROVIDER, when set, is called with the ASGI scope and returns
an oluso.trust.Account or None, or a coroutine that does. KEY_PROVIDER is called with the scope and returns a dict,
or a coroutine that does.
The decision is in scope["state"]["oluso"]; an app that knows a sign-in failed without saying so in the status sets
scope["state"]["oluso_outcome"] (request.state.oluso_outcome in Starlette and FastAPI) to failure, or to an outcome
the policy declares, or sets the X-Oluso-Outcome response header, which Oluso removes before the response leaves.
Keys the app learns while answering go in scope["state"]["oluso_keys"]. Only HTTP requests are checked; websocket
and lifespan messages pass straight through.

A store that talks to Redis or a file runs in a worker thread, so the event loop never waits on it. So does an answer
to a challenge provider's widget, which Oluso checks with the provider. Those have threads of their own, so a slow
provider can't use up the ones the store's calls need.
"""
from __future__ import annotations

import asyncio
import inspect
import logging
from concurrent.futures import ThreadPoolExecutor
from typing import List, Mapping, Optional, Tuple

from ..policy import MAX_CONCURRENT_CHECKS
from ..request import split_target
from ..store import MemoryStore
from .common import BODY_METHODS, Answer, Runtime

log = logging.getLogger("oluso")


async def _send_answer(answer: Answer, send) -> None:
    headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in answer.headers]
    headers.append((b"content-length", str(len(answer.body)).encode()))
    await send({"type": "http.response.start", "status": answer.status, "headers": headers})
    await send({"type": "http.response.body", "body": answer.body, "more_body": False})


async def read_body(scope: Mapping, receive, limit: int) -> Tuple[bytes, bool, List[dict], bool]:
    """Body messages up to limit bytes. Returns the body, whether it was all read, the messages taken (the app gets
    them first), and whether the client is still sending."""
    if scope.get("method", "GET").upper() not in BODY_METHODS:
        return b"", True, [], True
    taken, size, chunks = [], 0, []
    while True:
        message = await receive()
        taken.append(message)
        if message["type"] != "http.request":
            return b"", True, taken, False  # the client went away
        chunk = message.get("body", b"")
        size += len(chunk)
        if size > limit:
            return b"", False, taken, message.get("more_body", False)
        chunks.append(chunk)
        if not message.get("more_body", False):
            return b"".join(chunks), True, taken, False


class OlusoASGI:
    def __init__(self, app, settings: Mapping, runtime: Optional[Runtime] = None):
        self.app = app
        self.runtime = runtime or Runtime(settings)
        store = self.runtime.engine.store
        # One for each call to a provider that can be open, and some to refuse the rest at once. They start as needed.
        self.provider_threads = ThreadPoolExecutor(MAX_CONCURRENT_CHECKS + 8, thread_name_prefix="oluso-provider")
        self.in_thread = not isinstance(getattr(store, "inner", store), MemoryStore)

    async def _run(self, fn, *args, **kwargs):
        if self.in_thread:
            return await asyncio.to_thread(fn, *args, **kwargs)
        return fn(*args, **kwargs)

    def to_request(self, scope: Mapping, body: bytes, complete: bool):
        rt = self.runtime
        headers = [(k.decode("latin-1").lower(), v.decode("latin-1")) for k, v in scope.get("headers", [])]
        raw = scope.get("raw_path")
        fragment = False  # a decoded path can't show a # the client sent, since %23 decodes to one
        if isinstance(raw, bytes) and raw:
            path, _, fragment = split_target(raw.decode("latin-1"))
        else:
            path = scope.get("path", "/")
        root = scope.get("root_path", "") or ""
        if root and not path.startswith(root):
            path = root + path
        client = scope.get("client") or ("", 0)
        host = next((v for k, v in headers if k == "host"), "")
        if not host and scope.get("server"):
            host = str(scope["server"][0])
        return rt.request(scope.get("method", "GET"), host, path, scope.get("query_string", b"").decode("latin-1"),
                          headers, str(client[0] or ""), body=body.decode("utf-8", "replace"),
                          body_complete=complete, scheme=scope.get("scheme", ""), fragment=fragment)

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            return await self.app(scope, receive, send)
        rt = self.runtime
        body, complete, taken, _ = await read_body(scope, receive, rt.conf["MAX_BODY"])

        async def replay():
            # What Oluso read first, then the rest from the server, which ends with http.disconnect.
            return taken.pop(0) if taken else await receive()

        try:
            req = self.to_request(scope, body, complete)
            prefix = scope.get("root_path", "") or ""
            if rt.is_challenge_path(req):
                if req.method == "POST" and rt.engine.policy.challenge.provider is not None:
                    answer = await asyncio.get_running_loop().run_in_executor(
                        self.provider_threads, rt.challenge_endpoint, req, prefix)
                else:
                    answer = await self._run(rt.challenge_endpoint, req, prefix)
                return await _send_answer(answer, send)
            account = rt.trust(scope) if rt.needs_account(req) else None
            if inspect.isawaitable(account):
                account = await account
            keys = rt.keys(req)
            if rt.key_provider is not None and rt.engine.policy.keys:
                extra = rt.key_provider(scope)
                if inspect.isawaitable(extra):
                    extra = await extra
                if isinstance(extra, Mapping):
                    keys.update(extra)
        except Exception:
            if not rt.conf["FAIL_OPEN"]:
                raise
            log.exception("oluso: couldn't read the request; letting it through")
            return await self.app(scope, replay, send)
        decision = await self._run(rt.check, req, target=rt.target(req), account=account, keys=keys)
        if decision is None:
            return await self.app(scope, replay, send)
        state = scope.setdefault("state", {})
        state["oluso"] = decision
        if decision.blocked:
            return await _send_answer(await self._run(rt.answer, decision, req, prefix), send)

        seen = {"status": 500, "outcome": None}

        async def wrapped(message):
            if message["type"] == "http.response.start":
                pairs = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in message.get("headers", [])]
                outcome, kept = rt.take_outcome(pairs)
                seen.update(status=message["status"], outcome=outcome)
                message = dict(message, headers=[(k.encode("latin-1"), v.encode("latin-1")) for k, v in kept])
            await send(message)
            if message["type"] == "http.response.body" and not message.get("more_body", False):
                outcome = state.get("oluso_outcome") or seen["outcome"]
                await self._run(rt.record, req, decision, seen["status"], outcome, keys=state.get("oluso_keys"))

        await self.app(scope, replay, wrapped)
