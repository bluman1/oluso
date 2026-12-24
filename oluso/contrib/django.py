"""Django middleware.

    MIDDLEWARE = [..., "django.contrib.auth.middleware.AuthenticationMiddleware",
                  "oluso.contrib.django.OlusoMiddleware", ...]

    OLUSO = {
        "POLICY": "/etc/oluso/policy.json",
        "STORE": "sqlite:///var/lib/oluso/state.db",   # or redis://redis:6379/3; memory when unset
        "TRUSTED_PROXIES": ["172.16.0.0/12"],          # peers allowed to set CLIENT_IP_HEADER
        "CLIENT_IP_HEADER": "X-Forwarded-For",         # or CF-Connecting-IP behind Cloudflare
        "COUNTRY_HEADER": "CF-IPCountry",
        "TARGET_FIELDS": ["username", "email", "phone"],
        "TRUST_PROVIDER": "myapp.oluso.account_for",  # request -> oluso.trust.Account or None
    }

Put it after AuthenticationMiddleware when TRUST_PROVIDER reads request.user. The challenge secret and the hash
salt come from SECRET_KEY unless CHALLENGE_SECRET and TARGET_SALT are set. Every setting is described in
oluso.contrib.common. A view that knows a sign-in failed without saying so in the status sets
request.oluso_outcome = "failure" (or the X-Oluso-Outcome response header, which never reaches the client). An
outcome the policy declares, such as "declined", works the same way. Keys a view learns while answering, such as a
declined card's fingerprint, go in request.oluso_keys. KEY_PROVIDER is called with the Django request.
"""
from __future__ import annotations

import dataclasses
import logging
import os
import threading
from typing import Mapping, Optional, Tuple

from django.conf import settings
from django.http import HttpResponse

from ..engine import Decision
from ..request import Request, split_target
from ..trust import Account
from .common import DEFAULTS, BODY_METHODS, Answer, Runtime, pick_client_ip  # noqa: F401 (public names)
from .common import target_from as _target  # noqa: F401 (tests read it here)

log = logging.getLogger("oluso")

_lock = threading.Lock()
_state: dict = {}


def runtime() -> Runtime:
    with _lock:
        if "runtime" not in _state:
            secret = settings.SECRET_KEY.encode("utf-8")
            _state["runtime"] = Runtime(getattr(settings, "OLUSO", {}), secret_fallback=secret, salt_fallback=secret)
        return _state["runtime"]


def reset() -> None:
    """Forget the engine and its in-memory counters. For tests."""
    with _lock:
        _state.clear()


def get_engine():
    return runtime().engine


def client_ip(request) -> str:
    rt = runtime()
    header = "HTTP_" + rt.ip_header.upper().replace("-", "_") if rt.ip_header else ""
    return pick_client_ip(request.META.get("REMOTE_ADDR", ""), request.META.get(header, "") if header else "",
                          rt.proxies, rt.socket_trusted)


def _read_limit(conf) -> int:
    limit = conf["MAX_BODY"]
    django_limit = getattr(settings, "DATA_UPLOAD_MAX_MEMORY_SIZE", None)
    return min(limit, django_limit) if django_limit is not None else limit


def _read_body(request, conf) -> Tuple[str, bool]:
    """The body as text, and False when there was one Oluso didn't read. A body is read up to MAX_BODY (and
    Django's own DATA_UPLOAD_MAX_MEMORY_SIZE), since the view reads it anyway. Under ASGI a chunked body has no
    Content-Length, so its size comes from Django's buffered copy."""
    if request.method not in BODY_METHODS:
        return "", True
    limit = _read_limit(conf)
    try:
        length = int(request.META.get("CONTENT_LENGTH") or 0)
    except ValueError:
        length = 0
    if length <= 0:
        stream = getattr(request, "_stream", None)
        seekable = getattr(stream, "seekable", None)
        if not (callable(seekable) and seekable()):
            return "", True  # WSGI passes no body without a length, so the view sees none either
        position = stream.tell()
        length = stream.seek(0, os.SEEK_END)
        stream.seek(position)
        if length <= 0:
            return "", True
    if length > limit:
        return "", False
    try:
        return request.body.decode("utf-8", "replace"), True
    except Exception:  # RequestDataTooBig, or a stream an earlier middleware already read
        return "", False


def _raw_target(request) -> Tuple[str, bool]:
    """The path as the client sent it, before decoding, where the server keeps it: gunicorn's RAW_URI, uWSGI's and
    Apache's REQUEST_URI, or the ASGI raw_path. Otherwise Django's decoded path. And whether the raw target held a
    #, which a decoded path can't show."""
    meta = request.META
    raw = meta.get("RAW_URI") or meta.get("REQUEST_URI")
    scope = getattr(request, "scope", None)
    if not raw and isinstance(scope, dict) and isinstance(scope.get("raw_path"), bytes):
        raw = (scope.get("root_path") or "") + scope["raw_path"].decode("latin-1")
    if raw:
        path, _, fragment = split_target(raw)
        return path or "/", fragment
    return request.path, False


def to_request(request) -> Tuple[Request, Optional[str]]:
    """The Oluso request for a Django request, and the account it names (for sign-in limits), if any."""
    rt = runtime()
    meta = request.META
    headers = [(k[5:].replace("_", "-").lower(), v) for k, v in meta.items() if k.startswith("HTTP_")]
    if meta.get("CONTENT_TYPE"):
        headers.append(("content-type", meta["CONTENT_TYPE"]))
    if meta.get("CONTENT_LENGTH"):
        headers.append(("content-length", str(meta["CONTENT_LENGTH"])))
    body, complete = _read_body(request, rt.conf)
    path, fragment = _raw_target(request)
    req = rt.request(request.method, meta.get("HTTP_HOST") or meta.get("SERVER_NAME", ""), path,
                     meta.get("QUERY_STRING", ""), headers, meta.get("REMOTE_ADDR", ""), body=body,
                     body_complete=complete, scheme=request.scheme or "", fragment=fragment)
    return req, rt.target(req)


def _response(answer: Answer) -> HttpResponse:
    response = HttpResponse(answer.body, status=answer.status)
    for name, value in answer.headers:
        if name.lower() == "set-cookie":
            response.cookies.load(value)  # Django sends its cookies itself
        else:
            response[name] = value
    return response


def response_for(decision: Decision, req: Optional[Request] = None, request=None) -> HttpResponse:
    """Oluso's own response for a stopped request. With the request, a challenge that solving lifts gets the
    puzzle."""
    rt = runtime()
    if req is None:
        decision = dataclasses.replace(decision, passable=False)
        req = Request.build("GET", "", "/")
    prefix = request.META.get("SCRIPT_NAME", "") if request is not None else ""
    return _response(rt.answer(decision, req, prefix))


def oluso_check(request, action: Optional[str] = None, target: Optional[str] = None,
                account: Optional[Account] = None, keys: Optional[Mapping] = None) -> Tuple[Decision, Request]:
    """Decide inside a view, for an action the URL alone doesn't identify, or with keys only the view knows. Pass
    the result to oluso_record once you know the outcome."""
    rt = runtime()
    req, found = to_request(request)
    rt.watcher.maybe_reload()
    named = dict(rt.keys(req, request), **(keys or {}))
    return rt.engine.decide(req, action=action, target=target or found, account=account, keys=named), req


def oluso_record(req: Request, decision: Decision, status: int, outcome: Optional[str] = None,
                 keys: Optional[Mapping] = None) -> None:
    runtime().record(req, decision, status, outcome, keys=keys)


class OlusoMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response
        runtime()  # build it now, so a bad setting or policy stops the app at startup

    def __call__(self, request):
        rt = runtime()
        try:
            req, target = to_request(request)
        except Exception:
            if not rt.conf["FAIL_OPEN"]:
                raise
            log.exception("oluso: couldn't read the request; letting it through")
            return self.get_response(request)
        if rt.is_challenge_path(req):
            return _response(rt.challenge_endpoint(req, request.META.get("SCRIPT_NAME", "")))
        try:
            account = rt.trust(request) if rt.needs_account(req) else None
            keys = rt.keys(req, request)
        except Exception:
            if not rt.conf["FAIL_OPEN"]:
                raise
            log.exception("oluso: TRUST_PROVIDER or KEY_PROVIDER failed; letting the request through")
            return self.get_response(request)
        decision = rt.check(req, target=target, account=account, keys=keys)
        if decision is None:
            return self.get_response(request)
        request.oluso = decision
        if decision.blocked:
            return _response(rt.answer(decision, req, request.META.get("SCRIPT_NAME", "")))
        response = self.get_response(request)
        outcome = getattr(request, "oluso_outcome", None)
        if rt.outcome_header and rt.outcome_header in {k.lower() for k in response.headers}:
            outcome = outcome or response.headers[rt.outcome_header].strip().lower()
            del response[rt.outcome_header]
        rt.record(req, decision, response.status_code, outcome, keys=getattr(request, "oluso_keys", None))
        return response
