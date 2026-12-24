"""A client fingerprint from the headers a client sends the same way on every request.

A proxy service can hand an attacker a new address for every try, but the software sending the requests keeps
the same user agent, languages, encodings, client hints, and set of header names. Grouping by this
fingerprint shows one client spread across many addresses.

Only header names that browsers, HTTP libraries, and phone apps commonly send count by name. Any other name
counts as one yes-or-no ("sent a header no list knows"), so a client can't become a new one on every request by
adding a made-up header.
"""
from __future__ import annotations

import hashlib
import re

from .request import Request

_VALUES = ("user-agent", "accept-language", "accept-encoding", "sec-ch-ua", "sec-ch-ua-platform",
           "sec-ch-ua-mobile")

# Headers that change per request, per hop, or per request type, so they say nothing about the client.
_VOLATILE = frozenset({
    "accept", "authorization", "cache-control", "cdn-loop", "connection", "content-length", "content-type",
    "cookie", "forwarded", "host", "if-match", "if-modified-since", "if-none-match", "if-range", "keep-alive",
    "origin", "pragma", "priority", "purpose", "range", "referer", "sec-purpose", "te", "traceparent",
    "tracestate", "true-client-ip", "upgrade-insecure-requests", "via", "x-real-ip", "x-request-id",
    "x-amzn-trace-id", "x-cloud-trace-context", "baggage", "sentry-trace", "access-control-request-method",
    "access-control-request-headers", "content-encoding", "expect", "transfer-encoding",
})
_VOLATILE_PREFIXES = ("cf-", "x-forwarded-", "sec-fetch-", "x-vercel-", "x-oluso-")

# Names that count one by one. Browsers' optional headers and client hints, and what HTTP libraries add.
_KNOWN = frozenset({
    "user-agent", "accept-language", "accept-encoding", "accept-charset", "dnt", "sec-gpc", "save-data",
    "x-requested-with", "device-memory", "dpr", "viewport-width", "width", "rtt", "downlink", "ect",
    "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "keep-alive", "x-http-method-override",
})
_KNOWN_PREFIXES = ("sec-ch-",)


def _stable(name: str) -> bool:
    return name not in _VOLATILE and not name.startswith(_VOLATILE_PREFIXES)


_DIGITS = re.compile(r"\d+")
_BRAND = re.compile(r'"([^"]*)"\s*;\s*v=')


def client_id(req: Request) -> str:
    """Which program sent the request: its user agent and client hints, without version numbers. Session limits
    count these, since a session cookie that two programs send was copied from one to the other.

    Only headers that stay the same on page loads, API calls, and media requests count. A page's own code can set
    Accept-Language or add headers such as X-CSRFToken. Version numbers and Chrome's decoy brand (Not:A-Brand,
    Not(A:Brand, and so on) change when the browser updates, which can happen in the middle of a session."""
    brands = sorted(b for b in _BRAND.findall(req.header("sec-ch-ua")) if "brand" not in b.lower())
    parts = [_DIGITS.sub("", req.user_agent), ",".join(brands), req.header("sec-ch-ua-mobile"),
             req.header("sec-ch-ua-platform")]
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()[:16]


def _known(name: str) -> bool:
    return name in _KNOWN or name.startswith(_KNOWN_PREFIXES)


def fingerprint(req: Request) -> str:
    parts = [f"{name}={req.header(name)}" for name in _VALUES]
    if req.headers_complete:
        stable = [n for n in req.headers if _stable(n)]
        parts.append("names=" + ",".join(sorted(n for n in stable if _known(n))))
        parts.append("unknown=" + ("1" if any(not _known(n) for n in stable) else "0"))
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()[:16]
