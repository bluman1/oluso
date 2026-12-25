"""The request Oluso judges, independent of web framework and log format."""
from __future__ import annotations

import ipaddress
import posixpath
import re
from dataclasses import dataclass, field
from functools import cached_property
from typing import TYPE_CHECKING, Iterable, List, Mapping, Optional, Tuple, Union
from urllib.parse import unquote

if TYPE_CHECKING:  # pragma: no cover
    from .body import Parsed

HeaderSource = Union[Mapping[str, object], Iterable[Tuple[str, object]]]


def normalize_headers(headers: HeaderSource) -> dict:
    """Lowercase header names, and join repeated or list values with ", "."""
    items = headers.items() if isinstance(headers, Mapping) else headers
    out: dict = {}
    for name, value in items:
        if isinstance(value, (list, tuple)):
            value = ", ".join(str(v) for v in value)
        key = str(name).lower()
        out[key] = f"{out[key]}, {value}" if key in out else str(value)
    return out


def split_target(target: str) -> Tuple[str, str, bool]:
    """The path and query of a request target as the client sent it, and whether it held a #.

    A target can be a full URL, as some proxies send it. It's split by hand, because urlsplit reads //api/login as
    the path /login on a host named api. The path and query end at a #, as most servers read them. No browser
    sends a #, and servers disagree on what follows one, so the third value lets the checks block the request."""
    target, hash_sign, _ = (target or "").partition("#")
    path, _, query = target.partition("?")
    absolute = _ABSOLUTE.match(path)
    if absolute:  # the scheme and host go. A path that only holds :// somewhere, such as /r/http://x/, stays whole.
        path = "/" + path[absolute.end():].partition("/")[2]
    return path, query, bool(hash_sign)


_ABSOLUTE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://")


_SLASHES = re.compile(r"/{2,}")


def decoded_path(path: str) -> str:
    """The path decoded until it stops changing, up to three times (see canonical_path)."""
    path = path or ""
    for _ in range(3):
        decoded = unquote(path)
        if decoded == path:
            break
        path = decoded
    return path


def _decoded_segments(path: str) -> List[str]:
    """The path's segments as a lenient server reads them, before dot segments are resolved."""
    return [segment.split(";", 1)[0] for segment in decoded_path(path).replace("\\", "/").lower().split("/")]


def has_dot_segments(path: str) -> bool:
    """True when . or .. is a whole segment once every separator is decoded, as in /orders/..%2fadmin."""
    return any(segment in (".", "..") for segment in _decoded_segments(path))


def canonical_path(path: str) -> str:
    """The path as a lenient server reads it: decoded, lowercase, with \\ as /, no ;parameters, no repeated
    slashes, no dot segments, and no trailing slash. Routes match on this, so /API/Login/, //api/login and
    /api/%6cogin all count as /api/login. It's decoded until it stops changing, up to three times, because a
    proxy and an app that each decode once read %256c as l."""
    path = "/".join(_decoded_segments(path))
    path = posixpath.normpath(_SLASHES.sub("/", "/" + path))
    return "/" if path in ("/", "//", ".") else path.rstrip("/")


_ENCODED_SEPARATOR = re.compile(r"%(?:25)*(?:2f|5c)", re.I)


def segment_path(path: str) -> str:
    """canonical_path for a router that splits the path into segments before it decodes them, as many do. There an
    encoded / or \\ (%2f, %252f, %5c) or a bare \\ stays inside its segment, so /orders/a%2fb/pay is one order's pay
    route. Path parameter routes match on this as well as on canonical_path. The separator is kept as \\x00."""
    path = (path or "").replace("\\", "\x00")
    for _ in range(3):
        path = _ENCODED_SEPARATOR.sub("\x00", path)
        decoded = unquote(path)
        if decoded == path:
            break
        path = decoded
    path = path.replace("\\", "\x00").lower()
    path = "/".join(segment.split(";", 1)[0] for segment in path.split("/"))
    path = posixpath.normpath(_SLASHES.sub("/", "/" + path))
    return "/" if path in ("/", "//", ".") else path.rstrip("/")


def clean_ip(ip: str) -> str:
    """The address in its usual form. A dual-stack server reports an IPv4 client as ::ffff:203.0.113.5, which
    becomes 203.0.113.5, so IPv4 blocks and counts still apply."""
    ip = (ip or "").strip()
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    mapped = getattr(addr, "ipv4_mapped", None)
    return str(mapped) if mapped is not None else str(addr)


def network_key(ip: str) -> str:
    """What counts as one sender: an IPv4 address, or the /64 network an IPv6 address sits in. Every home, phone,
    and rented server with IPv6 gets at least a /64, so counting single IPv6 addresses lets one sender rotate
    through billions of them."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if addr.version == 6:
        return str(ipaddress.ip_network(f"{addr}/64", strict=False))
    return str(addr)


def network_block(ip: str, ipv4: int = 24, ipv6: int = 48) -> str:
    """The block of neighboring addresses an address sits in, by prefix length: 198.51.100.0/24 for 198.51.100.7."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    return str(ipaddress.ip_network(f"{addr}/{ipv6 if addr.version == 6 else ipv4}", strict=False))


_METHOD_OVERRIDES = ("x-http-method-override", "x-http-method", "x-method-override")
_SURROGATE = re.compile("[\ud800-\udfff]")


def clean_text(value):
    """Text with any half of a surrogate pair replaced by a question mark, as encode("utf-8", "replace") does it,
    and anything else as it is. JSON can carry \\ud800 on its own, and text holding it can't be encoded or hashed,
    so a client could make a check fail by putting it in a header, a name, or a key."""
    return _SURROGATE.sub("?", value) if isinstance(value, str) and _SURROGATE.search(value) else value


@dataclass(frozen=True)
class Request:
    """One HTTP request.

    headers_complete is False when the source kept only some headers (an nginx combined log keeps the user
    agent and nothing else). Checks that look for a missing header skip such requests, so a log format can't
    make a browser look like a bot.

    scheme is the scheme the client used (https or http), or "" when the source doesn't say. body_complete is
    False when the request had a body that the adapter didn't pass on whole, such as one over its size cap.
    fragment is True when the request target as sent held a # (see split_target). Only a source that has the raw
    target can tell, because a decoded path turns an encoded %23 into one.
    """

    method: str
    host: str
    path: str
    query: str = ""
    headers: Mapping[str, str] = field(default_factory=dict)
    ip: str = ""
    country: str = ""
    asn: Optional[int] = None
    body: str = ""
    ts: float = 0.0
    headers_complete: bool = True
    scheme: str = ""
    body_complete: bool = True
    fragment: bool = False

    def __post_init__(self) -> None:
        # Half of a surrogate pair on its own becomes a question mark (see clean_text), whoever built the request.
        for name in ("method", "host", "path", "query"):
            value = getattr(self, name)
            if isinstance(value, str) and _SURROGATE.search(value):
                object.__setattr__(self, name, _SURROGATE.sub("?", value))
        if any(isinstance(text, str) and _SURROGATE.search(text) for pair in self.headers.items() for text in pair):
            object.__setattr__(self, "headers", {clean_text(k): clean_text(v) for k, v in self.headers.items()})

    @classmethod
    def build(cls, method: str, host: str, path: str, headers: HeaderSource = (), **kwargs) -> "Request":
        host = (host or "").lower()
        if host.startswith("[") and "]" in host:  # IPv6 literal with a port
            host = host[1:host.index("]")]
        elif host.count(":") == 1:
            host = host.split(":", 1)[0]
        host = host.rstrip(".")  # api.example.com. is the same name, written with the DNS root
        if isinstance(kwargs.get("body"), (bytes, bytearray, memoryview)):  # read as the adapters read it
            kwargs["body"] = bytes(kwargs["body"]).decode("utf-8", "replace")
        if "ip" in kwargs:
            kwargs["ip"] = clean_ip(kwargs["ip"])
        if "scheme" in kwargs:
            kwargs["scheme"] = (kwargs["scheme"] or "").lower()
        return cls(method=(method or "GET").upper(), host=host, path=path or "/",
                   headers=normalize_headers(headers), **kwargs)

    def header(self, name: str) -> str:
        return self.headers.get(name.lower(), "")

    def has_header(self, name: str) -> bool:
        return name.lower() in self.headers

    def cookies(self, name: Optional[str] = None) -> List[Tuple[str, str]]:
        """Every cookie the request sends, as (name, value), or only those with one name. A name can appear more
        than once, and frameworks disagree on which one wins: Django reads the last."""
        out = []
        for part in self.header("cookie").split(";"):
            key, sep, value = part.strip().partition("=")
            if sep and (name is None or key.lower() == name.lower()):
                out.append((key, value.strip()))
        return out

    def cookie(self, name: str) -> str:
        """The value of one cookie, or "" when the request doesn't send it. With repeats, the last one, as Django
        reads it."""
        found = self.cookies(name)
        return found[-1][1] if found else ""

    @property
    def method_override(self) -> str:
        """The method an X-HTTP-Method-Override header (or one of its variants) asks for, which some frameworks
        obey instead of the request line's method."""
        for name in _METHOD_OVERRIDES:
            value = self.header(name).strip().upper()
            if value:
                return value
        return ""

    @property
    def user_agent(self) -> str:
        return self.header("user-agent")

    @cached_property
    def canonical_path(self) -> str:
        return canonical_path(self.path)

    @property
    def segment_path(self) -> str:
        return segment_path(self.path)

    @cached_property
    def parsed(self) -> "Parsed":
        """The query and body as the app would parse them. See oluso.body."""
        from .body import parse
        return parse(self)

    @cached_property
    def every_name(self) -> str:
        """Every field name in the query and body, however padded, with a [ between names. See oluso.body."""
        from .body import every_name
        whole = self.parsed.complete and "\0" not in self.body
        return "[".join(self.parsed.names) if whole else every_name(self)
