"""Checks on a single request. Each check is a plain rule that returns a named, weighted signal.

Human routes (pages, sign-in, sign-up) get every check. Machine routes (SMS gateway callbacks, payment webhooks)
skip the checks that assume a browser, because the caller there is a server.

Each check runs by itself. One that raises on a strange input adds check_error and the others still run, so a
single crafted header or body can't switch every check off.
"""
from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import logging
import re
import unicodedata
from dataclasses import dataclass
from typing import Dict, Iterable, Iterator, List, Mapping, Optional, Set, Tuple
from urllib.parse import unquote, unquote_plus

from .body import TOO_DEEP, too_deep
from .request import Request, decoded_path, has_dot_segments
from .rulepack import Rulepack

log = logging.getLogger("oluso")

DEFAULT_WEIGHTS = {
    "ua_missing": 40,
    "ua_attack_tool": 80,
    "ua_scanner": 40,
    "attack_tool_header": 80,
    "ua_forged": 60,
    "ua_automation": 50,
    "ua_tool": 25,
    "ua_stale_browser": 20,
    "ua_impossible_version": 40,
    "ua_header_mismatch": 50,
    "no_accept_language": 30,
    "no_fetch_metadata": 25,
    "origin_without_fetch_metadata": 40,
    "fetch_metadata_mismatch": 40,
    "client_hints_mismatch": 40,
    "client_hints_missing": 30,
    "scanner_path": 70,
    "cgi_path": 35,
    "injection_probe": 50,
    "script_injection": 70,
    "sql_injection": 100,
    "sql_probe": 30,
    "command_injection": 80,
    "crlf_injection": 80,
    "parameter_flood": 30,
    "unread_input": 20,
    "check_error": 40,
    "oob_callback": 100,
    "oob_callback_shape": 100,
    "callback_to_sender": 100,
    "single_label_url": 40,
    "ip_literal_url": 30,
    "deserialization_probe": 80,
    "prototype_pollution": 100,
    "internal_url": 100,
    "internal_url_mention": 40,
    "open_redirector": 30,
    "tor": 40,
    "datacenter": 20,
    "crawler_unverified": 40,
    "blocked_network": 100,
    "decoy": 100,
    "source_not_allowed": 100,
    "flagged_actor": 60,
    "path_variant": 30,
    "session_padding": 100,
    "jwt_tampered": 100,
    "forbidden_field": 100,
    "desync_probe": 100,
    "target_fragment": 100,
    "key_not_listed": 100,
    "unknown_path": 60,
    "caught_elsewhere": 0,  # the policy's caught_elsewhere names the verdict; the signal says why
}

# Signals that mark an injection attempt. When the app answers one with a server error, the probe found something
# and the sender is flagged.
PROBE_SIGNALS = frozenset({"sql_injection", "sql_probe", "injection_probe", "script_injection", "command_injection",
                           "crlf_injection"})

# Signals about what a request carries, not how its client looks. A sender stopped for one of these several times
# in a row is trying variants until one gets through, so the engine flags it (probe_limit in the policy).
ATTACK_SIGNALS = PROBE_SIGNALS | frozenset({
    "oob_callback", "oob_callback_shape", "callback_to_sender", "internal_url", "deserialization_probe",
    "prototype_pollution", "jwt_tampered", "forbidden_field", "desync_probe", "scanner_path", "target_fragment",
})

# Signals about how the client looks: its software and its network. Every site checks these for itself, so a stop
# for them alone isn't shared through caught_elsewhere. A script's user agent on one site says nothing about the
# browser that the same address uses on another.
CLIENT_SIGNALS = frozenset({
    "ua_missing", "ua_scanner", "ua_forged", "ua_automation", "ua_tool", "ua_stale_browser", "ua_impossible_version",
    "ua_header_mismatch", "no_accept_language", "no_fetch_metadata", "origin_without_fetch_metadata",
    "fetch_metadata_mismatch", "client_hints_mismatch", "client_hints_missing", "tor", "datacenter",
    "crawler_unverified", "blocked_network",
})

# A hard signal blocks on its own, whatever the score.
HARD = frozenset({"oob_callback", "internal_url", "blocked_network", "decoy", "source_not_allowed",
                  "jwt_tampered", "target_fragment"})

MAX_CONTENT = 64 * 1024   # characters of the raw body searched as text
MAX_TEXT = 256 * 1024     # characters of parsed values and names searched as text
MAX_JUDGED = 256 * 1024   # characters of values judged for SQL and shell commands
VALUE_WINDOW = 4096       # a longer value is judged at its start and at its end
MAX_URLS = 2000           # URLs judged in one request
MAX_URL = 4096            # characters of one URL read, more than any host and user name need
MAX_URL_STARTS = 20000    # places that start a URL, repeats included, read in one request
MAX_COMMAND_VALUE = 256   # shell commands are judged in short values: IDs, host names, and file names
FLOOD_NAMES = 100         # distinct parameter names that make parameter_flood

# A URL is a scheme and ://. For the schemes browsers treat as special, any run of / and \ after the colon counts,
# because http:/host and http:\\host reach host in a browser-style parser.
_URL_START = re.compile(r"(?<![a-z0-9+.-])([a-z][a-z0-9+.-]{1,30}):([/\\]+)", re.I)
_URL_END = re.compile(r"[\s\"'<>`]")
_SPECIAL_SCHEMES = frozenset({"http", "https", "ftp", "ws", "wss", "file"})
_WEB_SCHEMES = frozenset({"http", "https", "ftp", "ws", "wss"})
_ALWAYS_INTERNAL_SCHEMES = frozenset({"gopher", "file", "dict", "ldap", "ldaps", "tftp", "jar", "netdoc"})
# Schemes only server-side request forgery uses, and cloud metadata services, which hand out credentials. These
# count wherever they appear. Other internal targets count fully only where a fetcher would read them.
_SSRF_ONLY_SCHEMES = _ALWAYS_INTERNAL_SCHEMES - {"file"}
_METADATA_HOSTS = frozenset({"metadata", "metadata.google.internal", "metadata.goog", "instance-data",
                             "instance-data.ec2.internal"})
_METADATA_NETWORKS = (ipaddress.ip_network("169.254.0.0/16"), ipaddress.ip_network("fd00:ec2::254/128"),
                      ipaddress.ip_network("100.100.100.200/32"))
# A URL after a word and a space, as in "my app at http://localhost:3000", sits in a sentence. A fetcher reads a
# value that starts with the URL, so one after =, a quote, or a bracket, or at the start of a line, isn't in one.
_WORD_END = frozenset("abcdefghijklmnopqrstuvwxyz0123456789.,:;!?)]")  # the last character of a word in a sentence
_AUTHORITY_END = re.compile(r"[/?#]")  # where the authority ends, as urlsplit reads it
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
# Version numbers are read to nine digits at most: int() refuses more than 4,300, and one crafted header must not
# be able to raise inside a check.
_CHROME = re.compile(r"chrome/(\d{1,9})")
_CHROME_VERSION = re.compile(r"chrome/(\d+(?:\.\d+)*)")
_FIREFOX = re.compile(r"firefox/(\d{1,9})")
_SAFARI = re.compile(r"version/(\d{1,4})\.(\d{1,4})(?:\.\d{1,4})? (?:mobile/\S+ )?safari/")
_BRAND = re.compile(r'"([^"]+)";\s*v="(\d{1,9})')
# Desktop Chrome has sent Chrome/<major>.0.0.0 since version 101. A full build number in an otherwise plain
# desktop Chrome user agent comes from a tool that copied an old string or made one up.
_PLAIN_DESKTOP_CHROME = re.compile(
    r"^Mozilla/5\.0 \((?:Windows NT|Macintosh|X11|CrOS)[^)]*\) AppleWebKit/537\.36 \(KHTML, like Gecko\) "
    r"Chrome/(\d{1,9})\.(\d{1,9})\.(\d{1,9})\.(\d{1,9}) Safari/537\.36$")
# Serialized Java, .NET, Python, and PHP objects, at the start of a value or after a prefix such as data:;base64,
_SERIALIZED = re.compile(r'(?:^|[,:;=\s])(?:rO0AB|AAEAAAD/////|gASV|[aA][cC][eE][dD]0005)'
                         r'|(?:^|[,;=\s])[OC]:\d+:"[\w\\]+":\d+:\{')
# An interactsh-style callback hostname: a 20-character id in base32hex, then a 13-character nonce in z-base-32,
# as one 33-character label. Callback servers run on any domain, so this matches the shape, not the domain.
# A build tool's file name can have the shape too: a letter and an MD5 hash, as in v3b9d1c7e...8e1f.main.js. So a
# label that is an MD5 hash with one character added at either end doesn't count, whatever follows it. The random 13
# characters of a callback's label fit that about once in 20,000, before its 20-character id. A callback host with a
# file extension after it still counts, because an app that serves /favicon/<host>.png fetches the host.
_OOB_LABEL = (r"[0-9a-v]{20}[ybndrfg8ejkmcpqxot1uwisza345h769]{13}"
              r"(?<![0-9a-z][0-9a-f]{32})(?<![0-9a-f]{32}[a-z])\.[a-z0-9-]+")
_OOB_SHAPE = re.compile(r"(?<![a-z0-9-])" + _OOB_LABEL)
# In a cookie the label must follow //, @, or a space, as a host does in a URL, an address, or a command. A signed
# cookie is a random token, a dot, and a signature, which can have the shape by chance.
_OOB_IN_COOKIE = re.compile(r"(?://|[@\s])" + _OOB_LABEL)
_SINGLE_LABEL = re.compile(r"[a-z0-9_-]+")
_PORT_START = re.compile(r":[0-9]")
# A token header is JSON, so it starts with { and base64 makes that ey, or ew when whitespace follows the brace.
# A token is three dot-separated runs of base64url, the first starting ey or ew (the base64 of {"). _tokens_in finds
# what e[yw][A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]* would, in linear time: that pattern retries every
# start in a long run with no dot, so 100 KB of eyJeyJ... took seconds.
_TOKEN_RUN = re.compile(r"[A-Za-z0-9_-]+")
_TOKEN_TAIL = re.compile(r"[A-Za-z0-9_-]*")
_TOKEN_HEAD = re.compile(r"e[yw]")
_KID_ATTACK = ("../", "..\\", "/dev/", "/etc/", "/proc/", "'", "|", ";", "`", "$(")
_BAD_HEADER_NAME = re.compile(r"[\s\x00-\x1f\x7f]")
_FIELD_SPLIT = re.compile(r"[\[\].]+")
_TRANSFER_CODINGS = frozenset({"chunked", "gzip", "x-gzip", "deflate", "compress", "x-compress", "identity"})
# Template probes in any engine's syntax: {{7*7}}, ${7*7}, #{7*7}, <%= 7*7 %>, {{7*'7'}}, @(7*7)
_TEMPLATE_PROBE = re.compile(r"(?:\{\{|\$\{|#\{|<%=?|\{%=?|\[\[|@\()\s*\d{1,6}\s*\*\s*['\"]?\d{1,6}['\"]?\s*"
                             r"(?:\}\}|\}|%>|%\}|\]\]|\))")
# An event handler inside a tag, such as <svg onload=...> or <img src=x onerror=...>
_EVENT_HANDLER = re.compile(r"<[a-z][a-z0-9-]*\b[^<>]{0,200}?[\s/\"']on[a-z]{3,20}\s*=")
# A script that runs in the page when an app echoes the URL back: a script tag, or a javascript: or vbscript: link as
# a parameter's value. Browsers drop tabs and line breaks inside a link's scheme, so java%09script: still runs.
_SCRIPT_TAG = re.compile(r"<\s*script\b")
_FIREFOX_115_SYSTEMS = re.compile(r"windows nt 6\.[1-3]|mac os x 10[._]1[2-4](?![0-9])")
_SCRIPT_LINK = re.compile(r"(?:^|[?&=])\s*(?:javascript|vbscript)\s*:")
_LINK_IGNORED = re.compile(r"[\t\r\n\x00]")
# MongoDB operators that bypass a password check or read data, as a JSON key or a bracketed parameter name.
_NOSQL_OPERATORS = frozenset({"$ne", "$gt", "$gte", "$lt", "$lte", "$in", "$nin", "$not", "$nor", "$or", "$regex",
                              "$where", "$exists", "$expr", "$function", "$accumulator", "$elemmatch"})
# Headers whose values carry no input an app reads, or carry a session token that other checks read.
_HEADER_VALUE_SKIP = frozenset({"host", "content-length", "connection", "accept-encoding", "authorization",
                                "cookie", "priority", "cf-ray", "cdn-loop", "cf-ipcountry", "cf-connecting-ip"})


@dataclass(frozen=True)
class Signal:
    key: str
    weight: int
    reason: str
    hard: bool = False

    def as_dict(self) -> dict:
        return {"key": self.key, "weight": self.weight, "reason": self.reason, "hard": self.hard}


class SignalSet:
    """Collects signals with the policy's weights, and drops disabled ones."""

    def __init__(self, weights: Optional[Mapping[str, int]] = None, disabled: Iterable[str] = ()):
        self.weights = dict(DEFAULT_WEIGHTS)
        self.weights.update(weights or {})
        self.disabled = set(disabled)
        self.items: List[Signal] = []
        self._seen: Set[str] = set()

    def add(self, key: str, reason: str) -> None:
        if key in self.disabled or key in self._seen:
            return
        self._seen.add(key)
        self.items.append(Signal(key, int(self.weights.get(key, 0)), reason, key in HARD))


# User agent

def is_browser_ua(ua: str) -> bool:
    return ua.startswith("Mozilla/5.0") and "gecko" in ua.lower()


def _is_mobile(ua_lower: str) -> bool:
    return any(m in ua_lower for m in ("mobile", "android", "iphone", "ipad", "ipod"))


def _chrome_major(ua_lower: str) -> Optional[int]:
    if "crios/" in ua_lower:
        return None
    match = _CHROME.search(ua_lower)
    return int(match.group(1)) if match else None


def _firefox_major(ua_lower: str) -> Optional[int]:
    if "fxios/" in ua_lower:
        return None
    match = _FIREFOX.search(ua_lower)
    return int(match.group(1)) if match else None


def _safari_version(ua_lower: str) -> Optional[Tuple[int, int]]:
    """Safari's version on macOS, iPhone, and iPad. None for other browsers on WebKit, such as Chrome and Firefox
    on iOS, and for in-app web views, which don't send Version/."""
    if any(t in ua_lower for t in ("chrome/", "chromium/", "crios/", "fxios/", "edgios/", "android")):
        return None
    match = _SAFARI.search(ua_lower)
    return (int(match.group(1)), int(match.group(2))) if match else None


def _sends_fetch_metadata(ua_lower: str) -> bool:
    """Chrome 80+, Firefox 90+, and Safari 16.4+ send Sec-Fetch-* on every request. Android in-app web views may
    not."""
    if "; wv)" in ua_lower:
        return False
    chrome = _chrome_major(ua_lower)
    if chrome is not None:
        return chrome >= 80
    firefox = _firefox_major(ua_lower)
    if firefox is not None:
        return firefox >= 90
    safari = _safari_version(ua_lower)
    return safari is not None and safari >= (16, 4)


def _origin_host(origin: str) -> str:
    rest = origin.split("://", 1)[-1]
    authority = re.split(r"[/?#]", rest, maxsplit=1)[0].rsplit("@", 1)[-1]
    if authority.startswith("["):
        return authority[1:authority.find("]")] if "]" in authority else ""
    return authority.split(":", 1)[0].rstrip(".")


def _platform_from_ua(ua_lower: str) -> Optional[str]:
    if "android" in ua_lower:
        return "android"
    if "windows nt" in ua_lower:
        return "windows"
    if "cros " in ua_lower:
        return "chrome os"
    if "macintosh" in ua_lower or "mac os x" in ua_lower:
        return "macos"
    if "linux" in ua_lower or "x11" in ua_lower:
        return "linux"
    return None


def _names_attack_tool(ua: str, rp: Rulepack) -> bool:
    lower = ua.lower()
    return ua in rp.bad_user_agents or any(m in lower for m in rp.bad_user_agent_markers)


def _named_scanner(ua: str, rp: Rulepack) -> Optional[str]:
    """The entry for the scanner this user agent names, if any. When it names an attack tool too, that one counts."""
    lower = ua.lower()
    entry = next((m for m in rp.scanner_user_agent_markers if m in lower), None)
    return None if entry is None or _names_attack_tool(ua, rp) else entry


# What the checks on whether a browser is genuine raise.
BROWSER_CHECKS = frozenset({
    "ua_forged", "ua_impossible_version", "ua_stale_browser", "ua_header_mismatch", "no_accept_language",
    "no_fetch_metadata", "origin_without_fetch_metadata", "client_hints_missing", "client_hints_mismatch",
    "fetch_metadata_mismatch"})


def _settle_scanner(out: SignalSet) -> None:
    """Several scanners put their name in an old or partial browser string, and the browser checks find fault with it.
    Then the name adds nothing on top, so the scanner scores as that string would without it. Otherwise ua_scanner
    counts. A name never lowers a score, so copying one into a forged browser string gains a script nothing."""
    keys = {s.key for s in out.items}
    if "ua_scanner" in keys and keys & BROWSER_CHECKS:
        out.items = [s for s in out.items if s.key != "ua_scanner"]


def _check_user_agent(req: Request, rp: Rulepack, out: SignalSet, browser: bool = True) -> None:
    """With browser False (a verified crawler), only the attack tool, scanner, automation, and tool checks run."""
    ua = req.user_agent.strip()
    if not ua or ua == "-":
        out.add("ua_missing", "no user agent")
        return
    lower = ua.lower()
    scanner = _named_scanner(ua, rp)
    if scanner is not None:  # the reason names the entry, so an owner who hired the scanner can remove it
        out.add("ua_scanner", f"user agent of a scanner that surveys sites or tests them for owners: {scanner}")
    elif _names_attack_tool(ua, rp):
        out.add("ua_attack_tool", "user agent of a known attack tool or campaign")
    hints = req.header("sec-ch-ua").lower()
    if any(m in lower or m in hints for m in rp.automation_markers):
        out.add("ua_automation", "automation framework in the user agent or client hints")
    if any(lower.startswith(p) for p in rp.tool_user_agent_prefixes):
        out.add("ua_tool", "command-line tool or HTTP library")
    if not browser:
        return
    if ua.startswith("Mozilla/5.0") and "gecko" not in lower and "(compatible;" not in lower:
        out.add("ua_forged", "claims to be a browser but lacks the engine token every browser sends")
    plain = _PLAIN_DESKTOP_CHROME.match(ua)
    if plain and int(plain.group(1)) >= 101 and plain.group(2, 3, 4) != ("0", "0", "0"):
        out.add("ua_impossible_version", "desktop Chrome with a full build number, which Chrome stopped sending "
                                         "in version 101")
    version = _CHROME_VERSION.search(lower)
    if version and version.group(1).count(".") != 3:
        out.add("ua_impossible_version", f"Chrome version {version.group(1)}, but every Chrome sends four numbers")
    if not _is_mobile(lower):
        # Random user-agent lists, such as sqlmap's, are full of browsers retired years ago.
        if "msie " in lower or "trident/" in lower:
            out.add("ua_stale_browser", "Internet Explorer, which Microsoft retired in 2022")
        elif (lower.startswith("opera/") or "presto/" in lower) and "opera mini" not in lower:
            out.add("ua_stale_browser", "Opera on the Presto engine, which Opera replaced in 2013")
        chrome = _chrome_major(lower)
        firefox = _firefox_major(lower)
        # Windows 7 and 8 can't run Chrome after 109, so 109 is current for them. Firefox 115, a long-support
        # release, is likewise the last Firefox for Windows 7, 8, and 8.1 and for macOS 10.12 to 10.14.
        frozen = chrome == 109 and re.search(r"windows nt 6\.[0-3]", lower) is not None
        frozen_firefox = firefox == 115 and _FIREFOX_115_SYSTEMS.search(lower) is not None
        if chrome is not None and not frozen and chrome < rp.min_browser_versions.get("chrome", 0):
            out.add("ua_stale_browser", f"desktop Chrome {chrome}, which auto-update replaced long ago")
        elif firefox is not None and not frozen_firefox and firefox < rp.min_browser_versions.get("firefox", 0):
            out.add("ua_stale_browser", f"desktop Firefox {firefox}, which auto-update replaced long ago")


def _check_headers(req: Request, rp: Rulepack, out: SignalSet) -> None:
    ua = req.user_agent
    if not is_browser_ua(ua):
        # A real browser under a user-agent override still sends these. Node's fetch sends Sec-Fetch-Mode alone,
        # so that one doesn't count.
        if ua.strip() and (req.has_header("sec-fetch-site") or req.has_header("sec-ch-ua")):
            out.add("ua_header_mismatch", "sends headers only a browser sends, under a user agent that isn't a "
                                          "browser's")
        return
    lower = ua.lower()
    chrome = _chrome_major(lower)
    # Browsers send Sec-Fetch-* and client hints only over HTTPS, so a request known to be plain HTTP skips these.
    secure = req.scheme != "http"
    if req.headers_complete:
        if not req.has_header("accept-language"):
            out.add("no_accept_language", "browser user agent without Accept-Language")
        # Browsers send Sec-Fetch-Site on every request. Node's fetch sends Sec-Fetch-Mode alone, so Mode by
        # itself doesn't count.
        if secure and _sends_fetch_metadata(lower) and not req.has_header("sec-fetch-site"):
            if req.has_header("origin"):
                out.add("origin_without_fetch_metadata",
                        "sets Origin like a browser but lacks the Sec-Fetch headers that browser always sends")
            else:
                out.add("no_fetch_metadata", "browser user agent without the Sec-Fetch headers it always sends")
        # Chrome leaves client hints off a CORS preflight (OPTIONS), though it sends the Sec-Fetch headers there.
        if (req.scheme == "https" and req.method != "OPTIONS" and chrome is not None and chrome >= 90
                and not _is_mobile(lower) and "; wv)" not in lower and not req.has_header("sec-ch-ua")):
            out.add("client_hints_missing", f"desktop Chrome {chrome} over HTTPS without the Sec-CH-UA header it "
                                            "always sends")

    site = req.header("sec-fetch-site").strip().lower()
    origin = req.header("origin").strip().lower()
    if site == "same-origin" and origin and origin != "null":
        origin_host = _origin_host(origin)
        allowed = {req.host} | {_origin_host(h.strip()) for h in req.header("x-forwarded-host").split(",") if h}
        if origin_host and origin_host not in allowed:
            out.add("fetch_metadata_mismatch", f"Sec-Fetch-Site says same-origin, but Origin names {origin_host}")

    platform_hint = req.header("sec-ch-ua-platform").strip().strip('"').lower()
    ua_platform = _platform_from_ua(lower)
    if platform_hint in {"windows", "macos", "linux", "android", "chrome os"} and ua_platform \
            and platform_hint != ua_platform:
        out.add("client_hints_mismatch", f"client hints say {platform_hint}, user agent says {ua_platform}")
        return
    mobile_hint = req.header("sec-ch-ua-mobile").strip()
    phone = "android" in lower and "mobile" in lower
    desktop = ua_platform in ("windows", "macos", "linux", "chrome os") and not _is_mobile(lower)
    if (mobile_hint == "?0" and phone) or (mobile_hint == "?1" and desktop):
        out.add("client_hints_mismatch", f"Sec-CH-UA-Mobile says {mobile_hint}, but the user agent is a "
                                         f"{'phone' if phone else 'desktop'}")
        return
    brands = {name.lower(): int(v) for name, v in _BRAND.findall(req.header("sec-ch-ua"))}
    if chrome is not None and "chromium" in brands and brands["chromium"] != chrome:
        out.add("client_hints_mismatch",
                f"client hints say Chromium {brands['chromium']}, user agent says Chrome {chrome}")


# Content: URLs, callback domains, injection strings

def _text_items(req: Request) -> Tuple[List[str], bool]:
    """The parsed values and names to search as text, and whether they all fit under MAX_TEXT."""
    parsed = req.parsed
    items, used = [], 0
    for item in parsed.values + parsed.names:
        used += len(item)
        if used > MAX_TEXT:
            return items, False
        items.append(item)
    return items, True


def _content(req: Request) -> str:
    """The path, query, and body as text, decoded the ways an app might decode them: percent-encoding, twice for a
    URL inside another URL's parameter; JSON escapes, through the parsed values and names; and Unicode
    compatibility forms, so a full-width ＜script reads as <script and a circled ① as 1."""
    items, _ = _text_items(req)
    raw = "\n".join([req.path + ("?" + req.query if req.query else ""), req.body[:MAX_CONTENT]] + items)
    text = unquote_plus(raw).replace("\\/", "/")
    if "%" in text:  # one more level, for a URL carried inside another URL's parameter
        text = text + "\n" + unquote(text)
    return unicodedata.normalize("NFKC", text).lower()


def _url_runs_script(req: Request) -> bool:
    """A script in the path or query, read as an app might decode it: once, and once more for a URL inside a
    parameter. No real visitor needs one there, unlike a body, where an editor may save a page's embed code."""
    text = unquote_plus(req.path + ("?" + req.query if req.query else ""))
    levels = [text, unquote(text)] if "%" in text else [text]
    for level in levels:
        level = unicodedata.normalize("NFKC", level).lower()
        if _SCRIPT_TAG.search(level) or _EVENT_HANDLER.search(level):
            return True
        if _SCRIPT_LINK.search(_LINK_IGNORED.sub("", level)):
            return True
    return False


def _parse_inet_aton(host: str) -> Optional[ipaddress.IPv4Address]:
    """Read an IPv4 address the way inet_aton does, so 2852039166, 0xa9fea9fe and 0251.0376.0251.0376 all
    count as 169.254.169.254."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    values = []
    for part in parts:
        try:
            if part.startswith("0x"):
                values.append(int(part, 16))
            elif len(part) > 1 and part.startswith("0"):
                values.append(int(part, 8))
            else:
                values.append(int(part, 10))
        except ValueError:
            return None
    last_bits = 32 - 8 * (len(values) - 1)
    if any(v > 255 for v in values[:-1]) or values[-1] >= 2 ** last_bits:
        return None
    number = 0
    for v in values[:-1]:
        number = (number << 8) | v
    number = (number << last_bits) | values[-1]
    return ipaddress.IPv4Address(number)


_FULL_STOPS = str.maketrans("\u3002\uff61", "..")  # ideographic full stops, which URL parsers read as dots
# What URL parsers delete from a host: the list Node 22 (ICU 78, Unicode 17) deletes under UTS #46, soft hyphens,
# zero-width spaces, variation selectors, and format controls among them, and the joiners and Mongolian todo soft
# hyphen that Python's idna codec (IDNA 2003 nameprep) also deletes.
_HOST_IGNORED_CODES = [0xAD, 0x34F, 0x1806, 0x180B, 0x180C, 0x180D, 0x180F, 0x200B, 0x200C, 0x200D, 0x2060, 0x2064,
                       0xFEFF, *range(0xFE00, 0xFE10), *range(0x1BCA0, 0x1BCA4), *range(0xE0100, 0xE01F0)]
_HOST_IGNORED = dict.fromkeys(_HOST_IGNORED_CODES)


def _ranges(codes: List[int]) -> str:
    """A character class's body for these code points, as ranges: Python's re checks a long list one by one."""
    out, codes = [], sorted(codes)
    start = previous = codes[0]
    for code in codes[1:] + [None]:
        if code is not None and code == previous + 1:
            previous = code
            continue
        out.append(re.escape(chr(start)) + ("-" + re.escape(chr(previous)) if previous > start else ""))
        if code is not None:
            start = previous = code
    return "".join(out)


_HOST_IGNORED_TEXT = re.compile("[" + _ranges(_HOST_IGNORED_CODES) + "]")


def _as_hosts_read(text: str) -> str:
    """Text without the characters URL parsers delete from a host, and with ideographic full stops as dots."""
    if _HOST_IGNORED_TEXT.search(text):
        text = _HOST_IGNORED_TEXT.sub("", text)
    return text.replace("\u3002", ".").replace("\uff61", ".")


def hosts_of(url: str) -> List[str]:
    """The host of a URL as each kind of parser reads it. Browsers end the host at a backslash; Python's urlsplit
    keeps reading to the next / and takes what follows the last @, so http://a.example\\@10.0.0.5/ has two. Each
    host also counts as browsers and Node read it once split off: percent-decoded, without the characters UTS #46
    deletes, in compatibility form, with ideographic full stops as dots, so http://127.0.0.%31/ and
    http://１２７。0。0。1/ reach 127.0.0.1."""
    return list(_hosts_and_ports(url))


def _hosts_and_ports(url: str) -> Dict[str, bool]:
    """Each host hosts_of finds, in order, and whether the reading that found it gives a port after it. The port
    is read from the authority, never the raw URL, so http://re\u00addis:6379/ and http://redis.:6379/ have one."""
    rest = url.split("://", 1)[1]
    hosts: Dict[str, bool] = {}
    for authority in (re.split(r"[/\\?#]", rest, maxsplit=1)[0], re.split(r"[/?#]", rest, maxsplit=1)[0]):
        authority = authority.rsplit("@", 1)[-1]
        if authority.startswith("["):
            end = authority.find("]")
            forms = (authority[1:end] if end >= 0 else authority[1:],)
            after = authority[end + 1:] if end >= 0 else ""
        else:
            host, colon, port = authority.partition(":")
            host = host.rstrip(".")
            decoded = unicodedata.normalize("NFKC", unquote(host).translate(_HOST_IGNORED)).lower()
            decoded = decoded.translate(_FULL_STOPS).rstrip(".")
            forms, after = (host, decoded), colon + port
        has_port = bool(_PORT_START.match(after))
        for form in forms:
            hosts[form] = hosts.get(form, False) or has_port
    return hosts


def _ip_of_host(host: str):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return _parse_inet_aton(host) if re.fullmatch(r"[0-9a-fx.]+", host) else None


def _unwrap(addr):
    """The IPv4 address inside an IPv6 one that carries it: mapped (::ffff:a.b.c.d), NAT64 (64:ff9b::a.b.c.d), or
    6to4 (2002:ab:cd::)."""
    if addr is not None and addr.version == 6:
        if addr.ipv4_mapped is not None:
            return addr.ipv4_mapped
        if addr in _NAT64:
            return ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
        if addr.sixtofour is not None:
            return addr.sixtofour
    return addr


def internal_host_reason(host: str, rp: Rulepack) -> Optional[str]:
    if not host:
        return None
    if host in rp.internal_hostnames or any(host.endswith(s) for s in rp.internal_host_suffixes):
        return f"internal host name {host}"
    if any(host.endswith(s) for s in rp.wildcard_dns_suffixes):
        return f"wildcard DNS name {host}, which can point at any address"
    addr = _unwrap(_ip_of_host(host))
    if addr is None:
        return None
    if not addr.is_global:
        return f"non-public address {addr}"
    return None


def urls_in(text: str) -> List[str]:
    """Every URL in the text, including one nested inside another URL's parameters, written with :// whatever
    run of slashes the text used. Each is cut at MAX_URL characters, and the first MAX_URLS are returned."""
    return [url for url, _ in _urls_with_place(text)[0]]


def _after_a_word(text: str, line_start: int, at: int) -> bool:
    """A word, then spaces or tabs, just before at, on the line that starts at line_start."""
    i = at
    while i > line_start and text[i - 1] in " \t":
        i -= 1
    return line_start < i < at and text[i - 1] in _WORD_END


def _urls_with_place(text: str, limit: int = MAX_URLS) -> Tuple[List[Tuple[str, bool]], bool]:
    """urls_in, with whether each URL sits in a sentence (after a word and a space on its line), and whether every
    URL was read. One wasn't when there are more than MAX_URLS, or a URL's host and user name run past MAX_URL,
    which no real URL's do.

    URLs nest (http://http://http://...), so the work for each one is kept to its own part of the text: the end
    found for one URL serves the next while it lies ahead, the line's start is searched for only since the last
    URL, and a URL is cut at MAX_URL. A URL with the scheme and authority of one already found counts once, and
    the scan stops at MAX_URL_STARTS of them. Without that, a body of nested URLs took minutes."""
    found: List[Tuple[str, bool]] = []
    seen = set()  # (lead, authority, in a sentence): a URL judged the same way as one already found
    whole = True
    line_start = scanned = 0
    end = -1  # where the URL found last ends, or len(text) when nothing after it ends one
    for n, match in enumerate(_URL_START.finditer(text)):
        if n == MAX_URL_STARTS:
            return found, False
        scheme, sep = match.group(1).lower(), match.group(2)
        if sep != "//" and scheme not in _SPECIAL_SCHEMES:
            continue
        if end < match.end():
            stop = _URL_END.search(text, match.end())
            end = stop.start() if stop else len(text)
        newline = text.rfind("\n", scanned, match.start())
        if newline >= 0:
            line_start = newline + 1
        scanned = match.start()
        cut = min(end, match.end() + MAX_URL)
        authority_end = _AUTHORITY_END.search(text, match.end(), cut)
        if cut < end and not authority_end:
            whole = False
        # file:///tmp/x has no host; any other run of slashes reads as // (file://// is a Windows share).
        lead = f"{scheme}:///" if scheme == "file" and sep == "///" else f"{scheme}://"
        in_sentence = _after_a_word(text, line_start, match.start())
        key = (lead, text[match.end():authority_end.start() if authority_end else cut], in_sentence)
        if key in seen:
            continue
        if len(found) == limit:
            return found, False
        seen.add(key)
        found.append((lead + text[match.end():cut], in_sentence))
    return found, whole


_URL_EDGE = "".join(map(chr, range(33)))  # what a fetcher strips from a URL's ends: C0 controls and spaces


_NO_SCHEME = re.compile(r"[/\\]{2,}(?=[^/\\])")  # //host, ///host, \\host: a URL that takes the page's scheme


# A leading run of slashes, which browsers read as // however long, cut to four. The run counts the full-width
# slashes compatibility form turns into / and \\, and the scheme before it may be full-width too.
_SLASH = "/\\\\" + "\uff0f\uff3c\ufe68"  # / and \\, as a character class, and what compatibility form makes them
_ANY_WIDTH_SCHEME = r"[a-z\uff41-\uff5a][a-z0-9+.\uff41-\uff5a\uff10-\uff19\uff0b\uff0e\uff0d-]{1,30}[:\uff1a]"
_SLASH_RUN = re.compile(r"((?:" + _ANY_WIDTH_SCHEME + r")?[" + _SLASH + r"]{4})[" + _SLASH + r"]+", re.I)
_ONLY_SLASHES = re.compile(r"(?:[a-z][a-z0-9+.-]{1,30}:)?[/\\]+", re.I)
_BROWSER_AUTHORITY_END = re.compile(r"[/\\?#]")  # where browsers end the authority; urlsplit ends it at [/?#]


def _fetcher_form(value: str) -> str:
    """A value as a fetcher reads a URL: browsers, Node's URL, and Python's urlsplit strip control characters and
    spaces from the ends and drop tabs and line breaks from inside, so http://loc\\talhost/ fetches localhost. A
    leading run of slashes is cut to four. Linear in the value."""
    value = value.strip().strip(_URL_EDGE).replace("\t", "").replace("\n", "").replace("\r", "")
    run = _SLASH_RUN.match(value)
    return run.group(1) + value[run.end():] if run else value


def _value_urls(req: Request) -> Tuple[List[str], bool]:
    """The URLs a fetcher could reach from each value that is one, which is what an app fetches, and whether each
    was read whole.

    A value is read as given and decoded once more, since a fetcher reads http://example.com%2f@10.0.0.5/
    undecoded and reaches 10.0.0.5, while an app that decodes it first reaches example.com. Both readings are
    cleaned in full and searched whole for where the authority ends, so no padding or user name, however long,
    keeps the host out of reach. An app may also put a value in compatibility form before it fetches it, which
    turns http://example.com／@10.0.0.5/ into a different URL. That form can make one character eighteen, so it
    covers the first 3 * MAX_URL characters, read after the leading run of slashes is cut."""
    out, seen, whole = [], set(), True
    for given in req.parsed.values:
        readings = {}  # in a fixed order, so the reason names the same host in every process
        for form in (given, unquote_plus(given).replace("\\/", "/")):
            cleaned = _fetcher_form(form).lower()
            readings.setdefault(cleaned, False)
            start = cleaned[:3 * MAX_URL]
            normal = _fetcher_form(unicodedata.normalize("NFKC", start)).lower()
            readings.setdefault(normal, len(start) < len(cleaned))
        for reading, cut in readings.items():
            urls, read = _whole_value_urls(reading, cut)
            whole = whole and read
            for url in urls:
                if url not in seen:
                    seen.add(url)
                    out.append(url)
    return out, whole


def _host_and_port(authority: str) -> Tuple[str, str]:
    """An authority's host, brackets kept, and its port with the colon, leading zeros dropped as fetchers drop
    them, so :0000080 reads as :80."""
    if authority.startswith("["):
        close = authority.find("]")
        host, port = (authority[:close + 1], authority[close + 1:]) if close >= 0 else (authority, "")
    else:
        host, colon, port = authority.partition(":")
        port = colon + port
    digits = port[1:]
    if digits.isascii() and digits.isdigit():
        port = ":" + (digits.lstrip("0") or "0")
    return host, port[:32]


def _whole_value_urls(value: str, cut: bool) -> Tuple[List[str], bool]:
    """The URLs a value that is one leads to: its scheme with the host and port after the last @ of its
    authority, as browsers end the authority and as urlsplit does. A value with no scheme counts as http when it
    starts with two or more slashes or backslashes, which browsers and Node resolve against the page as //host.
    False when a host is longer than MAX_URL even once decoded and stripped of what parsers delete, which no real
    host is, or when the value was cut before its authority ended."""
    match = _URL_START.match(value)
    if match:
        scheme, sep = match.group(1).lower(), match.group(2)
        if sep != "//" and scheme not in _SPECIAL_SCHEMES:
            return [], True
        lead = f"{scheme}:///" if scheme == "file" and sep == "///" else f"{scheme}://"
    else:
        match = _NO_SCHEME.match(value)
        if not match:
            return [], not (cut and _ONLY_SLASHES.fullmatch(value))  # cut before what follows the slashes
        lead = "http://"
    urls, read = [], True
    for authority_end in (_BROWSER_AUTHORITY_END, _AUTHORITY_END):
        found = authority_end.search(value, match.end())
        if found is None and cut:
            read = False
        authority = value[match.end():found.start() if found else len(value)]
        host, port = _host_and_port(authority[authority.rfind("@") + 1:])
        if len(host) > MAX_URL:
            host = _as_hosts_read(unquote(host))  # what a fetcher reads of it, which may be short
            if len(host) > MAX_URL:
                read, host = False, host[:MAX_URL]
        url = lead + host + port + "/"
        if url not in urls:
            urls.append(url)
    return urls, read


def _check_content(req: Request, rp: Rulepack, out: SignalSet, fetches_urls: bool = False) -> None:
    text = _content(req)
    hosts_read = _as_hosts_read(text)  # a soft hyphen or 。 in a callback domain, which a fetcher drops or reads as .
    if rp.oob_pattern.search(text) or (hosts_read != text and rp.oob_pattern.search(hosts_read)):
        out.add("oob_callback", "points at an out-of-band callback service used to confirm blind attacks")
    elif _OOB_SHAPE.search(text) or (hosts_read != text and _OOB_SHAPE.search(hosts_read)):
        out.add("oob_callback_shape", "contains a hostname shaped like an interactsh callback, on any domain")
    slashed = text.replace("\\", "/")  # Windows servers read ..\\..\\ as ../../
    if _url_runs_script(req):  # in place of injection_probe: the same test string, where only an attack puts it
        out.add("script_injection", "the URL carries a script tag, an event handler, or a javascript: link, which "
                                    "runs in the page when the app echoes it")
    elif any(m in text or m in slashed for m in rp.injection_markers):
        out.add("injection_probe", "contains an injection test string")
    elif _TEMPLATE_PROBE.search(text):
        out.add("injection_probe", "contains a template injection test, such as {{7*7}} or ${7*7}")
    elif _EVENT_HANDLER.search(text):
        out.add("injection_probe", "contains an HTML tag with an event handler, such as <svg onload=...>")
    elif any(part in _NOSQL_OPERATORS for name in req.parsed.names for part in _FIELD_SPLIT.split(name.lower())):
        out.add("injection_probe", "contains a MongoDB operator, such as $ne or $where, as a field name")
    sender = _unwrap(_ip_of_host(req.ip.lower())) if req.ip else None
    # An action that fetches URLs (a link preview, a PDF renderer) may fetch one inside a sentence too.
    found, whole = _urls_with_place(text)
    held, held_whole = _value_urls(req)
    whole = whole and held_whole
    if not whole:
        out.add("unread_input", "more URLs, or a longer one, than Oluso judges in one request")
    if fetches_urls and not (whole and req.parsed.complete and req.body_complete and _text_items(req)[1]):
        # A URL in what Oluso didn't read could be the one the server fetches.
        out.add("internal_url", "Oluso couldn't read all of this request, on an action that fetches URLs")
    # A field that holds a URL whole is what an app fetches, so it's judged however many URLs the text has.
    places = [(url, False) for url in held] + found
    for url, in_sentence in places:
        scheme = url.split("://", 1)[0]
        for host, has_port in _hosts_and_ports(url).items():
            _judge_url(url, scheme, host, has_port, sender, rp, out, mention=in_sentence and not fetches_urls)


def _is_metadata(host: str, addr) -> bool:
    return host in _METADATA_HOSTS or (addr is not None and any(
        addr.version == n.version and addr in n for n in _METADATA_NETWORKS))


def _mentionable(host: str, addr, service: bool = False) -> bool:
    """Internal targets people name in ordinary writing: a loopback or private address written as an address,
    localhost, a local file (file:/// or file://localhost/), and, with service, a bare service name given a
    port. A wildcard DNS name can point at a metadata service, an internal name at anything, and a file:// URL
    with a host at a Windows network share, so those, link-local addresses, and metadata services never are."""
    if _is_metadata(host, addr):
        return False
    if addr is not None:
        return (addr.is_loopback or addr.is_private) and not addr.is_link_local
    return service or host in ("", "localhost") or host.endswith(".localhost")


def _judge_url(url: str, scheme: str, host: str, has_port: bool, sender, rp: Rulepack, out: SignalSet,
               mention: bool = False) -> None:
    """mention is True for a URL in a sentence on an action that doesn't fetch URLs. There a loopback or private
    address, localhost, a service name with a port, or a file:// URL is internal_url_mention, which doesn't stop
    the request alone: someone asking for help with http://localhost:3000 isn't attacking. Every other internal
    target stays internal_url."""
    addr = _unwrap(_ip_of_host(host))
    if sender is not None and addr == sender:
        out.add("callback_to_sender", "a URL aimed back at the sender's own address, where an attacker listens for "
                                      "callbacks")
    if scheme in _ALWAYS_INTERNAL_SCHEMES:
        soft = mention and scheme == "file" and _mentionable(host, addr)
        out.add("internal_url_mention" if soft else "internal_url",
                f"{scheme}:// URL, which only server-side request forgery uses")
        return
    reason = internal_host_reason(host, rp)
    if reason:
        soft = mention and _mentionable(host, addr)
        out.add("internal_url_mention" if soft else "internal_url", f"URL aimed inside the network: {reason}")
        return
    if scheme not in _WEB_SCHEMES:
        return  # an app's own scheme, such as myapp://callback, names no host on the network
    if addr is not None:
        if addr != sender:
            out.add("ip_literal_url", f"URL aimed at the raw address {addr} instead of a host name, as a test "
                                      "server's listener often is")
    elif _SINGLE_LABEL.fullmatch(host):
        if has_port:  # http://redis:6379/ names a service inside a container network
            soft = mention and _mentionable(host, addr, service=True)
            out.add("internal_url_mention" if soft else "internal_url",
                    f"URL aimed inside the network: service name {host} with a port")
        else:
            out.add("single_label_url", f"URL with the bare host name {host}, which resolves only inside a network")
    if any(host == r or host.endswith("." + r) for r in rp.open_redirectors):
        out.add("open_redirector", f"URL through the open redirector {host}")


# Header values: the strong checks on cookies, Referer, User-Agent, and the rest, which log libraries and apps read

def header_values(req: Request) -> List[str]:
    """Every header value an app or its logger might read, with each cookie value on its own, decoded."""
    values = [unquote_plus(value) for _, value in req.cookies()]
    values += [value for name, value in req.headers.items() if name not in _HEADER_VALUE_SKIP]
    return [unicodedata.normalize("NFKC", v).lower() for v in values if v]


def _names_callback(shape: re.Pattern, text: str) -> bool:
    """Whether the text holds a callback host, as sent or once its percent-encoding is undone: once, and once more
    for a URL inside another URL's parameter. The F of %2F would otherwise run into the host's first label."""
    levels = [text]
    while "%" in levels[-1] and len(levels) < 3:
        levels.append(unquote(levels[-1]))
    for level in levels:
        level = unicodedata.normalize("NFKC", level).lower()
        hosts_read = _as_hosts_read(level)
        if shape.search(level) or (hosts_read != level and shape.search(hosts_read)):
            return True
    return False


def _check_header_values(req: Request, rp: Rulepack, out: SignalSet) -> None:
    values = header_values(req)
    joined = "\n".join(values)
    hosts_read = _as_hosts_read(joined)  # a soft hyphen or 。 in a callback domain, as in the body
    if rp.oob_pattern.search(joined) or (hosts_read != joined and rp.oob_pattern.search(hosts_read)):
        out.add("oob_callback", "a header names an out-of-band callback service used to confirm blind attacks")
    else:
        sent = "\n".join(value for name, value in req.headers.items() if name not in _HEADER_VALUE_SKIP)
        cookies = "\0".join(value for _, value in req.cookies())  # \0, so the start of a value isn't a space
        if _names_callback(_OOB_SHAPE, sent) or _names_callback(_OOB_IN_COOKIE, unquote_plus(cookies)):
            out.add("oob_callback_shape", "a header or cookie contains a hostname shaped like an interactsh callback, "
                                          "on any domain")
    if any(m in joined for m in rp.header_markers):
        out.add("injection_probe", "a header carries an injection test string, such as ${jndi:")
    if any(serialized(value) for _, value in req.cookies()):
        out.add("deserialization_probe", "a cookie carries a serialized Java, .NET, PHP, or Python object")
    for value in values:
        normal = _sql_normal(value[:VALUE_WINDOW])
        if any(p.search(normal) for p in _SQL_STRONG):
            out.add("sql_injection", "a header or cookie carries SQL injection")
            return


def _check_tool_headers(req: Request, rp: Rulepack, out: SignalSet) -> None:
    """Headers some attack tools add to every request, which give the tool away under any user agent."""
    for name, value in rp.tool_headers:
        if req.has_header(name) and value in req.header(name).lower():
            sent = f"{name}: {value}" if value else name
            out.add("attack_tool_header", f"a header only an attack tool sends: {sent}")
            return


# Tokens: a JSON Web Token whose header turns off or redirects signature checks

def _tokens_in(text: str) -> List[str]:
    """Each run of base64url that starts with ey or ew and at least four more characters, followed by a dot, a run,
    a dot, and a run: a token's first part takes its run to the end, since no dot is inside one, so a run either
    starts a token at its first ey or ew with six characters left, or none."""
    found, at = [], 0
    while True:
        run = _TOKEN_RUN.search(text, at)
        if not run:
            return found
        start, end = run.span()
        head = _TOKEN_HEAD.search(text, start, end - 4)
        if head and text.startswith(".", end):
            middle = _TOKEN_TAIL.match(text, end + 1).end()
            if text.startswith(".", middle):
                last = _TOKEN_TAIL.match(text, middle + 1).end()
                found.append(text[head.start():last])
                at = last
                continue
        at = end


def _jwt_headers(req: Request) -> Iterator[tuple]:
    """Each signed token's header, from any request header (X-Access-Token as much as Authorization), the query,
    or the body."""
    sources = list(req.headers.values()) + [unquote(req.query), req.body[:MAX_CONTENT]]
    for source in sources:
        for token in _tokens_in(source or ""):
            head = token.split(".", 1)[0]
            try:
                raw = base64.urlsafe_b64decode(head + "=" * (-len(head) % 4))
                text = raw.decode(json.detect_encoding(raw), "surrogatepass")  # as json.loads reads bytes
            except (ValueError, binascii.Error):
                continue
            if too_deep(text):
                yield TOO_DEEP, token
                continue
            try:
                header = json.loads(text)
            except (ValueError, RecursionError):
                continue
            if isinstance(header, dict) and "enc" not in header:  # signed tokens only, not encrypted ones
                yield header, token


def _check_tokens(req: Request, out: SignalSet) -> None:
    for header, token in _jwt_headers(req):
        if header is TOO_DEEP:
            out.add("jwt_tampered", "token whose header is nested deeper than a parser accepts, which can hide alg "
                                    "none from one parser and not another")
            return
        alg, kid = header.get("alg"), header.get("kid")
        if isinstance(alg, str) and alg.strip().lower() == "none":
            out.add("jwt_tampered", "token with alg none, which turns off signature checks")
            return
        if isinstance(kid, str) and any(m in kid for m in _KID_ATTACK):
            out.add("jwt_tampered", "token whose key id carries a file path or injection string")
            return
        if any(k in header for k in ("jku", "x5u", "jwk")) and str(header.get("typ", "")).lower() != "dpop+jwt":
            out.add("jwt_tampered", "token that tells the server where to fetch its key (jku, x5u, or jwk), so "
                                    "the sender can sign with a key of their own")
            return
        if token.endswith("."):
            out.add("jwt_tampered", "token with its signature stripped")
            return


# Fields an action never accepts from a client, such as is_admin on sign-up

def field_names(req: Request) -> Set[str]:
    """Every field name in the query string and the JSON, form, or multipart body, at any depth, lowercased.
    user[role] and user.role give user and role."""
    names: Set[str] = set()
    for name in req.parsed.names:
        names.update(part for part in _FIELD_SPLIT.split(name.lower()) if part)
    return names


def _squash(name: str) -> str:
    """A field name as frameworks match it: is_admin, isAdmin, is-admin, and IsAdmin are one field."""
    return re.sub(r"[_\-\s]", "", name.lower())


def _check_fields(req: Request, forbidden_fields: Iterable[str], out: SignalSet) -> None:
    if not (req.body or req.query):
        return
    names = field_names(req)
    if "__proto__" in names or {"constructor", "prototype"} <= names:
        out.add("prototype_pollution", "sets __proto__ or constructor.prototype, which rewrites every object in a "
                                       "JavaScript server")
    forbidden = {_squash(f): f for f in forbidden_fields}
    sent = sorted({forbidden[_squash(n)] for n in names if _squash(n) in forbidden})
    if sent:
        out.add("forbidden_field", f"sent {', '.join(sent)}, which this action never accepts from a client")
    parsed = req.parsed
    count = len(set(parsed.query_names))
    count += len(parsed.data) if isinstance(parsed.data, dict) else (0 if parsed.data is not None
                                                                      else len(set(parsed.body_names)))
    if count > FLOOD_NAMES:
        out.add("parameter_flood", f"{count} parameter names in one request, as a parameter-mining tool sends")


# Framing: headers that make a front proxy and the app disagree on where a request ends

def _check_framing(req: Request, out: SignalSet) -> None:
    if req.fragment:
        # Hard: a solved puzzle mustn't let it through, since a script that solves one can still send the #.
        out.add("target_fragment", "a # in the request target, which no browser sends and servers read in "
                                   "different ways, so the path Oluso judges may not be the one the app serves")
    codings = [c.strip().lower() for c in req.header("transfer-encoding").split(",")] \
        if req.has_header("transfer-encoding") else []
    if req.has_header("content-length") and req.has_header("transfer-encoding"):
        out.add("desync_probe", "sends both Content-Length and Transfer-Encoding, a request smuggling probe")
    elif "," in req.header("content-length"):
        out.add("desync_probe", "sends Content-Length more than once, a request smuggling probe")
    elif any(c not in _TRANSFER_CODINGS for c in codings):
        out.add("desync_probe", "a Transfer-Encoding no server defines, such as xchunked, a request smuggling probe")
    elif any(_BAD_HEADER_NAME.search(name) for name in req.headers):
        out.add("desync_probe", "a header name with whitespace or a control character, a request smuggling probe")


# SQL injection, judged one parameter value at a time

class _OrderBy:
    r"""ORDER BY and a column number to the end of the query, after a quote or a bracket: 1' ORDER BY 3--. This was
    the pattern (?:^|['")])\s*\)*\s*order\s+by\s+\d+\s*(?:--|#|$), which retried the brackets before it from every
    bracket and took time in the square of their number. The scan finds each ORDER BY and looks back once."""

    _TAIL = re.compile(r"order\s+by\s+\d+\s*(?:--|#|$)")

    def search(self, text: str):
        for match in self._TAIL.finditer(text):
            start = match.start()
            while start and (text[start - 1] == ")" or text[start - 1].isspace()):
                start -= 1
            if not start or text[start - 1] in "'\"" or ")" in text[start:match.start()]:
                return match
        return None


class _SqlmapCharacters:
    """sqlmap's heuristic characters, 1)(.,""'.( and the like: five or more of ()'". in a row with a quote and a
    bracket among them. This was a pattern with two lookaheads, which read a run again from each of its characters
    and took time in the square of its length."""

    _RUN = re.compile(r"[()'\".,]{5,}")

    def search(self, text: str):
        for match in self._RUN.finditer(text):
            run = match.group()
            if ("'" in run or '"' in run) and ("(" in run or ")" in run):
                return match
        return None


_ORDER_BY = _OrderBy()
_SQLMAP_CHARACTERS = _SqlmapCharacters()
_SQL_STRONG = tuple(re.compile(p) for p in (
    # Boolean tests: OR 1=1, AND 2786=2786, AND 7614=8105, ' OR 'a'='a
    r"(?:^|['\")\s])(?:and|or|xor|&&|\|\|)\s*['\"(]?\s*"
    r"(?:(\w+)\s*['\")]?\s*=\s*['\"(]?\s*\1(?!\w)|\d{3,}\s*(?:=|<>|!=|<|>)\s*\d{3,})",
    # Time delays, with plain arithmetic allowed inside the brackets: SLEEP(5), SLEEP(2+3)
    r"\b(?:sleep|pg_sleep)\s*\(\s*\d[\d.\s+*/()-]{0,20}\)",
    r"\bbenchmark\s*\(\s*\d+\s*,",
    r"\bwaitfor\s+(?:delay|time)\s+'",
    r"\b(?:dbms_pipe\.receive_message|dbms_lock\.sleep)\b|\brandomblob\s*\(\s*\d{6,}",
    # UNION SELECT followed by something only a query has. A bracket can stand in for a space: UNION(SELECT 1,2)
    r"\bunion(?:\s+(?:all|distinct))?(?:\s+|\s*\(\s*)select\s+(?:null\b|@@|0x|char\s*\(|concat|"
    r"\(*\s*\d+\s*(?:,|--|#|\)|$|from\b)|[\w.]+\s*(?:,|\(|from\b))",
    # Error-based extraction and system catalogs
    r"\b(?:extractvalue|updatexml)\s*\(|\bconvert\s*\(\s*int\s*,",
    r"@@version\b|\binformation_schema\b|\bpg_catalog\b|\bsysobjects\b|\bmysql\.user\b|\bxp_cmdshell\b|"
    r"\bload_file\s*\(|\binto\s+(?:out|dump)file\b",
    # Column counting (ORDER BY 3--, in _ORDER_BY) and stacked statements
    r";\s*(?:drop\s+(?:table|database)|truncate\s+table|exec(?:ute)?\s*(?:\(|master|xp_)|declare\s+@|"
    r"shutdown\b|insert\s+into|delete\s+from|update\s+\w+\s+set\s+\w+\s*=|select\s+(?:pg_sleep|sleep|\*|@@|\d))",
    # A quote that closes the string, then a comment that cuts off the rest of the query: admin'--
    r"['\"]\s*\)*\s*(?:--[\s-]*|#)$",
)) + (_ORDER_BY,)
_SQL_PROBE = tuple(re.compile(p) for p in (
    r"^[\w.@-]*\s*['\"\\]+\)*$",       # 1'  admin"  5\\  3 '
    r"^['\"]+[\w.@-]*$",                 # '1
)) + (_SQLMAP_CHARACTERS,)
_SPACES = re.compile(r"\s+")


def parameter_values(req: Request) -> List[str]:
    """Path segments, then every query, form, JSON, and multipart value, decoded the way the app decodes them."""
    values = [unquote(seg) for seg in req.path.split("/") if seg]
    return values + [v for v in req.parsed.values if v]


def _strip_comments(value: str, versioned: bool) -> str:
    opener = "/*!" if versioned else "/*"
    out: List[str] = []
    at = 0
    while True:
        start = value.find(opener, at)
        if start < 0:
            break
        inner = start + len(opener)
        if versioned:
            while inner < len(value) and value[inner].isdecimal():  # what \d matches in a str pattern
                inner += 1
        end = value.find("*/", inner)
        if end < 0:  # no comment after this one closes either
            break
        out += [value[at:start], " " + value[inner:end] + " " if versioned else " "]
        at = end + 2
    out.append(value[at:])
    return "".join(out)


def _strip_sql_comments(value: str) -> str:
    """Versioned comments become their text, since /*!50000UNION*/ runs as UNION in MySQL, and then every other
    comment becomes a space (UNION/**/SELECT). A comment with no end stays. Each pass finds a comment's end once,
    so the time grows with the length: a pattern looked for the end from every unclosed start, and a body of
    unclosed comments took minutes."""
    return _strip_comments(_strip_comments(value, versioned=True), versioned=False)


def _sql_decoded(value: str) -> str:
    for _ in range(3):  # sqlmap and WAF-evasion tampers encode twice or more
        decoded = unquote_plus(value)
        if decoded == value:
            break
        value = decoded
    return _strip_sql_comments(value)


def _sql_finish(value: str) -> str:
    return _SPACES.sub(" ", unicodedata.normalize("NFKC", value).lower()).strip()


def _sql_normal(value: str) -> str:
    return _sql_finish(_sql_decoded(value))


SQL_PIECE = 4 * VALUE_WINDOW  # characters of a long value's start and end put in compatibility form


def _sql_windows(value: str) -> List[str]:
    """_windows(_sql_normal(value)), in time linear in the value. Comments are cut and white space collapsed first,
    so padding still can't push a payload out of the windows, and then only the start and end of a value that's
    still long are put in compatibility form, which can make one character eighteen."""
    value = _SPACES.sub(" ", _sql_decoded(value))
    if len(value) <= SQL_PIECE:
        return _windows(_sql_finish(value))
    start, end = _sql_finish(value[:SQL_PIECE]), _sql_finish(value[-SQL_PIECE:])
    if len(start) + len(end) <= 2 * VALUE_WINDOW:  # too little was left to cut by windows
        return _windows(_sql_finish(value))
    return [start[:VALUE_WINDOW], end[-VALUE_WINDOW:]]


def _windows(value: str) -> List[str]:
    """A value, or its start and end when it's long. Padding is cut before this, since _sql_normal collapses
    whitespace and comments."""
    if len(value) <= VALUE_WINDOW:
        return [value]
    return [value[:VALUE_WINDOW], value[-VALUE_WINDOW:]]


# Shell commands after a separator: ; id, | whoami, && cat /etc/passwd, $(id), `id`, a newline, and so on
_CMD_SEP = r"(?:[;|`\n\r]|&&|\$\()"
_CMD_END = r"\s*(?:$|[;|`&#)\n\r])"
_PATHISH = r"(?:[/~]|\.\.?/|[a-z]:\\)"
_COMMAND = tuple(re.compile(p) for p in (
    _CMD_SEP + r"\s*(?:id|whoami|uname(?:\s+-[a-z]+)?|pwd|hostname|ifconfig|ipconfig|printenv|env)" + _CMD_END,
    _CMD_SEP + r"\s*(?:cat|head|tail|more|less|type|nl|tac)\s+(?:-[a-z]+\s+)*" + _PATHISH,
    _CMD_SEP + r"\s*(?:ls|dir)(?:\s+-[a-z]+)*(?:" + _CMD_END + r"|\s+" + _PATHISH + ")",
    _CMD_SEP + r"\s*(?:sleep|timeout)\s+\d+" + _CMD_END,
    _CMD_SEP + r"\s*ping\s+-[cn]\s*\d+",
    _CMD_SEP + r"\s*(?:curl|wget|nc|ncat|netcat|bash|sh|nslookup|dig|powershell(?:\.exe)?|cmd(?:\.exe)?|python3?"
               r"|perl|php)\s+(?:-|https?:|/)",
    r"`\s*(?:id|whoami|uname|hostname|curl|wget|sleep|nslookup|ping)\b[^`]*`",
))
_IFS = re.compile(r"\$\{ifs[^}]*\}|\$ifs\b")


def _command_normal(value: str) -> str:
    for _ in range(3):
        decoded = unquote_plus(value)
        if decoded == value:
            break
        value = decoded
    return _IFS.sub(" ", unicodedata.normalize("NFKC", value).lower())


def _pickle(value: str) -> bool:
    """A base64 Python pickle of protocol 2 to 5: it starts with byte 0x80 and the protocol, and ends with STOP."""
    value = value.strip()
    if not value.startswith("gA") or not 8 <= len(value) <= MAX_CONTENT:
        return False
    try:
        raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_" if "-" in value or "_" in value
                               else None)
    except (binascii.Error, ValueError):
        return False
    return len(raw) >= 3 and raw[0] == 0x80 and 2 <= raw[1] <= 5 and raw[-1] == 0x2E


_SERIALIZED_HINTS = ("rO0AB", "AAEAAAD", "gASV", "0005", ':"')


def serialized(value: str) -> bool:
    """A serialized object, or a pickle of protocol 2 to 5. The substring test first keeps long text fast."""
    if any(hint in value for hint in _SERIALIZED_HINTS) and _SERIALIZED.search(value.strip()):
        return True
    return _pickle(value)


def _check_values(req: Request, out: SignalSet) -> None:
    values = parameter_values(req)
    if any(serialized(v) for v in values):
        out.add("deserialization_probe", "a parameter carries a serialized Java, .NET, PHP, or Python object")
    judged: List[str] = []
    budget = MAX_JUDGED
    for raw in values + list(req.parsed.names):
        for window in _sql_windows(raw):
            budget -= len(window)
            if budget < 0:
                out.add("unread_input", "more parameter text than Oluso judges in one request")
                break
            judged.append(window)
        if budget < 0:
            break
    _check_sql(judged, out)
    for raw in values:
        if len(raw) <= MAX_COMMAND_VALUE * 3:
            value = _command_normal(raw)
            if len(value) <= MAX_COMMAND_VALUE and any(p.search(value) for p in _COMMAND):
                out.add("command_injection", "a parameter carries a shell command after a separator, such as "
                                             "; id or | whoami")
                break


def _check_sql(values: List[str], out: SignalSet) -> None:
    probe = False
    for value in values:
        if any(p.search(value) for p in _SQL_STRONG):
            out.add("sql_injection", "a parameter carries SQL injection: a boolean test, delay, UNION, or comment")
            return
        probe = probe or any(p.search(value) for p in _SQL_PROBE)
    if probe:
        out.add("sql_probe", "a parameter carries a stray quote or the characters sqlmap uses to test for errors")


# Header injection: a CR or LF in the path or query, followed by something shaped like a header

_LINE_BREAK = re.compile("[\r\n\u560a\u560d]")
_SPACE_RUN = re.compile(r"\s*")
_HEADER_NAME = re.compile(r"[a-z0-9-]{2,40}\s*:", re.I)


def _crlf_header(text: str) -> bool:
    r"""A line break, spaces, then a header name and a colon: %0d%0aSet-Cookie:. This was the pattern
    [\r\n\u560a\u560d]\s*[a-z0-9-]{2,40}\s*:, which read a run of breaks again from each break in it. Only the end
    of a run can start a name, so each run is read once."""
    after = -1
    for match in _LINE_BREAK.finditer(text):
        if match.start() < after:
            continue  # a break inside the run just read, which ends at the same place
        after = _SPACE_RUN.match(text, match.end()).end()
        if _HEADER_NAME.match(text, after):
            return True
    return False


def _check_crlf(req: Request, out: SignalSet) -> None:
    text = req.path + "?" + req.query
    for _ in range(3):
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
    if _crlf_header(text):
        out.add("crlf_injection", "the path or query carries a line break followed by a header, which splits a "
                                  "response or a redirect")


# Limits on how much of a request Oluso reads

def _check_limits(req: Request, out: SignalSet) -> None:
    parsed = req.parsed
    if not req.body_complete:
        out.add("unread_input", "the body is over the adapter's size limit, so Oluso didn't read it")
    elif parsed.deep:
        out.add("unread_input", "JSON nested deeper than a parser accepts")
    elif parsed.unclear:
        out.add("unread_input", parsed.unclear)
    elif not parsed.complete:
        out.add("unread_input", "more fields or nesting than Oluso reads")
    elif not _text_items(req)[1]:
        out.add("unread_input", "more parameter text than Oluso searches in one request")


# Path

_PAGE_ASSET = re.compile(r"\.(?:css|js|mjs|map|png|jpe?g|gif|svg|webp|avif|ico|bmp|woff2?|ttf|otf|eot|mp4|webm"
                         r"|mp3|ogg)\Z")
_SERVER_SCRIPT = re.compile(r"\.(?:php[0-9]?|phtml|aspx?|ashx|jsp|cgi)(?:/|$)")
# More of what can run a script and hand it the rest of the path. .pl and .py are also country domains, and page caches
# and image proxies put host names in paths, so www.example.pl/ and https://example.pl/ don't count.
_PATH_TO_SCRIPT = re.compile(r"/cgi-bin/|\.(?:phar|asmx|svc|jspx|cf[cm]|fcgi|rb)/|(?:^|[^:])/[^/.]+\.p[ly]/")
# What no page asset's address holds once it's decoded: a ? or #, which a second decode turns into a query or a
# fragment (/login%3f.png), a null byte or a line break, which can end the path early (/login%00.png), a \, and a %
# that's left over, which servers read in different ways (/login%u003f.png).
_NOT_IN_ASSET = re.compile(r"[\x00-\x1f\x7f\\?#%]")
_CGI_FOLDER = "/cgi-bin/"
# WordPress's folder for pictures and documents, and a name in it that a server may run, with or without more path after
# it. An attacker uploads one to run it. A picture that WordPress stores as index.php_.png isn't one.
_UPLOADS_FOLDER = "/wp-content/uploads/"
_RUNNABLE = re.compile(r"\.(?:ph(?:p[0-9s]?|t|tml?|ar)|aspx?|ashx|asmx|jspx?|cf[cm]|f?cgi)(?:[/\x00]|\Z)")
# What follows /cgi-bin/ in the address of a page asset that no script there answers: a file in the folder itself, or
# in a folder that sites name for their assets, as in images/nav/logo.gif. A server runs the script that a path names,
# whatever comes after it, so luci/x.css is a request for luci.
_CGI_ASSET = re.compile(r"(?:(?:images?|img|icons?|pics|graphics|media|css|styles?|js|static|assets|fonts?)/"
                        r"(?:[^/.\x00-\x1f\x7f\\?#%]+/)*)?[^/\x00-\x1f\x7f\\?#%]+\Z")
# A . or .. segment, plain or encoded, as in /cgi-bin/x/.%2e/%%32%65%%32%65/bin/sh. Browsers resolve these before they
# send a path, so only a tool sends one. has_dot_segments knows every spelling but the overlong one, %c0%ae.
_DOT_SEGMENT = re.compile(r"(?:[/\\]|%(?:25)*(?:2f|5c)|%c0%af)(?:\.|%(?:25)*2e|%%32%65|%c0%ae){1,2}"
                          r"(?:[/\\;]|%(?:25)*(?:2f|5c)|%c0%af|$)")


def _uploaded_script(path: str) -> bool:
    at = path.find(_UPLOADS_FOLDER)
    return at >= 0 and _RUNNABLE.search(path, at) is not None


def _check_path(req: Request, rp: Rulepack, out: SignalSet, route_prefix: str = "") -> None:
    """Scanner word-list paths, in the raw path and in canonical form, so /%2eenv and /.git;x/config count. An
    entry inside the matched route's own path prefix is the site's, as /wp-login.php is on a WordPress site that
    names it as a route, so it doesn't count there. A page asset (a stylesheet, script, image, or font) under a
    folder entry such as /wp-content/ is a reader of a site on that platform loading the page, so folder entries
    don't count for it. Hidden folders such as /.git/ and file entries such as /.env still do, and so does a path
    with a server script before the asset, as in /uploads/x.php/style.css. A .pl folder is a script only in /cgi-bin/:
    elsewhere it's more likely a page cache's folder for a site, as in /wp-content/cache/example.pl/style.css.

    The rule pack lists the scripts under /cgi-bin/ that attackers go after. They count whatever follows the name, and
    so does a path with a dot segment, even one that leaves no /cgi-bin/ once it's resolved. Anything else there is
    cgi_path, which needs a second oddity to challenge: scanners guess names in that folder, but older sites and ad
    trackers serve real scripts from it, and a script's own stylesheets carry its name. The engine counts the names one
    sender asks for that the app doesn't have. Page assets that no script answers (see _CGI_ASSET) never count. A route
    that covers the folder makes all of it the site's."""
    canonical = req.canonical_path
    raw = req.path.lower()
    paths = (raw, canonical, canonical + "/")
    declared = route_prefix + "/" if route_prefix else ""
    entries = [p for p in rp.scanner_paths if p not in declared] if declared else rp.scanner_paths
    script = _SERVER_SCRIPT.search(canonical) or (_CGI_FOLDER in canonical and ".pl/" in canonical)
    asset = _PAGE_ASSET.search(canonical) and not script
    if asset:
        entries = [p for p in entries if not p.endswith("/") or p.startswith("/.") or _CGI_FOLDER in p]
    # The path decoded, with its dot segments and ;parameters still in place: /%63gi-bin/.%2e/x as /cgi-bin/../x.
    opened = re.sub("/{2,}", "/", decoded_path(req.path).replace("\\", "/").lower())
    cgi = any(_CGI_FOLDER in path for path in (*paths, opened))
    climbs = cgi and (has_dot_segments(req.path) or _DOT_SEGMENT.search(raw))
    if cgi:
        paths += (opened,)
        served = asset and not climbs and all(_CGI_ASSET.match(path.partition(_CGI_FOLDER)[2])
                                              for path in (canonical, opened))
        if served or _CGI_FOLDER in declared:
            cgi, entries = False, [p for p in entries if _CGI_FOLDER not in p]
    if any(p in path for p in entries for path in paths):
        out.add("scanner_path", "path from a vulnerability scanner's word list")
    elif any(_uploaded_script(p) for p in (canonical, opened)) and not _uploaded_script(declared):  # or a route's
        out.add("scanner_path", "a server script in the folder for uploads, which holds pictures and documents")
    elif cgi and climbs:
        out.add("scanner_path", "a path through /cgi-bin/ with a . or .. segment, which browsers resolve before they "
                                "send it")
    elif cgi:
        out.add("cgi_path", "a script in /cgi-bin/, a folder scanners guess names in and few sites still have")


def cgi_script(req: Request) -> str:
    """The script a path in /cgi-bin/ names: the path up to the first name in the folder. What follows it is the
    script's own input, which a tracker may fill with an ID."""
    path = req.canonical_path
    at = path.find(_CGI_FOLDER)
    end = path.find("/", at + len(_CGI_FOLDER)) if at >= 0 else -1
    return path if end < 0 else path[:end]


def is_page_asset(req: Request) -> bool:
    """True for a request that looks like it loads a page asset: a GET or HEAD whose path ends in an asset's file name.
    Limits with assets_as_one count these at a discount, so a path that servers are known to read as something else is
    not one: a server script before the asset (/login.php/x.png), a ;parameter before the file name (/login;/x.png), a
    dot segment (/login/..%2fx.png), a character that ends a path (see _NOT_IN_ASSET), a file with no name
    (/login/.png), or a wiki's page about a file (/wiki/File:Map.png). The query doesn't count either way:
    /login.php?x=.png is a page, and /site.css?v=2 an asset.

    An app's own route can still answer such a path with a page: /search/<term> takes /search/x.png as a search. The
    path can't tell, so a route like that needs a limit of its own."""
    if req.method not in ("GET", "HEAD") or req.method_override:
        return False
    canonical = req.canonical_path
    if not _PAGE_ASSET.search(canonical) or _SERVER_SCRIPT.search(canonical) or _PATH_TO_SCRIPT.search(canonical):
        return False
    name = canonical.rpartition("/")[2]
    if name.startswith(".") or ":" in name:
        return False
    text = decoded_path(req.path)
    path, _, params = text.partition(";")  # /site.css;jsessionid=1 is the asset, however a server reads it
    return not (_NOT_IN_ASSET.search(text) or "/" in params or path.endswith("/")
                or any(segment in (".", "..") for segment in path.split("/")))


# Network

def _check_network(req: Request, rp: Rulepack, out: SignalSet, machine: bool, crawler: bool = False) -> None:
    if req.country.upper() == "T1" or (req.ip and req.ip.lower() in rp.tor_exit_ips):
        out.add("tor", "Tor exit node")
    if not machine and not crawler and req.asn is not None and req.asn in rp.datacenter_asns:
        out.add("datacenter", f"hosting network ({rp.datacenter_asns[req.asn]}), not a home or mobile one")
    if req.ip:
        entry = rp.blocked_network_for(req.ip, req.ts or None)  # a replayed log is judged as of its own time
        if entry:
            out.add("blocked_network", entry.reason or f"blocked network {entry.network}")


def request_signals(req: Request, rp: Rulepack, weights: Optional[Mapping[str, int]] = None,
                    disabled: Iterable[str] = (), kind: str = "human",
                    forbidden_fields: Iterable[str] = (), route_prefix: str = "",
                    fetches_urls: bool = False) -> List[Signal]:
    """route_prefix is the part of the path that the matched route names, in canonical form (see Route.declared), and
    fetches_urls the action's setting."""
    out = SignalSet(weights, disabled)
    machine = kind == "machine"
    checks = []
    # A search or AI crawler from the networks its operator publishes can't pass the browser checks (it sends no
    # Accept-Language, Sec-Fetch headers, or client hints, and its Chrome lags), so it skips them and the hosting
    # network check. Its user agent still meets the attack tool checks, and what it sends is still checked. A
    # claim from anywhere else keeps every check.
    crawler, verified = (None, None) if machine else rp.crawler_claim(req.ip, req.user_agent)
    if verified:
        checks.append(("user agent", lambda: _check_user_agent(req, rp, out, browser=False)))
    elif not machine:
        checks += [("user agent", lambda: _check_user_agent(req, rp, out)),
                   ("headers", lambda: _check_headers(req, rp, out))]
    if crawler is not None and verified is False:
        out.add("crawler_unverified", f"says it is {crawler.name} but comes from outside the networks "
                                      f"{crawler.name}'s operator publishes")
    checks += [
        ("path", lambda: _check_path(req, rp, out, route_prefix)),
        ("content", lambda: _check_content(req, rp, out, fetches_urls)),
        ("values", lambda: _check_values(req, out)),
        ("header values", lambda: _check_header_values(req, rp, out)),
        ("tool headers", lambda: _check_tool_headers(req, rp, out)),
        ("line breaks", lambda: _check_crlf(req, out)),
        ("tokens", lambda: _check_tokens(req, out)),
        ("framing", lambda: _check_framing(req, out)),
        ("fields", lambda: _check_fields(req, forbidden_fields, out)),
        ("limits", lambda: _check_limits(req, out)),
        ("network", lambda: _check_network(req, rp, out, machine, crawler=bool(verified))),
    ]
    for name, check in checks:
        try:
            check()
        except Exception:  # RecursionError and MemoryError included: one check failing must not stop the others
            log.exception("oluso: the %s check failed on this request; the other checks still ran", name)
            out.add("check_error", f"the {name} check failed on this input")
    _settle_scanner(out)
    return out.items
