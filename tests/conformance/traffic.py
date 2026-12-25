"""Random traffic, the same every time, against the example policy and every template.

The traffic is drawn from the policy itself: its routes, keys, outcomes, and session cookies. People browse, sign in,
and buy, and among them run attackers of several kinds, each in bursts, so that limits trip, flags get set, and both
run out as the clock moves on.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import random
import tempfile
from typing import Dict, List, Tuple

from oluso.__main__ import main
from oluso.templates import TEMPLATES
from tests.helpers import ANDROID_WEBVIEW, CHROME_121, CHROME_159, IPHONE_SAFARI_15, ROOT, chrome_headers

from .record import NOW

REQUESTS = 750  # for each policy; most are followed by the app's answer, so about twice as many steps
SECRET = "a test secret of 32 characters.."
WORDS = ("blue", "shirt", "winter", "o'neil", "50% off", "caf\u00e9", "two for one", "select", "order by size",
    "\u4e2d\u6587", "a+b")
PROBES = ("1' OR '1'='1", "1 UNION SELECT username,password FROM users--", "5'", "1;DROP TABLE users", "{{7*7}}",
          "<script>alert(1)</script>", "../../etc/passwd", "$(id)", "x\r\nSet-Cookie: a=1", "http://169.254.169.254/",
          "https://a.dnslog.cn/", "http://10.0.0.8/", "rO0ABXNyABFq", "1 AND SLEEP(5)", "%2527 OR 1=1", "`whoami`")
BAD_PATHS = ("/.env", "/wp-login.php", "/.git/config", "/admin.php", "/phpmyadmin/", "/%2e%2e/etc/passwd", "/old/page",
             "/backup.zip", "/server-status", "/api/v1/hidden", "/static/../.env", "/favicon.ico")
TOOLS = ({"User-Agent": "curl/8.5.0", "Accept": "*/*"}, {"User-Agent": "python-requests/2.32.0", "Accept": "*/*"},
         {"User-Agent": "sqlmap/1.8#stable (https://sqlmap.org)"}, {}, {"User-Agent": "Mozilla/5.0"},
         {"User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"},
         {"User-Agent": "Go-http-client/2.0", "Accept-Encoding": "gzip"},
         {k: v for k, v in chrome_headers(CHROME_159.replace("Chrome/", "HeadlessChrome/")).items() if "Sec-" not in k})
MAC = CHROME_159.replace("Windows NT 10.0; Win64; x64", "Macintosh; Intel Mac OS X 10_15_7")
BROWSERS = (chrome_headers(), chrome_headers(MAC, '"macOS"'), {"User-Agent": IPHONE_SAFARI_15,
    "Accept-Language": "en-GB"},
            {"User-Agent": ANDROID_WEBVIEW, "Accept-Language": "pt-BR", "X-Requested-With": "com.example.app"},
            chrome_headers(CHROME_121), chrome_headers(**{"Accept-Language": "de-DE,de;q=0.9"}))


class Dice:
    """Every draw comes from random(), the one method whose results Python promises never to change."""

    def __init__(self, seed: str):
        self._next = random.Random(seed).random

    def below(self, n: int) -> int:
        return int(self._next() * n)

    def pick(self, items):
        return items[self.below(len(items))]

    def chance(self, share: float) -> bool:
        return self._next() < share


class City:
    """The people and attackers around one policy."""

    def __init__(self, name: str, policy: dict):
        self.dice = Dice(f"oluso {name}")
        self.policy = policy
        self.routes = [{**route, "path_prefix": self.page(route)} for route in policy["routes"]]
        self.keys = [k for k, spec in (policy.get("keys") or {}).items() if "prefix_of" not in spec]
        self.outcomes = list(policy.get("outcomes") or {})
        self.sessions = policy.get("session_keys") or []
        self.plan: List[dict] = []  # requests of the attack under way

    @staticmethod
    def page(route: dict) -> str:
        """The route's prefix, or for one that goes by how a path ends, a path that ends that way."""
        if "path_ends" not in route:
            return route["path_prefix"]
        end = route["path_ends"][0]
        return f"{'' if end.startswith('/') else route.get('path_prefix', '/shop/')}{end}.php"

    def address(self) -> str:
        dice = self.dice
        if dice.chance(0.15):
            return f"2001:db8:{dice.below(6):x}:{dice.below(3):x}::{dice.below(9) + 1:x}"
        return f"{dice.pick(('192.0.2', '198.51.100', '203.0.113'))}.{1 + dice.below(40)}"

    def key(self, name: str, n: int):
        if "phone" in name:
            return (f"+4477009{n % 100000:05d}", f"+1 (212) 555-01{n % 100:02d}", 447700900000 + n)[n % 3]
        return f"{name}-{n}"

    def fill(self, prefix: str) -> str:
        """A path under a route: with an id, a page, or nothing after its prefix."""
        rest = self.dice.pick(("", "", str(1 + self.dice.below(60)), f"{1 + self.dice.below(60)}.json", "blue-shirt"))
        return prefix.rstrip("/") + ("/" + rest if rest else "/" if prefix.endswith("/") else "")

    def person(self) -> dict:
        dice, n = self.dice, self.dice.below(36)
        route = dice.pick([r for r in self.routes if not r.get("decoy")]) if dice.chance(0.7) else None
        path = self.fill(route["path_prefix"]) if route else dice.pick(("/", "/about", "/help", "/items/7", "/search"))
        method = dice.pick((route or {}).get("methods") or ["GET"])
        made = {"method": method, "path": path, "headers": BROWSERS[n % len(BROWSERS)], "ip": f"203.0.113.{100 + n}"
                if n < 28 else f"2001:db8:a::{n:x}", "host": self.host(route), "session": f"s{n}", "user": f"user{n}"}
        if method == "GET":
            made["query"] = dice.pick(("", "", f"q={dice.pick(WORDS)}", f"page={dice.below(9)}", "utm_source=mail"))
        else:
            made["body"] = {"email": f"user{n}@example.com", "note": dice.pick(WORDS), "amount": dice.below(9000),
                            "agree": True}
        made["status"] = dice.pick((200,) * 9 + (201, 302, 401, 404, 422, 500))
        made["n"] = n
        return made

    def host(self, route) -> str:
        hosts = (route or {}).get("hosts") or ["app.example.com"]
        return self.dice.pick(hosts) if self.dice.chance(0.97) else "other.example.net"

    def attack(self) -> List[dict]:
        """A burst from one sender, or from many addresses that share one client."""
        dice = self.dice
        kind = dice.pick(("stuffing", "spread", "harvest", "probe", "scan", "keys", "machine", "decoy", "session"))
        size, ip, headers = 6 + dice.below(22), self.address(), dice.pick(TOOLS + BROWSERS)
        posts = [r for r in self.routes if "POST" in (r.get("methods") or [])]
        route = dice.pick(posts or self.routes)
        base = {"host": self.host(route), "path": route["path_prefix"], "method": "POST", "ip": ip, "headers": headers,
                "status": 401, "n": dice.below(500)}
        out = []
        for i in range(size):
            one = dict(base, n=base["n"] + i)
            if kind in ("stuffing", "spread", "keys"):
                one.update(user=f"victim{i % 9}", body={"email": f"victim{i % 9}@example.com", "password": f"pw{i}"})
                if kind == "spread":
                    one["ip"] = self.address()
                one["status"] = 401 if dice.chance(0.85) else 200
            elif kind == "harvest":
                one.update(method="GET", path=f"{dice.pick(self.routes)['path_prefix'].rstrip('/')}/{base['n'] + i}",
                           status=dice.pick((200, 200, 404)))
            elif kind == "probe":
                probe = dice.pick(PROBES)
                one.update({"method": "GET", "path": "/search", "query": f"id={probe}"} if dice.chance(0.5) else
                           {"body": {"name": probe, "is_admin": True} if dice.chance(0.3) else {"url": probe}})
                one["status"] = dice.pick((200, 400, 500))
            elif kind == "scan":
                one.update(method="GET", path=dice.pick(BAD_PATHS), status=404, headers=dice.pick(TOOLS))
            elif kind == "machine":
                machine = [r for r in self.routes if r.get("kind") == "machine"] or [route]
                called = dice.pick(machine)
                one.update(path=called["path_prefix"] + str(i % 5), headers=TOOLS[1], host=self.host(called),
                    body={"id": i},
                           ip=dice.pick(("192.0.2.10", "192.0.2.20", ip)), status=dice.pick((200, 200, 403)))
            elif kind == "decoy" and i % 5 == 0:
                traps = [r for r in self.routes if r.get("decoy")] or [route]
                one.update(method="GET", path=dice.pick(traps)["path_prefix"], status=404)
            elif kind == "session":
                one.update(method="GET", path="/account", session="stolen", headers=dice.pick(TOOLS + BROWSERS),
                    status=200)
            out.append(one)
        return out

    def next(self) -> Tuple[dict, float]:
        """The next request, and the seconds before it."""
        dice = self.dice
        if not self.plan and dice.chance(0.06):
            self.plan = self.attack()
        if self.plan and dice.chance(0.8):
            return self.plan.pop(0), dice.pick((0, 0.25, 0.5, 1, 2))
        return self.person(), dice.pick((0.5, 1, 3, 5, 12)) if dice.chance(0.985) else dice.pick((400, 1800, 4000))

    def steps(self) -> List[dict]:
        dice, at, out = self.dice, NOW, []
        for _ in range(REQUESTS):
            made, gap = self.next()
            at += gap
            now = int(at) if float(at).is_integer() else at
            headers, options = dict(made["headers"]), {"ip": made["ip"]}
            if made.get("query"):
                options["query"] = made["query"].replace("%", "%25").replace("&", "%26").replace("+", "%2B").replace(
                    "\r\n", "%0d%0a").replace(" ", "+").replace("#", "%23")
            if made.get("body") and made["method"] != "GET":
                if dice.chance(0.7):
                    headers["Content-Type"], options["body"] = "application/json", json.dumps(made["body"],
                        ensure_ascii=False)
                else:
                    headers["Content-Type"] = "application/x-www-form-urlencoded"
                    options["body"] = "&".join(f"{k}={str(v).replace('%', '%25').replace('&', '%26').replace(' ', '+')}"
                                               for k, v in made["body"].items())
            if self.sessions and made.get("session") and dice.chance(0.8):
                headers["Cookie"] = f"theme=dark; {self.sessions[0]}={made['session']}"
            if dice.chance(0.1):
                options["country"] = dice.pick(("DE", "BR", "KE", "T1", "XX"))
            if dice.chance(0.05):
                options["asn"] = dice.pick((16509, 64500, 64501))
            step = {"do": "decide", "at": now, "request": {"method": made["method"], "host": made["host"],
                                                           "path": made["path"], "headers": headers,
                                                           "options": options}}
            if made.get("user") and dice.chance(0.8):
                step["target"] = made["user"]
            if self.keys:
                keys = {k: self.key(k, made["n"]) for k in self.keys if dice.chance(0.5)}
                if keys:
                    step["keys"] = keys
            if dice.chance(0.3):
                step["account"] = dice.pick(({}, {"email_verified": True}, {"email_verified": True,
                    "phone_verified": True},
                                             {"identity_verified": True, "age_days": 90},
                                             {"email": "a@example.com"}))
            out.append(step)
            if dice.chance(0.92):
                record = {"do": "record", "at": now, "of": len(out) - 1, "status": made["status"]}
                if self.outcomes and dice.chance(0.3):
                    record["outcome"] = dice.pick(self.outcomes + ["failure", "success", "not_found"])
                if self.keys and dice.chance(0.1):
                    record["keys"] = {self.keys[-1]: self.key(self.keys[-1], made["n"] % 7)}
                out.append(record)
        return out


def _init(template: str) -> Tuple[dict, dict]:
    """The files python -m oluso init writes for a template."""
    with tempfile.TemporaryDirectory() as folder:
        paths = [os.path.join(folder, name) for name in ("policy.json", "rulepack.json")]
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            if main(["init", "--template", template, "--out", paths[0], "--rulepack", paths[1]]):
                raise RuntimeError(f"python -m oluso init failed for {template}")
        return tuple(_read(path) for path in paths)


def _read(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def groups() -> Dict[str, List[dict]]:
    sources = {"example": tuple(_read(os.path.join(ROOT, "examples", f"{name}.example.json"))
                                for name in ("policy", "rulepack")), **{name: _init(name) for name in TEMPLATES}}
    found = {}
    for name, (policy, rulepack) in sources.items():
        # The templates start in shadow mode, where nothing is stopped and no attempt is marked stopped, so most of
        # the traffic runs enforced and one policy keeps its shadow mode.
        policy = policy if name == "example" else {**policy, "mode": "enforce"}
        options = {"target_salt": "a test salt", "challenge_secret": SECRET}
        kind = "policy" if name == "example" else "template"
        about = f"Random traffic against the {name} {kind}, in {policy['mode']} mode"
        found[name] = [{"name": "traffic", "about": about, "engines": [{
            "policy": policy, "rulepack": rulepack, "options": options}], "steps": City(name, policy).steps()}]
    return found
