"""Challenge providers: an outside service that judges the visitor, in place of Oluso's own puzzle.

Cloudflare Turnstile, hCaptcha, and Google reCAPTCHA v2 and v3 ship here. The policy names one and its site key in
challenge.provider. Its secret stays out of the policy: see PROVIDER_SECRETS in oluso.contrib.common.

A provider is one class: the script and widget the page shows, the origins the page's Content-Security-Policy opens
for them, and verify, which asks the service about a token from the server. To add another, subclass Provider and list
it in CHALLENGE_PROVIDERS. docs/adapters.md has an example.

The facts here come from each service's documentation, read on 2026-12-22:
    https://developers.cloudflare.com/turnstile/get-started/server-side-validation/
    https://developers.cloudflare.com/turnstile/get-started/client-side-rendering/widget-configurations/
    https://developers.cloudflare.com/turnstile/reference/content-security-policy/
    https://docs.hcaptcha.com/ and https://docs.hcaptcha.com/configuration
    https://developers.google.com/recaptcha/docs/verify, and /display, /invisible, /v3, and /faq beside it
"""
from __future__ import annotations

import inspect
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from importlib import import_module
from typing import Dict, Iterable, Mapping, Optional, Tuple

from .policy import ProviderConfig, host_matches
from .request import Request

ACTION = "oluso"  # what the widget is told it is for, where a provider takes that and returns it
MAX_TOKEN = 8192  # characters
MAX_RESPONSE = 64 * 1024  # bytes
_CODE = re.compile(r"[a-z]{2,20}(?:-[a-z]{1,20}){1,5}")  # what a provider's error codes look like
_TOKEN = re.compile(r"[\x21-\x7e]+")


@dataclass(frozen=True)
class Expected:
    """What a token has to match. The secret stays out of the repr, so it can't reach a log that way."""
    secret: str = field(repr=False)
    site_key: str
    hosts: Tuple[str, ...]  # host names the widget may have been answered on; *.example.com covers subdomains
    binding: str = ""  # 32 hex characters that stand for this one challenge
    min_score: float = 0.5
    send_ip: bool = False
    timeout: float = 5


@dataclass(frozen=True)
class Result:
    ok: bool
    reason: str = ""  # for the log, so never a secret or a token


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # so the redirect is an error, and the secret stays with the address it was meant for


_opener = urllib.request.build_opener(_NoRedirects)


class Provider:
    """One challenge service. Set the class attributes, and write verify."""
    name = ""  # what the policy calls it: lowercase letters, digits, and _
    script = ""  # the address of the widget's script; {site_key} stands for the site key
    calls_ready = False  # the script calls the function that onload= names in its address, once it's ready
    csp: Mapping[str, Tuple[str, ...]] = {}  # origins to add to the page's policy, by directive
    # JavaScript: function (box, options, pass, fail). It shows the widget in the element box and calls pass(token) or
    # fail(). options is what the JSON challenge holds in provider. It may return a function that removes the widget.
    widget = ""
    siteverify = ""
    max_token = MAX_TOKEN
    test_secrets: frozenset = frozenset()  # published for testing: they accept anyone, and name no real host

    def __init__(self, siteverify: Optional[str] = None):
        if siteverify is not None:
            self.siteverify = siteverify

    def options(self, config: ProviderConfig, binding: str) -> dict:
        """What the widget needs besides the site key. Everyone can read it."""
        return {}

    def describe(self, config: ProviderConfig, binding: str) -> dict:
        """The provider as the page and an API client get it."""
        return {"name": self.name, "site_key": config.site_key,
                "script": self.script.replace("{site_key}", urllib.parse.quote(config.site_key, safe="")),
                **self.options(config, binding)}

    def verify(self, token: str, request: Request, expected: Expected) -> Result:
        """Ask the service about a token. Only Result(True) earns a pass; an exception counts as a refusal."""
        raise NotImplementedError

    # For services with a siteverify endpoint

    def ask(self, token: str, request: Request, expected: Expected, **fields: str) -> Tuple[Optional[dict], str]:
        """The service's answer when it says success, or None and the reason."""
        form = {"secret": expected.secret, "response": token, **fields}
        if expected.send_ip and request.ip:
            form["remoteip"] = request.ip
        call = urllib.request.Request(self.siteverify, data=urllib.parse.urlencode(form).encode(), headers={
            "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json", "User-Agent": "oluso"})
        status = 200
        try:
            try:
                with _opener.open(call, timeout=expected.timeout) as response:
                    status, raw = response.status, response.read(MAX_RESPONSE + 1)
            except urllib.error.HTTPError as error:
                with error:
                    status, raw = error.code, error.read(MAX_RESPONSE + 1)
        except Exception as error:  # an exception's text can quote the call, so only its kind is kept
            reason = getattr(error, "reason", None)
            kind = type(reason if isinstance(reason, Exception) else error).__name__
            return None, f"couldn't reach the provider ({kind})"
        try:
            data = json.loads(raw) if len(raw) <= MAX_RESPONSE else None
        except (ValueError, RecursionError):
            data = None
        if not isinstance(data, dict):
            return None, f"HTTP {status} with a body that isn't an answer"
        if status != 200 or data.get("success") is not True:
            codes = data.get("error-codes")
            known = [c for c in codes if isinstance(c, str) and _CODE.fullmatch(c) and c not in (token, expected.secret)
                     ] if isinstance(codes, list) else []
            return None, ", ".join(known[:5]) or (f"HTTP {status}" if status != 200 else "not a success")
        return data, ""

    def testing(self, expected: Expected) -> bool:
        return expected.secret in self.test_secrets

    @staticmethod
    def host_allowed(data: Mapping, expected: Expected) -> bool:
        hostname = data.get("hostname")
        if not isinstance(hostname, str) or not hostname:
            return False
        return any(host_matches(pattern, hostname.lower().rstrip(".")) for pattern in expected.hosts if pattern)


class Turnstile(Provider):
    """Cloudflare Turnstile. The widget's type (managed, non-interactive, invisible) is set in Cloudflare's dashboard.
    A token lives 300 seconds. cdata ties it to one Oluso challenge, and so to one client."""
    name = "turnstile"
    script = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit"
    calls_ready = True
    csp = {"script-src": ("https://challenges.cloudflare.com",), "frame-src": ("https://challenges.cloudflare.com",)}
    widget = """function (box, options, pass, fail) {
  function failed() { fail(); return true; }
  var id = turnstile.render(box, {sitekey: options.site_key, action: options.action, cData: options.cdata,
    size: options.size, "response-field": false, callback: pass, "error-callback": failed,
    "unsupported-callback": failed});
  return function () { turnstile.remove(id); };
}"""
    siteverify = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
    max_token = 2048
    test_secrets = frozenset({"1x0000000000000000000000000000000AA", "2x0000000000000000000000000000000AA",
                              "3x0000000000000000000000000000000AA"})

    def options(self, config, binding):
        # Both take letters, digits, _ and -, up to 32 characters for action and 255 for cData.
        return {"action": ACTION, "cdata": binding, "size": config.size}

    def verify(self, token, request, expected):
        data, reason = self.ask(token, request, expected)
        if data is None:
            return Result(False, reason)
        if self.testing(expected):  # test keys answer for example.com, with no action or cdata
            return Result(True)
        if not self.host_allowed(data, expected):
            return Result(False, "answered on another host")
        if data.get("action") != ACTION:
            return Result(False, "answered for another action")
        if not expected.binding or data.get("cdata") != expected.binding:
            return Result(False, "answered for another challenge")
        return Result(True)


class HCaptcha(Provider):
    """hCaptcha. A token lives 120 seconds by default. Nothing in its answer ties a token to one Oluso challenge."""
    name = "hcaptcha"
    script = "https://js.hcaptcha.com/1/api.js?render=explicit&recaptchacompat=off"
    calls_ready = True
    csp = dict.fromkeys(("script-src", "frame-src", "style-src", "connect-src"),
                        ("https://hcaptcha.com", "https://*.hcaptcha.com"))
    widget = """function (box, options, pass, fail) {
  hcaptcha.render(box, {sitekey: options.site_key, size: options.size, callback: pass, "error-callback": fail});
}"""
    siteverify = "https://api.hcaptcha.com/siteverify"
    test_secrets = frozenset({"0x0000000000000000000000000000000000000000"})

    def options(self, config, binding):
        return {"size": config.size}

    def verify(self, token, request, expected):
        # The site key makes hCaptcha refuse a token issued for another one.
        data, reason = self.ask(token, request, expected, sitekey=expected.site_key)
        if data is None:
            return Result(False, reason)
        # Under unusually high challenge traffic, hCaptcha sends "not-provided" instead of the host.
        if (self.testing(expected) or data.get("hostname") == "not-provided"
                or self.host_allowed(data, expected)):
            return Result(True)
        return Result(False, "answered on another host")


_RECAPTCHA_CSP = {
    "script-src": ("https://www.google.com/recaptcha/", "https://www.gstatic.com/recaptcha/"),
    "frame-src": ("https://www.google.com/recaptcha/", "https://recaptcha.google.com/recaptcha/"),
    "connect-src": ("https://www.google.com/recaptcha/",)}


class RecaptchaV2(Provider):
    """Google reCAPTCHA v2: the checkbox, or invisible with size. A token lives two minutes. Nothing in the answer ties
    a token to one Oluso challenge."""
    name = "recaptcha_v2"
    script = "https://www.google.com/recaptcha/api.js?render=explicit"
    calls_ready = True
    csp = _RECAPTCHA_CSP
    widget = """function (box, options, pass, fail) {
  var id = grecaptcha.render(box, {sitekey: options.site_key, size: options.size, callback: pass,
    "error-callback": fail});
  if (options.size === "invisible") grecaptcha.execute(id);
}"""
    siteverify = "https://www.google.com/recaptcha/api/siteverify"
    test_secrets = frozenset({"6LeIxAcTAAAAAGG-vFI1TnRWxMZNFuojJ4WifJWe"})

    def options(self, config, binding):
        return {"size": config.size}

    def verify(self, token, request, expected):
        data, reason = self.ask(token, request, expected)
        if data is None:
            return Result(False, reason)
        if self.testing(expected):
            return Result(True)
        if "score" in data:  # v3 calls every valid token a success and leaves the judging to the score
            return Result(False, "the keys are for reCAPTCHA v3; name recaptcha_v3 in the policy")
        return Result(True) if self.host_allowed(data, expected) else Result(False, "answered on another host")


class RecaptchaV3(Provider):
    """Google reCAPTCHA v3, which shows nothing and returns a score from 0.0 (likely a bot) to 1.0. A token lives two
    minutes. Google says an action must not be user-specific, so it names Oluso and can't name one challenge."""
    name = "recaptcha_v3"
    script = "https://www.google.com/recaptcha/api.js?render={site_key}"
    csp = _RECAPTCHA_CSP
    widget = """function (box, options, pass, fail) {
  grecaptcha.ready(function () {
    grecaptcha.execute(options.site_key, {action: options.action}).then(pass, fail);
  });
}"""
    siteverify = "https://www.google.com/recaptcha/api/siteverify"

    def options(self, config, binding):
        return {"action": ACTION}

    def verify(self, token, request, expected):
        data, reason = self.ask(token, request, expected)
        if data is None:
            return Result(False, reason)
        if not self.host_allowed(data, expected):
            return Result(False, "answered on another host")
        if data.get("action") != ACTION:
            return Result(False, "answered for another action")
        score = data.get("score")
        if isinstance(score, bool) or not isinstance(score, (int, float)) or not score >= expected.min_score:
            return Result(False, "the score is too low, or missing")
        return Result(True)


BUILT_IN = (Turnstile, HCaptcha, RecaptchaV2, RecaptchaV3)


def valid_token(token, provider: Provider) -> bool:
    return isinstance(token, str) and len(token) <= provider.max_token and bool(_TOKEN.fullmatch(token))


def load_providers(extra: Iterable = ()) -> Dict[str, Provider]:
    """The providers by name: the ones that ship with Oluso, then extra, which can replace them. Each of extra is a
    Provider, a Provider class, or the dotted path of either."""
    found = {cls.name: cls() for cls in BUILT_IN}
    for item in extra:
        given = item
        if isinstance(item, str):
            module, _, name = item.rpartition(".")
            item = getattr(import_module(module), name)
        if inspect.isclass(item) and issubclass(item, Provider):
            item = item()
        if not isinstance(item, Provider) or not item.name:
            raise ValueError(f"{given!r} isn't a challenge provider: subclass oluso.providers.Provider and name it")
        found[item.name] = item
    return found
