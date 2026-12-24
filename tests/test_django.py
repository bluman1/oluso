"""The Django middleware, with the Django in the dev virtualenv. Skipped where Django isn't installed."""
import json
import os
import tempfile
import unittest

try:
    import django
    from django.conf import settings
except ImportError:  # pragma: no cover
    django = None

from tests.helpers import CHROME_121, DEFAULT_RULEPACK, chrome_headers

POLICY = {
    "version": "django-test",
    "mode": "enforce",
    "routes": [
        {"name": "login", "path_prefix": "/api/login", "methods": ["POST"], "action": "login"},
        {"name": "webhooks", "path_prefix": "/api/webhooks", "methods": ["POST"], "action": "create_webhook"},
        {"name": "shadowed", "path_prefix": "/beta/", "mode": "shadow"},
        {"name": "busy", "path_prefix": "/busy", "action": "busy"},
        {"name": "signin-form", "path_prefix": "/signin", "action": "signin_form"},
        {"name": "pay", "path_prefix": "/pay", "action": "checkout"},
    ],
    "outcomes": {"declined": "failure"},
    "keys": {"card": {}},
    "actions": {
        "default": {"challenge_at": 60, "block_at": 100},
        "login": {"limits": [{"name": "ip-failures", "by": "ip", "outcome": "failure", "max": 3, "window": 900,
                              "verdict": "challenge"},
                             {"name": "account-spread", "by": "target_ips", "outcome": "failure", "max": 3,
                              "window": 3600, "verdict": "challenge"}]},
        "create_webhook": {"min_trust": 2, "below_trust": "hold"},
        "busy": {"limits": [{"name": "busy-ip", "by": "ip", "max": 1, "window": 60, "verdict": "challenge",
                             "passable": True}]},
        "signin_form": {"limits": [{"name": "form-failures", "by": "ip", "outcome": "failure", "max": 2,
                                    "window": 900, "verdict": "block"}]},
        "checkout": {"limits": [{"name": "cards-per-client", "by": "fingerprint", "distinct": "card",
                                 "outcome": "declined", "max": 2, "window": 3600, "verdict": "block"},
                                {"name": "per-card", "by": "card", "max": 3, "window": 3600, "verdict": "block"}]},
    },
    "challenge": {"difficulty": 8},
}

_DIR = tempfile.mkdtemp()
POLICY_PATH = os.path.join(_DIR, "policy.json")
with open(POLICY_PATH, "w") as _fh:
    json.dump(POLICY, _fh)


def account_for(request):
    from oluso.trust import Account
    email = request.META.get("HTTP_X_TEST_EMAIL")
    return Account(email=email, email_verified=True) if email else None


if django is not None and not settings.configured:
    settings.configure(
        DEBUG=False, SECRET_KEY="test", ROOT_URLCONF=__name__, ALLOWED_HOSTS=["*"], USE_TZ=True,
        MIDDLEWARE=["oluso.contrib.django.OlusoMiddleware"],
        OLUSO={"POLICY": POLICY_PATH, "RULEPACK": DEFAULT_RULEPACK, "TRUSTED_PROXIES": ["10.0.0.0/8"],
               "CLIENT_IP_HEADER": "HTTP_CF_CONNECTING_IP", "COUNTRY_HEADER": "HTTP_CF_IPCOUNTRY",
               "TARGET_FIELDS": ["username", "email"], "TRUST_PROVIDER": f"{__name__}.account_for"},
    )
    django.setup()

if django is not None:
    from django.http import HttpResponse, JsonResponse
    from django.test import Client
    from django.urls import path

    def login_view(request):
        body = json.loads(request.body or b"{}")
        if body.get("password") == "right":
            return JsonResponse({"ok": True})
        return JsonResponse({"error": "Wrong password"}, status=401)

    def any_view(request, **kwargs):
        decision = getattr(request, "oluso", None)
        return HttpResponse(decision.verdict if decision else "none")

    def signin_form_view(request):
        """A sign-in form that re-renders with 200 when the password is wrong, and says so in a header."""
        response = HttpResponse("try again")
        if request.GET.get("how") == "attribute":
            request.oluso_outcome = "failure"
        else:
            response["X-Oluso-Outcome"] = "failure"
        return response

    def pay_view(request):
        """A payment view whose processor declines the card, and names the card it declined."""
        request.oluso_outcome = "declined"
        request.oluso_keys = {"card": request.headers.get("X-Test-Card", "")}
        return JsonResponse({"error": "Declined"}, status=402)

    def checked_pay_view(request):
        """A view that looks the card up before it charges, and asks Oluso with it."""
        from oluso.contrib.django import oluso_check, oluso_record, response_for
        decision, req = oluso_check(request, action="checkout", keys={"card": "fp_known"})
        if decision.blocked:
            return response_for(decision, req, request)
        oluso_record(req, decision, 200, "success")
        return JsonResponse({"ok": True})

    def upload_view(request):
        """What the view sees of a multipart form after the middleware has run."""
        files = {name: len(f.read()) for name, f in request.FILES.items()}
        return JsonResponse({"fields": dict(request.POST.items()), "files": files})

    urlpatterns = [path("pay", pay_view), path("checked-pay", checked_pay_view), path("signin", signin_form_view), path("api/login", login_view), path("api/webhooks", any_view), path("api/upload", upload_view),
                   path("<path:rest>", any_view), path("", any_view)]


def meta(headers):
    return {"HTTP_" + k.upper().replace("-", "_"): v for k, v in headers.items()}


@unittest.skipIf(django is None, "Django isn't installed")
class DjangoTests(unittest.TestCase):
    def setUp(self):
        from oluso.contrib import django as contrib
        contrib.reset()
        self.client = Client(**meta(chrome_headers()), REMOTE_ADDR="10.1.1.1", HTTP_CF_CONNECTING_IP="37.89.10.20")

    def login(self, password="wrong", username="ada", ip="37.89.10.20"):
        return self.client.post("/api/login", json.dumps({"username": username, "password": password}),
                                content_type="application/json", HTTP_CF_CONNECTING_IP=ip)

    def test_a_view_reports_a_declined_card(self):
        for card in ("fp_1", "fp_2"):
            self.assertEqual(self.client.post("/pay", HTTP_X_TEST_CARD=card).status_code, 402)
        self.assertEqual(self.client.post("/pay", HTTP_X_TEST_CARD="fp_3").status_code, 403)

    def test_a_view_asks_with_a_key_it_knows(self):
        for _ in range(3):
            self.assertEqual(self.client.post("/checked-pay").status_code, 200)
        self.assertEqual(self.client.post("/checked-pay").status_code, 403)

    def test_an_ordinary_page(self):
        response = self.client.get("/dashboard/")
        self.assertEqual((response.status_code, response.content), (200, b"allow"))

    def test_a_raw_target_with_a_hash_is_blocked(self):
        # gunicorn serves /dashboard/ for this, but a server that keeps the # in the path reads /x.
        self.assertEqual(self.client.get("/dashboard/", RAW_URI="/dashboard/#/../../x").status_code, 403)
        self.assertEqual(self.client.get("/tags/c#", RAW_URI="/tags/c%23").status_code, 200)

    def test_a_scanner_is_blocked_with_a_reference(self):
        response = self.client.get("/.env", HTTP_USER_AGENT="sqlmap/1.8")
        self.assertEqual(response.status_code, 403)
        body = response.json()
        self.assertEqual(body["error"], "Blocked")
        self.assertTrue(body["reference"].startswith("ol_"))

    def test_shadow_route_passes_through(self):
        response = self.client.get("/beta/.env", HTTP_USER_AGENT="sqlmap/1.8")
        self.assertEqual((response.status_code, response.content), (200, b"block"))

    def test_failures_from_the_response_are_counted(self):
        for _ in range(3):
            self.assertEqual(self.login().status_code, 401)
        response = self.login(password="right")
        self.assertEqual(response.status_code, 429)
        self.assertEqual(response["Retry-After"], "120")
        self.assertEqual(response.json()["error"], "Too many attempts")

    def test_the_account_named_in_the_body_is_the_target(self):
        for i in range(3):
            self.login(username="finance-admin", ip=f"62.58.0.{i + 1}")
        self.assertEqual(self.login(username="finance-admin", ip="62.58.9.9").status_code, 429)
        self.assertEqual(self.login(username="someone-else", ip="62.58.9.9", password="right").status_code, 200)

    def test_client_ip_header_from_an_untrusted_peer_is_ignored(self):
        client = Client(**meta(chrome_headers()), REMOTE_ADDR="203.0.113.9")
        for _ in range(3):
            client.post("/api/login", json.dumps({"username": "a", "password": "x"}), content_type="application/json",
                        HTTP_CF_CONNECTING_IP=f"62.58.1.{_}")
        # All three came from 203.0.113.9 whatever the header said, so the per-address limit applies.
        response = client.post("/api/login", json.dumps({"username": "b", "password": "right"}),
                               content_type="application/json", HTTP_CF_CONNECTING_IP="62.58.1.200")
        self.assertEqual(response.status_code, 429)

    def test_forwarded_for_uses_the_address_our_own_proxy_added(self):
        import ipaddress
        from oluso.contrib.django import pick_client_ip
        proxies = (ipaddress.ip_network("10.0.0.0/8"),)
        # A client can write anything at the left of X-Forwarded-For; only the right end comes from our proxies.
        self.assertEqual(pick_client_ip("10.1.1.1", "6.6.6.6, 37.89.10.20", proxies), "37.89.10.20")
        self.assertEqual(pick_client_ip("10.1.1.1", "6.6.6.6, 37.89.10.20, 10.2.2.2", proxies), "37.89.10.20")
        self.assertEqual(pick_client_ip("10.1.1.1", "37.89.10.20", proxies), "37.89.10.20")
        self.assertEqual(pick_client_ip("10.1.1.1", "not-an-ip", proxies), "10.1.1.1")
        self.assertEqual(pick_client_ip("203.0.113.9", "37.89.10.20", proxies), "203.0.113.9")

    def test_trust_hold_on_a_disposable_inbox(self):
        response = self.client.post("/api/webhooks", json.dumps({"url": "https://hooks.example.org/in"}),
                                    content_type="application/json", HTTP_X_TEST_EMAIL="qa@euploading.com")
        self.assertEqual((response.status_code, response.json()["error"]), (403, "On hold"))
        response = self.client.post("/api/webhooks", json.dumps({"url": "https://hooks.example.org/in"}),
                                    content_type="application/json", HTTP_X_TEST_EMAIL="ada@gmail.com")
        self.assertEqual(response.status_code, 200)

    def test_internal_url_in_a_json_body(self):
        response = self.client.post("/api/webhooks", json.dumps({"url": "http://169.254.169.254/latest/"}),
                                    content_type="application/json", HTTP_X_TEST_EMAIL="ada@gmail.com")
        self.assertEqual(response.status_code, 403)

    def test_a_small_form_still_parses_in_the_view(self):
        from django.core.files.uploadedfile import SimpleUploadedFile
        upload = SimpleUploadedFile("photo.jpg", b"x" * 2000, content_type="image/jpeg")
        response = self.client.post("/api/upload", {"title": "Trip", "photo": upload})
        self.assertEqual(response.json(), {"fields": {"title": "Trip"}, "files": {"photo": 2000}})

    def test_an_upload_over_the_read_limit_reaches_the_view_whole(self):
        from django.core.files.uploadedfile import SimpleUploadedFile
        from django.test import override_settings
        upload = SimpleUploadedFile("video.mp4", b"x" * 300_000, content_type="video/mp4")
        with override_settings(DATA_UPLOAD_MAX_MEMORY_SIZE=100_000):  # files don't count toward Django's limit
            response = self.client.post("/api/upload", {"title": "Trip", "video": upload})
        self.assertEqual(response.json(), {"fields": {"title": "Trip"}, "files": {"video": 300_000}})
        self.assertIn("unread_input", [s.key for s in response.wsgi_request.oluso.signals])

    def test_a_passable_challenge_shows_the_puzzle_and_a_solved_one_lets_the_person_through(self):
        from oluso.challenge import PASS_COOKIE, solve
        self.client.get("/busy")
        page = self.client.get("/busy", HTTP_SEC_FETCH_MODE="navigate", HTTP_ACCEPT="text/html")
        self.assertEqual(page.status_code, 429)
        self.assertIn("nonce-", page["Content-Security-Policy"])
        self.assertIn(b"Checking your browser", page.content)
        api = self.client.get("/busy", HTTP_ACCEPT="application/json")
        puzzle = api.json()["challenge"]
        self.assertEqual((api.json()["error"], puzzle["submit"]), ("Challenge", "/.oluso/challenge"))
        wrong = self.client.post("/.oluso/challenge", json.dumps({"token": puzzle["token"], "answer": "x"}),
                                 content_type="application/json")
        self.assertEqual(wrong.status_code, 403)
        self.assertIn("token", wrong.json()["challenge"])
        answer = solve(puzzle["token"], puzzle["difficulty"])
        passed = self.client.post("/.oluso/challenge", json.dumps({"token": puzzle["token"], "answer": answer}),
                                  content_type="application/json")
        self.assertEqual(passed.status_code, 200)
        self.assertIn(PASS_COOKIE, passed.cookies)
        self.assertEqual((self.client.get("/busy").status_code, self.client.get("/busy").content), (200, b"allow"))

    def test_a_challenge_providers_widget_takes_the_puzzles_place(self):
        from oluso.challenge import PASS_COOKIE
        from oluso.contrib import django as contrib
        from oluso.providers import Provider, Result
        from django.test import override_settings

        class Acme(Provider):
            name, script, csp = "acme", "https://acme.example/w.js", {"script-src": ("https://acme.example",)}
            widget = "function (box, options, pass, fail) {}"

            def verify(self, token, request, expected):
                return Result(token == "good" and expected.hosts == ("www.example.com",), "wrong")

        with open(os.path.join(_DIR, "provider.json"), "w") as fh:
            json.dump(dict(POLICY, challenge={"provider": {
                "name": "acme", "site_key": "k", "hosts": ["www.example.com"]}}), fh)
        with override_settings(OLUSO=dict(settings.OLUSO, POLICY=fh.name, CHALLENGE_PROVIDERS=[Acme],
                                          PROVIDER_SECRETS={"acme": "x"})):
            contrib.reset()
            self.client.get("/busy")
            page = self.client.get("/busy", HTTP_SEC_FETCH_MODE="navigate", HTTP_ACCEPT="text/html")
            self.assertIn("https://acme.example", page["Content-Security-Policy"])
            self.assertIn(b"https://acme.example/w.js", page.content)
            challenge = self.client.get("/busy").json()["challenge"]
            for given, status in (("bad", 403), ("good", 200)):
                sent = self.client.post("/.oluso/challenge", json.dumps(
                    {"token": challenge["token"], "provider_token": given}), content_type="application/json")
                self.assertEqual((sent.status_code, PASS_COOKIE in sent.cookies), (status, status == 200))
            self.assertEqual(self.client.get("/busy").status_code, 200)
        contrib.reset()

    def test_a_misspelled_setting_stops_the_app_when_django_loads_the_middleware(self):
        # Django loads middleware when its WSGI or ASGI handler starts, so a typo there stops the app before it
        # serves anything, instead of turning every request into a 500.
        from django.test import override_settings
        from oluso.contrib import django as contrib
        contrib.reset()
        with override_settings(OLUSO=dict(settings.OLUSO, STOR="memory")):
            with self.assertRaisesRegex(ValueError, "unknown Oluso settings: STOR"):
                contrib.OlusoMiddleware(lambda request: HttpResponse("ok"))
        contrib.reset()

    def test_a_firm_challenge_gets_a_plain_429_without_a_puzzle(self):
        for _ in range(3):
            self.login()
        response = self.login(password="right")
        self.assertEqual(response.status_code, 429)
        self.assertNotIn("challenge", response.json())

    def test_the_app_can_name_a_failure_without_its_status_and_the_header_never_leaves(self):
        for how in ("header", "attribute"):
            with self.subTest(how=how):
                from oluso.contrib import django as contrib
                contrib.reset()
                first = self.client.get(f"/signin?how={how}")
                self.assertEqual(first.status_code, 200)
                self.assertNotIn("X-Oluso-Outcome", first)
                self.client.get(f"/signin?how={how}")
                self.assertEqual(self.client.get(f"/signin?how={how}").status_code, 403)

    def test_a_unix_socket_peer_names_the_client_once_trusted_to(self):
        # gunicorn behind nginx on a Unix socket reports no peer address; only a local process can connect, but
        # Oluso trusts that only when told to.
        from django.test import override_settings
        from oluso.contrib import django as contrib
        for trust, remote, expected in ((False, "", ""), (True, "", "203.0.113.77"),
                                        (True, "unix:/run/app.sock", "203.0.113.77"),
                                        (True, "198.51.100.9", "198.51.100.9")):
            with self.subTest(trust=trust, remote=remote):
                contrib.reset()
                with override_settings(OLUSO=dict(settings.OLUSO, TRUST_SOCKET_PEER=trust)):
                    client = Client(**meta(chrome_headers()), REMOTE_ADDR=remote,
                                    HTTP_CF_CONNECTING_IP="203.0.113.77")
                    request = client.get("/dashboard/").wsgi_request
                    self.assertEqual(contrib.to_request(request)[0].ip, expected)
        contrib.reset()

    def test_stale_browser_alone_passes(self):
        response = self.client.get("/dashboard/", **meta(chrome_headers(CHROME_121)))
        self.assertEqual(response.status_code, 200)


if __name__ == "__main__":
    unittest.main()
