"""The cheapest way around each check, for an attacker who has read the source.

A test that passes shows an evasion Oluso still catches. A test marked expectedFailure asserts the same thing and
fails: the evasion works, and the comment above it says why. When a fix makes one pass, unittest reports an
"unexpected success", so remove the marker then. research_notes/evasion.md ranks them by cost.

"Stopped" means the example policy, set to enforce, gives a verdict other than allow. "Noticed" means at least one
signal fired, for checks whose weight is too low to stop a request alone. Payloads are short fragments that show
what the parser sees, and the BaselineTests prove that the plain form of each one is caught.
"""
import base64
import io
import json
import os
import unittest
from urllib.parse import quote

from oluso.engine import Engine
from oluso.policy import load_policy
from oluso.rulepack import load_rulepack
from oluso.signals import request_signals
from oluso.store import MemoryStore
from oluso.trust import Account
from tests import test_django as dj  # configures Django when it's installed
from tests.helpers import CHROME_159, DEFAULT_RULEPACK, ROOT, chrome_headers, req, rulepack

RP = rulepack()
API = "api.example.com"
LOGIN = "/api/v1/auth/login/"
SAFARI = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 "
          "Safari/605.1.15")
SQL = "1 OR 1=1"
INTERNAL = "http://169.254.169.254/"

with open(os.path.join(ROOT, "examples", "policy.example.json"), encoding="utf-8") as _fh:
    EXAMPLE = dict(json.load(_fh), mode="enforce")


class Clock:
    def __init__(self, now=1_800_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


def keys(request, **kwargs):
    return {s.key for s in request_signals(request, RP, **kwargs)}


def post(data, path="/api/v1/items/", **kwargs):
    """A JSON post. A string goes out as written, so a test controls the exact bytes."""
    body = data if isinstance(data, str) else json.dumps(data, ensure_ascii=False)
    kwargs.setdefault("headers", chrome_headers(**{"Content-Type": "application/json"}))
    return req(path, method="POST", host=API, body=body, **kwargs)


def query(value):
    return req("/api/v1/items/", host=API, query="id=" + quote(value))


def multipart(name, value, path="/api/v1/items/"):
    body = f'--b\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n--b--\r\n'
    return post(body, path, headers=chrome_headers(**{"Content-Type": "multipart/form-data; boundary=b"}))


def token(header_json: str, signature="") -> str:
    def part(text):
        return base64.urlsafe_b64encode(text.encode()).rstrip(b"=").decode()
    return f"{part(header_json)}.{part('{}')}.{signature}"


class EvasionCase(unittest.TestCase):
    def setUp(self):
        self.use(EXAMPLE)

    def use(self, policy, store=None):
        self.clock = Clock()
        self.engine = Engine(load_policy(policy), RP, store=store, clock=self.clock)

    def use_limit(self, by, **limit):
        """A policy with one limit, so nothing else can catch what it misses."""
        base = {"name": "only", "by": by, "max": 5, "window": 600, "verdict": "block"}
        self.use({"version": "one-limit", "mode": "enforce", "session_keys": ["sessionid", "authorization"],
                  "actions": {"default": {"limits": [dict(base, **limit)]}}})

    def send(self, request, status=200, target=None, account=None):
        decision = self.engine.decide(request, target=target, account=account)
        self.engine.record_outcome(request, decision, status)
        return decision.verdict

    def assertStopped(self, request, **kwargs):
        self.assertNotEqual(self.send(request, **kwargs), "allow")

    def assertNoticed(self, request):
        self.assertTrue(keys(request), "no signal fired")

    def assertSomeStopped(self, verdicts):
        self.assertTrue(set(verdicts) - {"allow"}, f"all {len(verdicts)} requests were allowed")


class BaselineTests(EvasionCase):
    """The plain form of each evaded request is stopped, so a failure below comes from the evasion."""

    def test_plain_forms_are_stopped(self):
        plain = {
            "sql": query(SQL), "delay": query("1 AND SLEEP(5)"), "union": query("1 UNION SELECT 1,2"),
            "script": post({"a": "<script>"}), "internal url": post({"url": INTERNAL}),
            "callback": post({"url": "http://a.dnslog.cn/"}), "java": post({"d": "rO0ABXNy"}),
            "prototype": post({"__proto__": {"a": 1}}), "scanner path": req("/.env", host=API),
            "token": req(host=API, headers=chrome_headers(Authorization="Bearer " + token('{"alg":"none"}'))),
            "forbidden field": post({"is_admin": True}, "/api/v1/auth/register/"),
            "framing": req(host=API, headers=chrome_headers(**{"Content-Length": "4",
                                                              "Transfer-Encoding": "chunked"})),
        }
        for name, request in plain.items():
            if name == "script":  # injection_probe weighs 50, below the default action's 60
                self.assertIn("injection_probe", keys(request))
                continue
            with self.subTest(name=name):
                self.assertStopped(request)

    def test_plain_clients_are_noticed(self):
        for headers in ({"User-Agent": "curl/8.5.0"}, {"User-Agent": "sqlmap/1.8"}, {"Accept": "*/*"},
                        {"User-Agent": CHROME_159}):
            with self.subTest(headers=headers):
                self.assertNoticed(req(headers=headers))


class ClientDisguiseTests(EvasionCase):
    """User agent and header checks."""

    def test_new_user_agent_but_the_client_hints_still_name_the_framework(self):
        hints = {"Sec-Ch-Ua": '"HeadlessChrome";v="159", "Chromium";v="159"'}
        self.assertIn("ua_automation", keys(req(headers=chrome_headers(**hints))))

    def test_new_version_in_the_user_agent_only(self):
        headers = chrome_headers(CHROME_159, **{"Sec-Ch-Ua": '"Chromium";v="121"'})
        self.assertIn("client_hints_mismatch", keys(req(headers=headers)))

    def test_attack_from_a_perfect_browser_copy(self):
        self.assertStopped(query(SQL))  # query() sends a current Chrome's full header set

    # Any made-up name passes, because phone apps and partners send names no list knows.
    @unittest.expectedFailure
    def test_tool_renamed(self):
        self.assertNoticed(req(headers={"User-Agent": "client/1.0"}))

    # Caught: Safari 16.4 and later is expected to send Sec-Fetch-*.
    def test_safari_user_agent_and_a_language(self):
        self.assertNoticed(req(headers={"User-Agent": SAFARI, "Accept-Language": "en-US"}))

    # Caught: Sec-Fetch-Site is required, and Node's fetch sends Sec-Fetch-Mode alone.
    def test_node_fetch_with_a_copied_chrome_user_agent(self):
        self.assertNoticed(req(headers={"User-Agent": CHROME_159, "Accept-Language": "*", "Sec-Fetch-Mode": "cors"}))

    # Caught: desktop Chrome over HTTPS without Sec-CH-UA is client_hints_missing. Over plain HTTP Chrome sends no
    # client hints, so a request whose scheme is http or unknown isn't judged.
    def test_chrome_without_client_hints(self):
        headers = {k: v for k, v in chrome_headers().items() if not k.startswith("Sec-Ch-Ua")}
        self.assertIn("client_hints_missing", keys(req(headers=headers, scheme="https")))
        self.assertNotIn("client_hints_missing", keys(req(headers=headers, scheme="http")))
        self.assertNotIn("client_hints_missing", keys(req(headers=headers)))

    # Caught: Sec-CH-UA-Mobile is compared with the user agent.
    def test_phone_user_agent_with_desktop_mobile_hint(self):
        ua = ("Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Mobile "
              "Safari/537.36")
        self.assertNoticed(req(headers=chrome_headers(ua, platform='"Android"')))  # chrome_headers says ?0

    # Caught: an Origin for another host under Sec-Fetch-Site: same-origin is fetch_metadata_mismatch.
    def test_foreign_origin_marked_same_origin(self):
        self.assertNoticed(post({}, headers=chrome_headers(Origin="https://partner.example.org")))

    # A full copy of a current Chrome is the same bytes Chrome sends; only the TLS handshake differs.
    @unittest.expectedFailure
    def test_every_browser_header_copied(self):
        self.assertNoticed(req(headers=chrome_headers()))


class PathTests(EvasionCase):
    def test_scanner_path_in_capitals_or_with_a_suffix(self):
        for path in ("/.ENV", "/.env.bak", "//.git//config", "/.git/./config"):
            with self.subTest(path=path):
                self.assertStopped(req(path, host=API))

    def test_sign_in_path_respelled(self):
        for path in ("/API/v1/auth/login", "//api/v1/auth/login/", "/api/v1/auth/%6cogin/", "/api/v1/auth;a/login/",
                     "/sms/../api/v1/auth/login/", "/api/v1/auth/login/%20"):
            with self.subTest(path=path):
                self.assertEqual(self.engine.policy.route_for(req(path, "POST", API)).name, "sign-in")

    def test_host_in_capitals_or_with_a_port(self):
        for host in ("API.Example.com", "api.example.com:443"):
            with self.subTest(host=host):
                self.assertEqual(self.engine.policy.route_for(req(LOGIN, "POST", host)).name, "sign-in")

    # Caught: Request.build strips the trailing dot.
    def test_host_with_a_trailing_dot(self):
        self.assertEqual(self.engine.policy.route_for(req(LOGIN, "POST", API + ".")).name, "sign-in")

    # Caught: scanner_path checks the canonical path too.
    def test_scanner_path_percent_encoded(self):
        self.assertStopped(req("/%2eenv", host=API))

    # Caught: the canonical path drops ;parameters.
    def test_scanner_path_with_a_path_parameter(self):
        self.assertStopped(req("/.git;x/config", host=API))

    # A WordPress site's readers load its theme, scripts, and images from /wp-content/ and /wp-includes/.
    def test_page_assets_under_a_platform_folder_are_not_scanning(self):
        for path in ("/wp-content/themes/x/style.css", "/wp-includes/js/jquery/jquery.min.js",
                     "/wp-content/uploads/2026/01/photo.JPG", "/wp-content/fonts/a.woff2", "/owa/auth/logon.png"):
            with self.subTest(path=path):
                self.assertNotIn("scanner_path", keys(req(path, host=API)))

    # A page cache names a folder for the site it holds, and .pl and .py are country domains as well as scripts.
    def test_a_cache_folder_named_for_a_site_is_not_a_script(self):
        for site in ("example.pl", "www.example.pl", "example.com.pl", "example.py", "example.com.py"):
            for path in (f"/wp-content/cache/background-css/1/{site}/wp-content/themes/t/style.css",
                         f"/wp-content/cache/min/1/{site}/app.js"):
                with self.subTest(path=path):
                    self.assertNotIn("scanner_path", keys(req(path, host=API)))

    def test_a_visitor_whose_page_loads_from_such_a_folder_is_left_alone(self):
        for site in ("example.pl", "example.com.py"):
            paths = [f"/wp-content/cache/background-css/1/{site}/wp-content/themes/t/style{i}.css" for i in range(10)]
            for path in ["/", *paths, "/"]:
                with self.subTest(path=path):
                    self.assertEqual(self.engine.decide(req(path, host=API)).verdict, "allow")

    # Caught: a scanner fetching the folder's files that aren't page assets.
    def test_platform_folder_files_that_arent_assets(self):
        for path in ("/wp-content/debug.log", "/wp-content/plugins/x/readme.txt", "/wp-includes/wlwmanifest.xml",
                     "/wp-content/uploads/evil.php/style.css", "/wp-content/x.php;.css", "/wp-json/wp/v2/users",
                     "/cgi-bin/luci/style.css", "/wp-content/style.css%0a"):
            with self.subTest(path=path):
                self.assertIn("scanner_path", keys(req(path, host=API)))

    # Caught: hidden folders and secret files count whatever the file type.
    def test_assets_in_hidden_folders_or_named_like_secrets(self):
        for path in ("/.git/logo.png", "/.aws/x.css", "/.env.js", "/wp-content/../.env.css", "/wp-config.php.css"):
            with self.subTest(path=path):
                self.assertIn("scanner_path", keys(req(path, host=API)))

    # One request for a file the word list lacks looks like any other path. Not-found limits need more of them.
    @unittest.expectedFailure
    def test_scanner_path_not_on_the_list(self):
        self.assertStopped(req("/site-backup-2026.tar.gz", host=API))

    # Caught: canonical_path decodes until the path stops changing.
    def test_sign_in_path_encoded_twice(self):
        self.assertEqual(self.engine.policy.route_for(req("/api/v1/auth/%256cogin/", "POST", API)).name, "sign-in")

    # Caught: routes match the override's method too.
    def test_method_override_header(self):
        request = req(LOGIN, "GET", API, headers=chrome_headers(**{"X-HTTP-Method-Override": "POST"}))
        self.assertEqual(self.engine.policy.route_for(request).name, "sign-in")


class SqlTests(EvasionCase):
    def test_case_comments_and_whitespace(self):
        for value in ("1 oR 1=1", "1/**/OR/**/1=1", "1\x0bOR\x0b1=1", "1 OR(1)=(1)", "1 || 1=1", "1 OR 1=1.0"):
            with self.subTest(value=value):
                self.assertStopped(query(value))

    def test_extra_encoding(self):
        self.assertStopped(query("1%2520OR%25201%253D1"))

    def test_json_unicode_escapes(self):
        self.assertStopped(post('{"a": "1 \\u004fR 1=1"}'))

    def test_multipart_body_an_adapter_passes_on(self):
        self.assertStopped(multipart("id", SQL))

    # The boolean test covers equal words and pairs of 3-digit numbers, not other comparisons.
    @unittest.expectedFailure
    def test_another_comparison(self):
        self.assertStopped(query("1 OR 2>1"))

    # Caught: plain arithmetic is allowed inside the brackets.
    def test_delay_with_arithmetic(self):
        self.assertStopped(query("1 AND SLEEP(2+3)"))

    # Caught: a bracket can stand in for the space.
    def test_union_with_a_bracket(self):
        self.assertStopped(query("1 UNION(SELECT 1,2)"))

    # Caught: repeated values are also judged joined with commas.
    def test_split_across_repeated_parameters(self):
        self.assertStopped(req("/api/v1/items/", host=API, query="id=1/*&id=*/OR/*&id=*/1=1"))

    # Caught: names and JSON keys are judged too.
    def test_in_a_json_key(self):
        self.assertStopped(post({SQL: 1}))

    # Caught: the strong SQL checks run on cookie and header values.
    def test_in_a_cookie(self):
        self.assertStopped(req(host=API, headers=chrome_headers(Cookie="item=" + SQL)))

    # A quote in the middle of a value looks like O'Brien, so sql_probe ignores it.
    @unittest.expectedFailure
    def test_quote_probe_in_the_middle(self):
        self.assertNoticed(query("1'x"))


class PaddingTests(EvasionCase):
    """Every reading limit is a public number. Reaching one adds unread_input, so padding past it still shows."""

    # Caught: whitespace is collapsed before a value is cut, and a long value is judged at both ends.
    def test_payload_after_4096_characters(self):
        self.assertStopped(query("1" + " " * 4096 + "OR 1=1"))

    # Caught: up to 2,000 names and values are read.
    def test_payload_after_300_parameters(self):
        self.assertStopped(req("/api/v1/items/", host=API, query="a=1&" * 300 + "id=" + quote(SQL)))

    # Caught: lists are read in full, up to 2,000 names and values in all.
    def test_payload_after_100_list_items(self):
        self.assertStopped(post({"ids": [0] * 100 + [SQL]}))

    # Caught: JSON is read 32 levels deep, and deeper nesting adds unread_input.
    def test_payload_nested_ten_deep(self):
        data = SQL
        for _ in range(10):
            data = {"a": data}
        self.assertStopped(post(data))

    # Caught: bodies are parsed up to 1 MB.
    def test_forbidden_field_in_a_body_over_64_kb(self):
        self.assertStopped(post({"pad": "x" * 65536, "is_admin": True}, "/api/v1/auth/register/"))

    # Caught: the example's sign-in, reset, and sign-up actions block a body the adapter didn't read, such as a
    # multipart form padded with a large file so its text fields go unchecked.
    def test_sign_in_body_over_the_read_limit(self):
        for path in (LOGIN, "/api/v1/auth/reset/", "/api/v1/auth/register/"):
            with self.subTest(path=path):
                self.assertStopped(post("", path, body_complete=False))


class MarkerTests(EvasionCase):
    """injection_probe."""

    def test_capitals_and_percent_encoding(self):
        # A script tag in the URL raises script_injection, the stronger signal, in place of injection_probe.
        for value, key in (("%3CSCRIPT%3E", "script_injection"), ("%253Cscript%253E", "script_injection"),
                           ("..%2F..%2F", "injection_probe")):
            with self.subTest(value=value):
                self.assertIn(key, keys(req("/", query="q=" + value)))

    # Caught: markers are searched in the parsed JSON values too.
    def test_marker_in_json_unicode_escapes(self):
        self.assertIn("injection_probe", keys(post('{"a": "\\u003cscript>"}')))

    # Caught: field names from the parsed JSON are compared with MongoDB's operators.
    def test_nosql_operator_in_json_unicode_escapes(self):
        self.assertIn("injection_probe", keys(post('{"password": {"\\u0024ne": 1}}')))

    # Caught: the operators that bypass a check or read data are all listed.
    def test_unlisted_nosql_operator(self):
        self.assertIn("injection_probe", keys(post({"password": {"$not": {"$in": []}}})))

    # Caught: any two small numbers multiplied inside template brackets.
    def test_template_probe_with_other_numbers(self):
        self.assertIn("injection_probe", keys(post({"a": "{{8*8}}"})))

    # Caught: any on...= inside a tag.
    def test_another_html_event_handler(self):
        self.assertIn("injection_probe", keys(post({"a": "<svg onload=x>"})))

    # Caught: markers are also searched with \ read as /.
    def test_traversal_with_backslashes(self):
        self.assertIn("injection_probe", keys(req("/", query="f=..%5c..%5cx")))

    # Caught: header values are searched for the rule pack's header_markers.
    def test_marker_in_a_header(self):
        self.assertIn("injection_probe", keys(req(headers=chrome_headers(Referer="${jndi:x}"))))


class UrlTests(EvasionCase):
    """internal_url, callbacks, and raw addresses."""

    def url(self, value, **kwargs):
        return post({"url": value}, **kwargs)

    def test_other_spellings_of_an_internal_address(self):
        for url in ("http://0xa9fea9fe/", "http://127.1/", "http://0/", "HTTP://LOCALHOST/", "http://localhost./",
                    "http://a@10.0.0.5/", "http://%31%30.0.0.5/", "http://[::ffff:a9fe:a9fe]/", "sftp://10.0.0.5/",
                    "http://[2002:a9fe:a9fe::]/", "http://127-0-0-1.sslip.io./"):
            with self.subTest(url=url):
                self.assertStopped(self.url(url))

    def test_known_callback_domain_in_capitals(self):
        self.assertStopped(self.url("http://A.DNSLOG.CN/"))

    def test_callback_server_on_an_unlisted_domain(self):
        self.assertStopped(self.url("http://d4r1tkqe0h7v2m9c3b5aybndrfg8ejkmc.cb.example.net/"))

    def test_senders_address_in_decimal(self):
        self.assertStopped(self.url("http://134743044/", ip="8.8.4.4"))

    # Caught: the parsed JSON values are searched too.
    def test_url_in_json_unicode_escapes(self):
        self.assertStopped(post('{"url": "http:\\u002f\\u002f169.254.169.254/"}'))

    # Caught: the parsed JSON values are searched too.
    def test_callback_domain_in_json_unicode_escapes(self):
        self.assertStopped(post('{"url": "http://a.dnslog\\u002ecn/"}'))

    # Caught: a whole value that starts with // is read as a URL.
    def test_url_without_a_scheme(self):
        self.assertStopped(self.url("//169.254.169.254/"))

    # Caught: for http, https, ftp, ws, wss, and file, any run of / and \ after the colon counts.
    def test_url_with_one_slash(self):
        self.assertStopped(self.url("http:/169.254.169.254/"))

    # Caught: any scheme:// is read for an internal host, and ldaps is always internal.
    def test_unlisted_scheme(self):
        self.assertStopped(self.url("ldaps://10.0.0.5/"))

    # Caught: both readings of the host are judged.
    def test_backslash_before_the_at_sign(self):
        self.assertStopped(self.url("http://a.example\\@10.0.0.5/"))

    # Caught: the text gets NFKC before hosts are read.
    def test_unicode_digits(self):
        self.assertStopped(self.url("http://\u246069.254.169.254/"))

    # Caught: 64:ff9b::/96 is unwrapped to IPv4.
    def test_internal_address_inside_nat64(self):
        self.assertStopped(self.url("http://[64:ff9b::a9fe:a9fe]/"))

    # Caught: lvh.me, localtest.me, and vcap.me are listed.
    def test_unlisted_name_for_localhost(self):
        self.assertStopped(self.url("http://lvh.me/"))

    # Oluso never resolves names, so a domain whose DNS points inside looks like any other webhook.
    @unittest.expectedFailure
    def test_own_domain_pointing_inside(self):
        self.assertStopped(self.url("http://hooks.example.net/"))

    # Only three redirectors are listed, and a short link hides where it goes.
    @unittest.expectedFailure
    def test_unlisted_redirector(self):
        self.assertNoticed(self.url("https://short.example/abc"))

    # A shorter label on an unlisted domain has no shape to match.
    @unittest.expectedFailure
    def test_callback_label_of_another_length(self):
        self.assertStopped(self.url("http://d4r1tkqe0hybnd.cb.example.net/"))

    # Caught: mapped addresses are unwrapped before comparing.
    def test_senders_address_as_mapped_ipv6(self):
        self.assertStopped(self.url("http://[::ffff:8.8.4.4]/", ip="8.8.4.4"))

    # A listener on a second address isn't the sender's, so it scores 30 and passes.
    @unittest.expectedFailure
    def test_listener_on_a_second_address(self):
        self.assertStopped(self.url("http://8.8.8.8:8000/", ip="8.8.4.4"))

    # Caught: header values are searched for callback domains.
    def test_callback_in_a_header(self):
        self.assertStopped(req(host=API, headers=chrome_headers(Referer="http://a.dnslog.cn/")))


class ObjectAndFieldTests(EvasionCase):
    """Serialized objects, prototype pollution, and forbidden fields."""

    def signup(self, data, **kwargs):
        return post(data, "/api/v1/auth/register/", **kwargs)

    def test_proto_in_json_unicode_escapes(self):
        self.assertStopped(post('{"\\u005f_proto__": {"a": 1}}'))

    def test_forbidden_field_in_capitals_nested_or_dotted(self):
        for data in ({"Is_Admin": 1}, {"user": {"is_admin": 1}}, "user.is_admin=1", '{"is\\u005fadmin": 1}'):
            with self.subTest(data=data):
                self.assertStopped(self.signup(data))

    # Caught: names are compared without case, _, or -.
    def test_forbidden_field_in_camel_case(self):
        self.assertStopped(self.signup({"isAdmin": True}))

    # Caught: multipart field names are read.
    def test_forbidden_field_in_multipart(self):
        self.assertStopped(multipart("is_admin", "1", "/api/v1/auth/register/"))

    # Caught: a form content type is read as a form, whatever the body starts with.
    def test_form_body_that_starts_like_json(self):
        headers = chrome_headers(**{"Content-Type": "application/x-www-form-urlencoded"})
        self.assertStopped(self.signup("{=1&is_admin=1", headers=headers))

    # Caught: a value that starts with { is parsed one level down.
    def test_proto_in_json_inside_a_form_field(self):
        self.assertStopped(post("data=" + quote('{"__proto__": {"a": 1}}')))

    # Caught: the signature counts after a comma, colon, semicolon, or =.
    def test_serialized_object_behind_a_prefix(self):
        self.assertStopped(post({"d": "data:;base64,rO0ABXNy"}))

    # Caught: a base64 value is decoded and checked for pickle protocols 2 to 5.
    def test_older_pickle_protocol(self):
        self.assertStopped(post({"d": "gAJ9Lg=="}))

    # Caught: cookie values are checked for serialized objects.
    def test_serialized_object_in_a_cookie(self):
        self.assertStopped(req(host=API, headers=chrome_headers(Cookie="state=rO0ABXNy")))


class BodyReadingTests(EvasionCase):
    """Bodies the app reads one way and an earlier Oluso read another way, or not at all."""

    BOUNDARY = "----WebKitFormBoundaryQx7Lm2RtAbC"

    def browser_form(self, name, value, content_type=None):
        b = self.BOUNDARY
        body = f'--{b}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n--{b}--\r\n'
        content_type = content_type or f"multipart/form-data; boundary={b}"
        return body, post(body, headers=chrome_headers(**{"Content-Type": content_type}))

    def multipart_body(self, body, content_type=None):
        content_type = content_type or f"multipart/form-data; boundary={self.BOUNDARY}"
        return post(body, headers=chrome_headers(**{"Content-Type": content_type}))

    # Caught: padding a body past 512 levels of nesting cuts only the part past the cap, so the fields beside it,
    # and inside it to the depth Oluso follows, are read, and the request counts as unread.
    def test_a_payload_beside_json_padded_past_512_levels(self):
        pad = "[" * 600 + "]" * 600
        for body in (f'{{"q": "{SQL}", "pad": {pad}}}', f'{{"pad": {pad}, "a": {{"b": {{"q": "{SQL}"}}}}}}',
                     f'{{"q": "{SQL}", "pad": [{{"inside": {pad}}}]}}'):
            with self.subTest(body=body[:40]):
                reasons = {s.key: s.reason for s in request_signals(post(body), RP)}
                self.assertIn("sql_injection", reasons)
                self.assertEqual(reasons["unread_input"], "JSON nested deeper than a parser accepts")

    # Caught: the account in a sign-in body padded past 512 levels is found, so its limits count it.
    def test_username_beside_json_padded_past_512_levels(self):
        from oluso.contrib.common import target_from
        body = '{"username": "ada", "password": "x", "pad": ' + "[" * 600 + "]" * 600 + "}"
        self.assertEqual(target_from(body, "application/json", ["username"]), "ada")
        self.assertIsNone(target_from('{"username": "ada", "pad": ' + "[" * 600, "application/json", ["username"]))

    # Caught: the boundary inside a value, away from a line start, doesn't end the part, and counts as unread.
    def test_boundary_text_inside_a_value(self):
        b = self.BOUNDARY
        value = f"x--{b}junk\r\n\r\n{SQL}"
        request = self.multipart_body(
            f'--{b}\r\nContent-Disposition: form-data; name="q"\r\n\r\n{value}\r\n--{b}--\r\n')
        self.assertIn(value, request.parsed.values)
        reasons = {s.key: s.reason for s in request_signals(request, RP)}
        self.assertIn("sql_injection", reasons)
        self.assertIn("RFC 2046", reasons["unread_input"])

    # Caught: two boundaries, or a quoted one with an escape, which parsers read differently, count as unread.
    def test_two_boundaries_or_an_escaped_one(self):
        b = self.BOUNDARY
        body = f'--{b}\r\nContent-Disposition: form-data; name="id"\r\n\r\n7\r\n--{b}--\r\n'
        for content_type in (f"multipart/form-data; boundary={b}; boundary=other",
                             f'multipart/form-data; boundary="{b[:5]}\\{b[5:]}"'):
            self.assertIn("unread_input", keys(self.multipart_body(body, content_type)), content_type)
        self.assertNotIn("unread_input", keys(self.multipart_body(body, f'multipart/form-data; boundary="{b}"')))

    # Caught: a part with no name, parts after the last boundary, and a body with no last boundary count as unread.
    def test_malformed_parts(self):
        b = self.BOUNDARY
        good = f'--{b}\r\nContent-Disposition: form-data; name="id"\r\n\r\n7\r\n'
        for body in (good + f'--{b}\r\nContent-Type: text/plain\r\n\r\n{SQL}\r\n--{b}--\r\n',
                     good + f'--{b}--\r\n--{b}\r\nContent-Disposition: form-data; name="q"\r\n\r\n{SQL}\r\n',
                     good):
            self.assertIn("unread_input", keys(self.multipart_body(body)), repr(body[-50:]))

    # Caught: a boundary parameter in an extended form, with characters outside RFC 2046's, or with text after its
    # closing quote counts as unread, since parsers pick different boundaries from such a header.
    def test_unusual_boundary_parameters(self):
        b = self.BOUNDARY
        body = f'--{b}\r\nContent-Disposition: form-data; name="id"\r\n\r\n7\r\n--{b}--\r\n'
        for content_type in (f"multipart/form-data; boundary*=utf-8''{b}; boundary={b}",
                             f"multipart/form-data; boundary={b},x", f'multipart/form-data; boundary="{b}"x'):
            self.assertIn("unread_input", keys(self.multipart_body(body, content_type)), content_type)

    # Caught: line breaks other than CRLF around a boundary or after a part's headers count as unread.
    def test_line_breaks_other_than_crlf(self):
        b = self.BOUNDARY
        lf = f'--{b}\nContent-Disposition: form-data; name="id"\n\n7\n--{b}--\n'
        self.assertIn("unread_input", keys(self.multipart_body(lf)))
        value = f"x\r--{b}\r\r{SQL}"
        request = self.multipart_body(
            f'--{b}\r\nContent-Disposition: form-data; name="q"\r\n\r\n{value}\r\n--{b}--\r\n')
        self.assertIn(value, request.parsed.values)
        self.assertTrue({"sql_injection", "unread_input"} <= keys(request))

    # Caught: on an action that fetches URLs, a request Oluso couldn't read in full stops.
    def test_unread_request_on_an_action_that_fetches_urls(self):
        request = post({"url": "https://example.com/"}, body_complete=False)
        self.assertIn("internal_url", keys(request, fetches_urls=True))
        self.assertNotIn("internal_url", keys(post({"url": "https://example.com/"}), fetches_urls=True))

    # Caught: a URL a field holds is read as a fetcher reads it, without its tabs and line breaks, and with control
    # characters at its ends removed.
    def test_url_with_tabs_and_control_characters(self):
        from oluso.signals import MAX_URLS
        self.assertIn("internal_url", keys(post({"url": "http://loc\talhost/"})))
        links = " ".join(f"https://site{n}.example.com/" for n in range(MAX_URLS))
        self.assertIn("internal_url", keys(post({"links": links, "url": " \x01http://loc\nalhost/\x00"})))

    # Caught: a part Django decodes before the app sees it (Content-Transfer-Encoding: base64), and text before the
    # first boundary, which Django reads as a part, count as unread.
    def test_parts_django_reads_differently(self):
        b = self.BOUNDARY
        encoded = base64.b64encode(SQL.encode()).decode()
        for body in (f'--{b}\r\nContent-Disposition: form-data; name="q"\r\nContent-Transfer-Encoding: base64\r\n\r\n'
                     f'{encoded}\r\n--{b}--\r\n',
                     f'junk\r\n--{b}\r\nContent-Disposition: form-data; name="q"\r\n\r\n7\r\n--{b}--\r\n'):
            self.assertIn("unread_input", keys(self.multipart_body(body)), repr(body[:60]))

    # Let through: the part headers that apps' HTTP libraries write and browsers don't (OkHttp, Retrofit, .NET, Dart,
    # Apache HttpClient), since every parser reads the same field from them. Caught: the same headers when a parser
    # that obeys them would read another value than one that doesn't.
    def test_part_headers_that_apps_write(self):
        b = self.BOUNDARY

        def unread(*lines, disposition='form-data; name="q"', value="caf\u00e9"):
            head = "\r\n".join([f"Content-Disposition: {disposition}", *lines])
            return "unread_input" in keys(self.multipart_body(f"--{b}\r\n{head}\r\n\r\n{value}\r\n--{b}--\r\n"))

        binary, base64_ = "Content-Transfer-Encoding: binary", "Content-Transfer-Encoding: base64"
        text = "Content-Type: text/plain; charset="
        for lines in (["Content-Length: 5"], [binary, text + "UTF-8", "Content-Length: 5"],
                      ["Content-Transfer-Encoding: 8bit", text + "ISO-8859-1"], ["content-transfer-encoding: 7bit"]):
            self.assertFalse(unread(*lines), lines)
        for disposition in ("form-data; name=q", "form-data; name=q; filename=a.txt"):
            self.assertFalse(unread(disposition=disposition), disposition)
        self.assertFalse(unread("Content-Type: image/png", "Content-Length: 99", binary,
                                disposition='form-data; name="q"; filename="a.png"'))
        for lines in (["Content-Length: 4"], ["Content-Length: 6"], ["Content-Length: 05"], ["Content-Length: +5"],
                      ["Content-Length: 5", "Content-Length: 5"], [base64_], [binary, base64_], [text + "utf-16"],
                      ["Content-Type: application/json"], ["Content-Language: en"]):
            self.assertTrue(unread(*lines), lines)
        for disposition in ("form-data; name='q'", "form-data; name=q r", "form-data; name=q; name=r",
                            "form-data; name=q; filename*=utf-8''a.txt", "form-data; name=q\\"):
            self.assertTrue(unread(disposition=disposition), disposition)

    # Caught: a length shorter than the value would hide the rest of it from a parser that reads no further, and a
    # payload in either half is judged.
    def test_part_length_that_cuts_a_payload_short(self):
        b = self.BOUNDARY
        request = self.multipart_body(f'--{b}\r\nContent-Disposition: form-data; name="q"\r\nContent-Length: 1\r\n\r\n'
                                      f"{SQL}\r\n--{b}--\r\n")
        self.assertTrue({"sql_injection", "unread_input"} <= keys(request))

    # Caught: bytes that aren't UTF-8 reach Oluso as U+FFFD, three bytes for each one the app got. A length that fits
    # the replaced text makes an app that obeys it read on, over the next boundary and into a file, whose content isn't
    # judged. So no length is trusted over such a value.
    def test_part_length_over_bytes_that_are_not_utf_8(self):
        b = self.BOUNDARY
        file = (f'\r\n--{b}\r\nContent-Disposition: form-data; name="f"; filename="a.txt"\r\n\r\n'
                f"{SQL}".encode())
        size = len(file) // 2 + 1  # so that three times as many bytes run to the end of the payload
        value = b"\xff" * size
        head = f'--{b}\r\nContent-Disposition: form-data; name="q"\r\nContent-Length: {{}}\r\n\r\n'
        end = f"\r\n--{b}--\r\n".encode()
        self.assertIn(SQL.encode(), (value + file + end)[:3 * size])  # what the app reads as q
        for length in (3 * size, size):
            body = head.format(length).encode() + value + file + end
            request = self.multipart_body(body.decode("utf-8", "replace"))
            self.assertNotIn(SQL, request.parsed.values)
            self.assertIn("unread_input", keys(request), length)
        without = (head.replace("\r\nContent-Length: {}", "").encode() + value + file + end).decode("utf-8", "replace")
        self.assertNotIn("unread_input", keys(self.multipart_body(without)))

    # Caught: a run in a body whose media type isn't JSON, whatever else the header says, since an app may read a form
    # from it. A run that ends in = is an empty field to such an app, so its name is read under any type.
    def test_one_string_counts_only_as_json(self):
        types = {"application/json": True, "application/json; charset=utf-8": True, "Application/JSON ;a=b": True,
                 "application/vnd.api+json": True, "application/x-www-form-urlencoded; a=json": False,
                 "text/plain; a=application/json": False, "application/x-json": False, "application/jsonp": False,
                 "application/x-www-form-urlencoded, text/a+json": False, "json": False, "+json": False}
        for content_type, plain in types.items():
            for body in ("cGFzc3dvcmQ", "password="):
                request = post(body, headers=chrome_headers(**{"Content-Type": content_type}))
                with self.subTest(content_type=content_type, body=body):
                    self.assertEqual("unread_input" not in keys(request), plain)
                    self.assertEqual(request.parsed.names, ["password"] if body == "password=" else [])

    # Let through: a body labeled JSON that is one run of base64, hex, or a token, as apps send that encrypt their
    # bodies. Caught: anything else labeled JSON that doesn't parse.
    def test_json_that_is_one_string_without_quotes(self):
        for body in ("U2FsdGVkX1+vupppZksvRf5pq5g5XjFRIipRkwB0K1Y=", "eyJhbGciOiJkaXIifQ..aXY.Y2lwaGVy.dGFn", "0a1b=="):
            request = post(body, headers=chrome_headers(**{"Content-Type": "application/json"}))
            self.assertNotIn("unread_input", keys(request), body)
            self.assertIn(body, request.parsed.values)
        for body in ("a b", "a===", "=a", "'a'", "a&b=c", "{a", "[a", "a,b", "caf\u00e9"):
            request = post(body, headers=chrome_headers(**{"Content-Type": "application/json"}))
            self.assertIn("unread_input", keys(request), body)

    # Caught: a quoted name may hold "filename=", which only a parser that ignores quotes reads as a file name.
    def test_quoted_name_holding_a_file_name(self):
        _, request = self.browser_form("x; filename=y", SQL)
        self.assertIn(SQL, request.parsed.values)
        self.assertIn("sql_injection", keys(request))

    # Caught: Django reads a part with an empty file name as a field, and other parsers read it as a file, so its
    # text is judged and the body counts as unread. A browser's unused file input, with no content, stays plain.
    def test_empty_file_name(self):
        b = self.BOUNDARY
        request = self.multipart_body(
            f'--{b}\r\nContent-Disposition: form-data; name="q"; filename=""\r\n\r\n{SQL}\r\n--{b}--\r\n')
        self.assertIn(SQL, request.parsed.values)
        self.assertIn("unread_input", keys(request))
        unused = self.multipart_body(f'--{b}\r\nContent-Disposition: form-data; name="photo"; filename=""\r\n'
                                     f'Content-Type: application/octet-stream\r\n\r\n\r\n--{b}--\r\n')
        self.assertNotIn("unread_input", keys(unused))

    # Caught: an app may decode a body in the character set its Content-Type names (Django and Spring do), so a
    # body in UTF-16 or EBCDIC reads as different text there, and counts as unread.
    def test_body_in_another_character_set(self):
        form = "id=7"
        for content_type in ("application/x-www-form-urlencoded; charset=utf-16",
                             "application/x-www-form-urlencoded; charset=ibm037",
                             "application/x-www-form-urlencoded; charset*=utf-8''utf-8",
                             "application/x-www-form-urlencoded; charset=utf-8; charset=utf-7"):
            request = post(form, headers=chrome_headers(**{"Content-Type": content_type}))
            self.assertIn("unread_input", keys(request), content_type)
        for content_type in ("application/x-www-form-urlencoded", "application/x-www-form-urlencoded; charset=UTF-8",
                             'application/x-www-form-urlencoded; charset="utf-8"',
                             "application/x-www-form-urlencoded; charset=ISO-8859-1"):
            request = post(form, headers=chrome_headers(**{"Content-Type": content_type}))
            self.assertNotIn("unread_input", keys(request), content_type)
        _, request = self.browser_form("id", "7", f"multipart/form-data; boundary={self.BOUNDARY}; charset=utf-16")
        self.assertIn("unread_input", keys(request))

    # Caught: RFC 7578's _charset_ field names the character set of the parts after it.
    def test_charset_field(self):
        b = self.BOUNDARY
        for charset, unread in (("ibm037", True), ("UTF-8", False)):
            request = self.multipart_body(
                f'--{b}\r\nContent-Disposition: form-data; name="_charset_"\r\n\r\n{charset}\r\n'
                f'--{b}\r\nContent-Disposition: form-data; name="id"\r\n\r\n7\r\n--{b}--\r\n')
            self.assertEqual("unread_input" in keys(request), unread, charset)

    # Caught: a fetcher drops tabs and line breaks before it reads the host, however many there are.
    def test_url_behind_many_tabs(self):
        self.assertIn("internal_url", keys(post({"url": "http://" + "\t" * 20_000 + "127.0.0.1/"})))
        self.assertIn("internal_url", keys(post({"url": "http://" + "a\t" * 3000 + "@127.0.0.1/"})))

    # Caught: in a field that holds a URL whole, a space or quote sits in the user name, and the host follows the @.
    def test_url_with_a_space_or_quote_in_the_user_name(self):
        for value in ("http://a b@127.0.0.1/", 'http://a"b@127.0.0.1/', "http://a<b@127.0.0.1/",
                      "http://a'b@10.0.0.5/"):
            self.assertIn("internal_url", keys(post({"url": value})), value)

    # Caught: %2f in a user name decodes to a slash, which would end the host at example.com; a fetcher reads the
    # URL undecoded and reaches the address after the @. Both readings are judged.
    def test_encoded_slash_in_the_user_name(self):
        self.assertIn("internal_url", keys(post({"url": "http://example.com%2f@127.0.0.1/"})))
        self.assertIn("internal_url", keys(post({"url": "http://127.0.0.1%2f@example.com/"})))

    # Caught: a URL with no scheme is filled in with the page's, and browsers and Node read \ as / and any run of
    # slashes as //, so each of these fetches 127.0.0.1.
    def test_url_without_a_scheme(self):
        for value in ("//127.0.0.1/", "///127.0.0.1/", "\\\\127.0.0.1\\x", "/\\127.0.0.1/", "\\/127.0.0.1/",
                      "/\t/127.0.0.1/", "\t//127.0.0.1/"):
            self.assertIn("internal_url", keys(post({"url": value})), repr(value))
        for value in ("// a comment", "/orders/7", "//", "\\\\fileserver\\share"):
            self.assertNotIn("internal_url", keys(post({"note": value})), repr(value))

    # Caught: a fetcher splits the authority before it maps full-width characters, so a full-width slash, question
    # mark, or number sign in the user name doesn't end the host there.
    def test_full_width_separator_in_the_user_name(self):
        for mark in ("\uff0f", "\uff1f", "\uff03"):
            self.assertIn("internal_url", keys(post({"url": f"http://example.com{mark}@127.0.0.1/"})), repr(mark))

    # Caught: a fetcher percent-decodes the host and maps ideographic full stops to dots before it reads an address.
    def test_host_a_fetcher_decodes(self):
        for value in ("http://127.0.0.%31/", "http://example.com%2f@127.0.0.%31/", "http://127\u30020\u30020\u30021/",
                      "http://127\uff610\uff610\uff611/"):
            self.assertIn("internal_url", keys(post({"url": value})), repr(value))

    # Caught: any run of slashes before a host reads as //, however long, so a long run doesn't fill the cap.
    def test_long_run_of_slashes(self):
        for value in ("/" * 20_000 + "127.0.0.1/", "http:" + "/" * 20_000 + "127.0.0.1/", "\\" * 20_000 + "10.0.0.5/"):
            self.assertIn("internal_url", keys(post({"url": value})), value[-12:])
        self.assertIn("internal_url", keys(post({"url": "%2f" * 20_000 + "127.0.0.1/"})))

    # Caught: a fetcher deletes soft hyphens, zero-width spaces, and other invisible characters from a host, sent
    # as is or percent-encoded.
    def test_invisible_characters_in_the_host(self):
        for value in ("http://loc\u00adalhost/", "http://127.0.0.\u200b1/", "http://127.0.0.1\ufeff/",
                      "http://loc%C2%ADalhost/", "http://127.0.0.%E2%80%8B1/", "http://10.0.0.5\U000e0100/"):
            self.assertIn("internal_url", keys(post({"url": value})), repr(value))

    # Caught: padding that decodes to characters a fetcher drops doesn't use up the length cap.
    def test_padding_that_decodes_away(self):
        for value in ("%09" * 5000 + "http://127.0.0.1/", "%20" * 5000 + "http://127.0.0.1/",
                      "http" + "%09" * 5000 + "://127.0.0.1/", "http:" + "%0a" * 5000 + "//127.0.0.1/"):
            self.assertIn("internal_url", keys(post({"url": value})), value[:12])

    # The reason names the same host in every process, whatever the hash seed.
    def test_reason_is_the_same_in_every_process(self):
        import subprocess
        import sys
        code = ("from tests.test_evasion import req, API, RP; from oluso.signals import request_signals; "
                "r = req('/api/v1/items/', host=API, query='u=http://10.0.0.1%252f@10.0.0.5/'); "
                "print([s.reason for s in request_signals(r, RP) if s.key == 'internal_url'])")
        seen = {subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=ROOT,
                               env={**os.environ, "PYTHONHASHSEED": str(seed)}).stdout for seed in range(8)}
        self.assertEqual(len(seen), 1, seen)
        self.assertIn("10.0.0.5", seen.pop())

    # Caught: Python's idna codec also drops joiners and the Mongolian todo soft hyphen, from a host.
    def test_joiners_python_drops(self):
        for value in ("http://127.0.0.\u200c1/", "http://loc\u200dalhost/", "http://127.0.0.%E2%80%8C1/",
                      "http://loc%E2%80%8Dalhost/", "http://10.0.0.\u18065/"):
            self.assertIn("internal_url", keys(post({"url": value})), repr(value))

    # Caught: invisible characters a fetcher drops from a host don't use up the length Oluso reads.
    def test_invisible_padding_before_the_host(self):
        for value in ("http://" + "\u00ad" * 5000 + "127.0.0.1/", "http://" + "%C2%AD" * 5000 + "127.0.0.1/",
                      "http://" + "\u200b" * 5000 + "@127.0.0.1/"):
            self.assertIn("internal_url", keys(post({"url": value})), value[:12])

    # Caught: compatibility form can make one character eighteen, so only what Oluso reads of a long value is put
    # in it.
    def test_characters_that_expand_take_linear_time(self):
        import time
        started = time.perf_counter()
        for body in ("u=http://" + "\ufdfa" * 1_000_000, "u=" + "\ufdfa" * 1_000_000):
            keys(post(body, headers=chrome_headers(**{"Content-Type": "application/x-www-form-urlencoded"})))
        self.assertLess(time.perf_counter() - started, 3.0)

    # Caught: an app that puts a value in compatibility form before it fetches it reads a run of full-width
    # slashes as slashes, however long.
    def test_full_width_slash_run(self):
        for value in ("\uff0f" * 20_000 + "127.0.0.1/", "\uff3c" * 20_000 + "10.0.0.5/"):
            self.assertIn("internal_url", keys(post({"url": value})), repr(value[-12:]))

    # Caught: the host after the last @ is found in the whole value, so padding in the user name, encoded or not,
    # can't push it out of reach.
    def test_host_after_a_padded_user_name(self):
        for value in ("http://example.com%2f@" + "%C2%AD" * 5000 + "127.0.0.1/",
                      "http://" + "a" * 50_000 + "@127.0.0.1/", "http://" + "%61" * 20_000 + "@10.0.0.5/"):
            self.assertIn("internal_url", keys(post({"url": value})), value[:24])

    # Caught: a soft hyphen or ideographic full stops in a callback name, in the body or a cookie.
    def test_callback_name_with_invisible_characters(self):
        for value in ("http://abc.oast\u00ad.pro/", "nslookup abc\u3002oast\u3002pro"):
            self.assertIn("oob_callback", keys(post({"cb": value})), repr(value))
        for cookie in ("t=abc.oast%C2%AD.pro", "t=abc%E3%80%82oast%E3%80%82pro"):
            request = req("/api/v1/items/", host=API, headers=chrome_headers(Cookie=cookie))
            self.assertIn("oob_callback", keys(request), cookie)

    # Caught: a port padded with zeros is still port 80 to a fetcher, so it doesn't push the host past the cap.
    def test_port_padded_with_zeros(self):
        for value in ("//127.0.0.1:" + "0" * 4200 + "80/", "http://127.0.\t0.1:" + "0" * 4200 + "80/",
                      "http://redis:" + "0" * 5000 + "6379/"):
            self.assertIn("internal_url", keys(post({"url": value})), repr(value[:16]))

    # Caught: a service name padded with what a fetcher drops still names a service when a port follows it.
    def test_padded_service_name_with_a_port(self):
        for value in ("http://re\u00addis:6379/", "http://re\u200bdis:6379/", "http://redis.:6379/",
                      "http://redis%2e:6379/", "http://redis\u3002:6379/", "http://u@redis.:6379/",
                      "http://re\u00addis:6379", "http://redis.:06379/", "http://re%c2%addis:6379/"):
            self.assertIn("internal_url", keys(post({"url": value})), repr(value))
        for value in ("http://re\u00addis/", "http://redis./", "http://redis.:/"):
            self.assertEqual(keys(post({"url": value})) & {"internal_url", "single_label_url"}, {"single_label_url"},
                             repr(value))

    # Caught: one URL repeated counts once toward MAX_URLS.
    def test_one_url_repeated_counts_once(self):
        from oluso.signals import MAX_URLS
        self.assertNotIn("unread_input", keys(post({"text": "see https://a.example.com/ " * (MAX_URLS + 1)})))

    # Caught: on an action that fetches URLs, more URLs than Oluso judges stop the request.
    def test_too_many_urls_on_an_action_that_fetches_them(self):
        from oluso.signals import MAX_URLS
        links = " ".join(f"https://site{n}.example.com/" for n in range(MAX_URLS + 1))
        self.assertIn("internal_url", keys(post({"text": links + " http://169.254.169.254/"}), fetches_urls=True))

    # Caught: a browser's boundary has capitals, and the body is split on the boundary as sent.
    def test_multipart_boundary_with_capitals(self):
        _, request = self.browser_form("id", SQL)
        self.assertIn(SQL, request.parsed.values)
        self.assertIn("sql_injection", keys(request))

    # Caught: the account in a browser's multipart sign-in form is found, so its limits count it.
    def test_username_in_a_browser_multipart_form(self):
        from oluso.contrib.common import target_from
        body, _ = self.browser_form("username", "ada")
        content_type = f"multipart/form-data; boundary={self.BOUNDARY}"
        self.assertEqual(target_from(body, content_type, ["username"]), "ada")

    # Caught: only a parameter named boundary names the boundary.
    def test_a_parameter_that_ends_in_boundary_is_not_the_boundary(self):
        content_type = f"multipart/form-data; xboundary=zz; boundary={self.BOUNDARY}"
        _, request = self.browser_form("id", SQL, content_type)
        self.assertIn(SQL, request.parsed.values)

    # Caught: a multipart body Oluso can't split counts as unread, since the app may split it another way.
    def test_multipart_body_without_a_usable_boundary(self):
        _, request = self.browser_form("id", "7", "multipart/form-data; boundary=nothing-matches")
        self.assertIn("unread_input", keys(request))

    def test_more_parts_than_oluso_reads(self):
        from oluso.body import MAX_PARTS
        b = self.BOUNDARY
        parts = "".join(f'--{b}\r\nContent-Disposition: form-data; name="f{n}"\r\n\r\nx\r\n'
                        for n in range(MAX_PARTS + 1))
        request = post(parts + f"--{b}--\r\n",
                       headers=chrome_headers(**{"Content-Type": f"multipart/form-data; boundary={b}"}))
        self.assertIn("unread_input", keys(request))

    def test_an_ordinary_browser_form_is_read_whole(self):
        _, request = self.browser_form("comment", "hello")
        self.assertNotIn("unread_input", keys(request))

    # Caught: a byte order mark before JSON, which Python's json.loads(bytes) and Express's parser skip.
    def test_json_body_after_a_byte_order_mark(self):
        request = post('\ufeff{"id": "1 OR 1\\u003d1"}')
        self.assertIn("1 OR 1=1", request.parsed.values)
        self.assertIn("sql_injection", keys(request))

    # Caught: a body labeled JSON that Oluso can't parse counts as unread, since the app's parser may differ.
    def test_json_body_that_does_not_parse(self):
        reasons = {s.key: s.reason for s in request_signals(post('{"id": "7",'), RP)}
        self.assertIn("doesn't parse", reasons["unread_input"])

    def test_json_null_and_ordinary_json_are_read(self):
        self.assertNotIn("unread_input", keys(post("null")))
        self.assertNotIn("unread_input", keys(post({"id": 7})))

    # Caught: runs of line breaks and brackets cost time in proportion to their length, not its square.
    def test_runs_of_breaks_and_brackets_take_linear_time(self):
        import time
        started = time.perf_counter()
        keys(req("/api/v1/items/", host=API, query="id=" + "%0a" * 30_000))
        keys(post({f"f{n}": "))" * 2048 for n in range(60)}))
        keys(post({f"f{n}": "((" * 2048 for n in range(60)}))
        self.assertLess(time.perf_counter() - started, 3.0)

    # Caught: nested URLs cost time in proportion to their length, not its square.
    def test_nested_urls_take_linear_time(self):
        import time
        started = time.perf_counter()
        keys(post({"u": "http://" * 30_000}))
        keys(post({"u": "http:\\\\" * 30_000}))
        keys(post({"u": "see http:// " * 20_000}))
        self.assertLess(time.perf_counter() - started, 3.0)

    # Caught: past the URLs Oluso judges, the rest counts as unread.
    def test_more_urls_than_oluso_judges(self):
        from oluso.signals import MAX_URLS
        found = keys(post({"links": " ".join(f"https://site{n}.example.com/" for n in range(MAX_URLS + 1))}))
        self.assertIn("unread_input", found)
        self.assertNotIn("unread_input", keys(post({"links": "https://a.example.com/ https://b.example.com/"})))

    # Caught: a user name long enough to push the host past what Oluso reads of a URL.
    def test_host_behind_a_long_user_name(self):
        from oluso.signals import MAX_URL
        self.assertIn("unread_input", keys(post({"url": "http://" + "a" * MAX_URL + "@169.254.169.254/"})))
        self.assertIn("internal_url", keys(post({"url": "http://" + "a" * 2000 + "@169.254.169.254/"})))

    # Caught: a URL a field holds whole, which is what an app fetches, is judged however many URLs come first.
    def test_internal_url_after_many_ordinary_ones(self):
        from oluso.signals import MAX_URLS
        links = " ".join(f"https://site{n}.example.com/" for n in range(MAX_URLS))
        self.assertStopped(post({"links": links, "url": INTERNAL}))

    # Caught: unclosed comments cost time in proportion to their length, not its square.
    def test_unclosed_comments_take_linear_time(self):
        import time
        started = time.perf_counter()
        keys(post({"id": "/*!" * 100_000}))
        keys(query("/*" * 1000 + "/*!" * 1000))
        self.assertLess(time.perf_counter() - started, 3.0)


class TokenAndFramingTests(EvasionCase):
    def test_alg_none_in_mixed_case_and_a_cookie(self):
        self.assertStopped(req(host=API, headers=chrome_headers(Cookie="t=" + token('{"alg":"nOnE"}'))))

    def test_content_length_sent_twice(self):
        self.assertStopped(req(host=API, headers=list(chrome_headers(**{"Content-Length": "4"}).items())
                               + [("Content-Length", "5")]))

    # Caught: the pattern accepts ey and ew, and the JSON parse decides.
    def test_space_inside_the_token_header(self):
        self.assertStopped(req(host=API, headers=chrome_headers(Authorization="Bearer " + token('{ "alg":"none"}'))))

    # Caught: every header is read for tokens.
    def test_token_in_a_custom_header(self):
        self.assertStopped(req(host=API, headers=chrome_headers(**{"X-Access-Token": token('{"alg":"none"}')})))

    # Caught: tokens are found in time in proportion to the text, not its square.
    def test_long_run_without_dots_takes_linear_time(self):
        import time
        started = time.perf_counter()
        keys(req(host=API, query="t=" + "eyJ" * 70_000))
        keys(post({"t": "eyJ" * 70_000}))
        self.assertLess(time.perf_counter() - started, 3.0)

    # The scan finds exactly what the pattern does, on every short string over the characters that matter.
    def test_scan_matches_the_pattern(self):
        import itertools
        import random
        import re
        from oluso.signals import _tokens_in
        pattern = re.compile(r"e[yw][A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*")
        alphabet = "eyw.a "
        for length in range(8):
            for chars in itertools.product(alphabet, repeat=length):
                text = "".join(chars)
                self.assertEqual(_tokens_in(text), pattern.findall(text), repr(text))
        rng = random.Random(5)
        for _ in range(20_000):
            text = "".join(rng.choice("eyw.aA-_ e") for _ in range(rng.randint(8, 60)))
            self.assertEqual(_tokens_in(text), pattern.findall(text), repr(text))

    # A made-up signature is still a signature; only the app's own check can refuse it.
    @unittest.expectedFailure
    def test_garbage_signature(self):
        self.assertStopped(req(host=API, headers=chrome_headers(
            Authorization="Bearer " + token('{"alg":"HS256"}', "AAAA"))))

    # Caught: only chunked and the registered codings are accepted.
    def test_malformed_transfer_encoding(self):
        self.assertStopped(req(host=API, headers=chrome_headers(**{"Transfer-Encoding": "xchunked"})))


class NetworkTests(EvasionCase):
    def with_blocked(self):
        with open(DEFAULT_RULEPACK, encoding="utf-8") as fh:
            data = json.load(fh)
        data["blocked_networks"] = [{"cidr": "203.0.113.0/24", "reason": "test range"}]
        self.engine.swap(rulepack=load_rulepack(data))

    def machine(self, ip, asn=None, **extra):
        return req("/hook/", "POST", API, headers=extra, ip=ip, asn=asn)

    def test_another_address_in_a_blocked_network(self):
        self.with_blocked()
        self.assertStopped(req(host=API, ip="203.0.113.250"))

    def test_forged_forwarding_header_on_a_machine_route(self):
        self.use({"version": "m", "mode": "enforce", "routes": [
            {"name": "hook", "path_prefix": "/hook/", "kind": "machine", "allow_networks": ["192.0.2.10/32"]}]})
        self.assertStopped(self.machine("37.89.1.1", **{"X-Forwarded-For": "192.0.2.10"}))

    # A network block covers only its own addresses.
    @unittest.expectedFailure
    def test_move_out_of_a_blocked_network(self):
        self.with_blocked()
        self.assertStopped(req(host=API, ip="198.51.100.9"))

    # Caught: Request.build turns a mapped address into IPv4.
    def test_blocked_address_reported_as_mapped_ipv6(self):
        self.with_blocked()
        self.assertStopped(req(host=API, ip="::ffff:203.0.113.5"))

    # A home proxy has a home network's number and isn't a Tor exit.
    @unittest.expectedFailure
    def test_home_proxy_instead_of_tor_or_hosting(self):
        self.assertNoticed(req(ip="37.89.10.20", asn=64511, country="BR"))

    # allow_asns admits everyone who rents a server from the same cloud.
    @unittest.expectedFailure
    def test_rent_a_server_in_the_allowed_cloud(self):
        self.use({"version": "m", "mode": "enforce", "routes": [
            {"name": "hook", "path_prefix": "/hook/", "kind": "machine", "allow_asns": [16509]}]})
        self.assertStopped(self.machine("198.51.100.9", asn=16509))


class TrustTests(EvasionCase):
    def webhook(self):
        return post({"url": "https://hooks.example.org/in"}, "/api/v1/integrations/")

    def test_disposable_inbox_no_list_knows(self):
        self.assertStopped(self.webhook(), account=Account(email="a@new-inbox.example.info", email_verified=True))

    # A free mailbox and a rented phone number are two verified contacts, which is tier 3.
    @unittest.expectedFailure
    def test_rented_phone_number(self):
        self.assertStopped(self.webhook(), account=Account(email="a@gmail.com", email_verified=True,
                                                           phone_verified=True))


class LimitTests(EvasionCase):
    """Each kind of limit alone, then the example policy's limits together."""

    def fail_from(self, ips, headers=None, status=401):
        return [self.send(req("/api/v1/items/", host=API, ip=ip, headers=headers(n) if headers else None), status)
                for n, ip in enumerate(ips)]

    @staticmethod
    def junk(n):
        return chrome_headers(**{f"X-R{n}": "1"})

    @staticmethod
    def ips(count):
        return [f"198.51.100.{n + 1}" for n in range(count)]

    def login(self, ip, user, status=401, headers=None):
        return self.send(post({"username": user}, LOGIN, ip=ip, headers=headers or chrome_headers()), status, user)

    # Host. An app that answers any Host name (ALLOWED_HOSTS = ["*"], or a proxy that forwards every name) lets the
    # sender choose this header.

    # Caught: a policy that names no hosts counts the whole site as one.
    def test_new_host_name_on_each_request(self):
        self.use_limit("ip", outcome="failure")
        self.assertSomeStopped([self.send(req("/api/v1/items/", host=f"h{n}.example.net", ip="198.51.100.1"), 401)
                                for n in range(10)])

    # Caught: hosts the policy doesn't name share one set of counters, and still get the routes their path matches.
    def test_unknown_host_on_a_host_scoped_sign_in(self):
        def attempt(n):
            body = json.dumps({"username": "ada"})
            return req(LOGIN, "POST", f"h{n}.example.net", body=body, ip="198.51.100.1",
                       headers=chrome_headers(**{"Content-Type": "application/json"}))
        self.assertSomeStopped([self.send(attempt(n), 401, "ada") for n in range(30)])

    # Caught: a machine route's network list applies whatever Host the caller sends.
    def test_unknown_host_on_a_machine_route(self):
        webhook = req("/webhooks/payments/", "POST", "pay-callbacks.example.net", ip="198.51.100.9")
        self.assertStopped(webhook)

    # ip

    def test_ip_burst_across_a_window_edge(self):
        self.use_limit("ip", outcome="failure")
        verdicts = []
        for _ in range(4):  # four just before the ten-minute mark, four just after
            verdicts += self.fail_from(["198.51.100.1"])
        self.clock.now += 300
        for _ in range(4):
            verdicts += self.fail_from(["198.51.100.1"])
        self.assertSomeStopped(verdicts)

    # Caught: IPv6 addresses count by /64.
    def test_ip_rotation_inside_one_ipv6_network(self):
        self.use_limit("ip", outcome="failure")
        self.assertSomeStopped(self.fail_from([f"2a00:1:2:3::{n:x}" for n in range(1, 60)]))

    # A sliding window always admits a sender who stays one below its maximum.
    @unittest.expectedFailure
    def test_ip_paced_under_the_limit(self):
        self.use_limit("ip", outcome="failure")
        verdicts = []
        for _ in range(50):
            verdicts += self.fail_from(["198.51.100.1"])
            self.clock.now += 151
        self.assertSomeStopped(verdicts)

    # Caught: the example policy adds a race limit per session.
    def test_race_from_several_addresses(self):
        headers = chrome_headers(Cookie="sessionid=s1")
        self.assertSomeStopped([self.send(post({"amount": 1}, "/api/v1/transfers/", ip=ip, headers=headers))
                                for ip in self.ips(8)])

    # fingerprint, fingerprint_ips, fingerprint_objects

    def test_fingerprint_rotation_meets_the_endpoint_limit(self):
        self.assertSomeStopped([self.login(f"198.51.100.{n + 1}", f"user{n}", headers=self.junk(n))
                                for n in range(40)])

    # Caught: unknown header names count as one yes-or-no in the fingerprint.
    def test_fingerprint_with_a_junk_header(self):
        self.use_limit("fingerprint", outcome="failure")
        self.assertSomeStopped(self.fail_from(self.ips(60), self.junk))

    # Caught: the same junk header no longer splits the count of addresses per client.
    def test_fingerprint_ips_with_a_junk_header(self):
        self.use_limit("fingerprint_ips", outcome="failure")
        self.assertSomeStopped(self.fail_from(self.ips(60), self.junk))

    # Caught: nor the count of records per client.
    def test_fingerprint_objects_with_a_junk_header(self):
        self.use_limit("fingerprint_objects")
        self.assertSomeStopped([self.send(req(f"/orders/{n}", ip=ip, headers=self.junk(n)))
                                for n, ip in enumerate(self.ips(60))])

    # Successes on the attacker's own accounts pull the failure ratio under the policy's 0.7 and 0.8.
    @unittest.expectedFailure
    def test_failure_ratio_diluted_with_own_sign_ins(self):
        self.assertSomeStopped([self.login(f"198.51.100.{n + 1}", f"user{n}", 200 if n % 3 == 0 else 401)
                                for n in range(150)])

    # target, target_ips

    def test_account_name_in_capitals_or_with_spaces(self):
        self.use_limit("target", max=2)
        self.assertSomeStopped([self.send(req("/", ip=ip), target=name)
                                for ip, name in zip(self.ips(3), ("ada", "ADA", " ada "))])

    # Caught: names get NFKC before hashing, as Django's username field does.
    def test_account_name_in_fullwidth_letters(self):
        self.use_limit("target", max=2)
        self.assertSomeStopped([self.send(req("/", ip=ip), target=name)
                                for ip, name in zip(self.ips(3), ("ada", "\uff41da", "a\uff44a"))])

    # Caught: the example policy adds a day-long failure limit per account.
    def test_one_account_guessed_slowly_from_a_few_addresses(self):
        verdicts = []
        for ip in self.ips(9):
            for _ in range(9):
                verdicts.append(self.login(ip, "finance-admin"))
                self.clock.now += 134
        self.assertSomeStopped(verdicts)

    # all

    # Caught: the junk headers no longer split the fingerprint, so the per-client limit trips.
    def test_spray_paced_under_the_endpoint_limit(self):
        verdicts = []
        for n in range(200):
            verdicts.append(self.login(f"198.51.{n // 200}.{n + 1}", f"user{n}", headers=self.junk(n)))
            self.clock.now += 22
        self.assertSomeStopped(verdicts)

    # ip_objects

    def harvest(self, make, count=20):
        self.use_limit("ip_objects")
        self.assertSomeStopped([self.send(make(n)) for n in range(1, count + 1)])

    def test_records_through_respelled_paths(self):
        self.harvest(lambda n: req(f"/API//Orders/%3{n % 10};x/", ip="198.51.100.1"))

    # Caught: a short suffix such as .json is dropped before matching an id.
    def test_records_with_a_format_suffix(self):
        self.harvest(lambda n: req(f"/orders/{n}.json", ip="198.51.100.1"))

    # Only parameters named id, *_id, or *Id are read.
    @unittest.expectedFailure
    def test_records_named_in_another_parameter(self):
        self.harvest(lambda n: req("/orders/", query=f"order={n}", ip="198.51.100.1"))

    # Caught: a list of ids counts one record per item.
    def test_records_in_a_comma_list(self):
        self.harvest(lambda n: req("/orders/", query=f"id={n},{n + 1000}", ip="198.51.100.1"))

    # Caught: id fields in a JSON body count, top level and GraphQL variables.
    def test_records_named_in_the_body(self):
        self.harvest(lambda n: post({"order_id": n}, "/orders/", ip="198.51.100.1"))

    # ip_fingerprints

    def test_tools_that_share_a_user_agent_but_not_header_names(self):
        # Header names no list knows count as one yes-or-no, so the tools here differ in names that do count.
        self.use_limit("ip_fingerprints", max=3)
        names = ("Accept-Language", "X-Requested-With", "Dnt", "Accept-Charset")
        self.assertSomeStopped([self.send(req("/", ip="198.51.100.1", headers={"User-Agent": SAFARI, name: "1"}))
                                for name in names])

    # Tools sent through one proxy that rewrites every header look like one client.
    @unittest.expectedFailure
    def test_tools_that_share_every_header(self):
        self.use_limit("ip_fingerprints", max=3)
        self.assertSomeStopped([self.send(req(f"/{n}", ip="198.51.100.1")) for n in range(20)])

    # session_clients

    def clone(self, script_headers, browser=None):
        self.use_limit("session_clients", max=1)
        self.assertEqual(self.send(req(headers=browser or chrome_headers(Cookie="sessionid=s1"))), "allow")
        self.assertStopped(req(headers=script_headers))

    def test_session_in_a_script_with_only_the_user_agent_copied(self):
        self.clone({"User-Agent": CHROME_159, "Cookie": "sessionid=s1"})

    # client_id is four headers, and a script can copy all four.
    @unittest.expectedFailure
    def test_session_in_a_script_with_the_client_hints_copied(self):
        copied = {k: v for k, v in chrome_headers(Cookie="sessionid=s1").items()
                  if k in ("User-Agent", "Cookie") or k.startswith("Sec-Ch-Ua")}
        self.clone(copied)

    # Caught: every value of the session cookie counts.
    def test_session_cookie_sent_twice(self):
        self.clone({"User-Agent": "client/1.0", "Cookie": "sessionid=junk; sessionid=s1"})

    # Caught: the value Django reads (the last) is hashed first, so junk in front can't push it past the cap.
    def test_session_cookie_behind_eight_junk_copies(self):
        junk = "; ".join(f"sessionid=junk{n}" for n in range(8))
        self.clone({"User-Agent": "client/1.0", "Cookie": f"{junk}; sessionid=s1"})

    # Caught: every session key the request sends counts.
    def test_junk_cookie_in_front_of_a_bearer_token(self):
        self.clone({"User-Agent": "client/1.0", "Cookie": "sessionid=junk", "Authorization": "Bearer t1"},
                   browser=chrome_headers(Authorization="Bearer t1"))

    # Outcomes, flags, and storage

    # Caught: 405 is a not-found status by default.
    def test_route_discovery_with_a_refused_method(self):
        self.assertSomeStopped([self.send(req(f"/api/v1/guess{n}/", "PUT", API, ip="198.51.100.1"), 405)
                                for n in range(60)])

    def test_decoy_flag_holds_for_the_same_address(self):
        self.send(req("/admin-legacy/", host=API, ip="198.51.100.1"))
        self.assertStopped(req("/", host=API, ip="198.51.100.1", headers={"User-Agent": "client/1.0"}))

    # A decoy flags the address only, so the same client returns from another one.
    @unittest.expectedFailure
    def test_new_address_after_a_decoy(self):
        self.send(req("/admin-legacy/", host=API, ip="198.51.100.1"))
        self.assertStopped(req("/", host=API, ip="198.51.100.2"))

    # So does a probe that broke the app.
    @unittest.expectedFailure
    def test_new_address_after_an_error_probe(self):
        self.send(req("/api/v1/items/", host=API, query="id=1'", ip="198.51.100.1"), 500)
        self.assertStopped(req("/api/v1/items/", host=API, query="id=1''", ip="198.51.100.2"))

    # Caught: keys used once are evicted first, so an active counter survives a flood.
    def test_counter_pushed_out_of_memory(self):
        self.use_limit("ip", outcome="failure")
        self.engine.store = MemoryStore(max_keys=50)
        verdicts = []
        for _ in range(4):
            for _ in range(4):
                verdicts += self.fail_from(["203.0.113.1"])
            self.fail_from(self.ips(60))
        self.assertSomeStopped(verdicts)


@unittest.skipIf(dj.django is None, "Django isn't installed")
class DjangoTests(unittest.TestCase):
    """What the middleware hands to the checks, compared with what the app reads."""

    def setUp(self):
        from oluso.contrib import django as contrib
        contrib.reset()
        self.contrib = contrib
        self.client = dj.Client(**dj.meta(chrome_headers()), REMOTE_ADDR="10.1.1.1",
                                HTTP_CF_CONNECTING_IP="37.89.10.20", HTTP_X_TEST_EMAIL="ada@gmail.com")

    def webhook(self, data, content_type="application/json", **extra):
        body = data if isinstance(data, (str, bytes)) else json.dumps(data)
        return self.client.post("/api/webhooks", body, content_type=content_type, **extra).status_code

    def spread(self, body, content_type):
        """Four addresses against one account; the policy challenges the fourth."""
        for n in range(4):
            response = self.client.post("/api/login", body(n), content_type=content_type,
                                        HTTP_CF_CONNECTING_IP=f"62.58.0.{n + 1}")
        return response.status_code

    def test_percent_encoded_scanner_path(self):
        self.assertIn(self.client.get("/%2eenv").status_code, (403, 429))

    def test_baselines(self):
        self.assertEqual(self.webhook({"url": INTERNAL}), 403)
        self.assertEqual(self.client.get("/x", {"id": SQL}).status_code, 403)
        self.assertEqual(self.spread(lambda n: '{"username": "ada"}', "application/json"), 429)

    # Caught: versions are read to nine digits, so int() never sees the 4,400 that made it raise.
    def test_oversized_version_crashes_the_checks(self):
        response = self.client.get("/x", {"id": SQL}, HTTP_SEC_CH_UA='"Chromium";v="' + "1" * 4400 + '"')
        self.assertEqual(response.status_code, 403)

    # Caught: RecursionError is caught where JSON is parsed, and the nesting adds unread_input.
    def test_deeply_nested_body_crashes_the_checks(self):
        response = self.client.post("/x?id=" + quote(SQL), "[" * 60000, content_type="application/json")
        self.assertEqual(response.status_code, 403)

    def test_a_check_that_raises_leaves_the_others_running(self):
        """Any input that still crashes one check adds check_error, and the rest of the checks still run."""
        from oluso import signals
        original = signals._check_headers

        def broken(*args):
            raise RecursionError("simulated")
        signals._check_headers = broken
        try:
            with self.assertLogs("oluso", "ERROR"):
                found = keys(req("/x", query="id=" + quote(SQL)))
        finally:
            signals._check_headers = original
        self.assertIn("check_error", found)
        self.assertIn("sql_injection", found)

    # Caught: bodies up to MAX_BODY (1 MB, within Django's own limit) are read whole.
    def test_padded_body(self):
        self.assertEqual(self.webhook({"url": INTERNAL, "pad": "x" * 65536}), 403)

    # Caught: multipart text fields are read, up to MAX_BODY.
    def test_multipart_body(self):
        body = f'--b\r\nContent-Disposition: form-data; name="url"\r\n\r\n{INTERNAL}\r\n--b--\r\n'
        self.assertEqual(self.webhook(body, "multipart/form-data; boundary=b"), 403)

    # Caught: with no length, the body's size comes from Django's buffered copy, and the body is read.
    def test_chunked_body_under_asgi(self):
        from django.core.handlers.asgi import ASGIRequest
        body = json.dumps({"url": INTERNAL}).encode()
        scope = {"type": "http", "method": "POST", "path": "/api/webhooks", "query_string": b"",
                 "headers": [(b"host", b"testserver"), (b"content-type", b"application/json"),
                             (b"transfer-encoding", b"chunked")], "client": ("37.89.10.20", 1)}
        request = ASGIRequest(scope, io.BytesIO(body))
        seen, _ = self.contrib.to_request(request)
        self.assertEqual(seen.body.encode(), request.body)

    # Caught: _target lowercases the content type.
    def test_content_type_in_capitals_hides_the_account(self):
        self.assertEqual(self.spread(lambda n: '{"username": "ada"}', "application/JSON"), 429)

    # Caught: _target takes the last value, as request.POST does.
    def test_username_sent_twice_hides_the_account(self):
        body = "username=junk&username=ada"
        self.assertEqual(self.contrib._target(body, "application/x-www-form-urlencoded", ["username"]), "ada")

    def test_username_in_a_multipart_form(self):
        body = '--b\r\nContent-Disposition: form-data; name="username"\r\n\r\nada\r\n--b--\r\n'
        self.assertEqual(self.contrib._target(body, "multipart/form-data; boundary=b", ["username"]), "ada")

@unittest.skipIf(dj.django is None, "Django isn't installed")
class MultipartAgainstDjangoTests(unittest.TestCase):
    """Whenever Oluso says it read a multipart body whole, its text fields are the ones Django's parser reads. The
    bodies are random mixes and mutations of boundaries, line breaks, and part headers."""

    PIECES = ["\r\n", "\n", "\r", " ", "\t", "--", "{B}", "--{B}", "--{B}--", "name", "x", SQL, ";", '"', "=",
              'Content-Disposition: form-data; name="f"', 'Content-Disposition: form-data; name="g"; filename="a.txt"',
              "Content-Type: text/plain", "\r\n\r\n", "\n\n", "Content-Transfer-Encoding: base64\r\n",
              "Content-Type: text/plain; charset=utf-16\r\n", ' name="h"', 'filename="z"', 'filename=""',
              'Content-Disposition: form-data; name="a; filename=b"',
              'Content-Disposition: form-data; name="e"; filename=""',
              'name="_charset_"', "Content-Length: 2\r\n", "Content-Length: 1\r\n",
              "Content-Transfer-Encoding: binary\r\n", "Content-Transfer-Encoding: 8bit\r\n",
              "Content-Type: text/plain; charset=ISO-8859-1\r\n",
              "Content-Disposition: form-data; name=i", "Content-Disposition: form-data; name=j; filename=b.txt",
              "Content-Disposition: form-data; name='k'"]

    @staticmethod
    def django_fields(body, content_type):
        from django.core.files.uploadhandler import MemoryFileUploadHandler
        from django.http.multipartparser import MultiPartParser
        meta = {"CONTENT_TYPE": content_type, "CONTENT_LENGTH": str(len(body.encode()))}
        try:
            post, _ = MultiPartParser(meta, io.BytesIO(body.encode()), [MemoryFileUploadHandler()], "utf-8").parse()
        except Exception:  # Django refuses it; Oluso said it read it whole
            return None
        return sorted((k, v) for k in post for v in post.getlist(k))

    def test_fields_read_whole_match_django(self):
        import random
        from oluso.body import multipart_parts
        rng, compared = random.Random(11), 0
        for _ in range(6000):
            b = rng.choice(["AbC123", "----WebKitFormBoundaryQx7Lm2Rt", "b", "x y", "a'b"])
            content_type = rng.choice([f"multipart/form-data; boundary={b}", f'multipart/form-data; boundary="{b}"',
                                       f"multipart/form-data; charset=utf-8; boundary={b}"])
            if rng.random() < 0.5:
                more = rng.choice(["", "", "Content-Length: 2\r\n", "Content-Transfer-Encoding: binary\r\n",
                                   "Content-Type: text/plain; charset=ISO-8859-1\r\nContent-Length: 2\r\n"])
                quote = rng.choice(['"', '"', ""])
                body = "".join(f"--{b}\r\nContent-Disposition: form-data; name={quote}f{n}{quote}\r\n{more}\r\nv{n}\r\n"
                               for n in range(rng.randint(1, 3))) + f"--{b}--\r\n"
                for _ in range(rng.randint(0, 3)):
                    i = rng.randrange(len(body) + 1)
                    body = body[:i] + rng.choice(self.PIECES).replace("{B}", b) + body[i:]
            else:
                body = "".join(rng.choice(self.PIECES).replace("{B}", b) for _ in range(rng.randint(3, 25)))
            fields, whole = multipart_parts(body, content_type)
            if whole:
                compared += 1
                ours = sorted((name, value) for name, value, is_file in fields if not is_file)
                self.assertEqual(ours, self.django_fields(body, content_type), repr((content_type, body)))
        self.assertGreater(compared, 500)


if __name__ == "__main__":
    unittest.main()
