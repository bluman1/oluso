"""The setup command: what init finds in an app, and the policy it writes from that."""
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from oluso import discover
from oluso.__main__ import main
from oluso.engine import Engine
from oluso.policy import load_policy
from oluso.templates import template
from tests.helpers import chrome_headers, req, rulepack

HERE = os.path.dirname(os.path.abspath(__file__))
APPS = os.path.join(HERE, "discover", "apps")
EXPECTED = os.path.join(HERE, "discover", "expected")

ROUTES = {
    "nextjs": {
        ("sign-in", "/api/auth/callback/credentials"), ("sign-in", "/login"), ("password-reset", "/forgot-password"),
        ("sign-up", "/api/signup"), ("send-code", "/api/otp/send"), ("verify-code", "/api/otp/verify"),
        ("checkout", "/api/checkout"), ("webhook", "/api/webhooks/stripe"), ("search", "/api/search"),
        ("export", "/api/orders/{id}/export"), ("subscribe", "/api/newsletter"),
    },
    "express": {
        ("sign-in", "/auth/login"), ("sign-up", "/auth/register"), ("password-reset", "/auth/password/forgot"),
        ("contact", "/contact"), ("redeem", "/api/coupons/redeem"), ("transfers", "/api/transfers"),
        ("search", "/api/search"), ("messages", "/api/users/{userId}/messages"), ("payouts", "/api/payouts"),
        ("payout-account", "/api/payouts/bank-accounts"),
    },
    "fastify": {
        ("sign-in", "/v1/login"), ("sign-up", "/v1/signup"), ("messages", "/v1/messages"),
        ("webhook", "/webhooks/paystack"), ("search", "/search"),
    },
    "workers": {
        ("invites", "/invite"), ("sign-in", "/api/sign-in"), ("reviews", "/api/products/{id}/reviews"),
        ("export", "/api/export"), ("subscribe", "/subscribe"), ("redeem", "/redeem"), ("webhook", "/webhooks"),
    },
    "django": {
        ("sign-in", "/accounts/login"), ("sign-up", "/accounts/signup"), ("password-reset", "/accounts/password/reset"),
        ("verify-email", "/accounts/confirm-email/{key}"), ("checkout", "/checkout"), ("contact", "/contact"),
        ("redeem", "/coupon/apply"), ("send-code", "/api/otp/send"), ("verify-code", "/api/otp/verify"),
        ("webhook", "/api/webhooks/stripe"), ("checkout", "/billing/pay"), ("webhook", "/billing/webhooks/paystack"),
        ("invites", "/api/invitations"), ("reviews", "/reviews"),
    },
    "fastapi": {
        ("sign-in", "/api/auth/login"), ("sign-up", "/api/auth/register"),
        ("password-reset", "/api/auth/password-reset"), ("checkout", "/billing/checkout"),
        ("webhook", "/billing/webhook"), ("export", "/billing/export"), ("contact", "/contact"),
    },
    "flask": {
        ("sign-in", "/account/login"), ("password-reset", "/account/forgot-password"),
        ("invites", "/account/users/{user_id}/invite"), ("comment", "/comments"),
    },
    "edges": {
        ("sign-in", "/api/login"), ("sign-up", "/signup"), ("contact", "/contact"), ("search", "/search"),
        ("subscribe", "/subscribe"), ("password-reset", "/account/password/forgot"), ("invites", "/invite"),
    },
    "empty": set(),
    "wordpress": set(), "woocommerce": set(),  # WordPress's own routes are the same everywhere; see KNOWN
    "storefront": {("sign-in", "/login"), ("checkout", "/api/checkout")},  # a WooCommerce site and an Express server
    "php": set(),
}

# The policy parts that come with a framework, whose routes don't depend on the source.
KNOWN = {"wordpress": ["wordpress"], "woocommerce": ["wordpress", "woocommerce"],
         "storefront": ["wordpress", "woocommerce"]}

FOUND = {
    "nextjs": {"frameworks": ["nextjs"], "hosting": ["vercel"], "payments": ["stripe"], "messaging": [],
               "sessions": ["next-auth"]},
    "express": {"frameworks": ["express"], "hosting": [], "payments": [], "messaging": ["twilio"],
                "sessions": ["express-session"]},
    "fastify": {"frameworks": ["fastify"], "hosting": [], "payments": [], "messaging": [],
                "sessions": ["@fastify/session"]},
    "workers": {"frameworks": ["hono"], "hosting": ["cloudflare-workers"], "payments": [], "messaging": [],
                "sessions": []},
    "django": {"frameworks": ["django"], "hosting": [], "payments": ["stripe"], "messaging": [],
               "sessions": ["django"]},
    "fastapi": {"frameworks": ["fastapi"], "hosting": [], "payments": ["razorpay"], "messaging": [], "sessions": []},
    "flask": {"frameworks": ["flask"], "hosting": [], "payments": [], "messaging": [], "sessions": ["flask"]},
    "edges": {"frameworks": ["express", "django", "flask"], "hosting": [], "payments": [], "messaging": [],
              "sessions": ["django", "flask"]},
    "empty": {"frameworks": [], "hosting": [], "payments": [], "messaging": [], "sessions": []},
    "wordpress": {"frameworks": ["wordpress"], "hosting": [], "payments": [], "messaging": [],
                  "sessions": ["wordpress"]},
    "woocommerce": {"frameworks": ["wordpress", "woocommerce"], "hosting": [], "payments": [], "messaging": [],
                    "sessions": ["wordpress", "woocommerce"]},
    "storefront": {"frameworks": ["express", "wordpress", "woocommerce"], "hosting": [], "payments": [],
                   "messaging": [], "sessions": ["wordpress", "woocommerce"]},
    "php": {"frameworks": [], "hosting": [], "payments": [], "messaging": [], "sessions": []},
}


def used(found):
    return {(route["use"], route["path"]) for route in found["routes"]}


def reachable(route):
    """A request the route is built for: its path, or for a route that guesses by the ending, a path with that ending,
    and the cookie, the password, or the body Oluso can't read that it asks for."""
    if not route.path_ends:
        headers = {"Cookie": route.cookies[0].replace("*", "0a1b") + "=ada"} if route.cookies else None
        return req(route.path_prefix, route.methods[0] if route.methods else "DELETE", headers=headers)
    end = route.path_ends[0]  # an ending that starts with / is the whole path after path_prefix
    path = route.path_prefix.rstrip("/") + (end if end.startswith("/") else "/members/" + end)
    body = "email=ada%40example.com&password=x" if route.fields else ""
    return req(path, route.methods[0] if route.methods else "POST", body=body, body_complete=not route.unread)


class FindTests(unittest.TestCase):
    def test_each_app_gets_the_routes_a_person_would_pick(self):
        for name, expected in ROUTES.items():
            with self.subTest(app=name):
                self.assertEqual(used(discover.scan(os.path.join(APPS, name))), expected)

    def test_each_app_gets_its_framework_hosting_and_libraries(self):
        for name, expected in FOUND.items():
            with self.subTest(app=name):
                self.assertEqual(discover.scan(os.path.join(APPS, name))["found"], expected)

    def test_session_cookies_come_from_the_session_library(self):
        keys = {name: discover.scan(os.path.join(APPS, name))["session_keys"] for name in FOUND}
        self.assertEqual(keys["express"], ["connect.sid"])
        self.assertEqual(keys["django"], ["sessionid"])
        self.assertEqual(keys["flask"], ["session"])
        self.assertIn("next-auth.session-token", keys["nextjs"])
        self.assertEqual(keys["fastapi"], ["sessionid"])  # none found, so the default
        self.assertEqual(keys["wordpress"], ["wordpress_logged_in_*"])
        self.assertEqual(keys["woocommerce"], ["wordpress_logged_in_*", "wp_woocommerce_session_*"])

    def test_a_route_under_a_prefix_set_at_run_time_is_left_out_and_named(self):
        found = discover.scan(os.path.join(APPS, "express"))
        self.assertNotIn("/login", {route["path"] for route in found["routes"]})
        self.assertEqual([(u["use"], u["path"], u["at"]) for u in found["unresolved"]],
                         [("sign-in", "/login", "src/routes/admin.js:4")])

    def test_an_include_it_cannot_follow_is_named(self):
        found = discover.scan(os.path.join(APPS, "django"))
        self.assertEqual([(u["use"], u["path"], u["at"]) for u in found["unresolved"]],
                         [(None, "/hooks", "mysite/urls.py:11")])

    def test_a_known_include_under_a_pattern_it_cannot_read_is_named(self):
        found = discover.scan(os.path.join(APPS, "edges"))
        self.assertEqual([(u["use"], u["path"], u["at"]) for u in found["unresolved"]], [(None, "/", "urls.py:4")])

    def test_each_route_says_where_it_was_found(self):
        found = discover.scan(os.path.join(APPS, "express"))
        at = {route["path"]: route["at"] for route in found["routes"]}
        self.assertEqual(at["/auth/login"], "src/routes/auth.js:5")
        self.assertEqual(at["/auth/password/forgot"], "src/routes/auth.js:7")
        nextjs = {r["path"]: r["at"] for r in discover.scan(os.path.join(APPS, "nextjs"))["routes"]}
        self.assertEqual(nextjs["/login"], "app/(auth)/login/page.tsx")
        django = {r["path"]: r["at"] for r in discover.scan(os.path.join(APPS, "django"))["routes"]}
        self.assertEqual(django["/accounts/login"], "mysite/urls.py:8 (allauth.urls)")

    def test_other_routes_are_counted_but_not_limited(self):
        found = discover.scan(os.path.join(APPS, "express"))
        other = {route["path"] for route in found["other"]}
        self.assertIn("/health", other)
        self.assertIn("/auth/sign-up-preferences", other)  # a PUT, and not sign-up
        self.assertIn("/api/files", other)                 # cut at the wildcard
        self.assertNotIn("/old-login", other | {route["path"] for route in found["routes"]})  # commented out

    def test_django_paths_in_an_inline_list_keep_the_prefix_of_their_include(self):
        found = discover.scan(os.path.join(APPS, "django"))
        everything = {route["path"] for route in found["routes"] + found["other"]}
        self.assertIn("/billing/pay", everything)
        self.assertNotIn("/pay", everything)
        self.assertEqual({r["at"] for r in found["routes"] if r["path"] == "/reviews"},
                         {"shop/urls.py:13 (shop_router)"})

    def test_a_route_that_manages_webhooks_or_checks_a_domain_is_not_a_webhook_or_a_sign_up(self):
        other = {route["path"] for route in discover.scan(os.path.join(APPS, "django"))["other"]}
        self.assertIn("/api/webhooks/endpoints", other)
        self.assertIn("/api/email/domains/{domain}/verify", other)
        self.assertIn("/api/hooks/webhooks", other)  # a REST framework resource, not a caller from outside

    def test_routes_a_get_serves_are_not_form_posts(self):
        found = discover.scan(os.path.join(APPS, "flask"))
        self.assertNotIn("/login", {route["path"] for route in found["routes"]})           # GET only
        self.assertNotIn("/account/signup", {route["path"] for route in found["routes"]})  # GET only
        nextjs = discover.scan(os.path.join(APPS, "nextjs"))
        self.assertIn("/api/login-history", {route["path"] for route in nextjs["other"]})

    def test_the_answer_is_the_same_every_time(self):
        for name in ROUTES:
            with self.subTest(app=name):
                path = os.path.join(APPS, name)
                self.assertEqual(json.dumps(discover.scan(path)), json.dumps(discover.scan(path)))


class WordPressTests(unittest.TestCase):
    def app(self, name):
        found = discover.scan(os.path.join(APPS, name))
        return found, discover.policy(found)

    def test_init_writes_the_routes_and_limits_of_the_matching_template(self):
        """The order differs, since init sorts routes, and so do each policy's name and description."""
        for name in ("wordpress", "woocommerce"):
            with self.subTest(app=name):
                data, expected = self.app(name)[1], template(name)

                def by_name(items):
                    return {item["name"]: item for item in items}
                self.assertEqual(by_name(data["routes"]), by_name(expected["routes"]))
                self.assertEqual(by_name(data["global_limits"]), by_name(expected["global_limits"]))
                for field in ("actions", "session_keys"):
                    self.assertEqual(data[field], expected[field])
                self.assertEqual((data.get("keys"), data.get("outcomes")),
                                 (expected.get("keys"), expected.get("outcomes")))

    def test_no_route_is_hidden_behind_an_earlier_one(self):
        for name in KNOWN:
            pol = load_policy(self.app(name)[1])
            for route in pol.routes:
                with self.subTest(app=name, route=route.name):
                    self.assertEqual(pol.route_for(reachable(route)).name, route.name)
            with self.subTest(app=name, sent="a password in the query and a body Oluso can't read"):
                sent = req("/session", "POST", query="password=x", body_complete=False)
                self.assertEqual(pol.route_for(sent).name, "session-guess")

    def test_a_sign_in_route_of_its_own_costs_wordpress_none_of_its_limits(self):
        """Both parts have an action named login and one named checkout, so init merges each pair."""
        data = self.app("storefront")[1]
        for action, parts in (("login", (discover.CATALOG["sign_in"], discover.CATALOG["wordpress"])),
                              ("checkout", (discover.CATALOG["checkout"], discover.CATALOG["woocommerce"]))):
            limits = data["actions"][action]["limits"]
            names = [limit["name"] for limit in limits]
            self.assertEqual(len(names), len(set(names)))
            for part in parts:
                for limit in part["actions"][action]["limits"]:
                    with self.subTest(action=action, limit=limit["name"]):
                        self.assertIn(limit, limits)
        self.assertEqual(data["actions"]["login"]["forbidden_fields"], ["wp_capabilities", "wp_user_level"])
        engine = Engine(load_policy(data), rulepack())
        d = engine.decide(req("/wp-login.php", "POST", query="action=register",
                              headers=chrome_headers(**{"Content-Type": "application/x-www-form-urlencoded"}),
                              body="user_login=eve&wp_capabilities%5Badministrator%5D=1"))
        self.assertIn("forbidden_field", [s.key for s in d.signals])

    def test_the_scripts_of_wordpress_itself_are_not_read_for_routes(self):
        self.assertEqual(self.app("wordpress")[0]["other"], [])

    def test_a_php_app_that_is_not_wordpress_gets_no_wordpress_routes(self):
        found, data = self.app("php")
        self.assertEqual(found["found"]["frameworks"], [])
        self.assertEqual([route["name"] for route in data["routes"]], ["decoy"])

    def test_the_report_lists_the_routes_that_come_with_wordpress(self):
        found, data = self.app("woocommerce")
        text = discover.report(found, data, None)
        self.assertIn("Found      WordPress, WooCommerce\nRoutes     59 to limit, 0 others\n", text)
        self.assertRegex(text, r"\n  comment +POST +/wp-comments-post\.php +WordPress\n")
        self.assertRegex(text, r"\n  save-card +POST +/my-account/add-payment-method/ +WooCommerce\n")
        self.assertIn("clients/wordpress/README.md", text)
        self.assertNotIn("Sessions: set session_keys", text)


EXPRESS = '{"dependencies": {"express": "5"}}'


class Folder(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir)

    def write(self, rel, text):
        path = os.path.join(self.dir, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path


class SafetyTests(Folder):

    def test_links_are_not_followed(self):
        outside = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, outside)
        with open(os.path.join(outside, "server.js"), "w") as fh:
            fh.write('const app = express();\napp.post("/login", () => {});\n')
        self.write("app/package.json", '{"dependencies": {"express": "5"}}')
        os.symlink(outside, os.path.join(self.dir, "app", "linked"))
        os.symlink(os.path.join(outside, "server.js"), os.path.join(self.dir, "app", "server.js"))
        self.assertEqual(discover.scan(os.path.join(self.dir, "app"))["routes"], [])

    def test_a_file_past_the_size_cap_is_skipped(self):
        self.write("package.json", '{"dependencies": {"express": "5"}}')
        self.write("big.js", 'const app = express();\napp.post("/login", () => {});\n' + "//" + "x" * 1_000_001)
        self.assertEqual(discover.scan(self.dir)["routes"], [])

    def test_text_that_is_not_utf8_is_read_anyway(self):
        self.write("package.json", '{"dependencies": {"express": "5"}}')
        with open(os.path.join(self.dir, "server.js"), "wb") as fh:
            fh.write(b'const app = express(); // \xff\xfe\napp.post("/login", () => {});\n')
        self.assertEqual(used(discover.scan(self.dir)), {("sign-in", "/login")})

    def test_a_broken_package_json_is_skipped(self):
        self.write("package.json", "{not json")
        self.assertEqual(discover.scan(self.dir)["found"]["frameworks"], [])

    def test_a_package_json_nested_too_deep_is_skipped(self):
        self.write("package.json", "[" * 200_000)
        self.assertEqual(discover.scan(self.dir)["found"]["frameworks"], [])

    def test_a_package_json_with_a_value_json_does_not_allow_is_skipped(self):
        self.write("package.json", '{"dependencies": {"express": NaN}}')
        self.assertEqual(discover.scan(self.dir)["found"]["frameworks"], [])

    def test_folders_past_the_depth_cap_are_left_out(self):
        depth = discover.DATA["limits"]["depth"]
        self.write("package.json", EXPRESS)
        self.write("/".join(["a"] * depth) + "/server.js", 'const app = express();\napp.post("/login", () => {});\n')
        self.write("/".join(["a"] * (depth + 1)) + "/server.js", 'const app = express();\napp.post("/signup", h);\n')
        found = discover.scan(self.dir)
        self.assertEqual(used(found), {("sign-in", "/login")})
        self.assertTrue(found["truncated"])
        self.assertIn("Stopped    folder too large or too deep", discover.report(found, discover.policy(found), None))

    def test_a_router_mounted_many_ways_gets_at_most_the_cap(self):
        self.write("package.json", EXPRESS)
        self.write("r0.js", 'const r = express.Router();\nr.post("/login", h);\nmodule.exports = r;\n')
        for level in range(1, 13):
            self.write(f"r{level}.js", f'const prev = require("./r{level - 1}");\nconst r = express.Router();\n'
                                       'r.use("/a", prev);\nr.use("/b", prev);\nmodule.exports = r;\n')
        self.write("server.js", 'const top = require("./r12");\nconst app = express();\napp.use("/x", top);\n')
        routes = discover.scan(self.dir)["routes"]
        self.assertEqual(len(routes), discover.DATA["limits"]["mounts"])
        self.assertEqual(routes[0]["path"], "/x" + "/a" * 12 + "/login")

    def test_django_include_lists_past_the_cap_are_named(self):
        cap = discover.DATA["limits"]["includes"]
        self.write("requirements.txt", "Django>=5.0\n")

        def conf(levels):
            nested = 'path("a/", include([' * levels + 'path("login/", views.login)' + "]))" * levels
            return "from django.urls import include, path\n\nurlpatterns = [\n    " + nested + ",\n]\n"

        self.write("urls.py", conf(cap))
        self.assertEqual(used(discover.scan(self.dir)), {("sign-in", "/" + "a/" * cap + "login")})
        self.write("urls.py", conf(cap + 1))
        found = discover.scan(self.dir)
        self.assertEqual(found["routes"], [])
        self.assertEqual([u["path"] for u in found["unresolved"]], ["/" + "/".join(["a"] * (cap + 1))])


    def test_wordpress_is_known_by_any_one_of_its_marks(self):
        for rel in ("wp-login.php", "web/wp-config.php", "wp-cli.yml", "wp-content/themes/example/style.css"):
            with self.subTest(rel=rel):
                self.setUp()
                self.write(rel, "")
                self.assertEqual(discover.scan(self.dir)["found"]["frameworks"], ["wordpress"])
                self.tearDown()
        for rel in ("login.php", "config.php", "public/index.php", "docs/wp-content.md", "woocommerce.php"):
            with self.subTest(rel=rel):
                self.setUp()
                self.write(rel, "")
                self.assertEqual(discover.scan(self.dir)["found"]["frameworks"], [])
                self.tearDown()
        self.setUp()

    def test_a_wordpress_site_with_a_server_of_its_own_gets_both_sets_of_routes(self):
        self.write("wp-config-sample.php", "")
        self.write("server/package.json", EXPRESS)
        self.write("server/index.js", 'const app = express();\napp.post("/login", h);\napp.post("/api/checkout", h);\n')
        found = discover.scan(self.dir)
        data = discover.policy(found)
        pol = load_policy(data)
        self.assertEqual(pol.warnings(), [])
        self.assertEqual(found["found"]["frameworks"], ["express", "wordpress"])
        names = [route["name"] for route in data["routes"]]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(pol.route_for(req("/login", "POST")).action, "login")
        self.assertEqual(pol.route_for(req("/wp-login.php", "POST")).action, "login")
        self.assertEqual(pol.route_for(req("/api/checkout", "POST")).action, "checkout")


class PolicyTests(unittest.TestCase):
    def test_every_app_gets_a_policy_that_loads_in_shadow_mode_with_no_warnings(self):
        for name in ROUTES:
            with self.subTest(app=name):
                data = discover.policy(discover.scan(os.path.join(APPS, name)))
                pol = load_policy(data)
                self.assertEqual(pol.mode, "shadow")
                self.assertEqual(pol.warnings(), [])

    def test_each_route_found_becomes_a_route_with_the_actions_it_names(self):
        for name, expected in ROUTES.items():
            with self.subTest(app=name):
                found = discover.scan(os.path.join(APPS, name))
                data = discover.policy(found)
                paths = {r["path_prefix"] for r in data["routes"] if not r.get("decoy")}
                known = {r["path_prefix"] for part in KNOWN.get(name, ()) for r in discover.CATALOG[part]["routes"]}
                self.assertEqual(paths, {path for _, path in expected} | known)
                for route in data["routes"]:
                    self.assertTrue(route.get("decoy") or route["action"] in data["actions"], route["name"])

    def test_the_longest_path_comes_first_and_the_decoy_last(self):
        data = discover.policy(discover.scan(os.path.join(APPS, "express")))
        names = [r["name"] for r in data["routes"]]
        self.assertLess(names.index("payout-account"), names.index("payouts"))
        self.assertTrue(data["routes"][-1]["decoy"])

    def test_two_routes_for_one_use_share_an_action(self):
        data = discover.policy(discover.scan(os.path.join(APPS, "nextjs")))
        sign_in = [r for r in data["routes"] if r.get("action") == "login"]
        self.assertEqual(sorted(r["name"] for r in sign_in), ["sign-in", "sign-in-2"])

    def test_webhooks_are_machine_routes(self):
        data = discover.policy(discover.scan(os.path.join(APPS, "fastify")))
        webhook = next(r for r in data["routes"] if r["path_prefix"] == "/webhooks/paystack")
        self.assertEqual(webhook["kind"], "machine")
        self.assertNotIn("allow_networks", webhook)

    def test_only_the_code_route_found_is_kept_with_what_it_needs(self):
        found = discover.scan(os.path.join(APPS, "nextjs"))
        found["routes"] = [r for r in found["routes"] if r["use"] == "verify-code"]
        data = discover.policy(found)
        self.assertEqual([r["name"] for r in data["routes"]], ["verify-code", "decoy"])
        self.assertNotIn("send_code", data["actions"])
        self.assertEqual(set(data["keys"]), {"phone"})
        self.assertEqual(data["outcomes"], {"wrong_code": "failure"})
        self.assertEqual(load_policy(data).warnings(), [])

    def test_a_verification_link_counts_only_with_a_sign_up_route(self):
        data = discover.policy(discover.scan(os.path.join(APPS, "django")))
        self.assertIn("signup-unverified", [l["name"] for l in data["actions"]["signup"]["limits"]])
        found = discover.scan(os.path.join(APPS, "django"))
        found["routes"] = [r for r in found["routes"] if r["use"] != "sign-up"]
        data = discover.policy(found)
        self.assertNotIn("verify_email", data["actions"])
        self.assertNotIn("/accounts/confirm-email/{key}", {r["path_prefix"] for r in data["routes"]})

    def test_a_route_says_where_it_was_found(self):
        data = discover.policy(discover.scan(os.path.join(APPS, "express")))
        route = next(r for r in data["routes"] if r["name"] == "sign-in")
        self.assertEqual(route["description"], "Where your sign-in form posts. Found at src/routes/auth.js:5.")

    def test_an_app_with_nothing_found_still_gets_the_checks_every_site_needs(self):
        data = discover.policy(discover.scan(os.path.join(APPS, "empty")))
        self.assertEqual([r["name"] for r in data["routes"]], ["decoy"])
        self.assertTrue(data["global_limits"])
        self.assertEqual(data["session_keys"], ["sessionid"])

    def test_the_python_and_javascript_commands_agree_on_every_app(self):
        """The JavaScript command's tests compare against these same files."""
        for name in ROUTES:
            with self.subTest(app=name):
                with open(os.path.join(EXPECTED, name + ".json"), encoding="utf-8") as fh:
                    expected = json.load(fh)
                self.assertEqual(discover.record(os.path.join(APPS, name)), expected,
                                 "run python -m tests.discover.record after a change you meant")


class DataModuleTests(unittest.TestCase):
    def test_the_javascript_command_reads_the_same_tables_and_parts(self):
        from tests.discover.record import MODULE, module_text
        with open(MODULE, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), module_text(), "run python -m tests.discover.record")


class InitTests(unittest.TestCase):
    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_init_writes_the_policy_and_says_what_it_found(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "oluso-policy.json")
            code, text, _ = self.run_main("init", "--dir", os.path.join(APPS, "express"), "--out", out)
            self.assertEqual(code, 0)
            self.assertEqual(load_policy(out).mode, "shadow")
            self.assertIn("Express", text)
            self.assertIn("/auth/login", text)
            self.assertIn("src/routes/admin.js:4", text)
            self.assertIn("clients/js/README.md#express", text)

    def test_init_refuses_to_replace_a_file_without_force(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "oluso-policy.json")
            app = os.path.join(APPS, "flask")
            self.assertEqual(self.run_main("init", "--dir", app, "--out", out)[0], 0)
            code, _, err = self.run_main("init", "--dir", app, "--out", out)
            self.assertEqual(code, 1)
            self.assertIn("--force", err)
            self.assertEqual(self.run_main("init", "--dir", app, "--out", out, "--force")[0], 0)

    def test_init_with_json_prints_everything_for_an_agent(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "p.json")
            code, text, _ = self.run_main("init", "--dir", os.path.join(APPS, "django"), "--out", out, "--json")
            self.assertEqual(code, 0)
            report = json.loads(text)
            self.assertEqual(report["wrote"], out)
            self.assertEqual(report["found"]["frameworks"], ["django"])
            with open(out, encoding="utf-8") as fh:
                self.assertEqual(json.load(fh), report["policy"])

    def test_init_with_dry_run_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "p.json")
            code, text, _ = self.run_main("init", "--dir", os.path.join(APPS, "flask"), "--out", out, "--dry-run")
            self.assertEqual(code, 0)
            self.assertFalse(os.path.exists(out))
            self.assertIn("/account/login", text)

    def test_init_on_a_folder_that_is_not_there(self):
        code, _, err = self.run_main("init", "--dir", os.path.join(APPS, "missing"), "--dry-run")
        self.assertEqual(code, 1)
        self.assertIn("missing", err)


if __name__ == "__main__":
    unittest.main()
