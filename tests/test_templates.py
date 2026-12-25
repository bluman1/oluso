"""Starter policies for each kind of business, and the init command that writes them."""
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from urllib.parse import urlencode

from oluso import discover, templates
from oluso.__main__ import main
from oluso.contrib.common import target_from
from oluso.engine import Engine
from oluso.policy import load_policy
from oluso.rulepack import load_rulepack
from oluso.templates import TEMPLATES, template
from tests.helpers import ROOT, chrome_headers, req, rulepack

EXPECTED = ("basic", "store", "saas", "marketplace", "wallet", "bookings", "content", "wordpress", "woocommerce")


def reachable(route):
    """A request the route is built for: its path, or for a route that guesses by the ending, a path with that ending,
    and the cookie, the password, or the unread body it asks for."""
    if not route.path_ends:
        headers = {"Cookie": route.cookies[0].replace("*", "0a1b") + "=ada"} if route.cookies else None
        return req(route.path_prefix, route.methods[0] if route.methods else "DELETE", headers=headers)
    end = route.path_ends[0]  # an ending that starts with / is the whole path after path_prefix
    path = route.path_prefix.rstrip("/") + (end if end.startswith("/") else "/members/" + end)
    body = "email=ada%40example.com&password=x" if route.fields else ""
    return req(path, route.methods[0] if route.methods else "POST", body=body, body_complete=not route.unread)


class TemplateTests(unittest.TestCase):
    def test_there_is_a_template_for_each_kind_of_business(self):
        self.assertEqual(tuple(TEMPLATES), EXPECTED)

    def test_every_template_loads_in_shadow_mode_with_no_warnings(self):
        for name in EXPECTED:
            with self.subTest(name=name):
                data = template(name)
                pol = load_policy(data)
                self.assertEqual(pol.mode, "shadow")
                self.assertEqual(pol.warnings(), [])
                self.assertTrue(data["description"])
                for route in pol.routes:
                    self.assertTrue(route.decoy or route.action in pol.actions, route.name)

    def test_every_route_action_and_limit_says_what_it_is_for(self):
        for name in EXPECTED:
            data = template(name)
            for route in data["routes"]:
                with self.subTest(name=name, route=route["name"]):
                    self.assertTrue(route.get("description"))
            for action, config in data["actions"].items():
                with self.subTest(name=name, action=action):
                    self.assertTrue(config.get("description"))
                for limit in config.get("limits", []):
                    with self.subTest(name=name, limit=limit["name"]):
                        self.assertTrue(limit.get("description"))
            for limit in data["global_limits"]:
                with self.subTest(name=name, limit=limit["name"]):
                    self.assertTrue(limit.get("description"))

    def test_limit_names_are_unique_within_a_template(self):
        for name in EXPECTED:
            data = template(name)
            names = [lim["name"] for lim in data["global_limits"]]
            names += [lim["name"] for config in data["actions"].values() for lim in config.get("limits", [])]
            with self.subTest(name=name):
                self.assertEqual(len(names), len(set(names)))

    def test_every_sign_in_has_the_pace_limits(self):
        logins = {name: template(name)["actions"]["login"] for name in EXPECTED}
        logins["init"] = discover.CATALOG["sign_in"]["actions"]["login"]
        for name, action in logins.items():
            limits = {limit["name"]: limit for limit in action["limits"]}
            with self.subTest(name=name):
                self.assertTrue(limits["login-ip-pace"]["passable"])
                self.assertNotIn("flag_ttl", limits["login-ip-pace"])  # an office can trip it by chance
                self.assertTrue(limits["login-session-pace"]["passable"])
                self.assertEqual([n for n in limits if limits[n].get("people_only")],
                                 ["login-ip-pace", "login-session-pace"])  # a program can't pass a puzzle

    def test_each_call_returns_a_fresh_copy(self):
        first = template("store")
        first["routes"].clear()
        self.assertTrue(template("store")["routes"])

    def test_the_text_avoids_dashes_used_as_punctuation(self):
        for name in EXPECTED:
            with self.subTest(name=name):
                self.assertNotIn("\u2014", json.dumps(template(name), ensure_ascii=False))


FORM = "application/x-www-form-urlencoded"
XML = ('<?xml version="1.0"?><methodCall><methodName>{}</methodName><params><param><value><string>{}</string></value>'
       "</param></params></methodCall>")
# WordPress's own HTTP client, which it also calls itself with, and an app that signs in over XML-RPC.
ITSELF = {"User-Agent": "WordPress/6.8; https://app.example.com", "Accept": "*/*"}
APP = {"User-Agent": "example-app/25.1 (iPhone; iOS 18.5)", "Accept": "*/*", "Content-Type": "text/xml"}
SIGNED_IN = "wordpress_logged_in_0a1b2c3d=ada%7C1800100000%7Ctoken%7Chmac"
IPHONE = {"User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) "
                        "Version/18.5 Mobile/15E148 Safari/604.1", "Accept": "*/*", "Accept-Language": "en-US",
          "Accept-Encoding": "gzip, deflate, br", "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors",
          "Sec-Fetch-Dest": "empty"}
SQL = "id=1%27+UNION+SELECT+user_login%2Cuser_pass+FROM+wp_users--+-"


class WordPressSite:
    """A WordPress site that runs its template in enforce mode."""

    def __init__(self, name="wordpress"):
        self.now = 1_800_000_000.0
        self.engine = Engine(load_policy(dict(template(name), mode="enforce")), rulepack(), clock=lambda: self.now,
                             target_salt=b"salt", challenge_secret=b"0123456789abcdef")

    def visit(self, path, method="GET", query="", body="", kind=FORM, cookie="", headers=None, status=200,
              outcome=None, target=None, keys=None, action=None, **kwargs):
        """action is what the WordPress plugin names for a form that the path doesn't identify."""
        if headers is None:
            headers = chrome_headers(**({"Content-Type": kind} if body else {}))
        r = req(path, method, query=query, body=body, headers=dict(headers, **({"Cookie": cookie} if cookie else {})),
                **{"ip": "203.0.113.10", **kwargs})
        d = self.engine.decide(r, action=action, target=target)
        self.engine.record_outcome(r, d, status, outcome, keys=keys)
        return d


class WordPressTests(unittest.TestCase):
    def assert_clean(self, decision, note=None):
        self.assertEqual((decision.verdict, [s.key for s in decision.signals], decision.limits), ("allow", [], []),
                         note)

    def test_the_paths_a_wordpress_site_serves_its_readers_are_not_scanning(self):
        reader = [
            ("GET", "/wp-login.php", "", ""),
            ("GET", "/wp-login.php", "action=lostpassword", ""),
            ("GET", "/wp-login.php", "action=rp&key=Zx81kQ&login=ada", ""),
            ("POST", "/wp-login.php", "", "log=ada&pwd=correct+horse&wp-submit=Log+In&redirect_to="
             "https%3A%2F%2Fapp.example.com%2Fwp-admin%2F&testcookie=1"),
            ("POST", "/wp-login.php", "action=register", "user_login=ada&user_email=ada%40example.com"),
            ("POST", "/wp-login.php", "action=postpass", "post_password=open-sesame"),
            ("POST", "/wp-admin/admin-ajax.php", "", "action=load_more&page=2"),
            ("GET", "/wp-admin/admin-ajax.php", "action=view_count&post=12", ""),
            ("GET", "/wp-json", "", ""),
            ("GET", "/wp-json/wp/v2/posts", "per_page=10&_embed=1", ""),
            ("GET", "/wp-json/oembed/1.0/embed", "url=https%3A%2F%2Fapp.example.com%2Fhello%2F", ""),
            ("GET", "/xmlrpc.php", "rsd", ""),
            ("GET", "/wp-content/uploads/2026/12/menu.pdf", "", ""),
            ("HEAD", "/wp-content/uploads/2026/12/menu.pdf", "", ""),
            ("GET", "/wp-content/themes/example/style.css", "ver=6.8", ""),
            ("GET", "/wp-includes/js/jquery/jquery.min.js", "ver=3.7.1", ""),
            ("GET", "/wp-includes/js/tinymce/wp-tinymce.php", "c=1", ""),
            ("GET", "/wp-content/plugins/example-pdf/web/viewer.php", "file=menu.pdf", ""),
            ("GET", "/wp-content/plugins/example-pdf/web/locale.json", "", ""),
            ("GET", "/wp-content/plugins/example-hero/decoder.wasm", "", ""),
            ("GET", "/wp-content/themes/example/css/dynamic.php", "ver=6.8", ""),
            ("GET", "/index.php/wp-json/wp/v2/posts", "per_page=10", ""),
            ("POST", "/index.php/wp-json/example-forms/v1/forms/5/feedback", "", "your-name=Ada"),
            ("POST", "/wp-comments-post.php", "", "comment=Lovely&author=Ada&email=ada%40example.com&url=&"
             "comment_post_ID=12&comment_parent=0"),
        ]
        for name in ("wordpress", "woocommerce"):
            site, plain = WordPressSite(name), WordPressSite("content")
            for method, path, query, body in reader:
                with self.subTest(name=name, method=method, path=path, query=query):
                    self.assert_clean(site.visit(path, method, query, body))
                    site.now += 5
            self.assertIn("scanner_path", {s.key for s in plain.visit("/wp-json/wp/v2/posts").signals})

    def test_what_scanners_ask_a_wordpress_site_for_still_counts(self):
        for method, path in (("GET", "/.env"), ("GET", "/wp-config.php.bak"), ("GET", "/.git/config"),
                             ("GET", "/wp-includes/wlwmanifest.xml"), ("GET", "/blog/wp-login.php"),
                             ("GET", "/wp-content/plugins/example/readme.txt"), ("GET", "/wp-content/debug.log"),
                             ("GET", "/wp-content/plugins/example/changelog.txt"),
                             ("GET", "/wp-content/themes/example/readme.txt"), ("GET", "/wp-includes/version.php"),
                             ("GET", "/wp-content/plugins/example/.env"), ("GET", "/wp-content/mu-plugins/x.php"),
                             ("GET", "/wp-content/plugins/example/vendor/phpunit/src/Util/PHP/eval-stdin.php"),
                             ("POST", "/wp-content/plugins/example/upload.php"),
                             ("POST", "/wp-content/themes/example/404.php"),
                             ("POST", "/wp-content/uploads/2026/12/x.php"), ("GET", "/wp-admin/.git/config")):
            with self.subTest(method=method, path=path):
                d = WordPressSite().visit(path, method)
                self.assertEqual((d.verdict, [s.key for s in d.signals]), ("challenge", ["scanner_path"]))

    def test_a_server_script_among_the_uploads_is_scanning_and_a_document_is_not(self):
        endings = ("php", "php3", "php5", "php7", "phps", "pht", "phtm", "phtml", "phar", "asp", "aspx", "ashx", "jsp",
                   "jspx", "cfm", "cgi", "PHP", "PhTmL", "pHaR", "%70hp", "ph%74ml")
        scripts = [f"/wp-content/uploads/2026/12/x.{end}" for end in endings]
        scripts += [path + "/a.png" for path in scripts]
        scripts += ["/wp-content/uploads/x.php", "/wp-content/uploads/a/b/c/d/e/f/x.phtml",
                    "/wp-content/uploads/x.php/", "/WP-Content/Uploads/x.php", "/wp-content//uploads/x.php",
                    "/wp-content/uploads/x.jpg.php", "/wp-content/uploads%2fx.php",
                    "/wp-content/uploads/x.phar%2fa.png", "/wp-content/uploads/%0a/x.php",
                    "/wp-content/plugins/%2e%2e/uploads/x.php", "/wp-content/uploads/x.php;a.png",
                    "/wp-content/uploads/a;x.php", "/wp-content/uploads/a.png;.php", "/wp-content/uploads/a.png%3b.php"]
        documents = ["menu.pdf", "a.png", "index.php_.png", "x.phar_.zip", "php.net-logo.jpg", "a.php-notes.pdf",
                     "x.aspect.svg", "jsp.docx", "phtml/guide.pdf", "example.php.net/a.png", "song.mp3", "data.csv", ""]
        for name in ("wordpress", "woocommerce"):
            for method in ("GET", "HEAD", "POST", "PUT", "OPTIONS"):
                for path in scripts:
                    with self.subTest(name=name, method=method, path=path):
                        d = WordPressSite(name).visit(path, method)
                        self.assertIn(d.verdict, ("challenge", "block"))  # an odd spelling adds to the score
                        self.assertIn("scanner_path", [s.key for s in d.signals])
            site = WordPressSite(name)
            for path in documents:
                with self.subTest(name=name, path=path):
                    self.assert_clean(site.visit(f"/wp-content/uploads/2026/12/{path}"))
        # Asking again and again flags the sender, as it does for the rest of the list.
        site = WordPressSite()
        for i in range(3):
            site.visit(f"/wp-content/uploads/shell-{i}.php")
        self.assertIn("flagged_actor", [s.key for s in site.visit("/").signals])
        # A script that a route names is the site's own, and its neighbors aren't.
        data = dict(template("wordpress"), mode="enforce")
        data["routes"] = [{"name": "chart", "path_prefix": "/wp-content/uploads/charts/draw.php"}] + data["routes"]
        site.engine.swap(policy=load_policy(data))
        site.now += 100_000
        self.assert_clean(site.visit("/wp-content/uploads/charts/draw.php", query="id=4"))
        self.assertEqual(site.visit("/wp-content/uploads/charts/x.php").verdict, "challenge")

    def test_every_path_the_scanner_list_names_counts_under_a_folder_with_a_route(self):
        """The folder's own entry is all that a route for it takes off the list."""
        folders = {"/wp-content/plugins/example": "/wp-content/", "/wp-content/plugins/example/lib/php": "/wp-content/",
                   "/wp-content/themes/example": "/wp-content/", "/wp-includes/js": "/wp-includes/",
                   "/wp-includes/js/tinymce": "/wp-includes/"}
        listed = "/wp-content/plugins/example-forms/upload.php"
        extended = load_rulepack({"name": "acme", "version": "1", "extends": "oluso:default",
                                  "scanner_paths": [listed, "/wp-content/themes/example/thumb.php"]})
        site = WordPressSite("woocommerce")
        self.assertGreater(len(rulepack().scanner_paths), 80)
        for folder, own in folders.items():
            for entry in rulepack().scanner_paths:
                if entry == own:
                    continue
                path = folder + entry + ("x" if entry.endswith("/") else "")
                with self.subTest(path=path):
                    site.now += 7200
                    route = site.engine.policy.route_for(req(path)).name
                    self.assertIn(route.split("-")[0], ("plugin", "theme", "core"))
                    self.assertIn("scanner_path", {s.key for s in site.visit(path).signals})
        # A pack that lists one plugin's file, as an update for a new hole does.
        site.engine.swap(rulepack=extended)
        for path in (listed, "/wp-content/themes/example/thumb.php", listed + "/a", "/wp-content/plugins/example-forms/"
                     "%75pload.php"):
            with self.subTest(path=path):
                site.now += 7200
                d = site.visit(path)
                self.assertEqual((d.verdict, [s.key for s in d.signals]), ("challenge", ["scanner_path"]))
        self.assert_clean(site.visit("/wp-content/plugins/example-forms/search.php"))

    def test_a_script_that_asks_for_one_plugins_php_file_is_challenged(self):
        tool = {"User-Agent": "python-requests/2.32.3", "Accept": "*/*", "Accept-Encoding": "gzip, deflate"}
        copied = {"User-Agent": chrome_headers()["User-Agent"], "Accept": "*/*"}  # a browser's name and no more
        paths = ["/wp-content/plugins/example/lib/php/connector.php", "/wp-content/plugins/example/upload.php",
                 "/wp-content/plugins/example/a/b/c/d/upload.php", "/wp-content/themes/example/lib/thumb.php",
                 "/wp-includes/js/tinymce/x.php", "/wp-content/plugins/example/upload.php/style.css"]
        for path in paths:
            for headers in (tool, copied):
                with self.subTest(path=path, agent=headers["User-Agent"]):
                    d = WordPressSite().visit(path, headers=headers)
                    self.assertIn(d.verdict, ("challenge", "block"))
                    self.assertNotIn("scanner_path", {s.key for s in d.signals})
        # Tools read everything else as before: a feed reader that shows a picture, or a link checker.
        for path in ("/wp-content/plugins/example/style.css", "/wp-content/themes/example/logo.png",
                     "/wp-content/plugins/example/locale.json", "/wp-includes/js/jquery/jquery.min.js", "/"):
            with self.subTest(path=path):
                self.assertEqual(WordPressSite().visit(path, headers=tool).verdict, "allow")

    def test_a_script_that_walks_plugins_php_files_adds_up_whatever_the_site_answers(self):
        for status in (200, 403, 500):
            with self.subTest(status=status):
                site = WordPressSite()
                for i in range(10):
                    path = f"/wp-content/plugins/plugin-{i}/includes/admin.php"
                    self.assert_clean(site.visit(path, status=status), i)
                    site.now += 60
                d = site.visit("/wp-content/plugins/plugin-10/includes/admin.php", status=status)
                self.assertEqual((d.verdict, d.passable), ("challenge", True))
                self.assertIn("site-scripts-walked", d.limits)

    def test_readers_who_share_an_address_load_a_themes_php_files_all_day(self):
        loaded = ["/wp-content/themes/example/css/dynamic.php", "/wp-content/plugins/example-slider/css/style.php",
                  "/wp-content/plugins/example-search/search.php", "/wp-content/plugins/example-pdf/web/viewer.php"]
        site = WordPressSite("woocommerce")
        for i in range(200):
            self.assert_clean(site.visit(loaded[i % 4], query=f"ver=6.8&p={i}", headers=IPHONE if i % 3 else None), i)
            site.now += 20
        self.assert_clean(site.visit("/shop/"))
        for query, path in (("s=rock+%27", loaded[2]), ("", "/" + loaded[0])):  # half a word, and a theme's sloppy link
            with self.subTest(query=query, path=path):
                self.assertEqual(site.visit(path, query=query).verdict, "allow")

    def test_a_shopper_who_types_in_a_plugins_search_box_keeps_the_shop(self):
        site = WordPressSite("woocommerce")
        for i in range(30):
            self.assert_clean(site.visit("/wp-content/plugins/example-search/search.php", query=f"s=shoe{i}"), i)
            site.now += 1
        self.assert_clean(site.visit("/shop/"))

    def test_a_script_that_guesses_plugins_is_stopped(self):
        for file, limit, most in (("admin.php", "site-scripts-missing", 5), ("setup.json", "site-files-missing", 10)):
            with self.subTest(file=file):
                site = WordPressSite()
                for i in range(most):
                    self.assert_clean(site.visit(f"/wp-content/plugins/guess-{i}/{file}", status=404), i)
                    site.now += 60
                d = site.visit(f"/wp-content/plugins/guess-{most}/{file}", status=404)
                self.assertEqual((d.verdict, d.passable, d.limits), ("challenge", True, [limit]))
                self.assertEqual(site.visit("/").verdict, "challenge")  # and the address is flagged
        # A page that points at one missing file, over and over, is no guess.
        site = WordPressSite()
        for i in range(30):
            self.assert_clean(site.visit("/wp-content/plugins/example/old.json", status=404), i)
            site.now += 60

    def test_a_page_that_calls_the_site_every_two_seconds_is_not_stopped(self):
        site = WordPressSite()
        for i in range(900):
            self.assert_clean(site.visit("/wp-admin/admin-ajax.php", "POST", body="action=heartbeat"), i)
            site.now += 2

    def test_no_route_is_hidden_behind_an_earlier_one(self):
        for name in ("wordpress", "woocommerce"):
            pol = load_policy(template(name))
            for route in pol.routes:
                with self.subTest(name=name, route=route.name):
                    self.assertEqual(pol.route_for(reachable(route)).name, route.name)

    def test_an_editor_may_write_about_code_and_nobody_else_may_send_it(self):
        post = ("<!-- wp:code --><pre><code>SELECT name FROM users WHERE id = 1 UNION SELECT password FROM users;\n"
                "cd app; ls | cat /etc/passwd; curl http://localhost:8080/</code></pre><!-- /wp:code -->"
                '<script async src="https://cdn.example.com/embed.js"></script>')
        saved = json.dumps({"id": 12, "title": "'Tis the season for joins", "content": post})
        site = WordPressSite()
        for i in range(10):  # the editor saves by itself every minute
            for path in ("/wp-json/wp/v2/posts/12", "/wp-json/wp/v2/pages/12", "/wp-json/wp/v2/posts/12/autosaves"):
                d = site.visit(path, "POST", body=saved, kind="application/json", cookie=SIGNED_IN)
                self.assertEqual((d.verdict, d.limits), ("allow", []), (i, path))
            site.now += 60
        for path in ("/wp-admin/admin-ajax.php", "/wp-json/example/v1/search", "/wp-comments-post.php"):
            with self.subTest(path=path):
                d = WordPressSite().visit(path, "POST", body=saved, kind="application/json", cookie=SIGNED_IN)
                self.assertEqual(d.verdict, "block")

    def test_an_editor_whom_the_plugin_checked_may_link_to_a_local_address(self):
        paths = ["/wp-json/wp/v2/posts/12", "/wp-json/wp/v2/pages/12", "/wp-json/wp/v2/blocks/5",
                 "/wp-json/wp/v2/templates/example//index", "/wp-json/wp/v2/template-parts/example//header",
                 "/wp-admin/post.php", "/index.php/wp-json/wp/v2/posts/12"]
        for name, path in [("wordpress", p) for p in paths] + [("woocommerce", "/wp-json/wc/v3/products/12")]:
            for html in ('<a href="http://192.168.1.1/">192.168.1.1</a>', '<a href="http://localhost:8080/">here</a>',
                         '<code>fetch("http://localhost:3000/api")</code>', '<a href="http://router/">router</a>'):
                with self.subTest(path=path, html=html):
                    site = WordPressSite(name)
                    for _ in range(4):
                        d = site.visit(path, "PUT", body=json.dumps({"content": html}), cookie=SIGNED_IN,
                                       kind="application/json", action="edit_verified")
                        self.assertEqual((d.verdict, d.score, d.limits), ("allow", 0, []))
                        site.now += 60
                    self.assert_clean(site.visit("/wp-admin/", cookie=SIGNED_IN))

    def test_the_name_of_a_cookie_alone_drops_no_check(self):
        """What a post or page may hold when nobody has checked the cookie, and where else that goes for."""
        action = load_policy(template("wordpress")).actions["edit"]
        self.assertEqual((action.weights, set(action.disabled)), (
            {"sql_injection": 20, "command_injection": 20, "injection_probe": 10, "sql_probe": 0,
             "internal_url_mention": 0}, set()))
        for name in ("wordpress", "woocommerce"):
            routes = template(name)["routes"]
            self.assertNotIn("edit_verified", {route.get("action") for route in routes})
            by_cookie = {route["path_prefix"].replace("/index.php/", "/") for route in routes if "cookies" in route}
            self.assertEqual(by_cookie, {"/wp-admin/post.php", "/wp-json/wp/v2/posts", "/wp-json/wp/v2/pages"})
        local = json.dumps({"content": '<a href="http://169.254.169.254/latest/">x</a>'})
        for path in ("/wp-json/wp/v2/posts/12", "/wp-json/wp/v2/pages/12", "/wp-admin/post.php"):
            with self.subTest(path=path):
                d = WordPressSite().visit(path, "POST", body=local, kind="application/json",
                                          cookie="wordpress_logged_in_x=1")
                self.assertEqual((d.verdict, [s.key for s in d.signals]), ("block", ["internal_url"]))
        for path in ("/wp-json/wc/v3/products/12", "/wp-json/wp/v2/blocks/5", "/wp-json/wp/v2/templates/a//index"):
            for body in (local, SQL):
                with self.subTest(path=path, body=body):
                    d = WordPressSite("woocommerce").visit(path, "POST", body=body, cookie="wordpress_logged_in_x=1")
                    self.assertEqual(d.verdict, "block")

    def test_a_customers_real_cookie_gets_no_editors_checks(self):
        # The plugin names default for anyone at these paths who can't write posts, and leaves their cookie alone.
        for path in ("/wp-json/wp/v2/posts/12", "/wp-admin/post.php"):
            with self.subTest(path=path):
                site = WordPressSite()
                d = site.visit(path, "POST", body=SQL, cookie=SIGNED_IN, action="default")
                self.assertEqual(d.verdict, "block")

    def test_an_attack_at_an_editors_path_needs_the_cookie_of_someone_signed_in(self):
        paths = ("/wp-json/wp/v2/posts", "/wp-json/wp/v2/pages", "/wp-json/wp/v2/blocks", "/wp-admin/post.php",
                 "/wp-json/wc/v3/products", "/index.php/wp-json/wp/v2/posts")
        for path in paths:
            for cookie in ("", "wordpress_logged_in_0a1b=", "wordpress_test_cookie=1", "x=wordpress_logged_in_0a1b"):
                for sent in (dict(query=SQL), dict(body=SQL)):
                    with self.subTest(path=path, cookie=cookie, sent=sent):
                        d = WordPressSite("woocommerce").visit(path, "POST", cookie=cookie, **sent)
                        self.assertEqual(d.verdict, "block")

    def test_a_made_up_cookie_is_refused_a_few_times_only(self):
        # Without the plugin, which asks WordPress about the cookie, WordPress's answer is all that tells.
        site = WordPressSite()
        for _ in range(20):
            self.assertEqual(site.visit("/wp-json/wp/v2/posts", "POST", body=SQL, cookie="wordpress_logged_in_x=1",
                                        status=401).verdict, "allow")
        d = site.visit("/wp-json/wp/v2/posts", "POST", body=SQL, cookie="wordpress_logged_in_x=1")
        self.assertEqual((d.verdict, d.passable, d.limits), ("challenge", False, ["edit-ip-refused"]))

    def test_a_page_builder_saves_a_long_page_with_an_embed(self):
        settings = {f"setting_{i}": f"value {i}" for i in range(18)}
        widgets = [{"id": f"{i:07x}", "type": "widget", "settings": settings} for i in range(200)]
        widgets.append({"id": "embed", "html": '<script async src="https://cdn.example.com/embed.js"></script>'})
        body = urlencode({"action": "builder_save", "data": json.dumps({"elements": widgets}), "_nonce": "a1b2c3"})
        site = WordPressSite()
        for i in range(4):
            d = site.visit("/wp-admin/admin-ajax.php", "POST", body=body, cookie=SIGNED_IN)
            self.assertEqual((d.verdict, {s.key for s in d.signals}), ("allow", {"injection_probe", "unread_input"}), i)
            site.now += 300
        self.assert_clean(site.visit("/wp-admin/", cookie=SIGNED_IN))

    def test_the_classic_editors_autosaves_may_hold_code_too(self):
        code = "SELECT name FROM users WHERE id = 1 UNION SELECT password FROM users; <script>x()</script>"
        autosave = urlencode({"data[wp_autosave][post_id]": 12, "data[wp_autosave][content]": code, "interval": 60,
                              "action": "heartbeat", "screen_id": "post", "has_focus": "true"})
        site, cookie = WordPressSite(), "wordpress_logged_in_0a1b2c3d=ada"
        for i in range(10):
            d = site.visit("/wp-admin/admin-ajax.php", "POST", body=autosave, cookie=cookie, action="edit_verified")
            self.assertEqual((d.verdict, d.limits), ("allow", []), i)
            site.now += 60
        d = site.visit("/wp-admin/post.php", "POST", body=urlencode({"action": "editpost", "content": code}),
                       cookie=cookie)
        self.assertEqual((d.verdict, d.limits), ("allow", []))
        self.assert_clean(site.visit("/wp-admin/", cookie=cookie))
        # The plugin names the action for an autosave alone, so other calls get every check.
        self.assertEqual(site.visit("/wp-admin/admin-ajax.php", "POST", body=autosave).verdict, "block")

    def test_guessed_passwords_are_stopped_wherever_they_post(self):
        for name, path, action in (("wordpress", "/wp-login.php", None), ("woocommerce", "/my-account/", None),
                                   ("woocommerce", "/", "login"), ("woocommerce", "/checkout/", "login")):
            with self.subTest(path=path):
                site = WordPressSite(name)
                for _ in range(10):  # one every 3 seconds, under the pace limit
                    site.visit(path, "POST", outcome="failure", target="admin", action=action)
                    site.now += 3
                self.assertIn("login-ip-failures", site.visit(path, "POST", target="admin", action=action).limits)

    def test_guessed_passwords_are_stopped_at_the_sign_ins_plugins_add(self):
        # The path says what a REST sign-in is. For the others, the plugin reports each password WordPress refuses.
        for path, query, limit in (("/wp-json/example/v1/login", "", "login-ip-pace"),
                                   ("/wp-json/jwt-auth/v1/token", "", "login-ip-pace"),
                                   ("/wp-json/example-jwt/v1/auth", "", "login-ip-pace"),
                                   ("/index.php/wp-json/jwt-auth/v1/token", "", "login-ip-pace"),
                                   ("/wp-json/example/v1/members/enter", "", "sign-in-failures-ip"),
                                   ("/", "rest_route=/jwt-auth/v1/token", "sign-in-failures-ip"),
                                   ("/wp-admin/admin-ajax.php", "", "sign-in-failures-ip")):
            with self.subTest(path=path, query=query):
                site = WordPressSite()
                verdicts = []
                for i in range(40):
                    d = site.visit(path, "POST", query, f"username=ada&password=x{i}", outcome="sign_in_failed")
                    verdicts.append(d.verdict)
                    site.now += 1
                self.assertLessEqual(verdicts.count("allow"), 10)
                self.assertIn(limit, d.limits)

    def test_guessed_passwords_sent_as_reads_are_stopped_too(self):
        # WordPress runs a REST call as the method ?_method= names. The plugin sends that method as the header.
        for path in ("/wp-json/example/v1/login", "/wp-json/jwt-auth/v1/token", "/wp-json/example/v1/login%0a"):
            with self.subTest(path=path):
                site = WordPressSite()
                headers = chrome_headers(**{"X-HTTP-Method-Override": "POST"})
                decisions = []
                for i in range(40):
                    decisions.append(site.visit(path, "GET", f"_method=POST&username=ada&password=x{i}",
                                                headers=headers, outcome="sign_in_failed"))
                    site.now += 1
                self.assertEqual({d.action for d in decisions}, {"login"})
                self.assertLessEqual([d.verdict for d in decisions].count("allow"), 10)
                self.assertIn("login-ip-pace", decisions[-1].limits)

    def test_rest_calls_that_carry_no_password_are_no_sign_in(self):
        for path in ("/wp-json/jwt-auth/v1/token/validate", "/wp-json/example/v1/token", "/wp-json/example/v1/sessions"):
            with self.subTest(path=path):
                site = WordPressSite()
                for i in range(40):  # an app that checks its token on each screen
                    self.assert_clean(site.visit(path, "POST", body="page=2"), i)
                    site.now += 1

    def test_passwords_sprayed_from_many_addresses_at_admin_ajax(self):
        site = WordPressSite()
        for i in range(10):
            site.visit("/wp-admin/admin-ajax.php", "POST", outcome="sign_in_failed", ip=f"198.51.{100 + i}.7")
        d = site.visit("/wp-admin/admin-ajax.php", "POST", ip="198.51.120.7")
        self.assertIn("sign-in-failures-spread", d.limits)

    def test_a_class_opens_a_page_with_a_password_together(self):
        site = WordPressSite()
        for i in range(35):
            self.assert_clean(site.visit("/wp-login.php", "POST", "action=postpass", "post_password=open-sesame",
                                         status=302, action="page_password"), i)
            site.now += 5
        self.assert_clean(site.visit("/lesson-4/"))
        site.now += 300
        for i in range(60):
            site.visit("/wp-login.php", "POST", "action=postpass", "post_password=guess", action="page_password")
            site.now += 1
        d = site.visit("/wp-login.php", "POST", "action=postpass", "post_password=guess", action="page_password")
        self.assertEqual((d.verdict, d.passable, d.limits), ("challenge", True, ["page-password-ip"]))

    def test_a_request_with_two_forms_in_it_is_refused(self):
        for name, path in (("woocommerce", "/my-account/add-payment-method/"), ("woocommerce", "/wp-comments-post.php"),
                           ("wordpress", "/")):
            with self.subTest(path=path):
                d = WordPressSite(name).visit(path, "POST", body="login=1&username=ada&password=x", action="mixed_form")
                self.assertEqual((d.verdict, d.passable), ("block", False))

    def test_one_account_guessed_from_many_addresses(self):
        for name, path in (("wordpress", "/wp-login.php"), ("woocommerce", "/my-account/")):
            with self.subTest(path=path):
                site = WordPressSite(name)
                for i in range(5):
                    site.visit(path, "POST", outcome="failure", target="admin", ip=f"198.51.{100 + i}.7")
                self.assertEqual(site.visit(path, "POST", target="admin").limits, ["login-account-spread"])

    def test_the_target_fields_in_the_description_find_the_account_in_each_form(self):
        description = template("woocommerce")["actions"]["login"]["description"]
        fields = ["log", "user_login", "username", "email"]
        self.assertIn("set TARGET_FIELDS to log, user_login, username, and email", description)
        with open(os.path.join(ROOT, "docs", "templates.md"), encoding="utf-8") as fh:
            self.assertIn(json.dumps(fields), fh.read())
        for body in ("log=ada&pwd=x", "user_login=ada&redirect_to=", "username=ada&password=x&login=Log+in",
                     "wc_reset_password=true&user_login=ada", "email=ada&password=x&register=Register"):
            with self.subTest(body=body):
                self.assertEqual(target_from(body, FORM, fields), "ada")

    def test_a_registration_with_a_file_gets_a_puzzle_and_no_block(self):
        d = WordPressSite().visit("/wp-login.php", "POST", "action=register", body="user_login=ada",
                                  body_complete=False)
        self.assertEqual((d.verdict, d.passable, [s.key for s in d.signals]), ("challenge", True, ["unread_input"]))

    def test_one_inbox_flooded_with_reset_emails(self):
        site = WordPressSite()
        for i in range(15):
            self.assert_clean(site.visit("/wp-login.php", "POST", "action=lostpassword", "user_login=ada", status=302,
                                         target="ada", ip=f"198.51.100.{i + 1}"), i)
        d = site.visit("/wp-login.php", "POST", "action=lostpassword", "user_login=ada", target="ada")
        self.assertEqual((d.verdict, d.passable, d.limits), ("challenge", True, ["login-account-hour"]))

    def test_an_office_of_fifty_signs_in_over_an_hour(self):
        site = WordPressSite()
        for i in range(50):
            self.assert_clean(site.visit("/wp-login.php", "POST", status=302, target=f"person{i}"), i)
            site.now += 72

    def test_accounts_named_in_bulk_from_one_address(self):
        site = WordPressSite()
        for i in range(60):  # one every 15 seconds, under the burst limit, and nothing reported as failed
            self.assert_clean(site.visit("/wp-login.php", "POST", "action=register", status=302,
                                         target=f"bulk{i}"), i)
            site.now += 15
        self.assertEqual(site.visit("/wp-login.php", "POST", "action=register", target="bulk60").limits,
                         ["login-names-per-ip"])

    def test_registration_cant_ask_for_a_role(self):
        d = WordPressSite().visit("/wp-login.php", "POST", "action=register",
                                  "user_login=eve&wp_capabilities%5Badministrator%5D=1")
        self.assertEqual((d.verdict, [s.key for s in d.signals]), ("block", ["forbidden_field"]))

    def test_xml_rpc_serves_an_app_and_stops_a_password_guesser(self):
        site = WordPressSite()
        for i in range(30):
            self.assert_clean(site.visit("/xmlrpc.php", "POST", body=XML.format("wp.getPosts", "ada"), headers=APP), i)
            site.now += 20
        for _ in range(10):
            site.visit("/xmlrpc.php", "POST", body=XML.format("system.multicall", "admin"), headers=APP,
                       outcome="failure", ip="198.51.100.7")
        d = site.visit("/xmlrpc.php", "POST", headers=APP, ip="198.51.100.7")
        self.assertEqual((d.verdict, d.limits), ("challenge", ["xmlrpc-ip-failures"]))

    def test_a_pingback_may_name_another_site_and_not_the_inside_of_this_one(self):
        site, headers = WordPressSite(), {**ITSELF, "Content-Type": "text/xml"}
        self.assert_clean(site.visit("/xmlrpc.php", "POST", headers=headers,
                                     body=XML.format("pingback.ping", "https://blog.example.net/a-post/")))
        d = site.visit("/xmlrpc.php", "POST", headers=headers,
                       body=XML.format("pingback.ping", "http://169.254.169.254/latest/"))
        self.assertEqual((d.verdict, [s.key for s in d.signals]), ("block", ["internal_url"]))

    def test_a_script_that_walks_author_numbers_is_stopped(self):
        for status, limit in ((401, "users-refused"), (404, "users-missing")):
            with self.subTest(status=status):
                site = WordPressSite()
                for i in range(5):
                    self.assert_clean(site.visit(f"/wp-json/wp/v2/users/{i + 1}", status=status), i)
                self.assertEqual(site.visit("/wp-json/wp/v2/users/6").limits, [limit])

    def test_a_script_that_walks_the_author_list_is_slowed(self):
        for query in ("per_page=100&page={}", "include={}"):
            with self.subTest(query=query):
                site = WordPressSite()
                for i in range(100):
                    self.assert_clean(site.visit("/wp-json/wp/v2/users", query=query.format(i + 1)), i)
                    site.now += 5
                d = site.visit("/wp-json/wp/v2/users", query=query.format(101))
                self.assertEqual((d.verdict, d.passable, d.limits), ("challenge", True, ["users-rate"]))

    def test_reading_authors_as_the_editor_and_themes_do_is_not_stopped(self):
        site = WordPressSite()
        for i in range(200):  # a theme that asks on each page whether the reader is signed in
            self.assert_clean(site.visit("/wp-json/wp/v2/users/me", status=401), i)
            site.now += 3
        for i in range(20):  # a newsroom, whose editor loads each post's author
            for path in ("/wp-json/wp/v2/users", "/wp-json/wp/v2/users/me", f"/wp-json/wp/v2/users/{i + 1}"):
                self.assert_clean(site.visit(path, query="context=edit"), (i, path))
            site.now += 25

    def test_wordpress_calling_itself_with_an_admins_cookies_is_not_a_copied_session(self):
        site, cookie = WordPressSite(), "wordpress_logged_in_0a1b2c3d=ada%7C1800100000%7Ctoken%7Chmac"
        self.assert_clean(site.visit("/wp-admin/site-health.php", cookie=cookie))
        self.assert_clean(site.visit("/wp-json/wp/v2/types/post", query="context=edit", cookie=cookie, headers=ITSELF,
                                     ip="192.0.2.80"))
        self.assert_clean(site.visit("/wp-admin/site-health.php", cookie=cookie))
        d = site.visit("/wp-admin/users.php", cookie=cookie, headers={"User-Agent": "Go-http-client/2.0"},
                       ip="198.51.100.7")
        self.assertEqual((d.verdict, d.limits), ("challenge", ["session-clone"]))

    def test_a_designer_who_previews_two_phones_can_go_on(self):
        site = WordPressSite()
        pixel = chrome_headers("Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) "
                               "Chrome/159.0.0.0 Mobile Safari/537.36", '"Android"')
        self.assert_clean(site.visit("/wp-admin/", cookie=SIGNED_IN))
        self.assert_clean(site.visit("/", cookie=SIGNED_IN, headers=IPHONE))
        for path, headers in (("/", {**pixel, "Sec-Ch-Ua-Mobile": "?1"}), ("/wp-admin/", None)):
            d = site.visit(path, cookie=SIGNED_IN, headers=headers)
            self.assertEqual((d.verdict, d.passable, d.limits), ("challenge", True, ["session-clone"]))

    def test_a_designer_may_try_every_phone_and_a_copied_cookie_may_not_try_every_tool(self):
        """Each solves the puzzle whenever it's asked."""
        phones = [chrome_headers(f"Mozilla/5.0 (Linux; Android 16; {model}) AppleWebKit/537.36 (KHTML, like Gecko) "
                                 "Chrome/159.0.0.0 Mobile Safari/537.36", '"Android"') | {"Sec-Ch-Ua-Mobile": "?1"}
                  for model in ("Pixel", "Pixel Pro", "Pixel Fold", "SM-A", "SM-F", "SM-S", "SM-T", "moto g", "Nokia")]
        site = WordPressSite()
        self.assert_clean(site.visit("/wp-admin/", cookie=SIGNED_IN))
        self.assert_clean(site.visit("/wp-json/", cookie=SIGNED_IN, headers=ITSELF, ip="192.0.2.80"))
        for headers in [IPHONE] + phones:  # what the browser's developer tools offer
            d = site.visit("/", cookie=SIGNED_IN, headers=headers)
            self.assertEqual((d.verdict, d.passable, d.limits), ("challenge", True, ["session-clone"]))
            site.now += 120
        for name in ("curl/8.9.1", "sqlmap/1.9", "Wget/1.24"):
            d = site.visit("/wp-admin/", cookie=SIGNED_IN, headers={"User-Agent": name}, ip="198.51.100.7")
            self.assertEqual((d.verdict, d.passable), ("block", False), name)
            self.assertIn("session-clone-many", d.limits)
        # Everybody else at the address goes on, and so does the person once the count falls.
        self.assert_clean(site.visit("/", cookie="wordpress_logged_in_0a1b2c3d=eve%7C1800100000%7Ctoken%7Chmac"))
        self.assertEqual(site.visit("/wp-admin/", cookie=SIGNED_IN).verdict, "block")
        site.now += 3600
        self.assertEqual(site.visit("/wp-admin/", cookie=SIGNED_IN).verdict, "allow")

    def test_the_rule_in_the_docs_stops_requests_for_authors_by_number(self):
        with open(os.path.join(ROOT, "docs", "templates.md"), encoding="utf-8") as fh:
            rule = json.loads(fh.read().split("[rule](customizing.md)")[1].split("```json")[1].split("```")[0])
        site = WordPressSite()
        site.engine.swap(rulepack=load_rulepack({"name": "acme", "version": "1", "extends": "oluso:default",
                                                 "rules": [rule]}))
        for path in ("/", "/index.php", "/hello-world/"):  # WordPress reads author on any page
            with self.subTest(path=path):
                self.assertEqual(site.visit(path, query="author=1").verdict, "challenge")
        for path, query in (("/", ""), ("/", "s=author"), ("/", "author_name=ada"), ("/author/ada/", ""),
                            ("/wp-admin/edit.php", "author=1"), ("/wp-json/wp/v2/posts", "author=1&per_page=3")):
            with self.subTest(path=path, query=query):
                self.assert_clean(site.visit(path, query=query))

    def test_a_multisite_network_names_each_path_with_a_folder(self):
        data = template("wordpress")
        data["routes"] = [dict(route, name=f"{route['name']}-in-folder", path_prefix="/{site}" + route["path_prefix"])
                          for route in data["routes"] if not route.get("decoy")] + data["routes"]
        site = WordPressSite()
        site.engine.swap(policy=load_policy(dict(data, mode="enforce")))
        for path in ("/north/wp-login.php", "/north/wp-json/wp/v2/posts", "/north/wp-admin/admin-ajax.php",
                     "/wp-login.php", "/wp-json/wp/v2/posts"):
            with self.subTest(path=path):
                self.assert_clean(site.visit(path))

    def test_the_session_cookies_are_the_ones_init_finds(self):
        cookies = {entry["id"]: tuple(entry["cookies"]) for entry in discover.DATA["sessions"]}
        self.assertEqual(cookies["wordpress"], templates.WORDPRESS_SESSIONS)
        self.assertEqual(cookies["woocommerce"], templates.WOOCOMMERCE_SESSIONS)


class WooCommerceTests(unittest.TestCase):
    CLASSIC = dict(path="/", method="POST", query="wc-ajax=checkout")
    BLOCK = dict(path="/wp-json/wc/store/v1/checkout", method="POST")
    ELSEWHERE = dict(path="/about/", method="POST", query="wc-ajax=%20checkout")  # it answers on any page
    DECLINED = dict(outcome="card_declined")

    def test_declined_cards_count_at_every_checkout(self):
        for checkout in (self.CLASSIC, self.BLOCK, self.ELSEWHERE):
            with self.subTest(checkout=checkout):
                site, cookie = WordPressSite("woocommerce"), "wp_woocommerce_session_0a1b2c3d=t_1"
                for _ in range(3):
                    self.assertEqual(site.visit(**checkout, **self.DECLINED, cookie=cookie).verdict, "allow")
                d = site.visit(**checkout, cookie=cookie)
                self.assertEqual((d.verdict, d.passable, d.limits), ("challenge", True, ["declines-session"]))
                # Someone else at the address still shops.
                self.assertEqual(site.visit("/shop/", cookie="wp_woocommerce_session_0a1b2c3d=t_2").verdict, "allow")

    def test_a_tester_who_drops_the_cookie_each_time_is_stopped_by_address(self):
        site = WordPressSite("woocommerce")
        for i in range(5):
            site.visit(**self.CLASSIC, **self.DECLINED, cookie=f"wp_woocommerce_session_0a1b2c3d=t_{i}")
        d = site.visit(**self.CLASSIC, cookie="wp_woocommerce_session_0a1b2c3d=t_9")
        self.assertEqual((d.verdict, d.passable, d.limits), ("challenge", True, ["declines-ip"]))

    def test_past_what_shoppers_do_no_pass_helps(self):
        for limit, count, verdict, cookie in (("declines-session-many", 8, "block", "t_1"),
                                              ("declines-ip-many", 20, "challenge", "t_{}")):
            with self.subTest(limit=limit):
                pol = dict(template("woocommerce"), mode="shadow")  # so that the milder limits don't stop the count
                site = WordPressSite("woocommerce")
                site.engine.swap(policy=load_policy(pol))
                for i in range(count):
                    site.visit(**self.CLASSIC, **self.DECLINED,
                               cookie=f"wp_woocommerce_session_0a1b2c3d={cookie.format(i)}")
                d = site.visit(**self.CLASSIC, cookie=f"wp_woocommerce_session_0a1b2c3d={cookie.format(0)}")
                self.assertIn(limit, d.limits)
                self.assertEqual((d.verdict, d.passable), (verdict, False))

    def test_one_card_tried_from_many_addresses(self):
        site = WordPressSite("woocommerce")
        for i in range(3):
            site.visit(**self.BLOCK, **self.DECLINED, keys={"card": "fp_stolen"}, ip=f"198.51.100.{i + 1}")
        r = req("/", "POST", query="wc-ajax=checkout", ip="198.51.100.9")
        d = site.engine.decide(r, keys={"card": "fp_stolen"})
        self.assertEqual((d.verdict, d.limits), ("block", ["declines-card"]))

    def test_cards_saved_one_after_another(self):
        cookie = "wordpress_logged_in_0a1b2c3d=ada"
        for path, action in (("/my-account/add-payment-method/", None), ("/", "save_card")):
            with self.subTest(path=path):
                site = WordPressSite("woocommerce")
                for _ in range(5):
                    self.assertEqual(site.visit(path, "POST", cookie=cookie, action=action).verdict, "allow")
                self.assertEqual(site.visit(path, "POST", cookie=cookie, action=action).limits, ["save-card-session"])

    def test_a_batch_with_a_declined_card_is_the_last_one_that_comes_free(self):
        for path in ("/wp-json/wc/store/v1/batch", "/wp-json/wc/store/batch", "/wp-json/batch/v1",
                     "/index.php/wp-json/wc/store/v1/batch"):
            with self.subTest(path=path):
                site = WordPressSite("woocommerce")
                for i in range(40):  # a shopper who changes the cart many times
                    self.assertEqual(site.visit(path, "POST", cookie="wp_woocommerce_session_0a1b2c3d=t_1").limits, [])
                    site.now += 2
                self.assertEqual(site.visit(path, "POST", **self.DECLINED).verdict, "allow")
                d = site.visit(path, "POST", cookie="wp_woocommerce_session_0a1b2c3d=t_9")
                self.assertEqual((d.verdict, d.passable, d.limits), ("challenge", True, ["batch-ip-declines"]))

    def test_batch_after_batch_of_declined_cards_is_past_what_a_pass_helps(self):
        for limit, cookies, verdict in (("batch-ip-declines-many", [f"t_{i}" for i in range(4)], "challenge"),
                                        ("batch-session-declines", ["t_1"] * 3, "block")):
            with self.subTest(limit=limit):
                site = WordPressSite("woocommerce")
                site.engine.swap(policy=load_policy(template("woocommerce")))  # shadow, so that nothing stops the count
                for cookie in cookies:
                    site.visit("/wp-json/wc/store/v1/batch", "POST", **self.DECLINED,
                               cookie=f"wp_woocommerce_session_0a1b2c3d={cookie}")
                d = site.visit("/wp-json/wc/store/v1/batch", "POST",
                               cookie=f"wp_woocommerce_session_0a1b2c3d={cookies[0]}")
                self.assertIn(limit, d.limits)
                self.assertEqual((d.verdict, d.passable), (verdict, False))

    def test_a_signed_in_shopper_may_change_the_account_and_upload_a_file(self):
        site, cookie = WordPressSite("woocommerce"), "wordpress_logged_in_0a1b2c3d=ada"
        for path in ("/my-account/edit-account/", "/my-account/edit-address/billing/", "/my-account/returns/"):
            for _ in range(15):
                d = site.visit(path, "POST", body="account_first_name=Ada", cookie=cookie, body_complete=False)
                self.assertEqual((d.verdict, d.action, d.limits), ("allow", "default", []), path)
                site.now += 6
        for path in ("/my-account/", "/my-account/lost-password/"):
            self.assertEqual(site.visit(path, "POST").action, "login", path)


class InitTests(unittest.TestCase):
    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = main(list(argv))
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_list_names_every_template(self):
        code, out, _ = self.run_main("init", "--list")
        self.assertEqual(code, 0)
        for name in EXPECTED:
            self.assertIn(name, out)

    def test_a_template_prints_as_json(self):
        code, out, _ = self.run_main("init", "--template", "store")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out), template("store"))

    def test_a_template_writes_to_a_file_once(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "policy.json")
            self.assertEqual(self.run_main("init", "--template", "saas", "--out", path)[0], 0)
            self.assertEqual(load_policy(path).version, template("saas")["version"])
            code, _, err = self.run_main("init", "--template", "store", "--out", path)
            self.assertEqual(code, 1)
            self.assertIn("already exists", err)
            self.assertEqual(self.run_main("init", "--template", "store", "--out", path, "--force")[0], 0)
            self.assertEqual(load_policy(path).version, template("store")["version"])

    def test_an_unknown_template_is_refused(self):
        code, _, err = self.run_main("init", "--template", "casino")
        self.assertNotEqual(code, 0)
        self.assertIn("store", err)
