"""python -m oluso paths learn: a list of a site's paths, suggested from its access logs, for a person to review."""
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from oluso.__main__ import main
from oluso.paths import BROWSER_PATHS, learn, shape
from oluso.policy import load_policy
from oluso.replay import Entry
from tests.helpers import chrome_headers, req
from tests.test_replay import T0, caddy_line

HOST = "shop.example.com"


def entry(path, status=200, host=HOST, ip="203.0.113.10"):
    return Entry(T0, req(path, host=host, ip=ip), status)


class ShapeTests(unittest.TestCase):
    def test_ids_become_a_parameter(self):
        for path, expected in (("/Orders/5/", "/orders/{id}"), ("/orders/5.json", "/orders/{id}.json"),
                               ("/u/3f2b8c1e-9d4a-4c1b-8a7e-1234567890ab/edit", "/u/{id}/edit"),
                               ("/c/cus_n8f2klm9q", "/c/{id}"), ("/about", "/about"), ("/", "/")):
            with self.subTest(path=path):
                self.assertEqual(shape(path), expected)


class LearnTests(unittest.TestCase):
    def paths(self, entries, **kwargs):
        return [p.path for p in learn(entries, HOST, **kwargs).paths]

    def test_only_paths_that_answered_on_that_host(self):
        entries = [entry("/orders/5"), entry("/orders/6", 403), entry("/login", 401), entry("/gone", 404),
                   entry("/pay", host="pay.example.com"), entry("/cut-off", 0)]
        self.assertEqual(self.paths(entries), ["/login", "/orders/{id}"])

    def test_a_path_that_sometimes_answers_is_kept_with_its_counts(self):
        found = learn([entry("/promo", 404), entry("/promo", 200, ip="203.0.113.11")], HOST).paths[0]
        self.assertEqual((found.path, found.requests, found.addresses, found.succeeded), ("/promo", 1, 1, True))

    def test_many_names_in_one_place_become_a_parameter(self):
        entries = [entry(f"/products/shoe-{chr(97 + i)}/reviews") for i in range(6)] + [entry("/help/faq")]
        entries += [entry(f"/page-{chr(97 + i)}") for i in range(6)]
        paths = self.paths(entries, max_names=5)
        self.assertIn("/products/{name}/reviews", paths)
        self.assertIn("/help/faq", paths)
        self.assertIn("/page-a", paths)  # {name} at the top would let through every one-part path
        self.assertNotIn("/{name}", paths)
        self.assertIn("/products/shoe-a/reviews", self.paths(entries, max_names=6))

    def test_paths_that_would_not_read_back_are_left_out(self):
        result = learn([entry("/{{7*7}}"), entry("/a*"), entry("/x/%7Bid%7D"), entry("/ok")], HOST)
        self.assertEqual([p.path for p in result.paths], ["/ok"])
        self.assertEqual(result.skipped, 3)


class CommandTests(unittest.TestCase):
    def run_learn(self, lines, *args):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "access.log")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = main(["paths", "learn", path, "--host", HOST, *args])
        return code, out.getvalue(), err.getvalue()

    def lines(self, *seen, host=HOST):
        return [caddy_line(T0 + i, host, "GET", path, chrome_headers(), status, "203.0.113.10")
                for i, (path, status) in enumerate(seen)]

    def test_the_output_is_a_policy_field_the_loader_takes(self):
        code, out, err = self.run_learn(self.lines(("/", 200), ("/orders/5", 200), ("/nope", 404), ("/admin", 403)))
        self.assertEqual(code, 0)
        found = json.loads(out)
        self.assertEqual(found["known_paths"][0]["hosts"], [HOST])
        self.assertEqual(found["known_paths"][0]["paths"], ["/", "/admin", "/orders/{id}", *BROWSER_PATHS])
        load_policy(dict(found, version="v", hosts=[HOST]))
        self.assertRegex(err, r"/admin .*never succeeded")
        self.assertNotIn("203.0.113.10", out + err)

    def test_nginx_logs_take_the_host_from_the_option(self):
        line = '203.0.113.10 - - [13/Dec/2026:21:26:03 +0000] "GET /cart HTTP/1.1" 200 162 "-" "Mozilla/5.0"'
        self.assertIn("/cart", json.loads(self.run_learn([line])[1])["known_paths"][0]["paths"])

    def test_a_site_that_never_answers_404_gets_a_warning(self):
        _, _, err = self.run_learn(self.lines(("/", 200), ("/anything", 200)))
        self.assertIn("no 404", err)

    def test_logs_shorter_than_a_week_get_a_warning(self):
        _, _, err = self.run_learn(self.lines(("/", 200), ("/nope", 404)))
        self.assertIn("a week", err)

    def test_a_week_of_logs_gets_no_such_warning(self):
        week = [caddy_line(T0 + offset, HOST, "GET", path, chrome_headers(), status, "203.0.113.10")
                for offset, path, status in ((0, "/", 200), (8 * 86400, "/nope", 404))]
        self.assertNotIn("a week", self.run_learn(week)[2])

    def test_nothing_for_the_host_fails(self):
        code, out, err = self.run_learn(self.lines(("/", 200), host="other.example.com"))
        self.assertEqual((code, out), (1, ""))
        self.assertIn(HOST, err)


if __name__ == "__main__":
    unittest.main()
