"""Starter policies for each kind of business, and the init command that writes them."""
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from oluso.__main__ import main
from oluso.policy import load_policy
from oluso.templates import TEMPLATES, template

EXPECTED = ("basic", "store", "saas", "marketplace", "wallet", "bookings", "content")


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

    def test_each_call_returns_a_fresh_copy(self):
        first = template("store")
        first["routes"].clear()
        self.assertTrue(template("store")["routes"])

    def test_the_text_avoids_dashes_used_as_punctuation(self):
        for name in EXPECTED:
            with self.subTest(name=name):
                self.assertNotIn("\u2014", json.dumps(template(name), ensure_ascii=False))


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
