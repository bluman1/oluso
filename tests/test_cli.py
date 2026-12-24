import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from oluso.__main__ import main
from tests.helpers import DEFAULT_RULEPACK

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLE_POLICY = os.path.join(ROOT, "examples", "policy.example.json")


class CheckTests(unittest.TestCase):
    def run_check(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["check", *args])
        return code, out.getvalue(), err.getvalue()

    def test_the_shipped_example_and_pack_pass(self):
        code, out, _ = self.run_check("--policy", EXAMPLE_POLICY, "--rulepack", DEFAULT_RULEPACK)
        self.assertEqual(code, 0)
        self.assertIn("oluso-default@", out)

    def test_a_broken_policy_fails_with_the_reason(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump({"version": "x", "mode": "loud"}, fh)
        try:
            code, _, err = self.run_check("--policy", fh.name, "--rulepack", DEFAULT_RULEPACK)
        finally:
            os.unlink(fh.name)
        self.assertEqual(code, 1)
        self.assertIn("mode", err)


if __name__ == "__main__":
    unittest.main()
