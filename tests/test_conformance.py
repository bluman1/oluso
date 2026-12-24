"""The vectors that the JavaScript engine is held to still say what the Python engine does.

tests/conformance/README.md describes them. When a change to the engine is meant to alter a decision, rebuild them with
python -m tests.conformance.build and commit the files with the change."""
import json
import unittest

from oluso.policy import LIMIT_BY, MEMBERS
from oluso.rules import FIELDS, NAMED_FIELDS, OPS
from oluso.signals import DEFAULT_WEIGHTS
from tests.conformance import build

REBUILD = ("If the change is meant, run python -m tests.conformance.build and commit the files in "
           "tests/conformance/vectors with it.")
# A check that raises has no known input. Tests reach it by patching a check, which a vector can't do.
NO_VECTOR = {"check_error"}


class ConformanceTests(unittest.TestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        cls.vectors = build.vectors()
        cls.fresh, cls.kept = build.files(cls.vectors), build.on_disk()

    def test_the_vectors_match_the_engine(self):
        self.assertEqual(sorted(self.kept), sorted(self.fresh), f"the groups of vectors changed. {REBUILD}")
        for name, text in self.fresh.items():
            with self.subTest(file=name):
                if self.kept[name] != text:
                    self.fail(f"the engine no longer does what {name} says.\n"
                              f"{build.first_difference(self.kept[name], text)}\n{REBUILD}")

    def test_a_file_reads_back_as_the_vectors_it_was_made_from(self):
        for name, group in self.vectors.items():
            self.assertEqual(build.expand(json.loads(self.kept[f"{name}.json"])), json.loads(json.dumps(group)), name)

    def test_every_signal_operator_field_and_subject_has_a_vector(self):
        signals, operators, fields, subjects, members = set(), set(), set(), set(), set()

        def conditions(when):
            if "op" in when:
                operators.add(when["op"])
                fields.add(when["field"].partition(":")[0])
            for join in ("all", "any"):
                for part in when.get(join, ()):
                    conditions(part)
            if "not" in when:
                conditions(when["not"])

        for name in ("signals", "routes", "rules", "limits", "flags", "keys", "challenges", "runtime"):
            for vector in self.vectors[name]:
                for engine in vector["engines"]:
                    for rule in (engine.get("rulepack") or {}).get("rules", []):
                        conditions(rule["when"])
                for step in vector["steps"]:
                    signals.update(signal[0] for signal in step.get("expect", {}).get("signals", ()))
                    if "limits" in step.get("expect", {}):  # one that trips
                        policy = vector["engines"][step.get("engine", 0)]["policy"]
                        limits = sum((action.get("limits", []) for action in policy.get("actions", {}).values()),
                                     policy.get("global_limits", []))
                        tripped = [limit for limit in limits if limit["name"] in step["expect"]["limits"]]
                        subjects.update(limit["by"] for limit in tripped)
                        members.update(limit.get("distinct") for limit in tripped)
        self.assertEqual(set(DEFAULT_WEIGHTS) - signals, NO_VECTOR)
        self.assertEqual(set(OPS) - operators, set())
        self.assertEqual({*FIELDS, *NAMED_FIELDS} - fields, set())
        self.assertEqual(set(LIMIT_BY) - subjects, set())
        self.assertEqual(set(MEMBERS) - members, set())


if __name__ == "__main__":
    unittest.main()
