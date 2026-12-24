import json
import os
import tempfile
import unittest

from oluso.live import build_engine
from tests.helpers import DEFAULT_RULEPACK, req

POLICY = {"version": "p1", "mode": "enforce", "actions": {"default": {"challenge_at": 60, "block_at": 100}}}


class LiveTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.policy = os.path.join(self.dir, "policy.json")
        self.pack = os.path.join(self.dir, "pack.json")
        with open(DEFAULT_RULEPACK) as fh:
            self.pack_data = json.load(fh)
        self.write(self.policy, POLICY)
        self.write(self.pack, self.pack_data)
        self.now = 1000.0
        self.engine, self.watcher = build_engine(self.policy, self.pack, clock=lambda: self.now, check_every=30)

    def tearDown(self):
        for name in os.listdir(self.dir):
            os.unlink(os.path.join(self.dir, name))
        os.rmdir(self.dir)

    def write(self, path, data, mtime=None):
        with open(path, "w") as fh:
            json.dump(data, fh)
        if mtime is not None:
            os.utime(path, (mtime, mtime))

    def test_a_new_rule_pack_loads_after_the_check_interval(self):
        data = dict(self.pack_data, version="next",
                    blocked_networks=self.pack_data["blocked_networks"] + [{"cidr": "198.51.100.0/24", "reason": "t"}])
        self.write(self.pack, data, mtime=os.path.getmtime(self.pack) + 5)
        self.now += 10
        self.watcher.maybe_reload()
        self.assertEqual(self.engine.rulepack.version, self.pack_data["version"])  # not yet: checked at most every 30 s
        self.now += 30
        self.watcher.maybe_reload()
        self.assertEqual(self.engine.rulepack.version, "next")
        self.assertEqual(self.engine.decide(req("/", ip="198.51.100.4")).verdict, "block")

    def test_a_broken_file_keeps_the_running_version(self):
        with open(self.pack, "w") as fh:
            fh.write('{"name": "oluso-default", "version": "bad", "scanner_paths": "oops"}')
        os.utime(self.pack, (os.path.getmtime(self.pack) + 5,) * 2)
        self.now += 31
        self.watcher.maybe_reload()
        self.assertEqual(self.engine.rulepack.version, self.pack_data["version"])
        self.assertIn("scanner_paths", self.watcher.last_error)

    def test_an_edit_to_the_pack_an_overlay_extends_reloads_it(self):
        overlay = os.path.join(self.dir, "overlay.json")
        self.write(overlay, {"name": "incident", "version": "o1", "extends": "pack.json"})
        engine, watcher = build_engine(self.policy, overlay, clock=lambda: self.now, check_every=30)
        data = dict(self.pack_data, blocked_networks=[{"cidr": "198.51.100.0/24", "reason": "t"}])
        self.write(self.pack, data, mtime=os.path.getmtime(self.pack) + 5)
        self.now += 31
        watcher.maybe_reload()
        self.assertEqual(engine.decide(req("/", ip="198.51.100.4")).verdict, "block")

    def test_the_default_pack_loads_without_a_path(self):
        engine, _ = build_engine(self.policy)
        self.assertEqual(engine.rulepack.name, "oluso-default")

    def test_policy_changes_load_too(self):
        self.write(self.policy, dict(POLICY, version="p2", mode="shadow"), mtime=os.path.getmtime(self.policy) + 5)
        self.now += 31
        self.watcher.maybe_reload()
        self.assertEqual((self.engine.policy.version, self.engine.policy.mode), ("p2", "shadow"))


if __name__ == "__main__":
    unittest.main()
