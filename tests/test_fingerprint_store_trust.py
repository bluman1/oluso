import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from collections import deque

from oluso.fingerprint import fingerprint
from oluso.store import MemoryStore, RedisStore, SQLiteStore
from oluso.trust import Account, trust_tier
from tests.helpers import CHROME_121, ROOT, chrome_headers, req, rulepack


class FingerprintTests(unittest.TestCase):
    def test_same_client_on_two_addresses(self):
        a = req(headers=chrome_headers(CHROME_121, **{"CF-Connecting-IP": "37.89.1.1"}), ip="37.89.1.1")
        b = req(headers=chrome_headers(CHROME_121, **{"CF-Connecting-IP": "151.210.5.5"}), ip="151.210.5.5")
        self.assertEqual(fingerprint(a), fingerprint(b))
        self.assertEqual(len(fingerprint(a)), 16)

    def test_per_request_headers_do_not_change_it(self):
        plain = req(headers=chrome_headers())
        busy = req(method="POST", headers=chrome_headers(**{
            "Cookie": "sessionid=abc", "Authorization": "Bearer x", "Content-Type": "application/json",
            "Content-Length": "42", "X-Forwarded-For": "1.2.3.4", "Origin": "https://app.example.com",
            "Referer": "https://app.example.com/login", "Sec-Fetch-Mode": "navigate", "Accept": "text/html",
            "Traceparent": "00-abc-def-01"}))
        self.assertEqual(fingerprint(plain), fingerprint(busy))

    def test_a_different_browser_differs(self):
        self.assertNotEqual(fingerprint(req(headers=chrome_headers())),
                            fingerprint(req(headers=chrome_headers(CHROME_121))))

    def test_a_different_language_differs(self):
        self.assertNotEqual(fingerprint(req(headers=chrome_headers())),
                            fingerprint(req(headers=chrome_headers(**{"Accept-Language": "fr-FR,fr;q=0.9"}))))

    def test_an_extra_header_differs(self):
        self.assertNotEqual(fingerprint(req(headers=chrome_headers())),
                            fingerprint(req(headers=chrome_headers(**{"X-Requested-With": "XMLHttpRequest"}))))


class FakeRedis:
    """The handful of Redis commands RedisStore uses, over plain dicts."""

    def __init__(self):
        self.zsets, self.strings, self.ttls = {}, {}, {}

    def pipeline(self, transaction=False):
        return FakePipeline(self)

    def zadd(self, key, mapping):
        self.zsets.setdefault(key, {}).update(mapping)

    def zremrangebyscore(self, key, low, high):
        z = self.zsets.get(key, {})
        for member in [m for m, score in z.items() if float(low) <= score <= float(high)]:
            del z[member]

    def zcard(self, key):
        return len(self.zsets.get(key, {}))

    def zrangebyscore(self, key, low, high):
        low = float(low[1:])  # RedisStore asks for scores above low: "(5.0"
        return [m.encode() for m, score in self.zsets.get(key, {}).items() if low < score <= float(high)]

    def zcount(self, key, low, high):
        return len(self.zrangebyscore(key, low, high))

    def expire(self, key, seconds):
        self.ttls[key] = seconds

    def set(self, key, value, ex=None):
        self.strings[key] = value
        self.ttls[key] = ex

    def get(self, key):
        value = self.strings.get(key)
        return value.encode() if isinstance(value, str) else value

    def mget(self, keys):
        return [self.get(key) for key in keys]

    def eval(self, script, numkeys, key, *args):
        """RedisStore's scripts, without the clock: a key keeps the ttl it was set with."""
        from oluso.store import _ADD_SCRIPT, _FLAG_SCRIPT, _rank
        assert numkeys == 1 and script in (_ADD_SCRIPT, _FLAG_SCRIPT)
        if script == _ADD_SCRIPT:
            member, score, cutoff, ttl, prune_first = args
            if prune_first:
                self.zremrangebyscore(key, "-inf", cutoff)
            self.zadd(key, {member: float(score)})
            if not prune_first:
                self.zremrangebyscore(key, "-inf", cutoff)
            n = self.zcard(key)
            if n and self.ttls.get(key, -1) < ttl:
                self.ttls[key] = ttl
            return n
        reason, ttl = args
        current = self.strings.get(key)
        if current is not None:
            old, new = _rank(current), _rank(reason)
            if new < old or (new == old and self.ttls[key] >= ttl):
                return 0
        self.set(key, reason, ex=ttl)
        return 1


class FakePipeline:
    def __init__(self, client):
        self.client, self.calls = client, []

    def __getattr__(self, name):
        return lambda *a, **k: self.calls.append((name, a, k))

    def execute(self):
        return [getattr(self.client, name)(*a, **k) for name, a, k in self.calls]


class StoreContract:
    def make(self):
        raise NotImplementedError

    # A key counted in a shorter window keeps the hits and members a longer window still counts.
    def test_a_shorter_window_keeps_what_a_longer_one_counts(self):
        store = self.make()
        store.hit("k", 3600, now=0)
        store.hit("k", 3600, now=100)
        self.assertEqual(store.count("k", 3, now=105), 0)
        self.assertEqual(store.count("k", 3600, now=105), 2)
        store.add_member("m", "a", 3600, now=0)
        self.assertEqual(store.members("m", 10, now=100), 0)
        self.assertEqual(store.members("m", 3600, now=100), 1)

    # A hit in a window of 0 counts itself, as a limit of one request at a time expects.
    def test_a_hit_in_no_window_counts_itself(self):
        store = self.make()
        self.assertEqual(store.hit("k", 0, now=5), 1)
        self.assertEqual(store.hit("k", 0, now=6), 1)

    def test_hits_inside_the_window(self):
        store = self.make()
        self.assertEqual(store.hit("k", 60, now=1000), 1)
        self.assertEqual(store.hit("k", 60, now=1030), 2)
        self.assertEqual(store.count("k", 60, now=1050), 2)
        self.assertEqual(store.count("k", 60, now=1070), 1)
        self.assertEqual(store.hit("k", 60, now=1200), 1)

    def test_distinct_members(self):
        store = self.make()
        self.assertEqual(store.add_member("ips", "1.1.1.1", 600, now=0), 1)
        self.assertEqual(store.add_member("ips", "1.1.1.1", 600, now=10), 1)
        self.assertEqual(store.add_member("ips", "2.2.2.2", 600, now=20), 2)
        self.assertEqual(store.members("ips", 600, now=615), 1)

    def test_the_names_of_distinct_members(self):
        store = self.make()
        store.add_member("sites", "a.example.com", 600, now=0)
        store.add_member("sites", "b.example.com", 600, now=100)
        self.assertEqual(sorted(store.member_names("sites", 600, now=599)), ["a.example.com", "b.example.com"])
        self.assertEqual(store.member_names("sites", 600, now=600), ["b.example.com"])
        self.assertEqual(store.member_names("nothing", 600, now=0), [])

    def test_flags_expire(self):
        store = self.make()
        self.assertIsNone(store.flag_reason("f", now=0))
        store.flag("f", 300, "decoy", now=0)
        self.assertEqual(store.flag_reason("f", now=299), "decoy")

    def test_a_milder_or_shorter_flag_never_replaces_a_stronger_one(self):
        # Otherwise a sender could trip a mild limit on purpose to lift its own block.
        store = self.make()
        store.flag("f", 300, "block|decoy", now=0)
        store.flag("f", 3600, "challenge|burst", now=0)
        self.assertEqual(store.flag_reason("f", now=1), "block|decoy")
        store.flag("f", 60, "block|probe-limit", now=0)
        self.assertEqual(store.flag_reason("f", now=1), "block|decoy")
        store.flag("f", 600, "block|probe-limit", now=0)
        self.assertEqual(store.flag_reason("f", now=1), "block|probe-limit")
        store.flag("g", 300, "challenge|burst", now=0)
        store.flag("g", 10, "block|decoy", now=0)
        self.assertEqual(store.flag_reason("g", now=1), "block|decoy")
        # A challenge a pass can't lift outranks one it can.
        store.flag("h", 300, "challenge|account-spread", now=0)
        store.flag("h", 3600, "challenge|decoy|passable", now=0)
        self.assertEqual(store.flag_reason("h", now=1), "challenge|account-spread")
        store.flag("i", 300, "challenge|decoy|passable", now=0)
        store.flag("i", 10, "challenge|account-spread", now=0)
        self.assertEqual(store.flag_reason("i", now=1), "challenge|account-spread")


class MemoryStoreTests(StoreContract, unittest.TestCase):
    def make(self):
        return MemoryStore()

    def test_flag_gone_after_its_time(self):
        store = self.make()
        store.flag("f", 300, "decoy", now=0)
        self.assertIsNone(store.flag_reason("f", now=301))

    def test_key_cap(self):
        store = MemoryStore(max_keys=3)
        for i in range(5):
            store.hit(f"k{i}", 60, now=0)
        self.assertEqual(store.count("k0", 60, now=1), 0)
        self.assertEqual(store.count("k4", 60, now=1), 1)

    def test_a_count_does_not_read_every_hit_of_a_flood(self):
        class Times(deque):
            reads = 0

            def __getitem__(self, i):
                Times.reads += 1
                return super().__getitem__(i)

            def __iter__(self):
                raise AssertionError("read every hit")

        store = self.make()
        store._hits.set("k", Times(i / 1000 for i in range(100_000)))
        self.assertEqual([store.count("k", window, now=100) for window in (0, 40, 60, 1000)],
                         [0, 39_999, 59_999, 100_000])
        self.assertLess(Times.reads, 100)

    def test_a_clock_that_steps_back_counts_as_in_javascript(self):
        # Hits out of order can leave the count a little early or late. clients/js/test/stores.test.js expects the same.
        store = self.make()
        self.assertEqual([store.hit("k", 60, now) for now in (100, 200, 150, 170)], [1, 1, 2, 3])
        self.assertEqual([store.count("k", 60, now) for now in (205, 215, 235)], [3, 1, 0])


class RedisStoreTests(StoreContract, unittest.TestCase):
    def make(self):
        self.fake = FakeRedis()
        return RedisStore(self.fake)

    def test_keys_are_prefixed_and_expire(self):
        store = self.make()
        store.hit("k", 60, now=0)
        store.flag("f", 300, "decoy", now=0)
        self.assertTrue(all(k.startswith("oluso:") for k in self.fake.ttls))
        self.assertEqual(self.fake.ttls["oluso:f"], 300)


class SQLiteStoreTests(StoreContract, unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "oluso.db")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def make(self):
        return SQLiteStore(self.path)

    def test_two_processes_on_one_file_share_counts_and_flags(self):
        a, b = SQLiteStore(self.path), SQLiteStore(self.path)
        a.hit("k", 60, now=1000)
        self.assertEqual(b.hit("k", 60, now=1001), 2)
        a.add_member("ips", "1.1.1.1", 600, now=0)
        self.assertEqual(b.add_member("ips", "2.2.2.2", 600, now=1), 2)
        a.flag("f", 300, "block|decoy", now=0)
        self.assertEqual(b.flag_reasons(["f", "g"], now=1), ["block|decoy", None])
        self.assertIsNone(b.flag_reason("f", now=301))

    def test_separate_processes_writing_at_once_lose_no_counts(self):
        script = ("import sys; from oluso.store import SQLiteStore; s = SQLiteStore(sys.argv[1])\n"
                  "for i in range(50): s.hit('k', 600, now=1000 + i * 0.01)")
        workers = [subprocess.Popen([sys.executable, "-c", script, self.path], cwd=ROOT) for _ in range(4)]
        self.assertEqual([w.wait(timeout=30) for w in workers], [0, 0, 0, 0])
        self.assertEqual(SQLiteStore(self.path).count("k", 600, now=1001), 200)
        self.assertEqual(oct(os.stat(self.path).st_mode & 0o777), "0o600")

    def test_old_rows_are_swept(self):
        store = SQLiteStore(self.path)
        for i in range(store.SWEEP_EVERY + 1):
            store.hit(f"once-{i}", 60, now=i * 0.001)
        store.hit("late", 60, now=10_000)
        rows = store._db().execute("SELECT COUNT(*) FROM hits").fetchone()[0]
        self.assertLess(rows, 10)


class RespClient:
    """Enough of redis-py's calls, over the Redis wire protocol, to run RedisStore against a real server."""

    def __init__(self, port):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=2)
        self.reader = self.sock.makefile("rb")

    def close(self):
        self.reader.close()
        self.sock.close()

    def call(self, *args):
        parts = [b"*%d\r\n" % len(args)]
        for arg in args:
            data = arg if isinstance(arg, bytes) else str(arg).encode()
            parts.append(b"$%d\r\n%s\r\n" % (len(data), data))
        self.sock.sendall(b"".join(parts))
        return self._read()

    def _read(self):
        line = self.reader.readline()
        kind, rest = line[:1], line[1:-2]
        if kind == b"-":
            raise RuntimeError(rest.decode())
        if kind == b"+":
            return rest.decode()
        if kind == b":":
            return int(rest)
        if kind == b"$":
            return None if int(rest) < 0 else self.reader.read(int(rest) + 2)[:-2]
        return None if int(rest) < 0 else [self._read() for _ in range(int(rest))]

    def pipeline(self, transaction=False):
        return FakePipeline(self)

    def zadd(self, key, mapping):
        return self.call("ZADD", key, *[x for member, score in mapping.items() for x in (score, member)])

    def zremrangebyscore(self, key, low, high):
        return self.call("ZREMRANGEBYSCORE", key, low, high)

    def zcard(self, key):
        return self.call("ZCARD", key)

    def zrangebyscore(self, key, low, high):
        return self.call("ZRANGEBYSCORE", key, low, high)

    def expire(self, key, seconds):
        return self.call("EXPIRE", key, seconds)

    def zcount(self, key, low, high):
        return self.call("ZCOUNT", key, low, high)

    def mget(self, keys):
        return self.call("MGET", *keys)

    def eval(self, script, numkeys, *args):
        return self.call("EVAL", script, numkeys, *args)


@unittest.skipUnless(shutil.which("redis-server"), "redis-server isn't installed")
class RealRedisStoreTests(StoreContract, unittest.TestCase):
    """The same contract against a throwaway Redis on a loopback port, when one can be started."""

    @classmethod
    def setUpClass(cls):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            cls.port = probe.getsockname()[1]
        cls.dir = tempfile.mkdtemp()
        cls.server = subprocess.Popen(
            ["redis-server", "--port", str(cls.port), "--bind", "127.0.0.1", "--save", "", "--appendonly", "no",
             "--dir", cls.dir], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                cls.client = RespClient(cls.port)
                return
            except OSError:
                time.sleep(0.02)
        cls.tearDownClass()
        raise unittest.SkipTest("redis-server didn't start")

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, "client", None):
            cls.client.close()
        cls.server.terminate()
        cls.server.wait(timeout=5)
        shutil.rmtree(cls.dir, ignore_errors=True)

    def make(self):
        self.client.call("FLUSHDB")
        return RedisStore(self.client)

    def test_a_shorter_window_never_shortens_a_key_s_life(self):
        store = self.make()
        now = time.time()
        store.add_member("caught", "decoy", 3600, now=now)
        store.add_member("caught", "probe", 60, now=now)
        store.hit("hits", 3600, now=now)
        store.hit("hits", 60, now=now)
        self.assertGreater(self.client.call("TTL", "oluso:caught"), 3000)
        self.assertGreater(self.client.call("TTL", "oluso:hits"), 3000)


class TrustTests(unittest.TestCase):
    rp = rulepack()

    def tier(self, account):
        return trust_tier(account, self.rp)

    def test_no_account(self):
        self.assertEqual(self.tier(None), 0)

    def test_new_account(self):
        self.assertEqual(self.tier(Account(email="ada@gmail.com")), 1)

    def test_verified_email(self):
        self.assertEqual(self.tier(Account(email="ada@gmail.com", email_verified=True)), 2)

    def test_verified_disposable_inbox_stays_at_one(self):
        # Dec 14: attacker sign-ups on euploading.com and example.com inboxes.
        self.assertEqual(self.tier(Account(email="x@euploading.com", email_verified=True, phone_verified=True)), 1)
        self.assertEqual(self.tier(Account(email="x@mail.euploading.com", email_verified=True)), 1)

    def test_two_contacts(self):
        self.assertEqual(self.tier(Account(email="ada@gmail.com", email_verified=True, phone_verified=True)), 3)

    def test_identity_payment_or_approval(self):
        for kwargs in ({"identity_verified": True}, {"payment_verified": True}, {"approved": True}):
            self.assertEqual(self.tier(Account(email="ada@gmail.com", **kwargs)), 4, kwargs)

    def test_established(self):
        self.assertEqual(self.tier(Account(email="ada@gmail.com", identity_verified=True, age_days=30)), 5)

    def test_approval_lifts_a_disposable_cap(self):
        self.assertEqual(self.tier(Account(email="qa@example.com", approved=True)), 4)


if __name__ == "__main__":
    unittest.main()
