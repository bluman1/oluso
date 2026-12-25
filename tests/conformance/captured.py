"""Scenarios taken from the engine's own tests.

Each test runs once with the engine watched, and what the test asked of it becomes a scenario: the policies, the rule
packs, and every request, in order. The results aren't taken from here. record.play() replays the inputs through a clean
engine, so a test that patches part of Oluso still gives a true vector. Senders with addresses outside the
documentation ranges move into them first. A new test in one of these files becomes a
vector for the JavaScript engine with no further work.
"""
from __future__ import annotations

import contextlib
import copy
import importlib.util
import ipaddress
import json
import logging
import math
import os
import re
import threading
import time
import unittest
from typing import Dict, List
from unittest import mock

import oluso
from oluso import policy as policy_module, rulepack as rulepack_module, signals as signals_module
from oluso.engine import Engine
from oluso.request import Request

from .record import CLEAN_ENV, NOW

TESTS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODULES = ("engine", "policy_features", "vocabulary", "attack_signals", "automated_threats", "detectors", "evasion",
           "sql_injection", "signals", "fragments", "crawlers", "rules", "rule_layers", "agent_harness")
BARE = {"version": "bare", "mode": "enforce"}  # judges a request that a test gave straight to request_signals
MAX_SAFE = 2 ** 53 - 1  # past this, JSON numbers lose digits in JavaScript
MAX_CAPTURED = 256 * 1024  # characters of a request body or query kept in a vector; the JS timing tests cover more


class Unusable(Exception):
    """The input can't be written as JSON that Python and JavaScript read alike."""


def _portable(value):
    """A copy of value as JSON holds it, or Unusable."""
    if value is None or isinstance(value, (str, bool)):
        if isinstance(value, str):
            try:
                value.encode()
            except UnicodeEncodeError:
                raise Unusable("text with half of a surrogate pair")
        return value
    if isinstance(value, int):
        if abs(value) > MAX_SAFE:
            raise Unusable("a number JavaScript rounds")
        return int(value)
    if isinstance(value, float):
        if not math.isfinite(value) or value.is_integer():
            raise Unusable("a float JavaScript reads as a whole number")
        return value
    if isinstance(value, (list, tuple)):
        return [_portable(v) for v in value]
    if isinstance(value, dict) and all(isinstance(k, str) for k in value):
        return {k: _portable(v) for k, v in value.items()}
    raise Unusable(f"a {type(value).__name__}")


def _seconds(value: float):
    return int(value) if float(value).is_integer() else value


DOCUMENTATION = tuple(ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"))
# Real mail domains and a real calling code in the tests, and what stands for each: a domain anyone can use, one the
# default pack lists as disposable, and a code that no country has.
STAND_INS = (("@gmail.com", "@mail.example.info"), ("@euploading.com", "@example.com"), ("@b.com", "@example.com"),
             ("+882", "+999"))


def _ours(address, crawlers) -> bool:
    """True for an address that can stay: reserved for documentation or private, or published by a crawler's owner, as
    in the pack the test uses."""
    return (not address.is_global or any(address.version == n.version and address in n for n in DOCUMENTATION)
            or any(crawler.covers(address) for crawler in crawlers))


def _fictional(scenario: dict, crawlers) -> dict:
    """The scenario with its senders moved to addresses reserved for documentation. Addresses that shared a /24, or a
    /48 of IPv6, still do."""
    senders = {step["request"].get("options", {}).get("ip") or "" for step in scenario["steps"] if "request" in step}
    known, moved = {}, {}
    for text in senders:
        try:
            address = ipaddress.ip_address(text.strip())
        except ValueError:
            continue
        known[text] = getattr(address, "ipv4_mapped", None) or address
    used = {ipaddress.ip_network((a, 24 if a.version == 4 else 48), strict=False) for a in known.values()}
    free = [n for n in DOCUMENTATION[:3] if n not in used]
    fresh = (n for n in DOCUMENTATION[3].subnets(new_prefix=48) if n not in used)
    blocks: dict = {}
    for text, address in sorted(known.items()):
        if _ours(address, crawlers):
            continue
        bits = 8 if address.version == 4 else 80
        block = int(address) >> bits
        if (address.version, block) not in blocks:
            blocks[address.version, block] = free.pop(0) if address.version == 4 and free else next(fresh)
        base = blocks[address.version, block]
        # In IPv6 a sender is a /64, so what told two IPv4 hosts apart goes in the /64.
        host = int(address) & ((1 << bits) - 1)
        moved[text] = str(base[host << 64 if base.version == 6 and address.version == 4 else host])
    pattern = re.compile("|".join(rf"(?<![\w.:]){re.escape(text)}(?![\w:]|\.\w)" for text in sorted(
        moved, key=len, reverse=True))) if moved else None

    def full(value):
        if isinstance(value, str):
            for real, stand_in in STAND_INS:
                value = value.replace(real, stand_in)
            return pattern.sub(lambda m: moved[m.group()], value) if pattern else value
        if isinstance(value, list):
            return [full(v) for v in value]
        return {k: full(v) for k, v in value.items()} if isinstance(value, dict) else value
    return full(scenario)


class Watcher:
    """Notes what the tests build and ask."""

    def __init__(self):
        self.sources: Dict[int, tuple] = {}  # id of a policy, rule pack, or request: (it, what it was built from)
        self.engines: Dict[tuple, dict] = {}
        self.skipped: Dict[str, int] = {}
        self.deciding = False
        self.start()

    def start(self) -> None:
        """Begin a new scenario."""
        self.specs: List[dict] = []
        self.steps: List[dict] = []
        self.engines, self.stores, self.decisions, self.held = {}, {}, {}, []
        self.random = False  # whether the test did something that comes out differently each time

    def keep(self, made, source) -> None:
        self.sources[id(made)] = (made, source)

    def source(self, made):
        if id(made) not in self.sources:
            raise Unusable(f"a {type(made).__name__} changed after it was built")
        return self.sources[id(made)][1]

    def engine(self, engine: Engine) -> int:
        # A test may swap an engine's policy, so the policy and the pack are part of which engine this is.
        key = (id(engine), id(engine.policy), id(engine.rulepack))
        if key not in self.engines:
            spec = {"policy": _portable(self.source(engine.policy))}
            pack = self.source(engine.rulepack)
            if pack is not None:
                spec["rulepack"] = _portable(pack)
            spec["store"] = self.stores.setdefault(id(engine.store), len(self.stores))
            if engine.target_salt:
                spec["options"] = {"target_salt": engine.target_salt.decode()}
            if engine.challenges is not None:
                spec.setdefault("options", {})["challenge_secret"] = "a test secret of 32 characters.."
            self.engines[key] = len(self.specs)
            self.specs.append(spec)
            self.held.append((engine, engine.policy, engine.rulepack))
        return self.engines[key]

    def request(self, req: Request) -> dict:
        if id(req) in self.sources:
            method, host, path, headers, options = self.sources[id(req)][1]
        else:  # changed with dataclasses.replace: written as it stands
            method, host, path, headers = req.method, req.host, req.path, dict(req.headers)
            options = {"query": req.query, "ip": req.ip, "country": req.country, "asn": req.asn, "body": req.body,
                       "ts": req.ts, "headers_complete": req.headers_complete, "scheme": req.scheme,
                       "body_complete": req.body_complete, "fragment": req.fragment}
        if max(len(str(options.get("body") or "")), len(str(options.get("query") or ""))) > MAX_CAPTURED:
            raise Unusable(f"a request over {MAX_CAPTURED // 1024} KB, which only the timing tests send")
        options = {k: (_seconds(v) if k == "ts" else v) for k, v in options.items() if not (k == "ts" and not v)}
        headers = dict(headers) if hasattr(headers, "items") else [list(pair) for pair in headers]
        found = {"method": method, "host": host, "path": path, "headers": headers, "options": options}
        return _portable({k: v for k, v in found.items() if not (k == "options" and not v)})

    def add(self, engine: Engine, step: dict, given: dict) -> None:
        now = NOW if engine.clock is time.time else _seconds(engine.clock())
        self.steps.append({"do": step.pop("do"), "engine": self.engine(engine), "at": now, **step,
                           **{k: _portable(v) for k, v in given.items() if v is not None}})

    @contextlib.contextmanager
    def note(self):
        try:
            yield
        except Unusable as exc:
            self.skipped[str(exc)] = self.skipped.get(str(exc), 0) + 1


@contextlib.contextmanager
def _watched(watcher: Watcher):
    build, decide, record = Request.build.__func__, Engine.decide, Engine.record_outcome
    load_policy, load_rulepack, judge = (policy_module.load_policy, rulepack_module.load_rulepack,
                                         signals_module.request_signals)
    packs, default_pack = rulepack_module.PACKS_DIR, os.path.abspath(rulepack_module.DEFAULT_PACK)

    def built(cls, method, host, path, headers=(), **kwargs):
        if not hasattr(headers, "items"):
            headers = list(headers)
        req = build(cls, method, host, path, headers, **kwargs)
        watcher.keep(req, (method, host, path, copy.copy(headers), dict(kwargs)))
        return req

    def decided(self, req, action=None, target=None, account=None, keys=None, not_actions=()):
        if threading.current_thread() is not threading.main_thread():
            watcher.random = True  # requests that race have no order to replay
        index = None
        with watcher.note():
            if not_actions:
                raise Unusable("actions a route mustn't give, which only the Python sidecar takes")
            step = {"do": "decide", "request": watcher.request(req)}
            if keys is not None:
                step["keys"] = _portable(dict(keys))
            watcher.add(self, step, {"action": action, "target": target, "account": account and {
                k: _seconds(v) if k == "age_days" else v for k, v in vars(account).items()}})
            index = len(watcher.steps) - 1
        watcher.deciding = True
        try:
            decision = decide(self, req, action=action, target=target, account=account, keys=keys,
                              **({"not_actions": not_actions} if not_actions else {}))
        finally:
            watcher.deciding = False
        if index is not None:
            watcher.decisions[id(decision)] = index
        watcher.held.append(decision)
        return decision

    def recorded(self, req, decision, status, outcome=None, keys=None):
        with watcher.note():
            if id(decision) not in watcher.decisions:
                raise Unusable("a decision the engine didn't make")
            of = watcher.decisions[id(decision)]
            step, request = {"do": "record", "of": of, "status": status}, watcher.request(req)
            if watcher.steps[of]["request"] != request:
                step["request"] = request
            watcher.add(self, step, {"outcome": outcome, "keys": dict(keys) if keys else None})
        return record(self, req, decision, status, outcome, keys)

    def loaded_policy(source):
        made = load_policy(source)
        if not isinstance(source, dict):
            with open(source, encoding="utf-8") as fh:
                source = json.load(fh)
        watcher.keep(made, copy.deepcopy(source))
        return made

    def loaded_rulepack(source=None):
        made = load_rulepack(source)
        if rulepack_module.PACKS_DIR != packs:  # a stand-in for the packs that ship, which only that test has
            return made
        if source is None or (isinstance(source, str) and os.path.abspath(source) == default_pack):
            watcher.keep(made, None)
            return made
        if isinstance(source, str) and rulepack_module.ships(source):
            return made  # the incident packs name real attackers' addresses
        if isinstance(source, str):
            with open(source, encoding="utf-8") as fh:
                source = json.load(fh)
            try:  # a pack that extends another by its path means nothing without the files
                if load_rulepack(source).digest != made.digest:
                    return made
            except rulepack_module.RulepackError:
                return made
        watcher.keep(made, copy.deepcopy(source))
        return made

    def judged(req, rp, weights=None, disabled=(), route_kind="human", forbidden_fields=(), **kwargs):
        if not watcher.deciding:
            with watcher.note():
                action = {k: v for k, v in (("weights", dict(weights or {})), ("disabled", sorted(disabled)),
                                            ("forbidden_fields", list(forbidden_fields)),
                                            ("fetches_urls", kwargs.get("fetches_urls"))) if v}
                source = dict(BARE, **({"actions": {"default": action}} if action else {}))
                if route_kind != "human" or kwargs.get("route_prefix"):
                    source["routes"] = [{"name": "tested", "path_prefix": kwargs.get("route_prefix") or "/",
                                         "kind": route_kind}]
                policy = load_policy(source)
                watcher.keep(policy, source)
                engine = Engine(policy, rp)
                # One address used for hundreds of unrelated requests would only ever meet its own flags.
                watcher.add(engine, {"do": "decide", "request": watcher.request(req)}, {})
        return judge(req, rp, weights or {}, disabled, route_kind, forbidden_fields, **kwargs)

    with mock.patch.multiple(Engine, decide=decided, record_outcome=recorded), \
            mock.patch.object(Request, "build", classmethod(built)), \
            mock.patch.object(policy_module, "load_policy", loaded_policy), \
            mock.patch.object(rulepack_module, "load_rulepack", loaded_rulepack), \
            mock.patch.multiple(oluso, load_policy=loaded_policy, load_rulepack=loaded_rulepack), \
            mock.patch.object(signals_module, "request_signals", judged), \
            mock.patch.object(Engine, "issue_challenge", _random(watcher, Engine.issue_challenge)), \
            mock.patch.object(Engine, "submit_challenge", _random(watcher, Engine.submit_challenge)):
        yield


def _random(watcher, method):
    """Tokens and passes are random, so a test that uses them can't be replayed. The challenge scenarios cover them."""
    def called(*args, **kwargs):
        watcher.random = True
        return method(*args, **kwargs)
    return called


def _fresh(name: str):
    """A test module loaded again under another name, so what it builds as it loads is seen too."""
    spec = importlib.util.spec_from_file_location(f"tests.captured_{name}", os.path.join(TESTS, f"test_{name}.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _each(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from _each(item)
        else:
            yield item


def scenarios(skipped: Dict[str, int] = None) -> Dict[str, List[dict]]:
    """The scenarios from each test file. skipped, when given, collects how many inputs couldn't be used, by reason."""
    watcher, found = Watcher(), {}
    logger = logging.getLogger("oluso")
    quiet, propagates = logging.NullHandler(), logger.propagate
    logger.addHandler(quiet)  # logging.disable would break the tests that read the log
    logger.propagate = False
    try:
        with _watched(watcher), mock.patch.dict(os.environ, CLEAN_ENV, clear=True):
            from tests import helpers
            helpers_loader = mock.patch.object(helpers, "load_rulepack", rulepack_module.load_rulepack)
            with helpers_loader:
                for name in MODULES:
                    group = found[name] = []
                    for test in _each(unittest.defaultTestLoader.loadTestsFromModule(_fresh(name))):
                        if "Django" in type(test).__name__:  # runs only where Django is installed
                            continue
                        watcher.start()
                        result = unittest.TestResult()
                        test.run(result)
                        if result.failures or result.errors:
                            problem = (result.failures + result.errors)[0][1]
                            raise RuntimeError(f"{test.id()} fails, so there's nothing to record:\n{problem}")
                        if watcher.random:
                            watcher.skipped["a test with tokens or threads"] = watcher.skipped.get(
                                "a test with tokens or threads", 0) + 1
                        elif watcher.steps:
                            about = (test.shortDescription() or test._testMethodName[5:].replace("_", " ")).strip()
                            crawlers = [c for held in watcher.held if isinstance(held, tuple)
                                        for c in held[2].verified_crawlers]
                            group.append(_fictional({
                                "name": f"{type(test).__name__}.{test._testMethodName}", "about": about,
                                "engines": watcher.specs, "steps": watcher.steps}, crawlers))
    finally:
        logger.removeHandler(quiet)
        logger.propagate = propagates
    if skipped is not None:
        skipped.update(watcher.skipped)
    return found
