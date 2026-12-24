"""Plays a scenario through the Python engine and writes down what the engine did.

A scenario is a vector without its expected results: engines, and steps that each name an engine, a time, and one
action. play() returns the same scenario with the results filled in. README.md describes the format.
"""
from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import io
import json
import logging
import os
import re
import tempfile
import urllib.error
import urllib.parse
from typing import Dict, List, Optional
from unittest import mock

from oluso import providers
from oluso.challenge import leading_zero_bits, solve
from oluso.contrib.common import Runtime
from oluso.engine import Decision, Engine
from oluso.policy import PolicyError, load_policy
from oluso.request import Request
from oluso.rulepack import RulepackError, load_rulepack
from oluso.store import MemoryStore
from oluso.trust import Account

NOW = 1_800_000_000  # 2027-01-15, the clock wherever a scenario doesn't care
# What a decision holds when its step leaves the field out.
QUIET = {"verdict": "allow", "enforced": True, "score": 0, "signals": [], "limits": [], "trust": None,
         "action": "default", "kind": "human", "target_hash": "", "notes": [], "passable": False, "key_hashes": {},
         "shadow_rules": [], "sent": False}
LABELS = ("policy", "rulepack", "rulepack_digest")
_REF = re.compile(r"\{\{(\w+)(?:\.(\w+))?\}\}")
_REFERENCE = re.compile(r"ol_[0-9a-f]{12}")
# Settings that the environment could fill in, so a developer's own variables can't change a vector.
CLEAN_ENV = {k: v for k, v in os.environ.items() if not k.startswith("OLUSO_")}


class StoreDown(ConnectionError):
    """What a store raises in a step marked store_down."""


class Recorder:
    """A MemoryStore that writes down each write."""

    def __init__(self):
        self.inner = MemoryStore()
        self.writes: List[list] = []
        self.down = False

    def __getattr__(self, name):
        method = getattr(self.inner, name)

        def call(*args):
            if self.down:
                raise StoreDown("the store is down")
            if name == "hit":
                self.writes.append(["hit", args[0], args[1]])
            elif name == "add_member":
                self.writes.append(["add", args[0], args[1], args[2]])
            elif name == "flag":
                self.writes.append(["flag", args[0], args[1], args[2]])
            return method(*args)
        return call


class _Reply:
    """What urllib's opener returns for a 200."""

    def __init__(self, status: int, body: str):
        self.status, self._raw = status, io.BytesIO(body.encode())

    def read(self, size: int = -1) -> bytes:
        return self._raw.read(size)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def almost(token: str, difficulty: int) -> str:
    """A well-formed answer that is wrong."""
    n = 0
    while leading_zero_bits(hashlib.sha256(f"{token}:{n}".encode()).digest()) >= difficulty:
        n += 1
    return str(n)


class Player:
    def __init__(self, scenario: dict, folder: str):
        self.now = [NOW]
        self.folder = folder
        self.saved: Dict[str, Dict[str, str]] = {}  # tokens and passes, by the names steps give them
        self.names: Dict[str, str] = {}  # the random parts of those, and what to write in their place
        self.decisions: Dict[int, tuple] = {}
        self.stores: Dict[int, Recorder] = {}
        self.events: List[dict] = []
        self.engines, self.runtimes, self.recorders, self.labels = [], [], [], []
        for index, spec in enumerate(scenario["engines"]):
            store = self.stores.setdefault(spec.get("store", index), Recorder())
            self.recorders.append(store)
            runtime = None
            if "settings" in spec:
                runtime = self._runtime(index, spec)
                runtime.engine.store.inner = store
                runtime.engine.sink = self.events.append
                engine = runtime.engine
            else:
                options = {k: (v.encode() if k in ("target_salt", "challenge_secret") else v)
                           for k, v in spec.get("options", {}).items()}
                engine = Engine(load_policy(spec["policy"]), load_rulepack(spec.get("rulepack")), store=store,
                                sink=self.events.append, clock=lambda: self.now[0], **options)
            self.engines.append(engine)
            self.runtimes.append(runtime)
            self.labels.append({"policy": engine.policy.version, "rulepack": engine.rulepack.label,
                                "rulepack_digest": engine.rulepack.digest})

    def _runtime(self, index: int, spec: dict) -> Runtime:
        settings = dict(spec["settings"], LOG_EVENTS=False)
        for name, key in (("POLICY", "policy"), ("RULEPACK", "rulepack")):
            if spec.get(key) is not None:
                settings[name] = os.path.join(self.folder, f"{index}-{key}.json")
                with open(settings[name], "w", encoding="utf-8") as fh:
                    json.dump(spec[key], fh)
        with mock.patch.dict(os.environ, CLEAN_ENV, clear=True):
            return Runtime(settings, clock=lambda: self.now[0])

    # Text that stands for something random

    def fill(self, value):
        """value with {{name}} replaced by the token, pass, or cdata of that name."""
        if isinstance(value, str):
            return _REF.sub(lambda m: self.saved[m.group(1)][m.group(2) or "value"], value)
        if isinstance(value, list):
            return [self.fill(v) for v in value]
        if isinstance(value, dict):
            return {k: self.fill(v) for k, v in value.items()}
        return value

    def save(self, name: Optional[str], value: Optional[str], cdata: str = "") -> None:
        if not name or value is None:
            return
        parts = value.split(".")
        nonce, run = (parts[4], parts[5]) if len(parts) == 7 else (parts[3], parts[4])
        self.saved[name] = {"value": value, "cdata": cdata}
        for text, label in ((value, name), (cdata, f"{name}.cdata"), (nonce, f"{name}.nonce"), (run, f"{name}.run")):
            if text:
                self.names.setdefault(text, "{{" + label + "}}")

    def plain(self, value):
        """value with everything random replaced by its name."""
        if isinstance(value, str):
            for text, label in sorted(self.names.items(), key=lambda item: -len(item[0])):  # a token before its parts
                value = value.replace(text, label)
            return _REFERENCE.sub("{{reference}}", value)
        if isinstance(value, (list, tuple)):
            return [self.plain(v) for v in value]
        if isinstance(value, dict):
            return {k: self.plain(v) for k, v in value.items()}
        return value

    # Steps

    def request(self, given: dict, at) -> Request:
        given = self.fill(given)
        options = {"ts": at, **given.get("options", {})}
        headers = given.get("headers", {})
        headers = headers if isinstance(headers, dict) else [tuple(pair) for pair in headers]
        return Request.build(given.get("method", "GET"), given.get("host", "app.example.com"), given["path"],
                             headers, **options)

    def step(self, index: int, step: dict) -> dict:
        which = step.get("engine", 0)
        self.now[0] = step["at"]
        store = self.recorders[which]
        store.writes, store.down, self.events[:] = [], bool(step.get("store_down")), []
        found = getattr(self, "do_" + step["do"])(index, step, self.engines[which], self.runtimes[which])
        out = {k: v for k, v in step.items() if k not in ("expect", "writes")}
        if found is not None:
            out["expect"] = self.plain(found)
        if store.writes:
            out["writes"] = self.plain(store.writes)
        return out

    def _decision(self, step: dict, which: int, req: Request, decision: Decision) -> dict:
        data = {f.name: getattr(decision, f.name) for f in dataclasses.fields(decision)
                if f.name not in ("reference", "ts")}
        data["signals"] = [[s.key, s.weight, s.reason] + ([True] if s.hard else []) for s in decision.signals]
        data["sent"] = bool(self.events)
        if self.events and self.events != [decision.event(req)]:
            raise AssertionError("the sink got something other than the decision's event")
        found = {k: v for k, v in data.items()
                 if not (k in QUIET and QUIET[k] == v) and not (k in LABELS and self.labels[which][k] == v)}
        if step.get("event"):
            found["event"] = {k: v for k, v in decision.event(req).items() if k != "reference"}
        return found

    def do_decide(self, index, step, engine, runtime):
        req = self.request(step["request"], step["at"])
        account = Account(**step["account"]) if step.get("account") is not None else None
        decision = engine.decide(req, action=step.get("action"), target=step.get("target"), account=account,
                                 keys=step.get("keys"))
        self.decisions[index] = (req, decision)
        found = self._decision(step, step.get("engine", 0), req, decision)
        if step.get("needs_account"):
            found["needs_account"] = engine.needs_account(req)
        return found

    def do_record(self, index, step, engine, runtime):
        req, decision = self.decisions[step["of"]]
        if "request" in step:
            req = self.request(step["request"], step["at"])
        target = runtime.record if runtime else engine.record_outcome
        try:
            target(req, decision, step["status"], step.get("outcome"), keys=step.get("keys"))
        except ValueError:
            return {"refused": True}
        return None

    def do_issue(self, index, step, engine, runtime):
        challenge = engine.issue_challenge(self.request(step["request"], step["at"]))
        if challenge is None:
            return {"challenge": None}
        self.save(step.get("save", f"unnamed{index}"), challenge["token"], challenge.get("provider", {}).get("cdata",
            ""))
        return {"challenge": challenge}

    def _answer(self, step: dict):
        answer = step.get("answer")
        if isinstance(answer, dict):  # {"solve": bits} or {"wrong": bits}
            (kind, bits), = answer.items()
            return (solve if kind == "solve" else almost)(self.fill(step["token"]), bits)
        return answer

    def do_submit(self, index, step, engine, runtime):
        calls: list = []
        with self._provider(step, calls):
            value = engine.submit_challenge(self.request(step["request"], step["at"]), self.fill(step["token"]),
                                            answer=self._answer(step), provider_token=step.get("provider_token"))
        self.save(step.get("save"), value)
        return {"pass": value is not None, **({"calls": calls} if "reply" in step or calls else {})}

    @contextlib.contextmanager
    def _provider(self, step: dict, calls: list):
        """Answers the engine's call to a provider with the step's reply."""
        def opened(call, timeout=None):
            calls.append({"url": call.full_url, "method": call.get_method(),
                          "headers": {k.lower(): v for k, v in call.header_items()},
                          "form": [list(p) for p in urllib.parse.parse_qsl(call.data.decode(),
                              keep_blank_values=True)]})
            reply = self.fill(step["reply"])
            if reply == "unreachable":
                raise urllib.error.URLError(ConnectionRefusedError())
            if reply["status"] != 200:
                raise urllib.error.HTTPError(call.full_url, reply["status"], "", {},
                                             io.BytesIO(reply["body"].encode()))
            return _Reply(200, reply["body"])
        with mock.patch.object(providers._opener, "open", opened):
            yield

    # The Runtime, which every adapter uses

    def _runtime_request(self, step: dict, runtime: Runtime) -> Request:
        given = self.fill(step["call"])
        return runtime.request(given.get("method", "GET"), given.get("host", "app.example.com"), given["path"],
                               given.get("query", ""), [tuple(p) for p in given.get("headers", [])], given["remote"],
                               **given.get("options", {}))

    def _sent(self, answer, save: str) -> dict:
        headers = [[k, v] for k, v in answer.headers]
        if not dict(answer.headers)["Content-Type"].startswith("application/json"):
            # The page and its policy hold a random nonce, and the page's text isn't part of the contract.
            return {"status": answer.status, "headers": [[k, v] for k, v in headers if k != "Content-Security-Policy"],
                    "page": True}
        body = json.loads(answer.body)
        challenge = body.get("challenge")
        if challenge:
            self.save(save, challenge["token"], challenge.get("provider", {}).get("cdata", ""))
        for name, value in headers:
            if name == "Set-Cookie":
                self.save(save, value.split(";")[0].partition("=")[2])
        return {"status": answer.status, "headers": headers, "json": body}

    def do_handle(self, index, step, engine, runtime):
        """What an adapter does with a request: read it, judge it, and answer when it stops here."""
        req = self._runtime_request(step, runtime)
        found = {"request": {k: getattr(req, k) for k in ("method", "host", "path", "query", "ip", "country", "asn",
                                                          "scheme", "body_complete", "fragment")}}
        if step.get("headers_read"):
            found["request"]["headers"] = dict(req.headers)
        found["is_challenge_path"] = runtime.is_challenge_path(req)
        if found["is_challenge_path"]:
            data = json.loads(req.body) if req.body else {}
            if isinstance(data.get("answer"), dict):
                (kind, bits), = data["answer"].items()
                data["answer"] = (solve if kind == "solve" else almost)(data["token"], bits)
                req = dataclasses.replace(req, body=json.dumps(data))
            calls: list = []
            with self._provider(step, calls):
                found["answer"] = self._sent(runtime.challenge_endpoint(req, step.get("prefix", "")), step.get("save",
                    f"unnamed{index}"))
            if calls:
                found["calls"] = calls
            return found
        found["target"], found["keys"] = runtime.target(req), runtime.keys(req)
        account = Account(**step["account"]) if step.get("account") is not None else None
        decision = runtime.check(req, target=found["target"], account=account, action=step.get("action"),
                                 keys=found["keys"])
        self.decisions[index] = (req, decision)
        found["decision"] = decision and self._decision(step, step.get("engine", 0), req, decision)
        if decision is not None and decision.blocked:
            found["answer"] = self._sent(runtime.answer(decision, req, step.get("prefix", "")), step.get("save",
                f"unnamed{index}"))
        return found

    def do_take_outcome(self, index, step, engine, runtime):
        outcome, kept = runtime.take_outcome([tuple(p) for p in step["headers"]])
        return {"outcome": outcome, "headers": [list(p) for p in kept]}

    def do_swap(self, index, step, engine, runtime):
        try:
            engine.swap(rulepack=load_rulepack(step["rulepack"]) if "rulepack" in step else None,
                        policy=load_policy(step["policy"]) if "policy" in step else None)
        except PolicyError:
            return {"refused": True}
        self.labels[step.get("engine", 0)] = found = {
            "policy": engine.policy.version, "rulepack": engine.rulepack.label,
            "rulepack_digest": engine.rulepack.digest}
        return found


def play(scenario: dict) -> dict:
    """The scenario with what the Python engine did in every step."""
    logging.disable(logging.CRITICAL)
    try:
        with tempfile.TemporaryDirectory() as folder:
            player = Player(scenario, folder)
            engines = [dict(spec, labels=dict(labels)) for spec, labels in zip(scenario["engines"], player.labels)]
            steps = [player.step(i, step) for i, step in enumerate(scenario["steps"])]
    finally:
        logging.disable(logging.NOTSET)
    return {"name": scenario["name"], "about": scenario["about"], "engines": engines, "steps": steps}


def loads(kind: str, data) -> dict:
    """Whether Python accepts a policy or a rule pack, and what a rule pack that it accepts is called."""
    try:
        made = load_policy(data) if kind == "policy" else load_rulepack(data)
    except (PolicyError, RulepackError):
        return {"accepted": False}
    return {"accepted": True,
        **({"rulepack": made.label, "rulepack_digest": made.digest} if kind == "rulepack" else {})}
