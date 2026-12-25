"""Runs Oluso's Python tests and writes down every call they make to the engine, with its answer and the counters it
leaves, for the JavaScript engine to repeat (test/engine-python-suite.test.js).

    python clients/js/scripts/record-python-suite.py

Run it from the repository's root after changing the engine or its tests. The tests themselves hold no real data, so
neither does the recording.
"""
import dataclasses
import json
import os
import secrets
import sys
import threading
import unittest

import fixture  # before oluso: it clears this machine's OLUSO_* variables

os.chdir(fixture.ROOT)

import oluso.contrib.common  # noqa: E402  (loads every module that holds a reference to what's wrapped below)
import oluso.customize  # noqa: E402
import oluso.live  # noqa: E402
import oluso.replay  # noqa: E402, F401
from oluso import challenge, engine, policy, providers, rulepack, signals, store  # noqa: E402

REQUEST = ("method", "host", "path", "headers", "query", "ip", "country", "asn", "body", "ts", "headers_complete",
           "scheme", "body_complete", "fragment")
REQUEST_DEFAULTS = {"query": "", "ip": "", "country": "", "asn": None, "body": "", "ts": 0, "headers_complete": True,
                    "scheme": "", "body_complete": True, "fragment": False}
PACKS_DIR, DEFAULT_PACK = rulepack.PACKS_DIR, os.path.abspath(rulepack.DEFAULT_PACK)
BUILT_IN = {cls.name: cls for cls in providers.BUILT_IN}

out = {"requests": [], "policies": [], "packs": [], "refusals": [], "signals": [], "sessions": []}
interned = {}
kept = []  # objects known by id, kept alive so no other takes the id
policies, packs, stores = {}, {}, {}
state = threading.local()
current = ""


def intern(table, value):
    """Where a value is in one of out's lists, added when it's new."""
    text = json.dumps(value)
    key = (table, text)
    if key not in interned:
        interned[key] = len(out[table])
        out[table].append(json.loads(text))
    return interned[key]


def replace(old, new):
    for name, module in list(sys.modules.items()):
        if name.startswith("oluso"):
            for key, value in list(vars(module).items()):
                if value is old:
                    setattr(module, key, new)


def as_json(source):
    try:
        return json.dumps(source)
    except (TypeError, ValueError):
        return None


def request(req):
    fields = {name: getattr(req, name) for name in REQUEST}
    return intern("requests", {k: v for k, v in fields.items()
                               if k not in REQUEST_DEFAULTS or v != REQUEST_DEFAULTS[k]})


# Policies and rule packs: their source, by the object it became, and what a refused one was told

def record_loading():
    load_policy, parse_rulepack = policy.load_policy, rulepack.parse_rulepack

    def loaded_policy(source):
        text = as_json(dict(source)) if isinstance(source, dict) else None
        try:
            result = load_policy(source)
        except policy.PolicyError as error:
            if text is not None:
                intern("refusals", ["policy", text, str(error)])
            raise
        if text is None and not isinstance(source, dict):
            with open(source, encoding="utf-8") as fh:
                text = fh.read()
        if text is not None:
            kept.append(result)
            policies[id(result)] = intern("policies", text)
        return result

    def parsed_rulepack(data, path=None):
        text = as_json(data)
        try:
            result = parse_rulepack(data, path)
        except rulepack.RulepackError as error:
            if text is not None and path is None and rulepack.PACKS_DIR == PACKS_DIR:
                intern("refusals", ["rulepack", text, str(error)])
            raise
        on_disk = path is not None and path != DEFAULT_PACK and "extends" in data  # names a file the engine can't read
        if text is not None and not on_disk and rulepack.PACKS_DIR == PACKS_DIR:
            kept.append(result)
            packs[id(result)] = intern("packs", [None if path == DEFAULT_PACK else text, result.label, result.digest])
        return result

    replace(load_policy, loaded_policy)
    replace(parse_rulepack, parsed_rulepack)


# Sessions: every call that touches one store, in order

def session(given):
    """The recording for a memory store, or None. broken says why one can't be repeated from some call on."""
    inner = getattr(given, "inner", given)
    if type(inner) is not store.MemoryStore or not current:  # a class's setup runs between tests
        return None
    if id(inner) not in stores:
        kept.append(inner)
        stores[id(inner)] = {"test": current, "max_keys": inner.max_keys, "calls": [], "broken": None, "open": 0}
        out["sessions"].append((inner, stores[id(inner)]))
    return stores[id(inner)]


def plain(value):
    if isinstance(value, engine.Decision):
        fields = {f.name: getattr(value, f.name) for f in dataclasses.fields(value)}
        return {**fields, "signals": [s.as_dict() for s in value.signals]}
    return value


def about(challenges):
    """What it takes to make these challenges again, or None when they use a provider of a test's own."""
    if challenges is None:
        return None
    if any(type(p) is not BUILT_IN.get(name) for name, p in challenges.providers.items()):
        return False
    return {"secret": challenges.raw_secret.hex(), "provider_secrets": challenges._provider_secrets}


def describe(name, self, args, kwargs):
    """The call as JSON, or None when the JavaScript test couldn't make it."""
    def named(*names):
        return {**dict.fromkeys(names), **dict(zip(names, args)), **kwargs}

    if isinstance(self, challenge.Challenges):
        made = about(self)
        given = named("req", "site", "config", *{"solve": ("token", "answer"),
                                                "verify": ("token", "provider_token")}.get(name, ()))
        return made and {"on": "challenges", **made, **given, "req": request(given["req"]),
                         "config": dataclasses.asdict(given["config"])}
    where = policies.get(id(self.policy)), packs.get(id(self.rulepack)), about(self.challenges)
    if where[0] is None or where[1] is None or where[2] is False:
        return None
    call = {"on": "engine", "policy": where[0], "pack": where[1], "salt": self.target_salt.hex(), **(where[2] or {})}
    if name == "decide":
        given = named("req", "action", "target", "account", "keys")
        if given.pop("not_actions", None):  # only the Python sidecar takes them
            return None
        account = given["account"]
        if account is not None:
            if not dataclasses.is_dataclass(account):
                return None
            given["account"] = dataclasses.asdict(account)
    elif name == "record_outcome":
        given = named("req", "decision", "status", "outcome", "keys")
        if not isinstance(given["decision"], engine.Decision):
            return None
        given["decision"] = plain(given["decision"])
    else:
        given = named("req", *(("token", "answer", "provider_token") if name == "submit_challenge" else ()))
    return {**call, **{k: v for k, v in given.items() if v is not None}, "req": request(given["req"])}


def record_calls(cls, name):
    original = getattr(cls, name)

    def recorded(self, *args, **kwargs):
        into = session(self.store) if not getattr(state, "inside", False) else None
        if into is None or into["broken"]:
            return original(self, *args, **kwargs)
        call = describe(name, self, args, kwargs)
        if call is None:
            into["broken"] = f"{name} used something of the test's own"
            return original(self, *args, **kwargs)
        if into["open"]:
            into["broken"] = "calls at the same moment, in an order nothing repeats"
        into["open"] += 1
        clock, state.inside, state.random, state.vouched, now = self.clock, True, [], [], []
        inner = getattr(self, "challenges", None)

        def once():  # Python reads its clock again for a pass, and JavaScript reads it once
            if not now:
                now.append(clock())
            return now[0]

        self.clock = once
        if inner is not None:
            inner_clock, inner.clock = inner.clock, once
        try:
            result = original(self, *args, **kwargs)
            call["result"] = plain(result)
            return result
        except ValueError as error:
            call["error"] = str(error)
            raise
        except Exception:
            into["broken"] = f"{name} met a failure the test made"
            raise
        finally:
            into["open"] -= 1
            self.clock = clock
            if inner is not None:
                inner.clock = inner_clock
            call.update(call=name, now=now[0] if now else 0, random="".join(state.random))
            if state.vouched:
                call["vouched"] = state.vouched
            state.inside, state.random = False, None
            if secrets.token_hex is not record_random.wrapper:
                into["broken"] = f"{name} used randomness of the test's own"
            elif as_json(call) is None:
                into["broken"] = f"{name} took something JSON can't hold"
            elif not into["broken"]:
                into["calls"].append(json.loads(json.dumps(call)))

    setattr(cls, name, recorded)


def record_store(name):
    original = getattr(store.MemoryStore, name)

    def recorded(self, *args, **kwargs):
        result = original(self, *args, **kwargs)
        into = session(self) if not getattr(state, "inside", False) else None
        if into is not None and not into["broken"]:
            if kwargs:
                into["broken"] = "a store call with keywords"
            else:
                into["calls"].append({"on": "store", "call": name, "args": list(args), "result": result})
        return result

    setattr(store.MemoryStore, name, recorded)


def record_signals():
    original = signals.request_signals

    def recorded(req, rp, *args, **kwargs):
        result = original(req, rp, *args, **kwargs)
        if current and not getattr(state, "inside", False) and id(rp) in packs:
            names = ("weights", "disabled", "kind", "forbidden_fields", "route_prefix", "fetches_urls")
            options = {k: list(v) if isinstance(v, (set, frozenset, tuple)) else v
                       for k, v in {**dict(zip(names, args)), **kwargs}.items() if v is not None}
            if as_json(options) is not None and not any(s.key == "check_error" for s in result):
                intern("signals", [request(req), packs[id(rp)], options, [s.as_dict() for s in result]])
        return result

    replace(original, recorded)


def record_random():
    original = secrets.token_hex

    def recorded(size=32):
        value = original(size)
        if getattr(state, "random", None) is not None:
            state.random.append(value)
        return value

    secrets.token_hex = record_random.wrapper = recorded


def record_providers():
    init, vouched = challenge.Challenges.__init__, challenge.Challenges._vouched

    def with_secret(self, secret, *args, **kwargs):
        init(self, secret, *args, **kwargs)
        self.raw_secret = secret

    def answered(self, *args):
        result = vouched(self, *args)
        state.vouched.append(result)
        return result

    challenge.Challenges.__init__, challenge.Challenges._vouched = with_secret, answered


class Result(unittest.TextTestResult):
    def startTest(self, test):
        global current
        current = test.id().removeprefix("tests.")
        super().startTest(test)

    def stopTest(self, test):
        global current
        super().stopTest(test)
        current = ""


def table(given):
    return [[[key, list(value.items()) if isinstance(value, dict) else list(value)] for key, value in part.items()]
            for part in (given.probation, given.protected)]


def main():
    record_loading()
    record_signals()
    record_random()
    record_providers()
    for name in ("decide", "record_outcome", "needs_account", "issue_challenge", "submit_challenge"):
        record_calls(engine.Engine, name)
    for name in ("issue", "solve", "verify", "redeem"):
        record_calls(challenge.Challenges, name)
    for name in ("hit", "count", "add_member", "members", "member_names", "flag", "flag_reason"):
        record_store(name)
    runner = unittest.TextTestRunner(resultclass=Result, verbosity=0)
    result = runner.run(unittest.defaultTestLoader.discover("tests", top_level_dir="."))
    sessions = []
    for inner, recording in out["sessions"]:
        del recording["open"]
        if recording["calls"]:
            if not recording["broken"]:
                recording["left"] = [table(t) for t in (inner._hits, inner._members, inner._flags)]
            sessions.append(recording)
    out["sessions"] = sessions
    if not result.wasSuccessful():
        sys.exit("not written: the Python tests must pass first")
    fixture.write(os.path.join(fixture.FIXTURES, "python-suite.json.gz"), out)
    broken = [s for s in sessions if s["broken"]]
    print(f"{sum(len(s['calls']) for s in sessions)} calls in {len(sessions)} sessions ({len(broken)} cut short), "
          f"{len(out['signals'])} checks, {len(out['refusals'])} refusals")
    for why in sorted({s["broken"] for s in broken}):
        print(f"  {sum(s['broken'] == why for s in broken)}: {why}")


if __name__ == "__main__":
    main()
