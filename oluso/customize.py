"""Tools for a business's own rules, written for a person or a coding agent to run.

    python -m oluso test --rulepack rulepack.json [--policy policy.json]
    python -m oluso contribute acme/my-rule --rulepack rulepack.json --out bundle [replay options]
    python -m oluso update --rulepack rulepack.json [--accept] [replay options]

None of this runs in the request path. docs/customizing.md is the reference.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import sys
import tempfile
from dataclasses import replace
from typing import Dict, Iterator, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, unquote_plus, urlencode

from .engine import Engine
from .policy import Policy, load_policy
from .replay import replay
from .request import Request
from .rulepack import Rulepack, load_rulepack, parse_rulepack, ships
from .rules import JOINS, Rule
from .store import MemoryStore
from .trust import Account

COMMUNITY = "oluso:community"
# An account of each trust tier, for examples that name one.
_ACCOUNTS = {1: Account(), 2: Account(email_verified=True), 3: Account(email_verified=True, phone_verified=True),
             4: Account(approved=True), 5: Account(approved=True, age_days=30)}
_CREDENTIAL = re.compile(r"cookie|auth|token|secret|session|passw|credential|signature|jwt|api-?_?key|csrf|xsrf", re.I)
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_PHONE = re.compile(r"(?<![\w.])\+?\(?\d(?:[\s().-]{0,2}\d){8,14}(?![\w.])")
# The one spelling Python's patterns have that the JavaScript engine can't read: it holds no list of character names.
_NAMED_CHARACTER = re.compile(r"(?<!\\)(?:\\\\)*\\N\{")
_ADDRESS = re.compile(r"(?<![\w.:])(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7})(?![\w:])", re.I)


class CustomizeError(ValueError):
    pass


def _count(n: int, thing: str) -> str:
    return f"{n} {thing}" + ("" if n == 1 else "s")


def leaves(when: Mapping) -> Iterator[Mapping]:
    """Every condition in a rule's when that names a field."""
    join = next((k for k in JOINS if k in when), None)
    if join is None:
        yield when
    else:
        for part in [when[join]] if join == "not" else when[join]:
            yield from leaves(part)


# Check

def warnings(policy: Policy, pack: Rulepack) -> List[str]:
    """Names in the rules and the policy that don't match each other. They load, and are usually typos."""
    out = []
    routes = {r.name for r in policy.routes} | {"default"}
    ids = {r.id for r in pack.ruleset.local + pack.ruleset.upstream}
    seen: Dict[str, str] = {}
    for rule in pack.rules:
        if rule.upstream:
            continue
        if rule.fingerprint in seen:
            out.append(f"rule {rule.id}: has the same conditions as {seen[rule.fingerprint]}, so a request that meets "
                       "them counts twice")
        seen.setdefault(rule.fingerprint, rule.id)
        for leaf in leaves(rule.data["when"]):
            field, value = leaf["field"], leaf.get("value")
            if leaf["op"] == "matches" and _NAMED_CHARACTER.search(value):
                out.append(f"rule {rule.id}: the pattern names a character with \\N{{...}}, which the JavaScript engine "
                           "can't read; write it as \\u and its four hex digits")
            if field in ("route", "action") and leaf["op"] in ("equals", "in"):
                known = routes if field == "route" else set(policy.actions) | {r.action for r in policy.routes}
                for name in value if isinstance(value, list) else [value]:
                    if name not in known:
                        out.append(f"rule {rule.id}: the policy has no {field} {name}")
            if field.startswith("key:"):
                key = field[4:]
                spec = policy.keys.get(key)
                if spec is None:
                    out.append(f"rule {rule.id}: the policy declares no key {key}, so this condition is never true")
                elif (spec.normalize == "digits" or spec.prefix_of) and leaf["op"] in (
                        "equals", "in", "prefix", "suffix", "contains"):
                    if not all(str(v).isdigit() for v in (value if isinstance(value, list) else [value])):
                        out.append(f"rule {rule.id}: key {key} holds only digits, so compare it with only digits")
    for name in pack.ruleset.overrides:
        if name not in ids:
            out.append(f"overrides.{name}: no rule has this id")
    for action in policy.actions.values():
        for name in dict.fromkeys((*action.weights, *action.disabled)):
            if "/" in name and name not in ids:
                where = f"actions.{action.name}: weights or disabled names {name}, and no rule has this id"
                if action.name == "default" or name not in (*policy.actions["default"].weights,
                                                            *policy.actions["default"].disabled):
                    out.append(where)
    return out


def rule_keys(pack: Rulepack) -> frozenset:
    return frozenset(f[4:] for r in pack.rules for f in r.fields if f.startswith("key:"))


def notes(pack: Rulepack) -> List[str]:
    """What an upstream version changed about which rules run."""
    rules = pack.ruleset
    out = [f"{d.upstream} and {d.local} are the same rule ({d.reason}); {d.local} runs"
           if d.upstream != d.local else f"{d.local} is both yours and upstream's (same id); yours runs"
           for d in rules.duplicates]
    for name, why in rules.pending.items():
        out.append(f"{name} {'is new' if why == 'new' else 'changed'} upstream and runs in shadow until you review it "
                   "with python -m oluso update")
    out += [f"{name} has a new weight or mode upstream; the one you reviewed stays until you review it again"
            for name in rules.held]
    return out


def summary(pack: Rulepack) -> str:
    shadow = sum(r.shadow for r in pack.rules)
    return f"rules: {len(pack.rules) - shadow} active, {shadow} in shadow, {len(pack.ruleset.off)} switched off"


def describe(pack: Rulepack) -> dict:
    rules = pack.ruleset
    return {
        "rules": [{"id": r.id, "version": r.version, "weight": r.weight, "mode": r.mode,
                   "source": "upstream" if r.upstream else "local", "fingerprint": r.fingerprint}
                  for r in pack.rules],
        "switched_off": list(rules.off),
        "duplicates": [{"upstream": d.upstream, "local": d.local, "runs": d.local, "reason": d.reason}
                       for d in rules.duplicates],
        "needs_review": [{"id": name, "why": why} for name, why in rules.pending.items()]
        + [{"id": name, "why": "settings"} for name in rules.held],
    }


# Init

def _reviewed(pack: Rulepack) -> dict:
    """The upstream section that says every upstream rule in use has been reviewed as it is now. A rule that one of
    the business's own stands in for is left out, so deleting the local copy doesn't switch on unread conditions."""
    rules = pack.ruleset
    twins = {d.upstream for d in rules.duplicates}
    return {"pack": rules.upstream_pack, "version": rules.upstream_version,
            "reviewed": {r.id: r.record for r in rules.upstream if r.id not in twins}}


def new_pack() -> dict:
    data = {"name": "my-business", "version": "1",
            "description": "This business's own rules, over the ones that ship with Oluso.", "extends": COMMUNITY}
    return {**data, "upstream": _reviewed(load_rulepack(data)), "overrides": {}, "rules": []}


# Test

def example_query(example: Mapping) -> str:
    """An example's whole query: what its path carries after ?, then its query, as text or as an object."""
    given = example.get("query", "")
    parts = (example.get("path", "/").partition("?")[2], given if isinstance(given, str) else urlencode(given))
    return "&".join(part for part in parts if part)


def example_request(example: Mapping) -> Request:
    headers = dict(example.get("headers", {}))
    body = example.get("body", "")
    if isinstance(body, Mapping):
        body = json.dumps(body)
        if "content-type" not in {str(k).lower() for k in headers}:
            headers["Content-Type"] = "application/json"
    return Request.build(example.get("method", "GET"), example.get("host", "example.com"),
                         example.get("path", "/").partition("?")[0], headers, query=example_query(example), body=body, ip=example.get("ip", ""), country=example.get("country", ""),
                         asn=example.get("asn"), scheme="https")


def _example_policy(rule: Rule, example: Mapping) -> Policy:
    """A policy with what the example names, for running it without the business's own."""
    keys = {f[4:] for f in rule.fields if f.startswith("key:")} | set(example.get("keys", {}))
    routes = []
    if example.get("route"):
        routes = [{"name": example["route"], "path_prefix": example.get("path", "/").partition("?")[0],
                   "action": example.get("action", "default")}]
    return load_policy({"version": "examples", "keys": {k: {} for k in keys}, "routes": routes})


def _run_example(pack: Rulepack, rule: Rule, kind: str, example: Mapping, policy: Optional[Policy]) -> Tuple[str, str]:
    """passed, failed, or skipped, and why."""
    judge = policy or _example_policy(rule, example)
    engine = Engine(judge, pack, store=MemoryStore())
    decision = engine.decide(example_request(example), action=example.get("action"), keys=example.get("keys", {}),
                             account=_ACCOUNTS.get(example.get("trust")))
    if decision.kind == "trusted":
        return "failed", "it comes from a trusted network in the policy, which skips every check"
    if example.get("route", decision.route) != decision.route:
        return "failed", f"the policy sends it to route {decision.route}, not {example['route']}"
    if rule.id in judge.action(decision.action).disabled:
        return "skipped", f"the policy switches the rule off for action {decision.action}"
    undeclared = sorted(set(example.get("keys", {})) - set(judge.keys))
    if undeclared:
        return "failed", f"the policy declares no key {', '.join(undeclared)}"
    fired = any(s.key == rule.id for s in decision.signals)
    if fired == (kind == "stops"):
        return "passed", ""
    return "failed", "the rule fired" if fired else "the rule didn't fire"


def run_examples(pack: Rulepack, policy: Optional[Policy] = None, only: Optional[str] = None) -> dict:
    """Every running rule's examples through the engine. Each example gets a fresh engine, so none affects another."""
    report = {"ok": True, "rules": 0, "passed": 0, "skipped": [], "failed": []}
    for rule in pack.rules:
        if only is not None and rule.id != only:
            continue
        report["rules"] += 1
        for kind in ("stops", "passes"):
            for i, example in enumerate(rule.examples(kind)):
                try:
                    result, why = _run_example(pack, rule, kind, example, policy)
                except ValueError as exc:  # a policy that can't be built from the example, such as a reserved key name
                    result, why = "failed", str(exc)
                if result == "passed":
                    report["passed"] += 1
                    continue
                report[result].append({"rule": rule.id, "example": f"{kind}[{i}]", "note": example.get("note", ""),
                                       "message": why})
    report["ok"] = not report["failed"]
    return report


def print_examples(report: dict, out=None) -> None:
    out = out or sys.stdout
    for result in ("failed", "skipped"):
        for item in report[result]:
            note = f" ({item['note']})" if item["note"] else ""
            print(f"{result} {item['rule']}: examples.{item['example']}{note}: {item['message']}", file=out)
    if not report["rules"]:
        print("no rules to test", file=out)
    else:
        print(f"{_count(report['passed'], 'example')} of {_count(report['rules'], 'rule')} passed"
              + "".join(f", {len(report[k])} {k}" for k in ("failed", "skipped") if report[k]), file=out)


def _write_json(data) -> None:
    json.dump(data, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")


def test_command(args) -> int:
    pack = load_rulepack(args.rulepack)
    report = run_examples(pack, load_policy(args.policy) if args.policy else None)
    if args.json:
        _write_json(report)
    else:
        print_examples(report)
    return 0 if report["ok"] else 1


# Replay options, shared by contribute and update

def add_replay_options(parser) -> None:
    group = parser.add_argument_group("replay options", "logs to measure with, which need --labels and --policy")
    group.add_argument("--logs", nargs="+", default=[], help="access logs, as python -m oluso.replay reads them")
    group.add_argument("--labels")
    group.add_argument("--policy")
    group.add_argument("--format", choices=("auto", "caddy", "nginx"), default="auto")
    group.add_argument("--host", default="", help="host name for nginx logs, which don't record it")
    group.add_argument("--client-ip-header", default="cf-connecting-ip")
    group.add_argument("--country-header", default="cf-ipcountry")
    group.add_argument("--asn-header", default="")


def _replay(args, pack: Rulepack, policy: Policy) -> dict:
    return replay(args.logs, policy, pack, args.labels, fmt=args.format, host=args.host,
                  client_ip_header=args.client_ip_header.lower(), country_header=args.country_header.lower(),
                  asn_header=args.asn_header.lower())


def _check_replay_options(args) -> None:
    if args.logs and not (args.labels and args.policy):
        raise CustomizeError("--logs needs --labels, to tell attacks from good traffic, and --policy")
    if args.labels and not args.logs:
        raise CustomizeError("--labels needs --logs")


# Contribute

def _strings(value, where: str) -> Iterator[Tuple[str, str]]:
    if isinstance(value, Mapping):
        for name, item in value.items():
            yield f"{where}, a name", str(name)
            yield from _strings(item, f"{where}.{name}")
    elif isinstance(value, list):
        for i, item in enumerate(value):
            yield from _strings(item, f"{where}[{i}]")
    elif isinstance(value, (str, int, float)) and not isinstance(value, bool):
        yield where, str(value)


def _is_public_address(text: str) -> bool:
    try:
        return ipaddress.ip_address(text).is_global
    except ValueError:
        return False


def private_looking(rule: Mapping) -> List[str]:
    """Where a rule holds something that looks like it's about a person. The value itself isn't repeated."""
    out = []
    for where, text in _strings({k: v for k, v in rule.items() if k in ("description", "when", "examples")}, "rule"):
        where, text = where.removeprefix("rule."), unquote_plus(text) if "%" in text else text
        found = [m for m in _EMAIL.findall(text) if not m.lower().endswith(("@example.com", "@example.org",
                                                                            "@example.net"))]
        if found:
            out.append(f"{where} looks like it holds an email address")
        elif any(_is_public_address(m) for m in _ADDRESS.findall(text)):
            out.append(f"{where} looks like it holds a real internet address")
        elif _PHONE.search(text) and not _ADDRESS.search(text):
            out.append(f"{where} looks like it holds a phone number")
    for kind, listed in rule["examples"].items():
        for i, example in enumerate(listed):
            for name in sorted(n for n in example.get("keys", {}) if _CREDENTIAL.search(n)):
                out.append(f"examples.{kind}[{i}] sends {name}; check that its value is made up")
    return out


def _parameter_names(example: Mapping, where: str) -> List[str]:
    """Every parameter an example sends: in its query, wherever that's written, and in its body, at any depth, read
    the way the engine reads them."""
    parsed = example_request(example).parsed
    if not parsed.complete:
        raise CustomizeError(f"{where} is too big to check for credentials in full; make it smaller")
    names = [name for name, _ in parse_qsl(example_query(example), keep_blank_values=True)] + parsed.names
    # A browser keeps what follows # to itself, but a pasted sign-in link still holds its token there.
    fragment = "&".join(example.get("path", "/").split("#")[1:])
    return names + [name for name, _ in parse_qsl(fragment, keep_blank_values=True)]


def _check_credentials(rule: Rule) -> None:
    for kind in ("stops", "passes"):
        for i, example in enumerate(rule.examples(kind)):
            where = f"{rule.id}: examples.{kind}[{i}]"
            for thing, names in (("header", example.get("headers", {})),
                                 ("parameter", _parameter_names(example, where))):
                for name in names:
                    if _CREDENTIAL.search(name):
                        raise CustomizeError(f"{where} carries the {thing} {name}, which can hold a credential. Take "
                                             "it out of the example before sharing the rule")


_BUNDLE_README = """# {id}

{description}

- Fingerprint: `{fingerprint}`
- Weight: {weight}
- Examples: {stops} that it fires on, {passes} that it doesn't
- Replay: {evidence}

`rule.json` is a rule pack that holds only this rule. To run its examples:

```sh
python -m oluso test --rulepack rule.json
```

## Send it

1. Read `rule.json` and check that nothing in it identifies a person, a customer, or a private system.
2. In your copy of the Oluso repository, make a branch and add the rule to `rules` in
   `oluso/rulepacks/community.json`. Give it an id that starts with `oluso/`, and keep its `origin`, so your own copy
   and the shared one count as one rule.
3. Run `python -m oluso test --rulepack oluso/rulepacks/community.json` and the test suite.
4. Open a pull request with this file as its description and the counts from `evidence.json`.
"""


def contribute_command(args) -> int:
    _check_replay_options(args)
    pack = load_rulepack(args.rulepack)
    rules = pack.ruleset
    rule = next((r for r in rules.local if r.id == args.rule), None)
    if rule is None:
        if any(r.id == args.rule for r in rules.upstream):
            raise CustomizeError(f"{args.rule} already ships with Oluso")
        raise CustomizeError(f"{args.rulepack} has no rule {args.rule}")
    if os.path.exists(args.out) and (not os.path.isdir(args.out) or os.listdir(args.out)):
        raise CustomizeError(f"{args.out} already exists and isn't empty")
    _check_credentials(rule)
    alone = replace(pack, ruleset=replace(rules, active=(replace(rule, mode="active"),)))
    tested = run_examples(alone)
    if not tested["ok"]:
        print_examples(tested, sys.stderr)
        raise CustomizeError(f"{rule.id} fails its own examples")
    for warning in private_looking(rule.data):
        print(f"warning: {warning}", file=sys.stderr)

    evidence = {"rule": rule.id, "fingerprint": rule.fingerprint, "examples_passed": tested["passed"], "replay": None}
    line = "none"
    if args.logs:
        policy = load_policy(args.policy)
        # The policy may switch the rule off somewhere. The evidence is about the rule.
        policy = replace(policy, actions={name: replace(a, disabled=tuple(d for d in a.disabled if d != rule.id))
                                          for name, a in policy.actions.items()})
        report = _replay(args, alone, policy)
        # By kind, since a label's name can name a customer or an incident.
        evidence["replay"] = {kind: {"requests": n, "fired_on": report["rules"][rule.id][kind]}
                              for kind, n in report["labeled_requests"].items()}
        line = ", ".join(f"fired on {c['fired_on']} of {c['requests']} {kind} requests"
                         for kind, c in evidence["replay"].items() if c["requests"])
        # Access logs keep no bodies, and nothing the app knows, so a count of 0 can mean that nobody could tell.
        evidence["not_in_access_logs"] = sorted(f for f in rule.fields
                                                if f.startswith(("body:", "key:")) or f == "trust")
    shared = {k: v for k, v in rule.data.items() if k not in ("mode", "replaces", "origin")}
    shared["origin"] = {"id": rule.id, "fingerprint": rule.fingerprint}
    files = {
        "rule.json": json.dumps({"name": "contribution", "version": "1", "rules": [shared]}, indent=2,
                                ensure_ascii=False) + "\n",
        "evidence.json": json.dumps(evidence, indent=2, ensure_ascii=False) + "\n",
        "README.md": _BUNDLE_README.format(
            id=rule.id, description=rule.description, fingerprint=rule.fingerprint, weight=rule.weight,
            stops=len(rule.examples("stops")), passes=len(rule.examples("passes")), evidence=line),
    }
    os.makedirs(args.out, exist_ok=True)
    for name, text in files.items():
        with open(os.path.join(args.out, name), "w", encoding="utf-8") as fh:
            fh.write(text)
    print(f"wrote {rule.id} to {args.out}; read it through, then follow its README.md")
    return 0


# Update

def plan(pack: Rulepack) -> dict:
    """What differs between the upstream rules installed now and the ones the pack says were reviewed."""
    rules = pack.ruleset
    seen = rules.reviewed or {}
    ups = {r.id: r for r in rules.upstream}
    twins = {d.upstream for d in rules.duplicates}

    def item(r: Rule) -> dict:
        return {"id": r.id, "version": r.version, "description": r.description, "weight": r.weight, "mode": r.mode,
                "fingerprint": r.fingerprint}

    def difference(r: Rule) -> dict:
        """What about a reviewed rule changed: its conditions, or which other rules it stands in for. A link the
        record doesn't hold, because an older version of Oluso wrote it, is left out of before and after."""
        old, now = seen[r.id], r.record
        out = {**item(r), "what": [name for name, key in (("conditions", "fingerprint"), ("replaces", "replaces"),
                                                          ("origin", "origin"))
                                   if key not in old or old[key] != now[key]],
               "reviewed_fingerprint": old["fingerprint"]}
        out.update({key: [old[key], now[key]] for key in ("replaces", "origin")
                    if key in old and old[key] != now[key]})
        return out
    if rules.reviewed is None:
        new = [r for r in rules.upstream if r.id not in twins]
    else:
        new = [ups[name] for name, why in rules.pending.items() if why == "new"]
    changed = [ups[name] for name, why in rules.pending.items() if why == "changed"]
    removed = [{"id": name, "replaced_by": next((r.id for r in rules.upstream if name in r.replaces), None)}
               for name in seen if name not in ups]
    why = {**{r.id: "changed" for r in changed}, **{name: "settings" for name in rules.held},
           **{r["id"]: "removed" for r in removed}}
    own = {r.id: r.fingerprint for r in rules.local}
    return {
        "pack": rules.upstream_pack, "version": rules.upstream_version, "has_review": rules.reviewed is not None,
        "new": [item(r) for r in new],
        "changed": [difference(r) for r in changed],
        "settings": [{"id": name, "weight": [seen[name]["weight"], ups[name].weight],
                      "mode": [seen[name]["mode"], ups[name].mode]} for name in rules.held],
        "removed": removed,
        "duplicates": [{"upstream": d.upstream, "local": d.local, "reason": d.reason,
                        "same_conditions": ups[d.upstream].fingerprint == own[d.local]} for d in rules.duplicates],
        "overrides": [{"id": name, "why": why[name]} for name in rules.overrides if name in why],
        "accepted": False,
    }


def _print_plan(data: dict) -> None:
    print(f"upstream pack {data['pack']} {data['version']}")
    if not data["has_review"]:
        print("this pack has no upstream section, so every upstream rule is active and an update isn't held for "
              "review; --accept adds one")
    for r in data["new"]:
        title = "new, in shadow until accepted" if data["has_review"] else "not recorded"
        print(f"{title}: {r['id']} v{r['version']} (weight {r['weight']}, {r['mode']}): {r['description']}")
    for r in data["changed"]:
        print(f"changed {' and '.join(r['what'])}, in shadow until accepted: {r['id']} v{r['version']} "
              f"(weight {r['weight']}, {r['mode']}): {r['description']}")
        for key in (k for k in ("replaces", "origin") if k in r["what"]):
            verb = "replaces" if key == "replaces" else "comes from"
            if key in r:
                before, now = (", ".join(v) if isinstance(v, list) else v["id"] if v else "" for v in r[key])
                print(f"  {verb} {before or 'nothing'} before, {now or 'nothing'} now")
            else:
                print(f"  {verb}: not recorded before")
    for r in data["settings"]:
        print(f"new settings, held until accepted: {r['id']}: weight {r['weight'][0]} to {r['weight'][1]}, mode "
              f"{r['mode'][0]} to {r['mode'][1]}")
    for r in data["removed"]:
        print(f"removed upstream: {r['id']}" + (f", replaced by {r['replaced_by']}" if r["replaced_by"] else ""))
    for r in data["duplicates"]:
        print(f"duplicate: {r['upstream']} is the same rule as your {r['local']} ({r['reason']}); yours runs."
              + ("" if r["same_conditions"] else " Their conditions differ, so compare them first.")
              + f" To use the upstream one with your weight and mode, add --drop-local {r['local']}")
    for r in data["overrides"]:
        what = {"changed": "which changed upstream", "settings": "whose weight or mode changed upstream",
                "removed": "that upstream removed"}[r["why"]]
        print(f"override: you override {r['id']}, {what}; check that it still fits")


def _drop_local(data: dict, pack: Rulepack, names: Sequence[str]) -> None:
    rules = pack.ruleset
    running = {r.id: r for r in pack.rules}
    for name in names:
        twins = [d.upstream for d in rules.duplicates if d.local == name]
        if not twins:
            raise CustomizeError(f"--drop-local {name}: it isn't one of your rules that upstream duplicates")
        own = data.get("rules", [])
        if not any(r["id"] == name for r in own):
            raise CustomizeError(f"--drop-local {name}: the rule is in a pack this one extends; run update on that one")
        settings = ({"weight": running[name].weight, "mode": running[name].mode} if name in running
                    else {"enabled": False})
        data["rules"] = [r for r in own if r["id"] != name]
        overrides = {k: v for k, v in data.get("overrides", {}).items() if k != name}
        data["overrides"] = {**overrides, **{twin: settings for twin in twins}}


def _worse(before: dict, after: dict) -> List[str]:
    """How the labeled traffic fares worse than it did: good requests newly flagged, or attacks no longer caught."""
    out = []
    for name, now in after["labels"].items():
        then = before["labels"][name]
        if now["kind"] == "good" and now["flagged"] > then["flagged"]:
            out.append(f"good traffic {name}: flagged {then['flagged']} of {now['requests']} before, {now['flagged']} "
                       "after")
        elif now["kind"] == "attack" and now["caught"] < then["caught"]:
            out.append(f"attack {name}: caught {then['caught']} of {now['requests']} before, {now['caught']} after")
    return out


def _save(path: str, data: dict) -> None:
    """Replace the file in one step, so an engine that reloads never reads half of it."""
    path = os.path.realpath(path)
    handle, temporary = tempfile.mkstemp(dir=os.path.dirname(path), suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
        shutil.copymode(path, temporary)
        os.replace(temporary, path)
    except BaseException:
        os.unlink(temporary)
        raise


def update_command(args) -> int:
    _check_replay_options(args)
    if args.drop_local and not args.accept:
        raise CustomizeError("--drop-local changes the file, so it needs --accept")
    path = os.path.abspath(args.rulepack)
    if ships(path):
        raise CustomizeError(f"{args.rulepack} ships with Oluso, so it holds no review; name your own rule pack")
    pack = load_rulepack(path)
    if not pack.ruleset.upstream and not pack.ruleset.reviewed:
        if args.json:
            _write_json({"pack": "", "accepted": False, "message": f"add \"extends\": \"{COMMUNITY}\" for shared rules"})
        else:
            print(f"this pack extends no pack with shared rules. To get them, set \"extends\" to \"{COMMUNITY}\", then "
                  "run update again")
        return 0
    data = plan(pack)
    waiting = any(data[k] for k in ("new", "changed", "settings", "removed")) or not data["has_review"]
    if not args.json:
        _print_plan(data)
        if not waiting:
            print("Nothing to review.")
    if not args.accept:
        if args.json:
            _write_json(data)
        elif waiting:
            print("Nothing was changed. To record these as reviewed, run it again with --accept.")
        return 0

    with open(path, encoding="utf-8") as fh:
        written = json.load(fh)
    updated = dict(written)
    _drop_local(updated, pack, args.drop_local)
    updated["upstream"] = _reviewed(parse_rulepack(dict(updated), path))
    after = parse_rulepack(dict(updated), path)
    policy = load_policy(args.policy) if args.policy else None
    data["examples"] = run_examples(after, policy)
    data["worse"] = []
    if data["examples"]["ok"] and args.logs:
        data["worse"] = _worse(_replay(args, pack, policy), _replay(args, after, policy))
    data["accepted"] = data["examples"]["ok"] and not data["worse"]
    if data["accepted"] and updated != written:
        _save(path, updated)
    if args.json:
        _write_json(data)
        return 0 if data["accepted"] else 1
    print_examples(data["examples"])
    for line in data["worse"]:
        print(f"replay: {line}")
    if not data["accepted"]:
        print(f"Not accepted. {args.rulepack} is unchanged.")
        return 1
    if updated == written:
        print(f"{args.rulepack} was already up to date.")
    else:
        print(f"Accepted. {args.rulepack} now records this review. To roll back, put the previous version of the file "
              "back.")
    return 0
