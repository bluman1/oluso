"""Command line.

    python -m oluso init --list
    python -m oluso init --template store [--out policy.json] [--rulepack rulepack.json] [--force]
    python -m oluso check --policy policy.json [--rulepack rulepack.json] [--json]
    python -m oluso test --rulepack rulepack.json [--policy policy.json] [--json]
    python -m oluso update --rulepack rulepack.json [--accept] [replay options]
    python -m oluso contribute RULE_ID --rulepack rulepack.json --out DIR [replay options]
    python -m oluso paths learn access.log --host shop.example.com
    python -m oluso.replay ...        (see oluso/replay.py)
    python -m oluso.money ...         (see oluso/money.py)
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Optional, Sequence

from . import customize, paths
from .policy import PolicyError, load_policy
from .rulepack import RulepackError, load_rulepack
from .templates import TEMPLATES, template


def _init(args) -> int:
    if args.list or not (args.template or args.rulepack):
        width = max(len(name) for name in TEMPLATES)
        for name, (summary, _) in TEMPLATES.items():
            print(f"{name.ljust(width)}  {summary}")
        return 0
    if args.out and not args.template:
        print("init: --out needs --template", file=sys.stderr)
        return 1
    for path in (args.out, args.rulepack):
        if path and os.path.exists(path) and not args.force:
            print(f"init: {path} already exists; add --force to replace it", file=sys.stderr)
            return 1
    pack = json.dumps(customize.new_pack(), indent=2) + "\n" if args.rulepack else ""
    if args.template:
        text = json.dumps(template(args.template), indent=2) + "\n"
        if args.out:
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(text)
            print(f"wrote the {args.template} template to {args.out}, in shadow mode")
        else:
            sys.stdout.write(text)
    if args.rulepack:
        with open(args.rulepack, "w", encoding="utf-8") as fh:
            fh.write(pack)
        # A policy may be going to standard output, so this doesn't when it is.
        print(f"wrote a rule pack for your own rules to {args.rulepack}",
              file=sys.stderr if args.template and not args.out else sys.stdout)
    return 0


def _check(args) -> int:
    errors, loaded = [], {}
    for kind, load, path in (("policy", load_policy, args.policy), ("rulepack", load_rulepack, args.rulepack)):
        try:
            loaded[kind] = load(path)
        except (PolicyError, RulepackError) as exc:
            errors.append({"file": kind, "message": str(exc)})
    policy, pack = loaded.get("policy"), loaded.get("rulepack")
    if args.json:
        return _check_json(policy, pack, errors)
    if errors:
        print(f"check failed: {errors[0]['message']}", file=sys.stderr)
        return 1
    for warning in _warnings(policy, pack):
        print(f"warning: {warning['message']}")
    for note in customize.notes(pack):
        print(f"note: {note}")
    machine = sum(1 for r in policy.routes if r.kind == "machine")
    print(f"policy {policy.version} ({policy.mode}): {len(policy.routes)} routes ({machine} machine), "
          f"{len(policy.actions)} actions, {len(policy.global_limits)} global limits, {len(policy.keys)} keys, "
          f"{len(policy.outcomes)} outcomes")
    print(f"rule pack {pack.label} {pack.digest[:12]}: {len(pack.scanner_paths)} scanner paths, "
          f"{len(pack.oob_domains)} callback domains, {len(pack.disposable_email_domains)} disposable domains, "
          f"{len(pack.blocked_networks)} blocked networks, {len(pack.verified_crawlers)} verified crawlers")
    if pack.ruleset.local or pack.ruleset.upstream:
        print(customize.summary(pack))
    return 0


def _warnings(policy, pack) -> list:
    found = [("policy", w) for w in policy.warnings(customize.rule_keys(pack) if pack else frozenset())] \
        if policy else []
    found += [("rulepack", w) for w in pack.warnings()] if pack else []
    if policy and pack:
        found += [("policy" if w.startswith("actions.") else "rulepack", w) for w in customize.warnings(policy, pack)]
    return [{"file": kind, "message": text} for kind, text in found]


def _check_json(policy, pack, errors: list) -> int:
    """Everything check knows, for a program or an agent to act on."""
    report = {"ok": not errors, "errors": errors, "warnings": _warnings(policy, pack)}
    if policy:
        report["policy"] = {"version": policy.version, "mode": policy.mode, "routes": len(policy.routes),
                            "actions": len(policy.actions)}
    if pack:
        report["rulepack"] = {"name": pack.name, "version": pack.version, "digest": pack.digest}
        report.update(customize.describe(pack))
    json.dump(report, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")
    return 1 if errors else 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m oluso")
    sub = parser.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init", help="write a starter policy for a kind of business")
    init.add_argument("--template", choices=list(TEMPLATES), help="the kind of business")
    init.add_argument("--list", action="store_true", help="list the templates")
    init.add_argument("--out", help="file to write; standard output when left out")
    init.add_argument("--rulepack", help="also write a rule pack for your own rules to this file")
    init.add_argument("--force", action="store_true", help="replace the files if they exist")
    check = sub.add_parser("check", help="validate a policy and a rule pack")
    check.add_argument("--policy", required=True)
    check.add_argument("--rulepack", help="rule pack file; the default pack that ships with Oluso when left out")
    check.add_argument("--json", action="store_true", help="print errors, warnings, and rules as JSON")
    test = sub.add_parser("test", help="run every custom rule's examples through the engine")
    test.add_argument("--rulepack", required=True)
    test.add_argument("--policy", help="your policy, for its routes and keys; each example's own when left out")
    test.add_argument("--json", action="store_true")
    contribute = sub.add_parser("contribute", help="write one of your rules to a folder, ready to share")
    contribute.add_argument("rule", metavar="RULE_ID")
    contribute.add_argument("--rulepack", required=True)
    contribute.add_argument("--out", required=True, help="a new or empty folder")
    customize.add_replay_options(contribute)
    update = sub.add_parser("update", help="review what changed in the rules that ship with Oluso")
    update.add_argument("--rulepack", required=True)
    update.add_argument("--accept", action="store_true",
                        help="record the review, if every example passes and the replay is no worse")
    update.add_argument("--drop-local", metavar="RULE_ID", action="append", default=[],
                        help="with --accept, delete your copy of a rule that upstream now has, and keep its weight "
                             "and mode as an override")
    update.add_argument("--json", action="store_true")
    customize.add_replay_options(update)
    path_list = sub.add_parser("paths", help="work on the policy's known_paths")
    learn = path_list.add_subparsers(dest="paths_command", required=True).add_parser(
        "learn", help="suggest a list of a site's paths from its access logs, for you to review")
    paths.add_options(learn)
    args = parser.parse_args(argv)
    if args.command == "init":
        return _init(args)
    if args.command == "check":
        return _check(args)
    run = {"test": customize.test_command, "contribute": customize.contribute_command,
           "update": customize.update_command, "paths": paths.learn_command}[args.command]
    try:
        return run(args)
    except (ValueError, OSError) as exc:  # PolicyError and RulepackError are ValueErrors
        print(f"{args.command} failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
