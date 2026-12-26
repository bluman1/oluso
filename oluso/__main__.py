"""Command line.

    python -m oluso init [--dir .] [--out oluso-policy.json] [--json] [--dry-run] [--force]
    python -m oluso init --list
    python -m oluso init --template store [--out policy.json] [--rulepack rulepack.json] [--force]
    python -m oluso check --policy policy.json [--rulepack rulepack.json] [--json]
    python -m oluso test --rulepack rulepack.json [--policy policy.json] [--json]
    python -m oluso update --rulepack rulepack.json [--accept] [replay options]
    python -m oluso contribute RULE_ID --rulepack rulepack.json --out DIR [replay options]
    python -m oluso paths learn access.log --host shop.example.com
    python -m oluso dashboard app.log [--policy policy.json] [--before old-policy.json] [--out oluso-dashboard.html]
    python -m oluso alert app.log [--since 15m] [--min 100] [--hooks alerts.json]
    python -m oluso blocklist app.log [--min-blocks 50] [--format plain|cloudflare|nginx|ipset]
    python -m oluso ssh /var/log/auth.log --policy ssh-policy.json [--follow] [--hooks alerts.json]
    python -m oluso.replay ...        (see oluso/replay.py)
    python -m oluso.money ...         (see oluso/money.py)
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Optional, Sequence

from . import customize, dashboard, discover, paths, sshd, watch
from .policy import PolicyError, load_policy
from .rulepack import RulepackError, load_rulepack
from .templates import SERVER_TEMPLATES, TEMPLATES, template


def _init(args) -> int:
    if args.list:
        listed = {**TEMPLATES, **SERVER_TEMPLATES}
        width = max(len(name) for name in listed)
        for name, (summary, _) in listed.items():
            print(f"{name.ljust(width)}  {summary}")
        return 0
    if not args.template:
        return _init_from_app(args)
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


def _init_from_app(args) -> int:
    """Reads the app in --dir, and writes a policy for the routes it found."""
    if not os.path.isdir(args.dir):
        print(f"init: no folder at {args.dir}", file=sys.stderr)
        return 1
    out = args.out or "oluso-policy.json"
    if not args.dry_run:
        for path in (out, args.rulepack):
            if path and os.path.exists(path) and not args.force:
                print(f"init: {path} already exists; add --force to replace it", file=sys.stderr)
                return 1
    found = discover.scan(args.dir)
    data = discover.policy(found)
    if not args.dry_run:
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(data, indent=2) + "\n")
        if args.rulepack:
            with open(args.rulepack, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(customize.new_pack(), indent=2) + "\n")
    wrote = None if args.dry_run else out
    if args.json:
        json.dump(dict(found, policy=data, wrote=wrote, rulepack=None if args.dry_run else args.rulepack),
                  sys.stdout, indent=2, ensure_ascii=False)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(discover.report(found, data, wrote, args.rulepack if wrote else None))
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
    command = os.path.basename(sys.argv[0]) if sys.argv and sys.argv[0] else ""
    parser = argparse.ArgumentParser(prog="oluso-shield" if command.startswith("oluso-shield") else "python -m oluso")
    sub = parser.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init", help="write a starter policy from the app's routes, or from a template")
    init.add_argument("--dir", default=".", help="the app's folder; the current one when left out")
    init.add_argument("--template", choices=list(TEMPLATES) + list(SERVER_TEMPLATES),
                      help="start from this template instead of the app")
    init.add_argument("--list", action="store_true", help="list the templates")
    init.add_argument("--out", help="file to write: oluso-policy.json for an app, standard output for a template")
    init.add_argument("--rulepack", help="also write a rule pack for your own rules to this file")
    init.add_argument("--json", action="store_true", help="print what init found as JSON")
    init.add_argument("--dry-run", action="store_true", help="print what init finds, and write nothing")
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
    dashboard.add_options(sub.add_parser("dashboard", help="write a page that shows what Oluso decided, from its logs"))
    watch.add_alert_options(sub.add_parser("alert", help="say how many requests Oluso flagged, and exit 3 past a level"))
    watch.add_blocklist_options(sub.add_parser("blocklist", help="list the networks Oluso blocked most, for a firewall"))
    sshd.add_options(sub.add_parser("ssh", help="judge a server's SSH sign-in log, and write an event line for each "
                                                "flagged try"))
    args = parser.parse_args(argv)
    if args.command == "init":
        return _init(args)
    if args.command == "check":
        return _check(args)
    run = {"test": customize.test_command, "contribute": customize.contribute_command,
           "update": customize.update_command, "paths": paths.learn_command,
           "dashboard": dashboard.command, "alert": watch.alert_command,
           "blocklist": watch.blocklist_command, "ssh": sshd.command}[args.command]
    try:
        return run(args)
    except (ValueError, OSError) as exc:  # PolicyError and RulepackError are ValueErrors
        print(f"{args.command} failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
