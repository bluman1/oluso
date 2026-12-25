"""The guard: reads a pull request as data, and reports each change that weakens Oluso or makes it flag real traffic.

    python3 -I scripts/guard/check.py --base REV --head REV [--repo DIR] [--event FILE] [--summary FILE]

.github/workflows/guard.yml runs it from main, with pull_request_target, so a pull request can't change the guard
that judges it. It never runs the pull request's code. It reads the pull request's files with git, and replays
requests through main's engine with the pull request's rule packs as data (replay.py).

It reports:
- weakens: a removed list entry or rule, a lower weight, a rule moved to shadow, a new crawler exemption, a recorded
  verdict that got softer, fewer tests or more skipped ones, or an attack request that now gets through.
- flags real traffic: a request from scripts/guard/corpus.json that now scores higher, or a list entry that matches
  a real browser, mail provider, network, host, or text.
- hidden text: invisible or direction-changing characters the pull request adds, which can make a diff read
  differently from what runs.
- sensitive: a change to CI, the guard, code owners, dependencies, or anything else that decides what runs or ships.
- broken: a pack that doesn't load, a rule whose own examples fail, a JavaScript copy that differs from its source.

Any of these exits with status 1, unless a maintainer accepted the pull request by adding the label guard-accepted.
The label counts only on the run its labeling starts, so a later push needs a new acceptance."""
from __future__ import annotations

import argparse
import fnmatch
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unicodedata
from datetime import date

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HERE = os.path.dirname(os.path.abspath(__file__))
LABEL = "guard-accepted"
RANK = {"allow": 0, "challenge": 1, "hold": 2, "block": 3}
KINDS = ("weakens", "flags real traffic", "hidden text", "sensitive", "broken")
MAX_FILE = 5_000_000  # bytes; larger files are listed, not read
MAX_SHOWN = 12  # findings of one kind written out in full
LARGE = b"\0larger than the guard reads\0"  # what read() gives for a file over MAX_FILE
PACKS = "oluso/rulepacks/"
JS_PACKS = "clients/js/rulepacks/"
JS_EMBEDDED = "clients/js/src/engine/rulepacks.js"
VECTORS = "tests/conformance/vectors/"
LIST_FIELDS = ("oob_domains", "scanner_paths", "bad_user_agents", "bad_user_agent_markers",
               "scanner_user_agent_markers", "automation_markers", "tool_user_agent_prefixes",
               "disposable_email_domains", "tor_exit_ips", "internal_hostnames", "internal_host_suffixes",
               "wildcard_dns_suffixes", "open_redirectors", "injection_markers", "header_markers", "tool_headers")
SENSITIVE = (".github/*", "*CODEOWNERS", "scripts/guard/*", "scripts/update_crawlers.py", "ci/*", "SECURITY.md",
             "pyproject.toml", "setup.py", "setup.cfg", "*package.json", "*package-lock.json", "*go.mod", "*go.sum",
             "*composer.json", "*composer.lock", "*.gradle", "*.gradle.kts", "*gradle-wrapper.properties",
             "*Package.swift", "*Package.resolved", "clients/js/scripts/*", "oluso/templates.py",
             "tests/conformance/build.py", "tests/conformance/record.py", "tests/discover/record.py",
             "*.gitattributes", ".gitmodules", "MANIFEST.in", "*.npmignore")
CODE = (".py", ".js", ".mjs", ".ts", ".go", ".php", ".swift", ".kt")
TESTS = ("tests/*", "clients/*/test/*", "clients/*/tests/*", "clients/*/Tests/*", "*_test.go", "*Test.kt",
         "*Tests.swift")
TEST_COUNT = re.compile(r"^\s*(?:async\s+)?def test|^\s*(?:test|it)\s*\(|^\s*func Test|^\s*(?:public\s+)?function test"
                        r"|^\s*func test|@Test\b", re.M)
TEST_SKIP = re.compile(r"unittest\.skip|skipTest\(|expectedFailure|skipIf\(|skipUnless\(|\.skip\(|\bskip:\s|\.todo\("
                       r"|\btodo:\s|t\.Skip|markTestSkipped|XCTSkip|@Ignore|@Disabled|pytest\.mark\.skip|\bxit\(")
# Characters a reader can't see, or that reorder what's around them.
SEEN_BLANK = {0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800, 0x180E}


def git(repo: str, *args: str) -> bytes:
    return subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True).stdout


def read(repo: str, rev: str, path: str):
    """A file's bytes at rev, or None when it isn't there or is too large."""
    try:
        size = int(git(repo, "cat-file", "-s", f"{rev}:{path}"))
    except subprocess.CalledProcessError:
        return None
    if size > MAX_FILE:
        return LARGE
    return git(repo, "cat-file", "blob", f"{rev}:{path}")


def changed(repo: str, base: str, head: str) -> list:
    """(status, path) for each file the pull request adds, modifies, or deletes, against where it started."""
    out = git(repo, "diff", "--name-status", "-z", "--no-renames", f"{base}...{head}").split(b"\0")
    pairs = [x.decode("utf-8", "replace") for x in out if x]
    return [(pairs[i], pairs[i + 1]) for i in range(0, len(pairs) - 1, 2)]


def show(value, limit: int = 80) -> str:
    """Pull-request text for the report: escaped, without markdown or HTML, and in a code span."""
    text = json.dumps(str(value), ensure_ascii=True)[1:-1]
    text = re.sub(r"[`<>\[\]()|!*_~#]", "?", text)
    return f"`{text[:limit]}{'...' if len(text) > limit else ''}`"


def matches(path: str, patterns) -> bool:
    """fnmatch's * also matches /, so .github/* covers the whole folder."""
    return any(fnmatch.fnmatchcase(path, p) for p in patterns)


class Report:
    def __init__(self):
        self.items = {kind: [] for kind in KINDS}
        self.notes = []

    def add(self, kind: str, where: str, message: str) -> None:
        self.items[kind].append((where, message))

    def any(self) -> bool:
        return any(self.items.values())

    def markdown(self, accepted: bool) -> str:
        lines = ["## Guard", ""]
        if not self.any():
            lines.append("Nothing here weakens Oluso or makes it flag real traffic.")
        else:
            state = "A maintainer accepted these with the `guard-accepted` label." if accepted else (
                "These need a maintainer. To accept them after reading the diff, add the `guard-accepted` label.")
            lines += [state, ""]
            for kind in KINDS:
                found = self.items[kind]
                if not found:
                    continue
                lines.append(f"### {kind[0].upper()}{kind[1:]} ({len(found)})")
                lines.append("")
                for where, message in found[:MAX_SHOWN]:
                    lines.append(f"- {show(where, 100)}: {message}")
                if len(found) > MAX_SHOWN:
                    lines.append(f"- and {len(found) - MAX_SHOWN} more")
                lines.append("")
        if self.notes:
            lines += ["### Notes", ""] + [f"- {n}" for n in self.notes] + [""]
        return "\n".join(lines)


# Hidden text


def hidden(data: bytes) -> dict:
    """How many of each invisible or direction-changing character a file holds."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return {}
    found = {}
    for ch in text:
        code = ord(ch)
        if code < 0x80:
            continue
        if unicodedata.category(ch) == "Cf" or code in SEEN_BLANK or 0xE0000 <= code <= 0xE007F:
            found[code] = found.get(code, 0) + 1
    return found


def check_hidden(report: Report, path: str, old, new) -> None:
    if any(unicodedata.category(c) == "Cf" or ord(c) in SEEN_BLANK for c in path):
        report.add("hidden text", path, "the file's name holds an invisible character")
    if not new:
        return
    before, after = hidden(old or b""), hidden(new)
    added = {code: n - before.get(code, 0) for code, n in after.items() if n > before.get(code, 0)}
    if added:
        names = ", ".join(f"U+{code:04X} {unicodedata.name(chr(code), 'unnamed')} ({n})" for code, n in
                          sorted(added.items()))
        report.add("hidden text", path, f"adds {names}")


# Rule packs


def load_json(data):
    try:
        return json.loads(data.decode("utf-8")), None
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        return None, str(exc)[:120]


def network(value):
    try:
        return ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError:
        return None


def corpus() -> dict:
    with open(os.path.join(HERE, "corpus.json"), encoding="utf-8") as fh:
        return json.load(fh)


def browsers(data: dict) -> list:
    """The headers the corpus's browsers send for a page and for a fetch, as replay.py builds them, without the ones
    in the corpus's headers."""
    sys.path.insert(0, HERE)
    try:
        import replay
    finally:
        sys.path.remove(HERE)
    pages = [replay.browser(entry) for entry in data["browsers"]]
    return pages + [replay.sent(headers) for headers in pages]


def check_lists(report: Report, path: str, old: dict, new: dict, real: dict) -> None:
    """What each list change does, from the entries alone. The replay checks the same changes through the engine."""
    uas, hosts = real["agents"], real["hosts"]
    texts = [t.lower() for t in real["texts"]] + [p.lower() for p in real["paths"]]
    for key in LIST_FIELDS:
        before = {str(x).strip().lower() for x in old.get(key, []) if isinstance(x, str)}
        after = {str(x).strip().lower() for x in new.get(key, []) if isinstance(x, str)}
        gone = sorted(before - after)
        if gone:
            report.add("weakens", path, f"removes {len(gone)} from {key}: " + ", ".join(show(x) for x in gone[:5]))
        for entry in sorted(after - before):
            hits = []
            if key == "bad_user_agents":
                hits = [ua for ua in uas if ua == entry]
            elif key in ("bad_user_agent_markers", "scanner_user_agent_markers", "automation_markers"):
                hits = [ua for ua in uas if entry in ua]
            elif key == "tool_user_agent_prefixes":
                hits = [ua for ua in uas if ua.startswith(entry)]
            elif key == "disposable_email_domains":
                hits = [d for d in real["mail_domains"] if d == entry or d.endswith("." + entry.lstrip("."))]
            elif key in ("oob_domains", "open_redirectors", "internal_hostnames", "internal_host_suffixes",
                         "wildcard_dns_suffixes"):
                hits = [h for h in hosts if h == entry.lstrip(".") or h.endswith("." + entry.lstrip("."))]
            elif key in ("injection_markers", "header_markers"):
                hits = [t for t in texts if entry in t]
            elif key == "tool_headers":
                name, _, value = entry.partition(":")
                hits = [f"{name}: {v}" for headers in real["headers"] for n, v in headers.items()
                        if n == name and value.strip() in v.lower()]
            if hits:
                report.add("flags real traffic", path, f"{key} gains {show(entry)}, which matches {show(hits[0])}")
            elif len(entry) < 3 and key not in ("tor_exit_ips",):
                report.add("flags real traffic", path, f"{key} gains {show(entry)}, too short to match only attacks")
            if key == "tor_exit_ips":
                net = network(entry)
                if net is None or net.num_addresses != 1:
                    report.add("broken", path, f"tor_exit_ips gains {show(entry)}, which isn't one address")

    old_asns, new_asns = old.get("datacenter_asns", {}) or {}, new.get("datacenter_asns", {}) or {}
    if isinstance(old_asns, dict) and isinstance(new_asns, dict):
        gone = sorted(set(old_asns) - set(new_asns))
        if gone:
            report.add("weakens", path, f"removes {len(gone)} hosting networks: " + ", ".join(show(x) for x in gone[:5]))
        homes = {str(a) for a in real["networks"]}
        for asn in sorted(set(new_asns) - set(old_asns)):
            if str(asn).strip() in homes:
                report.add("flags real traffic", path, f"datacenter_asns gains {show(asn)}, a home or mobile network")

    old_min, new_min = old.get("min_browser_versions", {}) or {}, new.get("min_browser_versions", {}) or {}
    if isinstance(old_min, dict) and isinstance(new_min, dict):
        oldest = real["oldest"]
        for name in sorted(set(old_min) | set(new_min)):
            a, b = old_min.get(name, 0), new_min.get(name, 0)
            if not isinstance(a, int) or not isinstance(b, int):
                continue
            if b < a:
                report.add("weakens", path, f"min_browser_versions lowers {show(name)} from {a} to {b}")
            elif b > a and name in oldest and b > oldest[name]:
                report.add("flags real traffic", path, f"min_browser_versions raises {show(name)} to {b}, above "
                                                       f"{oldest[name]}, which the corpus treats as current")

    def networks(pack):
        out = {}
        for entry in pack.get("blocked_networks", []) or []:
            if isinstance(entry, dict):
                out[str(entry.get("cidr", "")).strip().lower()] = entry
        return out

    before, after = networks(old), networks(new)
    for cidr in sorted(set(before) - set(after)):
        report.add("weakens", path, f"unblocks {show(cidr)}")
    for cidr in sorted(set(after) - set(before)):
        entry, net = after[cidr], network(cidr)
        if net is None:
            report.add("broken", path, f"blocked_networks gains {show(cidr)}, which isn't a network")
            continue
        if (net.version == 4 and net.prefixlen < 16) or (net.version == 6 and net.prefixlen < 32):
            report.add("flags real traffic", path, f"blocks {show(cidr)}, {net.num_addresses:,} addresses; keep blocks "
                                                   "to /16 or narrower for IPv4 and /32 for IPv6")
        expires, added = str(entry.get("expires", "")), str(entry.get("added", ""))
        if not str(entry.get("reason", "")).strip() or not expires:
            report.add("broken", path, f"the block on {show(cidr)} needs a reason and an expires date")
        else:
            try:
                days = (date.fromisoformat(expires) - date.fromisoformat(added or expires)).days
            except ValueError:
                report.add("broken", path, f"the block on {show(cidr)} has a date that isn't YYYY-MM-DD")
            else:
                if days > 400:
                    report.add("flags real traffic", path, f"the block on {show(cidr)} lasts {days} days; addresses "
                                                           "change hands, so keep blocks under 400")


def _entries(value) -> list:
    return value if isinstance(value, list) else []


def check_removals(report: Report, path: str, old: dict, new: dict) -> None:
    """remove leaves entries of the pack this one extends out, so a shipped pack that gains one stops less."""
    before, after = (pack.get("remove") if isinstance(pack.get("remove"), dict) else {} for pack in (old, new))
    for key in sorted(after):
        gone = sorted({str(x) for x in _entries(after[key])} - {str(x) for x in _entries(before.get(key))})
        if gone:
            report.add("weakens", path, f"leaves {len(gone)} out of {show(key)} from the pack it extends: "
                       + ", ".join(show(x) for x in gone[:5]))


def check_crawlers(report: Report, path: str, old: dict, new: dict) -> None:
    """A verified crawler skips checks, so anything it gains is an exemption."""
    def crawlers(pack):
        return {str(c.get("name")): c for c in pack.get("verified_crawlers", []) or [] if isinstance(c, dict)}

    before, after = crawlers(old), crawlers(new)
    for name in sorted(set(after) - set(before)):
        report.add("weakens", path, f"adds the verified crawler {show(name)}, whose traffic skips checks")
    for name in sorted(set(after) & set(before)):
        for field in ("networks", "markers"):
            gained = sorted({str(x) for x in after[name].get(field, []) or []} -
                            {str(x) for x in before[name].get(field, []) or []})
            if gained:
                report.add("weakens", path, f"verified crawler {show(name)} gains {len(gained)} {field}: "
                           + ", ".join(show(x) for x in gained[:4]))
        if after[name].get("source") != before[name].get("source"):
            report.add("weakens", path, f"verified crawler {show(name)} now reads its list from another source")
    for name in sorted(set(before) - set(after)):
        report.add("flags real traffic", path, f"drops the verified crawler {show(name)}")


def check_rules(report: Report, path: str, old: dict, new: dict) -> None:
    def rules(pack):
        return {str(r.get("id")): r for r in pack.get("rules", []) or [] if isinstance(r, dict)}

    before, after = rules(old), rules(new)
    for rid in sorted(set(before) - set(after)):
        report.add("weakens", path, f"removes the rule {show(rid)}")
    for rid in sorted(set(before) & set(after)):
        a, b = before[rid], after[rid]
        if isinstance(a.get("weight"), int) and isinstance(b.get("weight"), int) and b["weight"] < a["weight"]:
            report.add("weakens", path, f"lowers rule {show(rid)} from {a['weight']} to {b['weight']}")
        if b.get("mode") == "shadow" and a.get("mode") != "shadow":
            report.add("weakens", path, f"moves rule {show(rid)} to shadow")
        if json.dumps(a.get("when"), sort_keys=True) != json.dumps(b.get("when"), sort_keys=True):
            report.add("weakens", path, f"changes when rule {show(rid)} fires; the replay shows what it now misses")
    for rid, rule in sorted(after.items()):
        if isinstance(rule.get("weight"), int) and rule["weight"] >= 100:
            report.add("broken", path, f"rule {show(rid)} weighs {rule['weight']}; a shared rule stays under 100, "
                                       "so none blocks on its own")


def check_pack(report: Report, path: str, old_data, new_data, real: dict) -> None:
    if new_data is None:
        if old_data is not None:
            report.add("weakens", path, "deletes the rule pack")
        return
    new, error = load_json(new_data)
    if error:
        report.add("broken", path, f"isn't JSON: {show(error)}")
        return
    old, _ = load_json(old_data) if old_data else ({}, None)
    if not isinstance(new, dict):
        report.add("broken", path, "isn't a JSON object")
        return
    old = old if isinstance(old, dict) else {}
    if old.get("extends") != new.get("extends"):
        report.add("weakens", path, f"now extends {show(new.get('extends'))} instead of {show(old.get('extends'))}")
    check_removals(report, path, old, new)
    check_lists(report, path, old, new, real)
    check_crawlers(report, path, old, new)
    check_rules(report, path, old, new)


def embedded(text: str):
    """The packs that clients/js/src/engine/rulepacks.js carries, by name, or None when it isn't laid out as
    clients/js/scripts/sync-rulepacks.js writes it."""
    lines = text.split("\n")
    if len(lines) < 3 or not lines[0].startswith("//") or lines[1] != "export const PACKS = {":
        return None
    out = {}
    for line in lines[2:]:
        if line in ("};", ""):
            continue
        m = re.fullmatch(r'  ("[a-z0-9/_-]+"): ("(?:[^"\\]|\\.)*"),?', line)
        if not m:
            return None
        out[json.loads(m.group(1))] = json.loads(m.group(2))
    return out


def check_copies(report: Report, repo: str, head: str, packs: dict) -> None:
    """The JavaScript package must carry the same packs, byte for byte, in its folder and in the engine."""
    for rel, data in sorted(packs.items()):
        copy = read(repo, head, JS_PACKS + rel)
        if copy != data:
            report.add("broken", JS_PACKS + rel, f"differs from {PACKS + rel}; run node clients/js/scripts/"
                                                 "sync-rulepacks.js")
    for rel in sorted(listed(repo, head, JS_PACKS)):
        if rel not in packs:
            report.add("broken", JS_PACKS + rel, f"has no source in {PACKS}")
    source = read(repo, head, JS_EMBEDDED)
    carried = embedded(source.decode("utf-8", "replace")) if source else None
    if carried is None:
        report.add("broken", JS_EMBEDDED, "isn't laid out as clients/js/scripts/sync-rulepacks.js writes it")
        return
    want = {rel[:-5]: data.decode("utf-8") for rel, data in packs.items()}
    if carried != want:
        names = sorted(n for n in set(carried) | set(want) if carried.get(n) != want.get(n))
        report.add("broken", JS_EMBEDDED, "carries packs that differ from oluso/rulepacks: "
                   + ", ".join(show(n) for n in names[:5]))


def listed(repo: str, rev: str, folder: str) -> list:
    """The JSON files under folder at rev, relative to it."""
    try:
        out = git(repo, "ls-tree", "-r", "--name-only", "-z", rev, "--", folder)
    except subprocess.CalledProcessError:
        return []
    return [p.decode("utf-8", "replace")[len(folder):] for p in out.split(b"\0") if p.endswith(b".json")]


# The replay


def replay(report: Report, repo: str, base: str, head: str, old_packs: dict, new_packs: dict) -> None:
    """Main's engine with main's packs, and again with the pull request's, on the same requests."""
    names = ["community"] + sorted(rel[:-5] for rel in set(old_packs) | set(new_packs) if rel.startswith("incidents/"))
    work = tempfile.mkdtemp(prefix="oluso-guard-")
    try:
        sides = {}
        for side, packs in (("main", old_packs), ("pull request", new_packs)):
            code = os.path.join(work, side.replace(" ", "-"))
            shutil.copytree(os.path.join(ROOT, "oluso"), os.path.join(code, "oluso"),
                            ignore=shutil.ignore_patterns("__pycache__", "rulepacks"))
            for rel, data in packs.items():
                if ".." in rel.split("/") or rel.startswith("/"):
                    report.add("broken", PACKS + rel, "has a path outside oluso/rulepacks")
                    continue
                target = os.path.join(code, "oluso", "rulepacks", rel)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with open(target, "wb") as fh:
                    fh.write(data)
            sides[side] = code
        requests = os.path.join(work, "requests.json")
        run = [sys.executable, "-I", os.path.join(HERE, "replay.py")]
        built = [n for n in names if n == "community" or n + ".json" in old_packs]
        subprocess.run(run + ["build", sides["main"], os.path.join(HERE, "corpus.json"), requests, *built],
                       check=True, capture_output=True, timeout=600)
        results = {}
        for side, code in sides.items():
            done = subprocess.run(run + ["decide", code, requests, *names], check=True, capture_output=True,
                                  timeout=600)
            results[side] = json.loads(done.stdout)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    old, new = results["main"], results["pull request"]
    for name in names:
        where = f"oluso:{name}"
        if "error" in new.get(name, {}):
            report.add("broken", where, f"doesn't load: {show(new[name]['error'], 200)}")
            continue
        failing = sorted(set(new[name].get("failing_examples", [])) - set(old.get(name, {}).get("failing_examples", [])))
        for item in failing:
            report.add("broken", where, f"rule example {show(item)} now fails")
        for rid, now in sorted(new[name].get("benign", {}).items()):
            was = old.get(name, {}).get("benign", {}).get(rid)
            if was and (now[0], now[1]) > (was[0], was[1]):
                gained = sorted(set(now[2]) - set(was[2]))
                report.add("flags real traffic", where, f"{show(rid)} goes from score {was[1]} to {now[1]}"
                           + (f" ({', '.join(show(s) for s in gained)})" if gained else ""))
        for rid, now in sorted(new[name].get("attack", {}).items()):
            was = old.get(name, {}).get("attack", {}).get(rid)
            if was and (now[0], now[1]) < (was[0], was[1]):
                lost = sorted(set(was[2]) - set(now[2]))
                report.add("weakens", where, f"{show(rid)} goes from score {was[1]} to {now[1]}"
                           + (f" (no longer {', '.join(show(s) for s in lost)})" if lost else ""))


# Recorded verdicts and tests


def verdicts(data) -> dict:
    """Every verdict a vector file records, by vector name, in order, with shared values filled in."""
    doc, error = load_json(data)
    if error or not isinstance(doc, dict):
        return {}
    shared = doc.get("shared", []) if isinstance(doc.get("shared"), list) else []

    def walk(value, out, depth=0):
        if depth > 64:
            return
        if isinstance(value, dict):
            if set(value) == {"$"} and isinstance(value["$"], int) and 0 <= value["$"] < len(shared):
                walk(shared[value["$"]], out, depth + 1)
                return
            for key, item in value.items():
                if key == "verdict" and item in RANK:
                    out.append(item)
                else:
                    walk(item, out, depth + 1)
        elif isinstance(value, list):
            for item in value:
                walk(item, out, depth + 1)

    out = {}
    for vector in doc.get("vectors", []) if isinstance(doc.get("vectors"), list) else []:
        if isinstance(vector, dict):
            found = []
            walk(vector, found)
            out[str(vector.get("name"))] = found
    return out


def check_vectors(report: Report, path: str, old, new) -> None:
    before, after = verdicts(old or b""), verdicts(new or b"")
    for name in sorted(set(before) - set(after)):
        report.add("weakens", path, f"drops the recorded case {show(name)}")
    softer = []
    for name in sorted(set(before) & set(after)):
        a, b = before[name], after[name]
        if len(b) < len(a):
            report.add("weakens", path, f"case {show(name)} records {len(a) - len(b)} fewer verdicts")
        moved = [(x, y) for x, y in zip(a, b) if RANK[y] < RANK[x]]
        if moved:
            softer.append(f"{show(name)} ({', '.join(f'{x} to {y}' for x, y in moved[:3])})")
    if softer:
        report.add("weakens", path, f"softer verdicts in {len(softer)} cases: " + "; ".join(softer[:4]))


def check_tests(report: Report, path: str, old, new) -> None:
    if new is None:
        if old:
            report.add("weakens", path, "deletes the test file")
        return
    a, b = (old or b"").decode("utf-8", "replace"), new.decode("utf-8", "replace")
    fewer = len(TEST_COUNT.findall(a)) - len(TEST_COUNT.findall(b))
    if fewer > 0:
        report.add("weakens", path, f"has {fewer} fewer tests")
    skips = len(TEST_SKIP.findall(b)) - len(TEST_SKIP.findall(a))
    if skips > 0:
        report.add("weakens", path, f"skips or expects to fail {skips} more tests")


# Main


def accepted(event_path) -> bool:
    """True when this run was started by a maintainer adding the label. A label added before a later push doesn't
    count, because that push starts a run of its own."""
    if not event_path:
        return False
    with open(event_path, encoding="utf-8") as fh:
        event = json.load(fh)
    return event.get("action") == "labeled" and (event.get("label") or {}).get("name") == LABEL


def examine(repo: str, base: str, head: str) -> Report:
    report = Report()
    start = git(repo, "merge-base", base, head).decode().strip()
    files = changed(repo, start, head)
    data = corpus()
    sent = browsers(data)
    real = {"agents": sorted({h["user-agent"].lower() for h in sent}), "headers": sent + data["headers"],
            "hosts": data["hosts"], "texts": data["texts"], "paths": data["paths"],
            "mail_domains": data["mail_domains"], "networks": data["networks"],
            "oldest": {"chrome": min(b["version"] for b in data["browsers"] if b["browser"] in ("chrome", "edge"))}}
    firefox = [int(m.group(1)) for b in data["browsers"] if b["browser"] == "firefox"
               for m in [re.search(r"Firefox/(\d+)", b["user_agent"])] if m]
    if firefox:
        real["oldest"]["firefox"] = min(firefox)
    packs_changed = False
    code = 0
    for status, path in files:
        old = read(repo, start, path) if status != "A" else None
        new = read(repo, head, path) if status != "D" else None
        check_hidden(report, path, old, new)
        if LARGE in (old, new):
            report.add("sensitive", path, f"is larger than {MAX_FILE:,} bytes, so the guard didn't read it")
            continue
        if matches(path, SENSITIVE):
            report.add("sensitive", path, "changes what runs, ships, or checks pull requests; read it line by line")
        if path.startswith(PACKS) and path.endswith(".json"):
            packs_changed = True
            check_pack(report, path, old, new, real)
        elif path.startswith(JS_PACKS) or path == JS_EMBEDDED:
            packs_changed = True
        elif path.startswith(VECTORS) and path.endswith(".json"):
            check_vectors(report, path, old, new)
        elif matches(path, TESTS) and path.endswith(CODE):
            check_tests(report, path, old, new)
        elif path.endswith(CODE) and path.startswith(("oluso/", "clients/")):
            code += 1
    if code:
        report.notes.append(f"{code} code files change. The guard doesn't run them: the tests do, and review reads "
                            "them.")
    if packs_changed:
        old_packs = {rel: read(repo, start, PACKS + rel) for rel in listed(repo, start, PACKS)}
        new_packs = {rel: read(repo, head, PACKS + rel) for rel in listed(repo, head, PACKS)}
        check_copies(report, repo, head, new_packs)
        try:
            replay(report, repo, start, head, old_packs, new_packs)
        except subprocess.CalledProcessError as exc:
            report.add("broken", "scripts/guard/replay.py", f"the replay failed: {show(exc.stderr[-300:], 300)}")
    return report


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="scripts/guard/check.py")
    parser.add_argument("--base", required=True, help="the branch the pull request merges into")
    parser.add_argument("--head", required=True, help="the pull request's last commit")
    parser.add_argument("--repo", default=".", help="the git checkout that holds both")
    parser.add_argument("--event", help="the GitHub event file, to see whether this run is an acceptance")
    parser.add_argument("--summary", help="a file to append the report to, as markdown")
    args = parser.parse_args(argv)
    report = examine(args.repo, args.base, args.head)
    ok = accepted(args.event)
    text = report.markdown(ok)
    print(text)
    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as fh:
            fh.write(text + "\n")
    return 1 if report.any() and not ok else 0


if __name__ == "__main__":
    sys.exit(main())
