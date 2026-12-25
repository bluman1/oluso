"""What an app is built with and the routes it serves, read from its source, for oluso-shield init.

scan(folder) reads the folder and returns what it found. policy(found) turns that into a starter policy in shadow mode.
Nothing here runs the app or follows a link out of the folder. The tables it works from are in discover.json, which the
JavaScript setup command reads too: clients/js/src/cli/ mirrors this file line for line, and both are tested against
the apps in tests/discover/.
"""
from __future__ import annotations

import copy
import json
import os
import re
from typing import Dict, List, Optional, Tuple

from . import templates

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "discover.json"), encoding="utf-8") as _fh:
    DATA = json.load(_fh)

USES = {entry["id"]: entry for entry in DATA["uses"]}
ORDER = {entry["id"]: at for at, entry in enumerate(DATA["uses"])}
JS_EXT = tuple(ext for ext in DATA["source_ext"] if ext != ".py")
VERBS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
SERVER_PACKAGES = {"express", "fastify", "fastify-plugin", "hono", "elysia", "itty-router", "koa", "@koa/router",
                   "koa-router"}
NOT_ROUTERS = {"axios", "ky", "got", "superagent", "request", "http", "https", "client", "api", "$http", "fetch",
               "this", "supertest", "agent", "window", "document", "location", "cy", "page"}


def _with_guesses(part: dict) -> dict:
    routes = part["routes"] + part["guesses"] + templates.guessed_sign_in()
    return {name: value for name, value in dict(
        part, routes=routes, actions=dict(part["actions"], **templates.UNREAD_SESSION)).items() if name != "guesses"}


def catalog() -> dict:
    """The policy parts init can add, each with {{name}} where a route's path goes. The parts that a framework names
    have its own paths."""
    return {
        "base": templates.base("discovered-1", "Written by oluso-shield init from the routes it found in the app. "
                               "Starts in shadow mode. Check each route's path, and report the outcomes this policy "
                               "names (the X-Oluso-Outcome header or your adapter's outcome attribute). Then replay "
                               "your logs with python -m oluso.replay and enforce one route at a time."),
        "sign_in": templates.sign_in("{{path}}"),
        "password_reset": templates.password_reset("{{path}}"),
        "sign_up": templates.sign_up("{{path}}"),
        "sign_up_verified": templates.sign_up("{{path}}", verified=True, verify_path="{{verify_path}}"),
        "codes": templates.codes("{{send}}", "{{verify}}"),
        "checkout": templates.checkout("{{path}}"),
        "redeem": templates.redeem("{{path}}"),
        "transfers": templates.transfers("{{path}}"),
        "payouts": templates.payouts("{{path}}"),
        "payout_account": templates.payout_account("{{path}}"),
        "export": templates.export("{{path}}"),
        "invites": templates.invites("{{path}}"),
        "subscribe": templates.subscribe("{{path}}"),
        "messages": templates.messages("{{path}}"),
        "reviews": templates.reviews("{{path}}"),
        "comment": templates.post("comment", "{{path}}", "comment", per_session=5, per_ip=10),
        "contact": templates.post("contact", "{{path}}", "contact message", per_session=3, per_ip=3),
        "search": templates.search("{{path}}"),
        "webhook": templates.webhook("{{path}}"),
        # WordPress plugins add sign-in pages of their own, such as /login/, so a WordPress site gets the guesses too.
        "wordpress": _with_guesses(templates.wordpress()),
        "woocommerce": templates.woocommerce(),
    }


CATALOG = catalog()


# Reading the folder

WANTED = set(DATA["python_dep_files"]) | {"package.json"} | {
    name for table in ("frameworks", "hosting") for entry in DATA[table] for name in entry.get("files", ())}


def _wanted(name: str) -> bool:
    """Whether init reads a file with this name: source, or a file that names packages or hosting."""
    return (name.endswith(tuple(DATA["source_ext"])) or name in WANTED
            or name.startswith("requirements") and name.endswith(".txt"))


def _walk(root: str) -> Tuple[List[str], bool]:
    """The files under root that init reads, as paths relative to it with / between folders, in sorted order, and
    whether the walk stopped early. Links, folders whose names start with a dot, and the folders in skip_dirs are
    left out. The cap counts folders and the files init reads, so a folder of images costs only its listing. Folders
    nested past limits.depth are left out too, and count as stopping early."""
    skip = set(DATA["skip_dirs"])
    files: List[str] = []
    count = [0, 0]
    deep = [False]

    def visit(rel: str, depth: int) -> bool:
        try:
            with os.scandir(os.path.join(root, rel) if rel else root) as listing:
                entries = sorted(((entry.name, entry) for entry in listing), key=lambda pair: pair[0])
        except OSError:
            return True
        for name, entry in entries:
            count[1] += 1
            if count[1] > DATA["limits"]["listed"]:
                return False
            child = rel + "/" + name if rel else name
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir():
                    if name.startswith(".") or name in skip:
                        continue
                    if depth >= DATA["limits"]["depth"]:
                        deep[0] = True
                        continue
                    count[0] += 1
                    if count[0] > DATA["limits"]["entries"] or not visit(child, depth + 1):
                        return False
                elif _wanted(name) and entry.is_file():
                    count[0] += 1
                    if count[0] > DATA["limits"]["entries"]:
                        return False
                    files.append(child)
            except OSError:
                continue
        return True

    done = visit("", 0)
    return files, not done or deep[0]


def _read(root: str, rel: str) -> Optional[str]:
    limit = DATA["limits"]["bytes"]
    try:
        with open(os.path.join(root, rel), "rb") as fh:
            data = fh.read(limit + 1)
    except OSError:
        return None
    if len(data) > limit:
        return None
    text = data.decode("utf-8", "replace")
    return text[1:] if text.startswith("\ufeff") else text


def _base(rel: str) -> str:
    return rel.rsplit("/", 1)[-1]


def _dir(rel: str) -> str:
    return rel.rsplit("/", 1)[0] if "/" in rel else ""


def _is_source(rel: str) -> bool:
    name = _base(rel)
    return name.endswith(tuple(DATA["source_ext"])) and not any(mark in name for mark in DATA["skip_files"])


def _line(text: str, at: int) -> int:
    return text.count("\n", 0, at) + 1


def _commented(text: str, at: int, marks: Tuple[str, ...]) -> bool:
    """Whether the line holding text[at] starts with a comment."""
    head = text[text.rfind("\n", 0, at) + 1:at].lstrip(" \t")
    return head.startswith(marks)


# Reading calls

_QUOTES = "\"'`"
_SKIPS = _QUOTES + "/"
_CLOSE = {"(": ")", "[": "]", "{": "}"}


def _string_end(text: str, at: int) -> int:
    """The index just past the string that starts at text[at]. A line ends a ' or " string, so a stray quote in a
    comment can't swallow the rest of the file."""
    quote, at = text[at], at + 1
    while at < len(text):
        char = text[at]
        if char == "\\":
            at += 2
            continue
        if char == quote:
            return at + 1
        if char == "\n" and quote != "`":
            return at
        at += 1
    return len(text)


def _comment_end(text: str, at: int, py: bool) -> int:
    """The index just past a comment that starts at text[at], or -1 when none does: # in Python, // and /* */ in
    JavaScript."""
    if py:
        if text[at] != "#":
            return -1
    elif not text.startswith("//", at):
        if not text.startswith("/*", at):
            return -1
        close = text.find("*/", at + 2)
        return len(text) if close < 0 else close + 2
    line = text.find("\n", at)
    return len(text) if line < 0 else line


_REGEX_AFTER = "(,=:[!&|?{;"
_REGEX_WORDS = {"return", "typeof", "instanceof", "case", "do", "else", "in", "of", "new", "delete", "void", "throw",
                "yield", "await"}
_WORD = re.compile(r"[A-Za-z0-9_$]", re.A)


def _regex_end(text: str, at: int) -> int:
    """The index just past the JavaScript regular expression that starts at the / at text[at], or -1 when that /
    divides. What comes before it decides: a bracket, an operator, =>, a keyword such as return, or nothing at all."""
    back = at - 1
    while back >= 0 and text[back] in " \t\r\n":
        back -= 1
    arrow = back > 0 and text[back - 1:back + 1] == "=>"
    if back >= 0 and text[back] not in _REGEX_AFTER and not arrow:
        word = back + 1
        while back >= 0 and _WORD.match(text[back]):
            back -= 1
        if text[back + 1:word] not in _REGEX_WORDS:
            return -1
    at, group = at + 1, False
    while at < len(text):
        char = text[at]
        if char == "\\":
            at += 2
            continue
        if char in "\r\n\u2028\u2029":
            return -1
        if group:
            group = char != "]"
        elif char == "[":
            group = True
        elif char == "/":
            return at + 1
        at += 1
    return -1


def _skip(text: str, at: int, py: bool) -> int:
    """The index just past the string or JavaScript regular expression that starts at text[at], or -1."""
    char = text[at]
    if char in _QUOTES:
        return _string_end(text, at)
    return _regex_end(text, at) if char == "/" and not py else -1


def _close(text: str, at: int, py: bool = False) -> int:
    """The index just past the bracket that closes the one at text[at], or -1."""
    stack: List[str] = []
    end = min(len(text), at + 20000)
    while at < end:
        char = text[at]
        skip = _comment_end(text, at, py)
        if skip < 0 and char in _SKIPS:
            skip = _skip(text, at, py)
        if skip >= 0:
            at = skip
            continue
        if char in _CLOSE:
            stack.append(_CLOSE[char])
        elif char in ")]}":
            if not stack or stack.pop() != char:
                return -1
            if not stack:
                return at + 1
        at += 1
    return -1


def _trim(text: str, begin: int, end: int, py: bool) -> Tuple[int, int]:
    """Where text[begin:end] starts and stops once the space and comments around it are left out; start is -1 when
    nothing is left."""
    start, stop, at = -1, begin, begin
    while at < end:
        char = text[at]
        if char in " \t\r\n":
            at += 1
            continue
        skip = _comment_end(text, at, py)
        if skip >= 0:
            at = skip
            continue
        if start < 0:
            start = at
        skip = _skip(text, at, py) if char in _SKIPS else -1
        at = skip if skip >= 0 else at + 1
        stop = min(at, end)
    return start, stop


def _spans(text: str, start: int, end: int, py: bool = False) -> List[Tuple[int, str]]:
    """text[start:end] split at the commas outside brackets, strings, and comments: each part without the space and
    comments around it, with where it starts in text, and empty parts left out."""
    parts, depth, begin, at = [], 0, start, start
    while at < end:
        char = text[at]
        skip = _comment_end(text, at, py)
        if skip >= 0:
            at = min(skip, end)
            continue
        skip = _skip(text, at, py) if char in _SKIPS else -1
        if skip >= 0:
            at = skip
            continue
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "," and depth == 0:
            parts.append((begin, at))
            begin = at + 1
        at += 1
    parts.append((begin, end))
    out = []
    for begin, stop in parts:
        first, last = _trim(text, begin, stop, py)
        if first >= 0:
            out.append((first, text[first:last]))
    return out


def _split(inner: str, py: bool = False) -> List[str]:
    return [part for _, part in _spans(inner, 0, len(inner), py)]


def _items(text: str, at: int, py: bool = False) -> Optional[List[Tuple[int, str]]]:
    """The parts inside the bracket at text[at], with where each starts."""
    end = _close(text, at, py)
    return None if end < 0 else _spans(text, at + 1, end - 1, py)


def _args(text: str, at: int, py: bool = False) -> Optional[List[str]]:
    """The arguments of the call whose ( is at text[at]."""
    items = _items(text, at, py)
    return None if items is None else [part for _, part in items]


_LITERAL = re.compile(r"([rRbBuUfF]{0,2})([\"'`])", re.A)


def _literal(arg: Optional[str]) -> Optional[str]:
    """The text of a string literal, or None when arg is anything else."""
    if arg is None:
        return None
    match = _LITERAL.match(arg)
    if not match or len(arg) < match.end() + 1 or arg[-1] != match.group(2):
        return None
    body, quote = arg[match.end():-1], match.group(2)
    if quote in body or (quote == "`" and "${" in body) or ("f" in match.group(1).lower() and "{" in body):
        return None
    return body


def _named(args: List[str], name: str, sep: str) -> Optional[str]:
    """The value of the argument name= (Python) or the property name: (an object), or None when it's not there."""
    pattern = re.compile(r"[\"']?" + re.escape(name) + r"[\"']?[ \t\r\n]*" + re.escape(sep) + r"(?!=)", re.A)
    for arg in args:
        match = pattern.match(arg)
        if match:
            return arg[match.end():].strip(" \t\r\n")
    return None


def _props(arg: str) -> List[str]:
    return _split(arg[1:-1]) if arg.startswith("{") and arg.endswith("}") else []


def _strings(arg: Optional[str], py: bool = False) -> Optional[List[str]]:
    """The strings in a literal list or tuple, or the one string a literal holds."""
    if arg is None:
        return None
    one = _literal(arg)
    if one is not None:
        return [one]
    if arg[:1] in "[(" and arg[-1:] in "])":
        values = [_literal(part) for part in _split(arg[1:-1], py)]
        return None if any(value is None for value in values) else values
    return None


# Paths

_PARAM_STYLES = {
    "express": re.compile(r":([A-Za-z_$][\w$]*)(?:\{[^}]*\}|\([^)]*\))?", re.A),
    "py": re.compile(r"\{([A-Za-z_]\w*)(?::(\w+))?\}|<(?:(\w+):)?([A-Za-z_]\w*)>", re.A),
}
_PLAIN = re.compile(r"[\w.~@!$&'+,;=%-]*", re.A)
_RE_GROUP = re.compile(r"\(\?P<([A-Za-z_]\w*)>[^/]*\)", re.A)


def _param(name: str) -> str:
    name = re.sub(r"[^\w]", "_", name, flags=re.A)
    return "{" + (name if re.match(r"[A-Za-z_]", name, re.A) else "_" + name) + "}"


def _segment(seg: str, style: str) -> Optional[str]:
    """seg as one segment of a path_prefix, or None where the path has to stop."""
    if style == "re":
        group = _RE_GROUP.fullmatch(seg)
        if group:
            return _param(group.group(1))
        return seg if re.fullmatch(r"[\w~-]*", seg, re.A) else None
    if style in _PARAM_STYLES:
        match = _PARAM_STYLES[style].fullmatch(seg)
        if match:
            groups = match.groups()
            if style == "express":
                return _param(groups[0])
            if (groups[1] or groups[2]) == "path":
                return None
            return _param(groups[0] or groups[3])
    return seg if _PLAIN.fullmatch(seg) and "*" not in seg and ":" not in seg else None


def clean(path: str, style: str) -> Tuple[str, bool]:
    """path as a path_prefix, and whether it had to stop early: params become {name}, and the path stops before a
    wildcard, an optional part, or anything else a path_prefix can't hold."""
    if style == "re":
        path = path[1:] if path.startswith("^") else path
        path = path[:-1] if path.endswith("$") and not path.endswith("\\$") else path
    out: List[str] = []
    cut = False
    for seg in path.split("/"):
        if not seg:
            continue
        piece = _segment(seg, style)
        if piece is None:
            cut = True
            break
        out.append(piece)
    return "/" + "/".join(out), cut


def _join(*parts: str) -> str:
    return "/".join(part.strip("/") for part in parts if part.strip("/"))


def _terms(path: str) -> set:
    terms = set()
    for seg in path.split("/"):
        if not seg or seg.startswith("{"):
            continue
        spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", seg)
        words = [word for word in re.split(r"[^a-z0-9]+", spaced.lower()) if word]
        terms.update(words)
        terms.add("".join(words))
    return terms


def use_of(path: str) -> Optional[dict]:
    """The first entry in uses whose words the path has."""
    terms = _terms(path)
    for entry in DATA["uses"]:
        if any(word in terms for word in entry.get("none", ())):
            continue
        if any(all(any(word in terms for word in group.split("|")) for group in groups) for groups in entry["any"]):
            return entry
    return None


def _part_methods(entry: dict) -> List[str]:
    slot = "{{" + entry.get("slot", "path") + "}}"
    part = CATALOG[entry["part"]]
    return next(route.get("methods", []) for route in part["routes"] if route["path_prefix"] == slot)


def _accepts(entry: dict, route: dict) -> bool:
    """Whether a route can be put to this use: a page takes only form posts, a REST framework resource is never a
    webhook, and the route has to take one of the methods the use limits."""
    methods = route["methods"]
    if route["page"] and not entry.get("form") or route.get("resource") and entry.get("not_resource"):
        return False
    allowed = _part_methods(entry)
    return methods is None or not allowed or any(method in allowed for method in methods)


# The app's packages

_JS_SPEC = re.compile(r"""(?:\bfrom[ \t]*|\bimport[ \t]*\(?[ \t]*|\brequire[ \t]*\([ \t]*)(["'])([^"'\n]+)\1""", re.A)
_PY_TOP = re.compile(r"^[ \t]*(?:from|import)[ \t]+([A-Za-z_]\w*)", re.A | re.M)
_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*", re.A)


def _package(spec: str) -> Optional[str]:
    if spec.startswith((".", "/")) or ":" in spec:
        return None
    parts = spec.split("/")
    return "/".join(parts[:2]) if spec.startswith("@") and len(parts) > 1 else parts[0]


def _pip(name: str) -> str:
    return re.sub(r"[_.]", "-", name.lower())


def _not_json(name: str) -> None:
    raise ValueError(name + " isn't JSON")


def _packages(files: List[str], texts: Dict[str, str], root: str) -> Tuple[set, set, List[str]]:
    """The JavaScript packages, the Python packages, and the folders with a package.json that depends on next."""
    js, py, next_roots = set(), set(), []
    for rel in files:
        name = _base(rel)
        if name == "package.json":
            text = _read(root, rel)
            try:
                data = json.loads(text, parse_constant=_not_json) if text is not None else None
            except (ValueError, RecursionError):
                data = None
            if not isinstance(data, dict):
                continue
            deps = set()
            for field in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                if isinstance(data.get(field), dict):
                    deps.update(data[field])
            js |= deps
            if "next" in deps:
                next_roots.append(_dir(rel))
        elif name in DATA["python_dep_files"] or (name.startswith("requirements") and name.endswith(".txt")):
            text = _read(root, rel)
            if text is not None:
                py.update(_pip(token) for token in _TOKEN.findall(text))
    for rel, text in texts.items():
        if rel.endswith(".py"):
            py.update(_pip(module) for module in _PY_TOP.findall(text))
        else:
            js.update(filter(None, (_package(match.group(2)) for match in _JS_SPEC.finditer(text))))
    return js, py, next_roots


def _has(entry: dict, js: set, py: set) -> bool:
    return any(name in js for name in entry.get("js", ())) or any(_pip(name) in py for name in entry.get("py", ()))


# Next.js routes, from the folders under app/ and pages/api/

_NEXT_FILE = re.compile(r"(route|page)\.(?:js|jsx|ts|tsx|mjs)", re.A)
_NEXT_API = re.compile(r"[^_][^/]*\.(?:js|jsx|ts|tsx|mjs)", re.A)
_NEXT_METHOD = re.compile(r"\bexport[ \t]+(?:async[ \t]+)?(?:function[ \t]*\*?[ \t]*|const[ \t]+|let[ \t]+|var[ \t]+)"
                          r"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b", re.A)
_NEXT_EXPORTS = re.compile(r"\bexport[ \t]+(?:const[ \t]+)?\{([^}]*)\}", re.A)


def _next_path(segments: List[str]) -> Tuple[Optional[str], Optional[str]]:
    """The route a folder path serves, and the name of the catch-all it ends in. None when the folder serves no route
    of its own: a private folder, or a route that intercepts another."""
    out = []
    for seg in segments:
        if seg.startswith("_") or seg.startswith("(."):
            return None, None
        if seg.startswith("@") or re.fullmatch(r"\([^)]*\)", seg):
            continue
        catch_all = re.fullmatch(r"\[\[?\.\.\.(\w+)\]\]?", seg, re.A)
        if catch_all:
            return "/" + "/".join(out), catch_all.group(1)
        param = re.fullmatch(r"\[(\w+)\]", seg, re.A)
        if param:
            out.append(_param(param.group(1)))
        elif _PLAIN.fullmatch(seg):
            out.append(seg)
        else:
            return "/" + "/".join(out), "?"
    return "/" + "/".join(out), None


def _next_methods(text: str) -> List[str]:
    found = set(_NEXT_METHOD.findall(text))
    for group in _NEXT_EXPORTS.findall(text):
        for item in group.split(","):
            name = item.split(" as ")[-1].strip(" \t\r\n")
            if name in VERBS:
                found.add(name)
    return sorted(found)


def _next_routes(files: List[str], texts: Dict[str, str], next_roots: List[str]) -> List[dict]:
    routes = []
    for root in next_roots:
        for base in ("app", "src/app", "pages/api", "src/pages/api"):
            top = _join(root, base) + "/"
            for rel in files:
                if not rel.startswith(top) or rel not in texts:
                    continue
                segments = rel[len(top):].split("/")
                name = segments.pop()
                if base.endswith("api"):
                    if not _NEXT_API.fullmatch(name):
                        continue
                    stem = name.rsplit(".", 1)[0]
                    path, catch_all = _next_path(["api"] + segments + ([] if stem == "index" else [stem]))
                    methods, page = None, False
                else:
                    kind = _NEXT_FILE.fullmatch(name)
                    if not kind:
                        continue
                    path, catch_all = _next_path(segments)
                    page = kind.group(1) == "page"
                    methods = None if page else _next_methods(texts[rel])
                    if methods == []:
                        continue
                if path is None:
                    continue
                routes.append({"path": path, "methods": methods, "at": rel, "page": page})
                if catch_all == "nextauth":
                    for extra in DATA["nextauth_routes"]:
                        routes.append({"path": _join_path(path, extra), "methods": ["POST"], "at": rel,
                                       "page": False})
    return routes


def _join_path(prefix: str, path: str) -> str:
    return "/" + _join(prefix, path)


# Calls that add routes, and calls that mount a group of them under a prefix

_JS_IMPORT = re.compile(r"\bimport[ \t]+(?:type[ \t]+)?([A-Za-z_$][\w$]*)?[ \t]*,?[ \t]*(\{[^}]*\})?[ \t]*"
                        r"(?:\*[ \t]*as[ \t]+([A-Za-z_$][\w$]*))?[ \t\r\n]*from[ \t]*([\"'])([^\"'\n]+)\4", re.A)
_JS_REQUIRE = re.compile(r"\b(?:const|let|var)[ \t]+([A-Za-z_$][\w$]*)[ \t]*=[ \t]*require[ \t]*\([ \t]*([\"'])"
                         r"([^\"'\n]+)\2[ \t]*\)", re.A)
_JS_CTOR = re.compile(r"\b(?:const|let|var)[ \t]+([A-Za-z_$][\w$]*)[ \t]*(?::[^=\n]+)?=[ \t]*(?:new[ \t]+)?"
                      r"(?:[A-Za-z_$][\w$]*\.)?(express|Router|Fastify|fastify|Hono|OpenAPIHono|Elysia|AutoRouter|"
                      r"IttyRouter)[ \t]*\(", re.A)
_JS_BASE_PATH = re.compile(r"[ \t\r\n]*\.[ \t\r\n]*basePath[ \t]*\(", re.A)
_JS_CALL = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)[ \t\r\n]*\.[ \t\r\n]*(get|post|put|patch|delete|all|use|route|"
                      r"register)[ \t]*\(", re.A)
_JS_PATH_ARG = re.compile(r"[ \t\r\n]*[\"'`]/", re.A)
_JS_CHAINED = re.compile(r"[ \t\r\n]*\.[ \t\r\n]*(get|post|put|patch|delete|all)[ \t]*\(", re.A)
_JS_TARGET = re.compile(r"([A-Za-z_$][\w$]*)(?:\.routes\(\))?|(?:require|import)[ \t]*\([ \t]*([\"'])([^\"'\n]+)\2"
                        r"[ \t]*\)", re.A)
_JS_MEMBER = re.compile(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+|[A-Z][A-Z0-9_]*", re.A)
_FETCH_HANDLER = re.compile(r"\basync[ \t]+fetch[ \t]*\(|\bfetch[ \t]*:[ \t]*(?:async[ \t]*)?(?:function[ \t]*)?\(|"
                            r"addEventListener\([ \t]*[\"']fetch[\"']", re.A)
_PATHNAME = re.compile(r"\bpathname[ \t]*===?[ \t]*([\"'`])(/[^\"'`\n]*)\1|([\"'`])(/[^\"'`\n]*)\3[ \t]*===?[ \t]*"
                       r"[\w$.]*pathname\b|\bpathname[ \t]*\.[ \t]*startsWith[ \t]*\([ \t]*([\"'`])(/[^\"'`\n]*)\5",
                       re.A)
_CASE = re.compile(r"\bcase[ \t]+([\"'`])(/[^\"'`\n]*)\1[ \t]*:", re.A)
_SWITCH = re.compile(r"\bswitch[ \t]*\([ \t]*[\w$.]*pathname\b", re.A)

_PY_FROM = re.compile(r"^[ \t]*from[ \t]+(\.*[\w.]*)[ \t]+import[ \t]+(\([^)]*\)|[^\n#]+)", re.A | re.M)
_PY_IMPORT = re.compile(r"^[ \t]*import[ \t]+([^\n#]+)", re.A | re.M)
_PY_CTOR = re.compile(r"^[ \t]*([A-Za-z_]\w*)[ \t]*(?::[^=\n]+)?=[ \t]*(?:[A-Za-z_][\w.]*\.)?(FastAPI|APIRouter|Flask|"
                      r"Blueprint|Starlette)[ \t]*\(", re.A | re.M)
_PY_SERVER = re.compile(r"^[ \t]*(?:from|import)[ \t]+(?:fastapi|flask|starlette)\b", re.A | re.M)
_PY_DECORATOR = re.compile(r"^[ \t]*@([A-Za-z_]\w*)[ \t]*\.[ \t]*(get|post|put|patch|delete|head|options|route|"
                           r"api_route)[ \t]*\(", re.A | re.M)
_PY_MOUNT = re.compile(r"(?<![\w.])([A-Za-z_]\w*)[ \t]*\.[ \t]*(include_router|register_blueprint)[ \t]*\(", re.A)
_PY_TARGET = re.compile(r"([A-Za-z_]\w*)(?:\.([A-Za-z_]\w*))?", re.A)
_DJANGO_ROOT = re.compile(r"^[ \t]*ROOT_URLCONF[ \t]*=[ \t]*[\"']([\w.]+)[\"']", re.A | re.M)
_DJANGO_PATTERNS = re.compile(r"^[ \t]*urlpatterns[ \t]*(?::[^=\n]+)?\+?=[ \t]*", re.A | re.M)
_DJANGO_PATH = re.compile(r"(path|re_path|url)[ \t]*\(", re.A)
_DJANGO_INCLUDE = re.compile(r"include[ \t]*\(", re.A)
_DJANGO_TERM = re.compile(r"\*?[ \t]*([A-Za-z_][\w.]*)", re.A)
_DRF_ROUTER = re.compile(r"^[ \t]*([A-Za-z_]\w*)[ \t]*=[ \t]*(?:[A-Za-z_][\w.]*\.)?(?:DefaultRouter|SimpleRouter)"
                         r"[ \t]*\(", re.A | re.M)
_DRF_REGISTER = re.compile(r"(?<![\w.])([A-Za-z_]\w*)[ \t]*\.[ \t]*register[ \t]*\(", re.A)


class _Mounts:
    """Where each group of routes is mounted. A key is (file, receiver), with receiver None for every receiver in the
    file that has no mount of its own; a value lists (file, receiver, prefix, replaces its own prefix). A prefix of
    None is one the source sets at run time."""

    def __init__(self):
        self.into: Dict[Tuple[str, Optional[str]], List[tuple]] = {}
        self.own: Dict[Tuple[str, str], Optional[str]] = {}

    def add(self, target: Tuple[str, Optional[str]], source: Tuple[str, str], prefix: Optional[str],
            replaces: bool = False) -> None:
        self.into.setdefault(target, []).append((source[0], source[1], prefix, replaces))

    def targets(self, rel: str) -> bool:
        return any(key[0] == rel for key in self.into)

    def prefixes(self, rel: str, receiver: str, seen: Tuple = ()) -> List[Optional[str]]:
        """Every prefix the receiver's routes are served under, joined with its own; None for one that isn't known."""
        own = self.own.get((rel, receiver), "")
        if (rel, receiver) in seen or len(seen) > 20:
            return [None]
        incoming = self.into.get((rel, receiver)) or self.into.get((rel, None))
        if not incoming:
            return [own]
        out: List[Optional[str]] = []
        cap = DATA["limits"]["mounts"]
        for source, parent, prefix, replaces in incoming:
            for outer in self.prefixes(source, parent, seen + ((rel, receiver),)):
                tail = "" if replaces else own
                out.append(None if outer is None or prefix is None or tail is None else _join(outer, prefix, tail))
                if len(out) >= cap:
                    return out
        return out


def _resolve_js(files: set, rel: str, spec: str) -> Optional[str]:
    if not spec.startswith("."):
        return None
    parts: List[str] = [] if not _dir(rel) else _dir(rel).split("/")
    for piece in spec.split("/"):
        if piece == "..":
            if not parts:
                return None
            parts.pop()
        elif piece not in (".", ""):
            parts.append(piece)
    base = "/".join(parts)
    if not base:
        return next((name for name in ["index" + ext for ext in JS_EXT] if name in files), None)
    stems = [base] + ([base[:-3]] if base.endswith(".js") else [])
    for stem in stems:
        for candidate in [stem] + [stem + ext for ext in JS_EXT] + [stem + "/index" + ext for ext in JS_EXT]:
            if candidate in files:
                return candidate
    return None


def _js_scan(rel: str, text: str, files: set, mounts: _Mounts, found: List[dict]) -> None:
    """Reads one JavaScript file's imports, routers, and mounts, and adds its route calls to found."""
    imports: Dict[str, str] = {}
    for match in _JS_IMPORT.finditer(text):
        target = _resolve_js(files, rel, match.group(5))
        names = [match.group(1), match.group(3)] + [item.split(" as ")[-1].strip(" \t\r\n")
                                                     for item in (match.group(2) or "{}")[1:-1].split(",")]
        for name in names:
            if name and target:
                imports[name] = target
    for match in _JS_REQUIRE.finditer(text):
        target = _resolve_js(files, rel, match.group(3))
        if target:
            imports[match.group(1)] = target
    routers = set()
    for match in _JS_CTOR.finditer(text):
        routers.add(match.group(1))
        end = _close(text, match.end() - 1)
        base = _JS_BASE_PATH.match(text, end) if end > 0 else None
        if base:
            args = _args(text, base.end() - 1)
            mounts.own[(rel, match.group(1))] = _literal(args[0]) if args else None
    server = any(_package(match.group(2)) in SERVER_PACKAGES for match in _JS_SPEC.finditer(text))

    def target_of(arg: str) -> Optional[Tuple[str, Optional[str]]]:
        match = _JS_TARGET.fullmatch(arg)
        if not match:
            return None
        if match.group(3):
            target = _resolve_js(files, rel, match.group(3))
            return (target, None) if target else None
        name = match.group(1)
        if name in routers:
            return rel, name
        return (imports[name], None) if name in imports else None

    for match in _JS_CALL.finditer(text):
        if _commented(text, match.start(), ("//", "/*", "*")):
            continue
        receiver, verb = match.group(1), match.group(2)
        if verb not in ("use", "route", "register") and not _JS_PATH_ARG.match(text, match.end()):
            continue
        args = _args(text, match.end() - 1)
        if not args:
            continue
        if verb == "use" or verb == "register" or verb == "route" and len(args) > 1 and not args[0].startswith("{"):
            if verb == "register":
                target = target_of(args[0])
                options = args[1] if len(args) > 1 else "{}"
                given = _named(_props(options), "prefix", ":") if options.startswith("{") else "options"
                prefix = "" if given is None else _literal(given)
            else:
                target = target_of(args[-1])
                first = _literal(args[0]) if len(args) > 1 else ""
                if first is not None:
                    prefix = first
                elif args[0].startswith("`") or "+" in args[0] or _JS_MEMBER.fullmatch(args[0]):
                    prefix = None
                else:
                    prefix = ""
            if target is not None:
                mounts.add(target, (rel, receiver), prefix)
            continue
        if receiver in NOT_ROUTERS and receiver not in routers:
            continue
        if verb == "route":
            if args[0].startswith("{"):
                props = _props(args[0])
                path = _literal(_named(props, "url", ":") or _named(props, "path", ":"))
                methods = _strings(_named(props, "method", ":"))
            else:
                path, methods, end = _literal(args[0]), [], _close(text, match.end() - 1)
                chained = _JS_CHAINED.match(text, end) if end > 0 and len(args) == 1 else None
                while chained:
                    methods.append(chained.group(1))
                    end = _close(text, chained.end() - 1)
                    chained = _JS_CHAINED.match(text, end) if end > 0 else None
            if path is None or not path.startswith("/") or not methods:
                continue
        else:
            path, methods = _literal(args[0]), [verb]
            if path is None or not path.startswith("/"):
                continue
        found.append({"file": rel, "receiver": receiver, "raw": path, "style": "express",
                      "methods": _verbs(methods), "at": f"{rel}:{_line(text, match.start())}",
                      "router": receiver in routers or receiver == "fastify", "server": server})
    if _FETCH_HANDLER.search(text):
        hits = [(m.start(), m.group(2) or m.group(4) or m.group(6)) for m in _PATHNAME.finditer(text)]
        if _SWITCH.search(text):
            hits += [(m.start(), m.group(2)) for m in _CASE.finditer(text)]
        for at, path in sorted(hits):
            if not _commented(text, at, ("//", "/*", "*")):
                found.append({"file": rel, "receiver": None, "raw": path, "style": "plain", "methods": None,
                              "at": f"{rel}:{_line(text, at)}", "router": True, "server": True})


def _verbs(methods: List[str]) -> Optional[List[str]]:
    upper = sorted({method.upper() for method in methods})
    return None if "ALL" in upper or not upper else upper


class _Modules:
    """The Python files by module path, so a module name finds its file without reading the whole list."""

    def __init__(self, files: List[str]):
        self.files = set(files)
        self.by_tail: Dict[str, List[str]] = {}
        for rel in files:
            if not rel.endswith(".py"):
                continue
            stem = rel[:-3]
            stem = stem[:-len("/__init__")] if stem.endswith("/__init__") else stem
            parts = stem.split("/")
            for start in range(len(parts)):
                self.by_tail.setdefault("/".join(parts[start:]), []).append(rel)
        for found in self.by_tail.values():
            found.sort(key=lambda c: (len(c), c))


def _resolve_py(modules: _Modules, rel: str, module: str) -> Optional[str]:
    """The file a module name is in, from the file that imports it."""
    files = modules.files
    if module.startswith("."):
        level = len(module) - len(module.lstrip("."))
        parts = _dir(rel).split("/") if _dir(rel) else []
        if level - 1 > len(parts):
            return None
        parts = parts[:len(parts) - (level - 1)]
        rest = module[level:]
        stem = "/".join(parts + (rest.split(".") if rest else []))
        for candidate in (stem + ".py", stem + "/__init__.py") if stem else ("__init__.py",):
            if candidate in files:
                return candidate
        return None
    matches = modules.by_tail.get(module.replace(".", "/"))
    return matches[0] if matches else None


def _py_bindings(rel: str, text: str, files: _Modules) -> Dict[str, Tuple[str, Optional[str]]]:
    """What each imported name is: (file, None) for a module, (file, name) for a name inside one."""
    out: Dict[str, Tuple[str, Optional[str]]] = {}
    for match in _PY_FROM.finditer(text):
        module = match.group(1)
        for item in match.group(2).strip("() \t\r\n").split(","):
            pieces = item.split()
            if not pieces:
                continue
            name, bound = pieces[0], pieces[-1]
            child = _resolve_py(files, rel, module + ("" if module.endswith(".") else ".") + name)
            if child:
                out[bound] = (child, None)
                continue
            parent = _resolve_py(files, rel, module)
            if parent:
                out[bound] = (parent, name)
    for match in _PY_IMPORT.finditer(text):
        for item in match.group(1).split(","):
            pieces = item.split()
            if len(pieces) == 3 and pieces[1] == "as":
                target = _resolve_py(files, rel, pieces[0])
                if target:
                    out[pieces[2]] = (target, None)
    return out


def _py_scan(rel: str, text: str, files: _Modules, mounts: _Mounts, found: List[dict]) -> None:
    """Reads one Python file's routers and mounts, and adds its route decorators to found."""
    bindings = _py_bindings(rel, text, files)
    routers: Dict[str, str] = {}
    for match in _PY_CTOR.finditer(text):
        routers[match.group(1)] = match.group(2)
        args = _args(text, match.end() - 1, True) or []
        given = _named(args, "url_prefix" if match.group(2) == "Blueprint" else "prefix", "=")
        if given is not None:
            mounts.own[(rel, match.group(1))] = _literal(given)
    server = bool(_PY_SERVER.search(text))
    for match in _PY_MOUNT.finditer(text):
        if _commented(text, match.start(), ("#",)):
            continue
        args = _args(text, match.end() - 1, True)
        target = _PY_TARGET.fullmatch(args[0]) if args else None
        if not target:
            continue
        name, attr = target.groups()
        if attr is None and name in routers:
            key: Optional[Tuple[str, Optional[str]]] = (rel, name)
        elif attr is None and name in bindings and bindings[name][1]:
            key = bindings[name]
        elif attr is not None and name in bindings and bindings[name][1] is None:
            key = (bindings[name][0], attr)
        else:
            key = None
        if key is None:
            continue
        flask = match.group(2) == "register_blueprint"
        given = _named(args[1:], "url_prefix" if flask else "prefix", "=")
        mounts.add(key, (rel, match.group(1)), "" if given is None else _literal(given), flask and given is not None)
    for match in _PY_DECORATOR.finditer(text):
        receiver, verb = match.group(1), match.group(2)
        args = _args(text, match.end() - 1, True)
        path = _literal(args[0]) if args else None
        if path is None:
            continue
        if verb in ("route", "api_route"):
            methods = _strings(_named(args[1:], "methods", "="), True)
            methods = ["GET"] if methods is None else methods
        else:
            methods = [verb]
        found.append({"file": rel, "receiver": receiver, "raw": path, "style": "py", "methods": _verbs(methods),
                      "at": f"{rel}:{_line(text, match.start())}", "router": receiver in routers,
                      "server": server})


def _calls(files: List[str], texts: Dict[str, str]) -> Tuple[List[dict], List[dict]]:
    """The routes the JavaScript and Python files add with calls, and the ones under a prefix set at run time."""
    names, modules, mounts, found = set(files), _Modules(files), _Mounts(), []
    for rel, text in texts.items():
        if rel.endswith(".py"):
            _py_scan(rel, text, modules, mounts, found)
        else:
            _js_scan(rel, text, names, mounts, found)
    routes, unresolved = [], []
    for call in found:
        targeted = (call["file"], call["receiver"]) in mounts.into or (call["file"], None) in mounts.into
        if not (call["router"] or (call["server"] or targeted) and call["receiver"] not in NOT_ROUTERS):
            continue
        prefixes = mounts.prefixes(call["file"], call["receiver"]) if call["receiver"] else [""]
        for prefix in prefixes:
            path, _ = clean(call["raw"] if prefix is None else "/" + _join(prefix, call["raw"]), call["style"])
            route = {"path": path, "methods": call["methods"], "at": call["at"], "page": False}
            (unresolved if prefix is None else routes).append(dict(route, why="prefix") if prefix is None else route)
    return routes, unresolved


# Django, from ROOT_URLCONF down through each include

def _django(files: List[str], texts: Dict[str, str]) -> Tuple[List[dict], List[dict]]:
    modules = _Modules(files)
    roots = []
    for rel, text in texts.items():
        if rel.endswith(".py"):
            for module in _DJANGO_ROOT.findall(text):
                target = _resolve_py(modules, "", module)
                if target and target not in roots:
                    roots.append(target)
    confs = {rel: _urlconf(rel, text, modules, texts) for rel, text in texts.items()
             if rel.endswith(".py") and "urlpatterns" in text}
    if not roots:
        included: set = set()

        def targets(entries: List[dict]) -> None:
            for entry in entries:
                if entry["kind"] == "file":
                    included.add(entry["target"])
                elif entry["kind"] == "nested":
                    targets(entry["items"])

        for entries in confs.values():
            targets(entries)
        roots = [rel for rel in sorted(confs) if rel not in included]
    routes: List[dict] = []
    unresolved: List[dict] = []

    def visit(rel: str, entries: List[dict], prefix: str, chain: Tuple[str, ...]) -> None:
        for entry in entries:
            piece, cut = clean(entry["route"], entry["style"])
            path = "/" + _join(prefix, piece)
            at = f"{rel}:{entry['line']}"
            kind = entry["kind"]
            if kind == "leaf":
                routes.append({"path": path, "methods": None, "at": at, "page": False})
            elif kind == "known" and not cut:
                for leaf in entry["leaves"]:
                    leaf_path, _ = clean(leaf, entry["leaf_style"])
                    routes.append({"path": "/" + _join(path, leaf_path), "methods": None,
                                   "at": f"{at} ({entry['module']})", "page": False,
                                   "resource": entry.get("resource", False)})
            elif cut or kind == "unknown" or len(chain) > DATA["limits"]["includes"] or kind == "file" and (
                    entry["target"] in chain or entry["target"] not in confs):
                unresolved.append({"path": path, "methods": None, "at": at, "page": False, "why": "include"})
            elif kind == "nested":
                visit(rel, entry["items"], path, chain)
            else:
                visit(entry["target"], confs[entry["target"]], path, chain + (entry["target"],))

    for root in roots:
        if root in confs:
            visit(root, confs[root], "", (root,))
    return routes, unresolved


def _drf_routers(text: str) -> Dict[str, List[str]]:
    """The prefixes each Django REST framework router in a file registers."""
    routers: Dict[str, List[str]] = {match.group(1): [] for match in _DRF_ROUTER.finditer(text)}
    for match in _DRF_REGISTER.finditer(text):
        if match.group(1) in routers and not _commented(text, match.start(), ("#",)):
            args = _args(text, match.end() - 1, True)
            prefix = _literal(args[0]) if args else None
            if prefix is not None:
                routers[match.group(1)].append(prefix)
    return routers


def _urlconf(rel: str, text: str, modules: _Modules, texts: Dict[str, str]) -> List[dict]:
    """The entries of a file's urlpatterns: each a path() with what it leads to."""
    bindings = _py_bindings(rel, text, modules)
    routers = _drf_routers(text)

    def router(expr: str) -> Optional[Tuple[str, List[str]]]:
        """The prefixes a router's .urls holds, and the router's name, for an expression such as router.urls."""
        if not expr.endswith(".urls"):
            return None
        name = expr[:-len(".urls")]
        if name in routers:
            return name, routers[name]
        bound = bindings.get(name)
        if bound and bound[1] and bound[0] in texts:
            found = _drf_routers(texts[bound[0]])
            if bound[1] in found:
                return name, found[bound[1]]
        return None

    def from_router(line: int, route: str, style: str, expr: str) -> Optional[dict]:
        found = router(expr)
        if found is None:
            return None
        return {"route": route, "style": style, "line": line, "kind": "known", "module": found[0],
                "leaves": found[1], "leaf_style": "re", "resource": True}

    def entries(items: List[Tuple[int, str]], depth: int = 0) -> List[dict]:
        out = []
        for offset, item in items:
            line = _line(text, offset)
            if item.startswith("*"):
                spread = from_router(line, "", "py", item.lstrip("* \t"))
                if spread:
                    out.append(spread)
                continue
            call = _DJANGO_PATH.match(item)
            if not call:
                continue
            spans = _items(text, offset + call.end() - 1, True)
            route = _literal(spans[0][1]) if spans else None
            if route is None:
                continue
            style = "py" if call.group(1) == "path" else "re"
            target = spans[1] if len(spans) > 1 else None
            include = _DJANGO_INCLUDE.match(target[1]) if target else None
            if not include:
                out.append({"route": route, "style": style, "line": line, "kind": "leaf"})
                continue
            inner = _items(text, target[0] + include.end() - 1, True) or []
            first_at, first = inner[0] if inner else (0, "")
            if first.startswith("(") and first.endswith(")"):
                first = (_split(first[1:-1], True) or [""])[0]
            module = _literal(first)
            entry = {"route": route, "style": style, "line": line}
            if first.startswith("[") and depth >= DATA["limits"]["includes"]:
                entry.update(kind="unknown")
            elif first.startswith("["):
                entry.update(kind="nested", items=entries(_items(text, first_at, True) or [], depth + 1))
            elif module is not None and module in DATA["django_includes"]:
                entry.update(kind="known", module=module, leaves=DATA["django_includes"][module], leaf_style="py")
            elif module is not None:
                found = _resolve_py(modules, "", module)
                entry.update(kind="file", target=found) if found else entry.update(kind="unknown")
            elif first in bindings and bindings[first][1] is None:
                entry.update(kind="file", target=bindings[first][0])
            else:
                entry = from_router(line, route, style, first) or dict(entry, kind="unknown")
            out.append(entry)
        return out

    out: List[dict] = []
    for match in _DJANGO_PATTERNS.finditer(text):
        at = match.end()
        while at < len(text):
            if text[at] == "[":
                end = _close(text, at, True)
                if end < 0:
                    break
                out += entries(_items(text, at, True) or [])
            else:
                term = _DJANGO_TERM.match(text, at)
                if not term:
                    break
                spread = from_router(_line(text, at), "", "py", term.group(1))
                if spread:
                    out.append(spread)
                end = term.end()
                if end < len(text) and text[end] == "(":
                    end = _close(text, end, True)
                    if end < 0:
                        break
            gap = re.match(r"[ \t]*\+[ \t\r\n]*", text[end:end + 200], re.A)
            if not gap:
                break
            at = end + gap.end()
    return out


# Putting it together

def scan(root: str) -> dict:
    """What the app in root is built with, and its routes: the ones to limit, the ones whose path isn't known until
    the app runs, and the rest."""
    files, truncated = _walk(root)
    texts: Dict[str, str] = {}
    for rel in files:
        if _is_source(rel) and len(texts) < DATA["limits"]["files"]:
            text = _read(root, rel)
            if text is not None:
                texts[rel] = text
    js, py, next_roots = _packages(files, texts, root)
    names = {_base(rel) for rel in files}

    def there(entry: dict) -> bool:
        return (any(name in names for name in entry.get("files", ()))
                or any(os.path.isdir(os.path.join(root, d)) for d in entry.get("dirs", ())))

    frameworks: List[str] = []
    for entry in DATA["frameworks"]:
        if any(other in frameworks for other in entry.get("unless", ())):
            continue
        if _has(entry, js, py) or there(entry):
            frameworks.append(entry["id"])
    hosting = [entry["id"] for entry in DATA["hosting"] if there(entry)]
    found = {
        "frameworks": frameworks,
        "hosting": hosting,
        "payments": [entry["id"] for entry in DATA["payments"] if _has(entry, js, py)],
        "messaging": [entry["id"] for entry in DATA["messaging"] if _has(entry, js, py)],
        "sessions": [entry["id"] for entry in DATA["sessions"]
                     if _has(entry, js, py) or entry.get("framework") in frameworks],
    }
    keys: List[str] = []
    for entry in DATA["sessions"]:
        if entry["id"] in found["sessions"]:
            keys += [cookie for cookie in entry["cookies"] if cookie not in keys]

    raw, unknown = _calls(files, texts)
    raw = _next_routes(files, texts, next_roots) + raw
    if "django" in frameworks:
        more, missing = _django(files, texts)
        raw += more
        unknown += missing
    routes, other, unresolved = [], [], []
    for route in raw:
        entry = use_of(route["path"])
        if entry and _accepts(entry, route):
            routes.append({"use": entry["id"], "path": route["path"], "methods": route["methods"], "at": route["at"]})
        else:
            other.append({"path": route["path"], "methods": route["methods"], "at": route["at"]})
    for route in unknown:
        entry = use_of(route["path"])
        if route["why"] == "include" or entry and _accepts(entry, route):
            unresolved.append({"use": entry["id"] if entry else None, "path": route["path"], "at": route["at"],
                               "why": route["why"]})
    return {
        "found": found,
        "session_keys": keys or list(DATA["default_session_keys"]),
        "routes": _unique(sorted(routes, key=lambda r: (ORDER[r["use"]], r["path"], r["at"])), ("use", "path")),
        "unresolved": sorted(unresolved, key=lambda r: (r["at"], r["path"])),
        "other": _unique(sorted(other, key=lambda r: (r["path"], r["at"])), ("path",)),
        "truncated": truncated,
    }


def _unique(items: List[dict], fields: Tuple[str, ...]) -> List[dict]:
    seen, out = set(), []
    for item in items:
        key = tuple(item[field] for field in fields)
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def _segments(path: str) -> List[str]:
    return [seg for seg in path.split("/") if seg]


def _covers(shorter: str, longer: str) -> bool:
    """Whether every path under longer is also under shorter, and shorter is the shorter of the two."""
    outer, inner = _segments(shorter), _segments(longer)
    return len(outer) < len(inner) and inner[:len(outer)] == outer


def _known_parts(found: dict) -> List[Tuple[str, dict]]:
    """The name and policy part of each framework found that serves the same paths on every site, as WordPress does."""
    return [(entry["name"], copy.deepcopy(CATALOG[entry["part"]])) for entry in DATA["frameworks"]
            if "part" in entry and entry["id"] in found["found"]["frameworks"]]


def _merge_action(action: dict, added: dict) -> dict:
    """action, with the limits and forbidden fields it doesn't have from another part's action of the same name."""
    merged = dict(action, limits=templates.merge_limits(added.get("limits", []), action.get("limits", [])))
    fields = dict.fromkeys(action.get("forbidden_fields", []) + added.get("forbidden_fields", []))
    return dict(merged, forbidden_fields=list(fields)) if fields else merged


def policy(found: dict) -> dict:
    """A starter policy in shadow mode with a route for each route found, the routes of a framework that has the same
    ones on every site, and only the actions, keys, and outcomes those routes use, or the framework's plugin names."""
    data = copy.deepcopy(CATALOG["base"])
    data["session_keys"] = list(found["session_keys"])
    routes: List[dict] = []
    keys: Dict[str, dict] = {}
    outcomes: Dict[str, str] = {}
    signs_up = any(route["use"] == "sign-up" for route in found["routes"])
    verifies = any(route["use"] == "verify-email" for route in found["routes"])
    for route in found["routes"]:
        entry = USES[route["use"]]
        if entry["id"] == "verify-email" and not signs_up:
            continue
        part = copy.deepcopy(CATALOG["sign_up_verified" if entry["id"] == "sign-up" and verifies else entry["part"]])
        slot = "{{" + entry.get("slot", "path") + "}}"
        for item in part["routes"]:
            if item["path_prefix"] == slot:
                item["path_prefix"] = route["path"]
                text = item["description"].replace(" Change the path to yours.", "")
                item["description"] = f"{text} Found at {route['at']}."
                routes.append(item)
        for name, action in part["actions"].items():
            data["actions"].setdefault(name, action)
        for name, key in part["keys"].items():
            keys.setdefault(name, key)
        for name, outcome in part["outcomes"].items():
            outcomes.setdefault(name, outcome)
    # A route that a shorter one for the same action already covers adds nothing.
    kept = [route for route in routes if not any(
        other["action"] == route["action"] and _covers(other["path_prefix"], route["path_prefix"]) for other in routes)]
    known_actions = {"default"}
    for _, part in _known_parts(found):
        kept += part["routes"]
        known_actions.update(part["actions"])
        data["global_limits"] = templates.merge_limits(data["global_limits"], part.get("global_limits", []))
        for name, action in part["actions"].items():
            mine = data["actions"].get(name)
            data["actions"][name] = _merge_action(mine, action) if mine else action
        for into, name in ((keys, "keys"), (outcomes, "outcomes")):
            for key, value in part[name].items():
                into.setdefault(key, value)
    taken: Dict[str, int] = {}
    for route in kept:
        taken[route["name"]] = taken.get(route["name"], 0) + 1
        if taken[route["name"]] > 1:
            route["name"] = f"{route['name']}-{taken[route['name']]}"
    # The most exact route comes first: the longest path, and of two routes on one path, the one that names methods.
    kept.sort(key=lambda r: (-len(_segments(r["path_prefix"])), -len(r["path_prefix"]), r["path_prefix"],
                             not r.get("methods"), r["name"]))
    data["routes"] = kept + data["routes"]
    used_actions = {route["action"] for route in data["routes"] if "action" in route} | known_actions
    data["actions"] = {name: action for name, action in data["actions"].items() if name in used_actions}
    limits = [limit for action in data["actions"].values() for limit in action.get("limits", [])]
    limits += data["global_limits"]
    used_keys = {limit["by"] for limit in limits} | {limit.get("distinct") for limit in limits}
    used_keys |= {keys[name]["prefix_of"] for name in list(used_keys) if name in keys and "prefix_of" in keys[name]}
    used_outcomes = {limit.get("outcome") for limit in limits} | {limit.get("confirmed_by") for limit in limits}
    keys = {name: key for name, key in keys.items() if name in used_keys}
    outcomes = {name: outcome for name, outcome in outcomes.items() if name in used_outcomes}
    if keys:
        data["keys"] = keys
    if outcomes:
        data["outcomes"] = outcomes
    return data


_TABLES = ("frameworks", "hosting", "payments", "messaging", "sessions")
_NAMES = {(table, entry["id"]): entry.get("name", entry["id"]) for table in _TABLES for entry in DATA[table]}
_WHY = {"prefix": "prefix set at run time", "include": "include not followed"}


def report(found: dict, data: dict, wrote: Optional[str], rulepack: Optional[str] = None) -> str:
    """What init found and wrote, for a person to read."""
    names = [_NAMES[(table, item)] for table in _TABLES for item in found["found"][table]
             if table != "sessions" or item not in found["found"]["frameworks"]]
    limited = {route["path_prefix"]: route for route in data["routes"] if not route.get("decoy")}
    shown = [route for route in found["routes"] if route["path"] in limited]
    known = [(name, route) for name, part in _known_parts(found) for route in part["routes"]]
    lines = [f"Found      {', '.join(names) or 'nothing'}"]
    counts = [f"{len(shown) + len(known)} to limit"]
    if found["unresolved"]:
        counts.append(f"{len(found['unresolved'])} to check")
    counts.append(f"{len(found['other'])} other" + ("" if len(found["other"]) == 1 else "s"))
    lines.append(f"Routes     {', '.join(counts)}")
    rows = [(route["use"], " ".join(limited[route["path"]].get("methods") or ["any"]), route["path"], route["at"])
            for route in shown]
    rows += [(route["name"], " ".join(route.get("methods") or ["any"]), route["path_prefix"], name)
             for name, route in known]
    rows += [(item["use"] or "-", "", item["path"], f"{item['at']}, {_WHY[item['why']]}")
             for item in found["unresolved"]]
    widths = [max([len(row[col]) for row in rows] + [0]) for col in range(3)]
    for at, row in enumerate(rows):
        if at == len(shown) + len(known):
            lines.append("To check")
        lines.append("  " + "  ".join(row[col].ljust(widths[col]) for col in range(3)) + "  " + row[3])
    default = not found["found"]["sessions"]
    lines.append(f"Sessions   {', '.join(found['session_keys'])}" + (", none found" if default else ""))
    if found["truncated"]:
        lines.append("Stopped    folder too large or too deep; run init in the app's own folder")
    if wrote:
        lines.append(f"Wrote      {wrote}, in shadow mode" + (f", and {rulepack}" if rulepack else ""))
    else:
        lines.append("Wrote      nothing (dry run)")
    links = [entry["docs"] for table in ("hosting", "frameworks") for entry in DATA[table]
             if entry["id"] in found["found"][table]]
    steps = [f"Wire it in: {link}" for link in dict.fromkeys(links or [DATA["wire_docs"]])]
    if limited:
        steps.append(f"Report outcomes: {DATA['outcomes_docs']}")
    else:
        steps.append(f"Add routes: {DATA['templates_docs']}")
    if any(route.get("kind") == "machine" for route in limited.values()):
        steps.append("Webhooks: add allow_networks to each")
    if default:
        steps.append("Sessions: set session_keys to your session cookie")
    if found["unresolved"]:
        steps.append("To check: add those routes by hand")
    lines += [("Next       " if at == 0 else "           ") + step for at, step in enumerate(steps)]
    return "\n".join(lines) + "\n"


def record(root: str) -> dict:
    """What the tests compare between the Python and JavaScript commands: the scan, the policy, and the report."""
    found = scan(root)
    data = policy(found)
    return {"scan": found, "policy": data, "report": report(found, data, "oluso-policy.json")}
