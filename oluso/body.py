"""The query and body as the app behind Oluso parses them.

Checks that search raw text miss what a parser decodes: a JSON escape such as \\u002f, a multipart field, or a
form whose body happens to start with {. This module reads the body by its Content-Type, the way frameworks do,
and falls back to the other readings when the first one fails, so the checks judge every value an app could
receive. Every limit below is a fixed number, and Parsed.complete says when one was reached.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from itertools import accumulate
from typing import List, Optional, Tuple
from urllib.parse import parse_qsl

MAX_PARSE = 1024 * 1024  # body characters parsed
MAX_ITEMS = 2000         # names and values collected
MAX_DEPTH = 32           # JSON nesting followed
MAX_NESTING = 512        # JSON nesting parsed at all: PHP's json_decode default, and inside every Python's own limit
MAX_PARTS = 200          # multipart parts read

# A part's headers as browsers write them. Anything else may read differently to the app's parser.
_PART_HEADER = re.compile(r"([!#$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]*([^\r\n]*)")
_PLAIN_DISPOSITION = re.compile(r'form-data((?:[ \t]*;[ \t]*[a-z]+="[^"\\\r\n]*")+)[ \t]*', re.I)
_DISPOSITION_PARAMETER = re.compile(r'[ \t]*;[ \t]*([a-z]+)="([^"\\\r\n]*)"', re.I)
_PLAIN_TEXT_TYPE = re.compile(r"text/plain(?:[ \t]*;[ \t]*charset=\"?utf-8\"?)?[ \t]*", re.I)
_CHARSET_PARAMETER = re.compile(r";\s*charset(\*[^=;\s]*)?\s*=\s*(\"[^\"]*\"?|[^;\s]*)", re.I)
# Character sets that keep ASCII as ASCII, so a body in one reads as the same parameters and payloads in UTF-8.
_PLAIN_CHARSETS = frozenset({"utf-8", "utf8", "us-ascii", "ascii", "iso-8859-1", "latin1", "latin-1"})


@dataclass
class Parsed:
    """values: every value a parameter can carry (query, form, JSON strings and numbers, multipart text fields).
    names: every parameter name and JSON key. pairs: (name, value) for each value whose name is known, for checks
    that care which field a value came from. complete is False when a cap stopped the reading, or when the body
    wasn't passed on whole."""
    values: List[str] = field(default_factory=list)
    names: List[str] = field(default_factory=list)
    pairs: List[Tuple[str, str]] = field(default_factory=list)
    query_names: List[str] = field(default_factory=list)
    body_names: List[str] = field(default_factory=list)
    data: object = None
    complete: bool = True
    deep: bool = False  # a JSON body nested past what the parser accepts
    unclear: str = ""  # why the body may read differently to the app's parser, when it may

    def full(self) -> bool:
        if len(self.values) + len(self.names) >= MAX_ITEMS:
            self.complete = False
            return True
        return False

    def add(self, name: Optional[str], value: str) -> None:
        if self.full():
            return
        if value:
            self.values.append(value)
        if name is not None:
            self.pairs.append((name, value))


class TooDeep:
    """What read_json returns for JSON nested past MAX_NESTING. value is what parses once each array and object that
    opens past it is cut out, or None, so the levels the checks follow are read however deep the rest goes."""

    def __init__(self, value=None):
        self.value = value


TOO_DEEP = TooDeep()
NOT_JSON = object()  # what read_json returns for text that isn't JSON

_JSON_STRING = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"?', re.S)
_JSON_TOKEN = re.compile(r'("[^"\\]*(?:\\.[^"\\]*)*"?|[\[\]{}])', re.S)  # split keeps each string and bracket
_NOT_BRACKET = re.compile(r"[^\[\]{}]+")
_BRACKET_STEP = {"[": 1, "{": 1, "]": -1, "}": -1}


def too_deep(text: str) -> bool:
    """Whether text opens more than MAX_NESTING arrays and objects inside each other, counting brackets outside
    strings whether or not the text is valid JSON. The count is fixed, so every Python and the JavaScript port agree,
    where json's own limit moves with the Python version and the stack in use."""
    if text.count("[") + text.count("{") <= MAX_NESTING:
        return False
    brackets = _NOT_BRACKET.sub("", _JSON_STRING.sub("", text))
    return max(accumulate(map(_BRACKET_STEP.__getitem__, brackets)), default=0) > MAX_NESTING


def _cut_deep(text: str) -> str:
    """text with each array and object that opens past MAX_NESTING replaced by 0. One still open at the end is cut
    to the end."""
    parts = _JSON_TOKEN.split(text)  # text between tokens, then a token, and so on
    pieces, depth, kept = [], 0, 0
    for at in range(1, len(parts), 2):
        token = parts[at]
        if token == "[" or token == "{":
            depth += 1
            if depth == MAX_NESTING + 1:
                pieces += parts[kept:at]
                pieces.append("0")
        elif token == "]" or token == "}":
            depth -= 1
            if depth == MAX_NESTING:
                kept = at + 1
    if depth <= MAX_NESTING:
        pieces += parts[kept:]
    return "".join(pieces)


def _parse(text: str):
    try:
        return json.loads(text[1:] if text.startswith("\ufeff") else text)
    except ValueError:
        return NOT_JSON
    except RecursionError:  # from a caller already deep in its own stack
        return TOO_DEEP


def read_json(text: str):
    """The parsed JSON, NOT_JSON, or a TooDeep. One byte order mark first is skipped, as Python's json.loads skips
    it in bytes and Express's parser skips it."""
    if too_deep(text):
        value = _parse(_cut_deep(text))
        return TooDeep(None if value is NOT_JSON or value is TOO_DEEP else value)
    return _parse(text)


def load_json(text: str):
    """The parsed JSON, or None when it isn't JSON. JSON past MAX_NESTING comes back with the part past it cut out."""
    data = read_json(text)
    if isinstance(data, TooDeep):
        return data.value
    return None if data is NOT_JSON else data


def _scalar(value) -> Optional[str]:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (str, int, float)):
        return str(value)
    return None


def walk_json(value, out: Parsed, where: List[str]) -> None:
    """Every key and scalar in a parsed JSON value, without recursion, to MAX_DEPTH levels."""
    stack = [(value, None, 0)]
    while stack:
        item, name, depth = stack.pop()
        if out.full():
            return
        if depth > MAX_DEPTH:
            out.complete = False
            continue
        if isinstance(item, dict):
            children = []
            for key, child in item.items():
                key = str(key)
                out.names.append(key)
                where.append(key)
                children.append((child, key, depth + 1))
            stack.extend(reversed(children))
        elif isinstance(item, list):
            stack.extend(reversed([(child, name, depth + 1) for child in item]))
        else:
            text = _scalar(item)
            if text is not None:
                out.add(name, text)
                _nested(text, out, where)


def _nested(text: str, out: Parsed, where: List[str]) -> None:
    """JSON carried inside a string: a form field, a query value, or a JSON string. Read one level down only."""
    stripped = text.strip()
    if stripped[:1] in ("{", "[") and len(stripped) > 1:
        data = read_json(stripped)
        if isinstance(data, TooDeep):
            out.deep = True
            out.complete = False
            data = data.value
        if isinstance(data, (dict, list)):
            walk_json_once(data, out, where)


def walk_json_once(data, out: Parsed, where: List[str]) -> None:
    """walk_json for a nested value, which doesn't look for JSON inside its own strings again."""
    stack = [(data, None, 1)]
    while stack:
        item, name, depth = stack.pop()
        if out.full():
            return
        if depth > MAX_DEPTH:
            out.complete = False
            continue
        if isinstance(item, dict):
            for key, child in item.items():
                out.names.append(str(key))
                where.append(str(key))
                stack.append((child, str(key), depth + 1))
        elif isinstance(item, list):
            stack.extend((child, name, depth + 1) for child in item)
        else:
            text = _scalar(item)
            if text is not None:
                out.add(name, text)


def _form(text: str, out: Parsed, where: List[str]) -> None:
    for name, value in parse_qsl(text, keep_blank_values=True, max_num_fields=None):
        if out.full():
            return
        out.names.append(name)
        where.append(name)
        out.add(name, value)
        _nested(value, out, where)


_BOUNDARY_PARAMETER = re.compile(r";\s*boundary(\*[^=;\s]*)?\s*=\s*", re.I)
_TOKEN_BOUNDARY = re.compile(r"[0-9A-Za-z'+_.-]{1,70}")  # what RFC 2046 and an HTTP token both allow
_QUOTED_BOUNDARY = re.compile(r"[0-9A-Za-z'()+_,./:=? -]{0,69}[0-9A-Za-z'()+_,./:=?-]")
_AFTER_A_PARAMETER = re.compile(r"\s*(?:;|$)")


def plain_charset(content_type: str) -> bool:
    """Whether a Content-Type leaves the body in a character set that reads the same in UTF-8: none named, or one
    plain charset parameter naming UTF-8, ASCII, or Latin-1. Django and Spring decode a body in the charset it
    names, so in UTF-16 or EBCDIC (IBM037) its bytes are other text to the app than to Oluso."""
    found = _CHARSET_PARAMETER.findall(content_type)
    if not found:
        return True
    return len(found) == 1 and not found[0][0] and found[0][1].strip('"').strip().lower() in _PLAIN_CHARSETS


def multipart_boundary(content_type: str) -> Tuple[Optional[str], bool]:
    """The boundary a multipart Content-Type names, and whether it names it plainly. It doesn't when the header has
    two boundary parameters or an extended one (boundary*=, from RFC 2231), quotes one with an escape, leaves text
    after the closing quote, or uses characters outside RFC 2046's, since parsers read those differently."""
    starts = [match for match in _BOUNDARY_PARAMETER.finditer(content_type)]
    plain_starts = [match.end() for match in starts if not match.group(1)]
    if not plain_starts:
        return None, False
    at, plain = plain_starts[0], len(starts) == 1
    if content_type.startswith('"', at):
        value, i = [], at + 1
        while i < len(content_type) and content_type[i] != '"':
            if content_type[i] == "\\":
                plain, i = False, i + 1
            value.append(content_type[i:i + 1])
            i += 1
        boundary = "".join(value)
        plain = (plain and i < len(content_type) and _QUOTED_BOUNDARY.fullmatch(boundary) is not None
                 and _AFTER_A_PARAMETER.match(content_type, i + 1) is not None)
    else:
        boundary = content_type[at:].split(";", 1)[0].strip()
        if not _TOKEN_BOUNDARY.fullmatch(boundary):
            plain, boundary = False, (boundary.split() or [""])[0]
    return (boundary, plain) if boundary else (None, False)


def multipart_fields(body: str, content_type: str) -> List[Tuple[str, str, bool]]:
    """(name, value, is_file) for each part of a multipart/form-data body. A file part's value is its file name,
    since the file's bytes are data, not parameters."""
    return multipart_parts(body, content_type)[0]


def multipart_parts(body: str, content_type: str) -> Tuple[List[Tuple[str, str, bool]], bool]:
    """multipart_fields, and whether the body was read whole. Pass the Content-Type as sent: a boundary is
    case-sensitive, and a browser's has capitals.

    A boundary ends a part only where RFC 2046 puts one: at the start of the body or of a line, followed by spaces
    or tabs and a line break, or by -- for the last. The body counts as not read whole when the boundary isn't named
    plainly, appears anywhere else, sits between line breaks other than CRLF, never closes the body, or has parts or
    data after the close; when a part has no headers, headers that end in a bare LF, headers other than a browser's,
    or no name; when a part with content has an empty file name, which Django reads as a field and others as a
    file; when a _charset_ field (RFC 7578) names a charset that isn't plain; or past MAX_PARTS parts. Parsers that
    split those differently could read a field Oluso doesn't. A part's text is judged unless it has a file name."""
    boundary, whole = multipart_boundary(content_type)
    if boundary is None:
        return [], False
    delimiter = "--" + boundary
    found = []  # (where the boundary starts, where its line's break starts, whether it closes the body)
    at = body.find(delimiter)
    while at >= 0:
        end = at + len(delimiter)
        closing = body.startswith("--", end)
        after = end + 2 if closing else end
        while after < len(body) and body[after] in " \t":
            after += 1
        if (at == 0 or body[at - 1] == "\n") and (after == len(body) or body[after] in "\r\n"):
            found.append((at, after, closing))
            # Only CRLF is unambiguous: some parsers split on a bare LF and some don't.
            if not ((at == 0 or body.startswith("\r\n", at - 2)) and (body.startswith("\r\n", after)
                                                                     or closing and after == len(body))):
                whole = False
        else:
            whole = False  # the boundary inside a part, where some parsers split
        at = body.find(delimiter, end)
    if not found:
        return [], False
    if found[0][0]:
        whole = False  # text before the first boundary, which some parsers read as a part
    fields = []
    for n, (at, after, closing) in enumerate(found):
        if closing:
            return fields, whole and n + 1 == len(found) and not body[after:].strip()
        if n == MAX_PARTS:
            return fields, False
        start = after + (2 if body.startswith("\r\n", after) else 1 if after < len(body) else 0)
        chunk = body[start:found[n + 1][0] if n + 1 < len(found) else len(body)]
        if n + 1 < len(found):  # the line break before a boundary belongs to the boundary
            chunk = chunk[:-2] if chunk.endswith("\r\n") else chunk[:-1] if chunk.endswith("\n") else chunk
        head, sep, content = chunk.partition("\r\n\r\n")
        if not sep:
            head, sep, content = chunk.partition("\n\n")
            whole = False
        parameters = _plain_part_head(head) if sep else None
        if parameters is None:
            whole = False
            disposition = next((line for line in head.splitlines() if line.lower().startswith("content-disposition")),
                               "")
            parameters = _disposition_parameters(disposition.partition(":")[2])
        if not sep or "name" not in parameters:
            whole = False
            continue
        name = parameters["name"]
        file_name = parameters.get("filename", parameters.get("filename*"))
        if file_name:
            fields.append((name, file_name, True))
            continue
        if file_name is not None and content:
            whole = False  # an empty file name with content: a field to Django, a file to others
        if name == "_charset_" and content.strip().lower() not in _PLAIN_CHARSETS:
            whole = False
        fields.append((name, content, False))
    return fields, False  # no boundary closed the body


def _disposition_parameters(value: str) -> dict:
    """A Content-Disposition's parameters as a lenient parser reads them, for a part whose headers aren't plain:
    split at semicolons outside quotes, with backslash escapes inside them, keeping the first of each name."""
    segments, current = [], []
    for token in _DISPOSITION_TOKEN.findall(value):
        if token == ";":
            segments.append("".join(current))
            current = []
        else:
            current.append(token)
    segments.append("".join(current))
    parameters = {}
    for segment in segments[1:]:  # the first is the disposition type
        key, sep, raw = segment.partition("=")
        if not sep:
            continue
        raw = raw.strip()
        if raw.startswith('"'):
            raw = _ESCAPE.sub(r"\1", raw[1:-1] if len(raw) > 1 and raw.endswith('"') else raw[1:])
        parameters.setdefault(key.strip().lower(), raw)
    return parameters


# A quoted string, which runs to its closing quote or the end and never fails partway, so the scan stays linear;
# other text; or a semicolon.
_DISPOSITION_TOKEN = re.compile(r'"(?:[^"\\]|\\(?:.|\Z))*(?:"|\Z)|[^";]+|;', re.S)
_ESCAPE = re.compile(r"\\(.)", re.S)


def _plain_part_head(head: str) -> Optional[dict]:
    """A part's Content-Disposition parameters when its headers are what a browser writes, so every parser reads
    the same field from them, or None: CRLF lines of name: value, one Content-Disposition of form-data with a
    quoted name and maybe a quoted filename, and at most one Content-Type, text/plain in UTF-8 unless the part is a
    file. Another header, such as Content-Transfer-Encoding: base64, makes some parsers decode the value first."""
    disposition, content_type = [], []
    for line in head.split("\r\n"):
        match = _PART_HEADER.fullmatch(line)
        if not match:
            return None
        name = match.group(1).lower()
        if name == "content-disposition":
            disposition.append(match.group(2))
        elif name == "content-type":
            content_type.append(match.group(2))
        else:
            return None
    if len(disposition) != 1 or len(content_type) > 1 or not _PLAIN_DISPOSITION.fullmatch(disposition[0]):
        return None
    parameters = {key.lower(): value for key, value in _DISPOSITION_PARAMETER.findall(disposition[0])}
    count = len(_DISPOSITION_PARAMETER.findall(disposition[0]))
    if sorted(parameters) not in (["name"], ["filename", "name"]) or count != len(parameters):
        return None
    if parameters["name"] != parameters["name"].strip():
        return None  # Django trims the name, and other parsers don't
    if "filename" in parameters or not content_type or _PLAIN_TEXT_TYPE.fullmatch(content_type[0]) is not None:
        return parameters
    return None


def parse(req) -> Parsed:
    out = Parsed(complete=req.body_complete)
    try:
        _form(req.query, out, out.query_names)
        # A value that repeats is joined with commas by some servers (Express, ASP.NET), so judge the join too.
        repeated = {}
        for name, value in parse_qsl(req.query, keep_blank_values=True, max_num_fields=None)[:MAX_ITEMS]:
            repeated.setdefault(name, []).append(value)
        for name, values in repeated.items():
            if len(values) > 1:
                out.add(None, ",".join(values))
        body = req.body
        if len(body) > MAX_PARSE:
            body = body[:MAX_PARSE]
            out.complete = False
        stripped = body.strip()
        if not stripped:
            return out
        sent_type = req.header("content-type")
        content_type = sent_type.lower()
        if not plain_charset(sent_type):
            out.complete = False
            out.unclear = "a body in a character set other than UTF-8, which the app may decode to other text"
        looks_json = (stripped[1:] if stripped.startswith("\ufeff") else stripped)[:1] in ("{", "[")
        if content_type.startswith("multipart/"):
            fields, whole = multipart_parts(body, sent_type)
            if not whole:
                out.complete = False
                out.unclear = out.unclear or ("a multipart body that breaks RFC 2046's rules, which parsers split "
                                              "differently")
            for name, value, _ in fields:
                if out.full():
                    break
                out.names.append(name)
                out.body_names.append(name)
                out.add(name, value)
                _nested(value, out, out.body_names)
            return out
        data = read_json(stripped) if looks_json or "json" in content_type else None
        if isinstance(data, TooDeep):
            out.deep = True
            out.complete = False
            data = data.value
        elif data is NOT_JSON:
            if "json" in content_type:
                out.complete = False
                out.unclear = out.unclear or ("a body labeled JSON that doesn't parse, which another JSON parser "
                                              "may read")
            data = None
        if isinstance(data, (dict, list)) or (data is not None and "json" in content_type):
            out.data = data
            walk_json(data, out, out.body_names)
            if "x-www-form-urlencoded" in content_type and "=" in stripped:
                _form(stripped, out, out.body_names)
        elif "=" in stripped:
            _form(stripped, out, out.body_names)
        else:
            out.add(None, stripped)
    except Exception:  # a parser bug must not stop the other checks; the request counts as not fully read
        out.complete = False
    return out
