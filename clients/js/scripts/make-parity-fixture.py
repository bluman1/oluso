"""Writes down what Python does with the inputs where the two languages could differ, for test/engine-parity.test.js.

    python clients/js/scripts/make-parity-fixture.py [--size 40] [--seed 1] [--out FILE]

The hand-picked inputs come first and the rest are made from the seed, so a bigger --size, written elsewhere, is a fuzz
test: PARITY_FIXTURE=FILE node --test test/engine-parity.test.js repeats it.
"""
import argparse
import base64
import dataclasses
import ipaddress
import json
import logging
import os
import random
import re
import secrets
import tempfile
import unicodedata
from urllib.parse import parse_qsl, quote, unquote, unquote_plus

import fixture  # before oluso: it clears this machine's OLUSO_* variables

from oluso.body import multipart_fields
from oluso.challenge import page_policy, pass_cookie, solve
from oluso.contrib import common
from oluso.engine import Engine, object_ids
from oluso.fingerprint import client_id, fingerprint
from oluso.policy import key_digits, key_value, load_policy
from oluso.request import (
    Request, canonical_path, clean_ip, has_dot_segments, network_block, network_key, segment_path, split_target)
from oluso.rulepack import load_rulepack
from oluso.signals import hosts_of, request_signals, serialized, urls_in
from oluso.store import MemoryStore

SECRET = b"a test secret of enough length"
rng = random.Random()

TEXTS = [
    "", " ", "plain", "a+b%20c", "%e2%82%ac", "%E2%82", "%ff%fe", "%zz%4", "%25%32%35", "a%00b", "%C0%AE%C0%AE",
    "%ed%a0%80", "%F0%9F%98%80", "caf\u00e9%C3%A9", "\u0130stanbul", "STRASSE \u00df", "\u03a3\u03a3 \u03a3",
    "\uff21\uff22",
    "\x1c\x1d\x85 text \u3000\u2003", "\ufeffbom", "\u200bzero\u180e", "a\u2028b\u2029c\x0bd\x0ce\r\nf",
    "\U0001f600 smile",
    "\u2460\u2461", "\ufb01\ufb02", "K\u212a \u017f", "\u01c5\u01c6", "a=1&b=2&a=3&c&=d&e=", "a=1;b=2",
    "a==b&%61=%62+c",
    "x&&y=&z", "\u0660\u0661\u0669", "\u00b2\u00b3", "\U0001d7d8", "'\"\\\n\t\x7f\u00ad"]
PIECES = ["%", "%2", "%2f", "%25", "%252e", "+", "&", "=", ";", "/", "..", ".", "\\", "a", "Z", "9", "\u00e9", "%c3%a9",
    "%c3",
          "%a9", "%f0%9f%98%80", "%ed%a0%80", " ", "\t", "\x85", "\u3000", "\U0001f600", "\u0130", "\uff0f", "%5c", "?",
          "#", ":",
          "//", "http://", "@", "[", "]", "{", "}", '"', "'", ",", "\r\n", "<", "\x1f", "\u2028", "%00", "\x00", "id",
          "_id"]
ADDRESSES = [
    "192.0.2.1", "192.0.2.01", "192.0.2", "192.0.2.256", " 192.0.2.1", "192.0.2.1 ", "0.0.0.0", "255.255.255.255",
    "10.0.0.1",
    "172.31.0.1", "172.32.0.1", "192.168.0.1", "169.254.1.1", "127.0.0.1", "100.64.0.1", "198.18.0.1", "192.0.0.1",
    "192.0.0.9", "192.0.0.10", "192.0.0.170", "192.88.99.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1",
    "8.8.8.8",
    "::", "::1", "::ffff:192.0.2.1", "::ffff:10.0.0.1", "::192.0.2.1", "::ffff:0:192.0.2.1", "2001:db8::1",
    "2001:DB8::A",
    "2001:db8:0:0:1:0:0:1", "2001:db8:0:1:1:1:1:1", "1:0:0:2:0:0:0:3", "2002:c000:204::", "2002:a00:1::1",
    "64:ff9b::c000:201",
    "64:ff9b::a00:1", "64:ff9b:1::1", "fe80::1", "fe80::1%eth0", "fe80::1%", "fe80::1%a%b", "2001:db8::1%25en0",
    "fc00::1",
    "fd00:ec2::254", "ff02::1", "2001::1", "2001:1::1", "2001:1::2", "2001:3::1", "2001:4:112::1", "2001:20::1",
    "2001:30::1",
    "2606:4700::1111", "100::1", "5f00::1", "3fff::1", "1::2::3", ":1", "1:", "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8",
    "12345::",
    "1:2:3:4:5:6:7:8:9", "::1.2.3.4.5", "g::1", "", "example.com", "\u0661.2.3.4", "1.2.3.4/24", "0x7f.1",
    "::ffff:1.2.3.04"]
NETWORKS = ["10.0.0.0/8", "10.1.2.3/8", "192.0.2.0/255.255.255.0", "192.0.2.0/0.0.0.255", "2001:db8::/32",
    "2001:db8::5/64",
            "192.0.2.1", "::/0", "0.0.0.0/0", "192.0.2.0/33", "192.0.2.0/-1", "192.0.2.0/a", "2001:db8::/129", "x/8",
            "1.2.3.4/8/9",
            "192.0.2.0/255.0.255.0", "192.0.2.0/024", "fe80::%eth0/64", "", "/8"]
FLOATS = [0.0, -0.0, 1.0, 0.1, 1.5, 1e15, 1e16, 123456789012345680.0, 1e22, 1e-4, 1e-5, 1.234e-7, 5e-324,
    1.7976931348623157e308,
          1800000000.0, 1800000000.123456, 1800000000.0005, 1800000000.0015, 2.5, 0.0625, 0.1875, 1797953242.3673449,
          1e100,
          1700000000.0625, 1700000000.1875, 1700000000.4375]
PATTERNS = [
    [r"^(\w+)\s*=\s*'([^']*)'", 0], [r"(?i)select\b", 0], [r"\bunion\b", 2], [r"[^\W\d_]+", 0], [r"[\w.-]+@[\w-]+", 0],
    [r"k", 2], [r"[a-z]+", 2], [r"\u017f+", 2], [r"i", 2], [r"\u0130", 2], [r"[^k]", 2],
    [r"(?P<year>\d{4})-(?P=year)", 0],
    [r"(?:a|ab)(?:c|bcd)(d*)", 0], [r"a{,3}b", 0], [r"a{2,}?", 0], [r"x*?y", 0], [r"(a)?(?(1)b|c)", 0], [r"(?s).+", 0],
    [r".+", 0], [r"(?m)^b$", 0], [r"^b$", 8], [r"\Ab\Z", 0], [r"b$", 0], [r"(?x) a b # comment", 0], [r"(?a)\w+", 0],
    [r"(?a:\w+)\w", 0], [r"(?-i:A)b", 2], [r"(?i:a)B", 0], [r"[]a]+", 0], [r"[^]a]+", 0], [r"[a\]]+", 0],
    [r"[\d-x]+", 0],
    [r"[&&a--b]+", 0], [r"[[:alpha:]]", 0], [r"\x41\u0042\U00000043\101", 0], [r"\0", 0], [r"[\b]", 0],
    [r"(?<=a)b(?!c)", 0],
    [r"(?<!a)b", 0], [r"(?>a+)b", 0], [r"a++b", 0], [r"a*+a", 0], [r"(?=a)a", 0], [r"\/\-\#\ \"", 0], [r"\e", 0],
    [r"\_", 0],
    [r"(", 0], [r")", 0], [r"[a", 0], [r"a**", 0], [r"*a", 0], [r"a{3,1}", 0], [r"[z-a]", 0], [r"(?P<1a>b)", 0],
    [r"(?P=x)", 0],
    [r"\1", 0], [r"(a)\2", 0], [r"(?<=a+)b", 0], [r"(?z)a", 0], [r"a(?i)b", 0], [r"\N{DIGIT ONE}", 0], [r"{a}", 0],
    [r"a{", 0],
    [r"a{1", 0], [r"a{,}", 0], [r"$", 0], [r"\S+\D+\W+", 0], [r"[^\s\S]", 0], [r"[\W]+", 0], [r"\Bb\B", 0], [r"", 0],
    [r"(|a)+", 0], [r"(a|b)*?c", 0], [r"((a)|b)+", 0], [r"(?:(a)|b)*", 0], [r"[\U0001f600-\U0001f64f]", 0], [r".", 0],
    [r"\w+\Z", 0], [r"(?#comment)a", 0], [r"a|b|", 0], [r"[\]\\^-]+", 0], [r"\d+", 0], [r"[0-9]+", 2], [r"\u00b5", 2],
    [r"\u01c5", 2], [r"[\u03b1-\u03c9]+", 2], [r"stra\u00dfe", 2], [r"(?iu)\u1e9e", 0], [r"\ufb05", 2], [r"\u0345", 2]]
SUBJECTS = [
    "", "a", "b\n", "a\nb\nc", "aaab", "abcd", "abcbcd", "name = 'O''Brien'", "1 UNION SELECT", "x@y-z.example",
    "2026-2026",
    "K\u212akk", "\u017fs SS \u1e9e\u00df", "\u0130i\u0131I", "caf\u00e9 \u03a3\u03c3\u03c2", "\u0661\u0662 12",
    "\U0001f600\U0001f601", "a]b-^\\",
    "&&--ab", "\x00\x08", "\u00b5\u03bc\u039c", "\u01c4\u01c5\u01c6", "\ufb05\ufb06", "\u0345\u03b9\u0399\u1fbe",
    "/-# \"_", "b", "ab", "aB", "bb b",
    "\x85\u2028x\r\ny", "ABC"]
RATOMS = ["a", "b", "K", "s", r"\w", r"\W", r"\d", r"\s", r"\S", ".", "[a-c]", "[^a-c]", "[k-z]", r"[\w-]", r"[^\s\d]",
          r"\b", "^", "$",
          r"\B", "\u00e9", "\u017f", r"\.", "-", "(a|b)", "(?:ab|a)", "(b)", "(?i:S)", r"\Z", r"[\u0100-\u0180]"]
RTAILS = ["", "", "", "", "*", "+", "?", "*?", "+?", "{2}", "{1,2}", "{,2}", "??"]


def made(pieces, low=1, high=9):
    return "".join(rng.choice(pieces) for _ in range(rng.randint(low, high)))


def tried(call, *kinds):
    try:
        return ["ok", call()]
    except kinds or ValueError as error:
        return ["error", str(error)]


def texts(size):
    return [{"text": t, "unquote": unquote(t), "unquote_plus": unquote_plus(t), "pairs": parse_qsl(t),
             "blank_pairs": parse_qsl(t, keep_blank_values=True), "strip": t.strip(), "lines": t.splitlines(),
             "lower": t.lower(), "nfkc": unicodedata.normalize("NFKC", t), "repr": repr(t), "length": len(t),
             "digits": key_value(t, "digits"), "key": key_value(t, "text"), "urls": urls_in(t.lower()),
             "serialized": serialized(t)}
            for t in TEXTS + [made(PIECES) for _ in range(size * 5)]]


def paths(size):
    given = ["/", "", "/a/../b", "/a/./b/", "//a//b", "/a;x=1/b;y", "/A%2FB", "/a%252fb/c", "/a\\b", "/%2e%2e/etc",
        "/a/%2e",
             "http://h.example/x?y#z", "//api/login", "/r/http://x/", "HTTPS://h.example", "/a?b?c", "/a#b?c", "/a%23b",
             "/a\x00b",
             "/\u0130", "/.."] + ["/" + made(PIECES) for _ in range(size * 5)]
    return [[p, list(split_target(p)), canonical_path(p), segment_path(p), has_dot_segments(p)] for p in given]


def random_address():
    if rng.random() < 0.4:
        return ".".join(str(rng.choice([0, 1, 10, 100, 127, 169, 172, 192, 198, 203, 255,
            rng.randrange(256)])) for _ in range(4))
    if rng.random() < 0.3:
        return str(ipaddress.IPv6Address(rng.getrandbits(128)))
    groups = [rng.choice(["0", "0", "0", "1", "ffff", "2001", "db8", "FE80", "00a", f"{rng.randrange(65536):x}"])
              for _ in range(rng.randint(1, 8))]
    if rng.random() < 0.6:
        groups.insert(rng.randint(0, len(groups)), "")
    return ":".join(groups)


def addresses(size):
    def about(text):
        try:
            a = ipaddress.ip_address(text)
        except ValueError:
            return None
        six = a.version == 6
        return {"text": str(a), "global": a.is_global, "private": a.is_private, "loopback": a.is_loopback,
                "link_local": a.is_link_local, "mapped": str(a.ipv4_mapped) if six and a.ipv4_mapped else None,
                "sixtofour": str(a.sixtofour) if six and a.sixtofour else None}
    given = ADDRESSES + [random_address() for _ in range(size * 5)]
    return [[t, about(t), clean_ip(t), network_key(t), network_block(t), network_block(t, 20, 40)] for t in given]


def networks():
    def load(text):
        net = ipaddress.ip_network(text, strict=False)
        return [str(net), [a for a in ADDRESSES if about(a) and about(a).version == net.version and about(a) in net]]

    def about(text):
        try:
            return ipaddress.ip_address(text)
        except ValueError:
            return None
    return [[t, *tried(lambda t=t: load(t))] for t in NETWORKS]


def patterns(size):
    out = []
    random_ones = [["".join(rng.choice(RATOMS) + rng.choice(RTAILS) for _ in range(rng.randint(1, 5))),
        rng.choice([0, 0, 2, 8, 16])]
                   for _ in range(size * 5)]
    for source, flags in PATTERNS + random_ones:
        try:
            compiled = re.compile(source, flags)
        except re.error as error:
            out.append([source, flags, str(error), None])
            continue
        found = []
        for text in SUBJECTS:
            hit, full = compiled.search(text), compiled.fullmatch(text)
            found.append([[hit.start(), hit.group(), *hit.groups()] if hit else None, bool(full),
                          [m.group() for m in compiled.finditer(text)], compiled.sub("_", text)])
        out.append([source, flags, None, found])
    return out


def random_json(depth=0):
    kind = rng.randrange(9 if depth < 3 else 6)
    if kind < 2:
        return made(PIECES, 0, 5)
    if kind == 2:
        return rng.choice([0, 1, -5, 2 ** 60, 10 ** 25])
    if kind == 3:
        return rng.choice([1.0, 0.5, 1e20, -0.0, 1e-7])
    if kind < 6:
        return rng.choice([True, False, None])
    if kind == 6:
        return [random_json(depth + 1) for _ in range(rng.randrange(4))]
    return {rng.choice(["id", "user_id", "a", "$ne", "variables", "x" + made(PIECES, 0, 2)]): random_json(depth + 1)
            for _ in range(rng.randrange(4))}


# Pieces that attack checks are made of, with the letters outside ASCII that Python's re.I folds into [a-z]: the Kelvin
# sign, the long s, and the dotted and dotless i.
ATTACKS = {
    "sql": ["'", '"', ")", "(", " ", "\t", "\u3000", "\x1c", "\n", "order by 3", "ORDER  BY 12", "order\u00a0by\u00a03",
    "--", "#",
            "/*", "*/", "/*!", "/*!50000", "/*!\u0665", "union", "UNION SELECT 1,2", "/**/", "1", "or 1=1", ".", ",",
            "id",
            "\u212a", "\U0001f600", "%27", "%2f%2a", "\\", "; drop table x", "a"],
    "crlf": ["\r", "\n", "\u560a", "\u560d", " ", "\t", "\u2028", "\u3000", "Set-Coo\u212aie", "\u017fet", "\u0131d",
    "\u0130d", ":", "x",
             "ab", "Location:", "-", "\u00e9", "%0d%0a", "%250a", "a" * 41, "\u212a\u212a:"],
    "urls": ["http://", "https:/", "HTTP:\\\\", "\u017fftp://", "f\u0131le:///", "file:///", "file:////", "gopher://",
    "http:///", "10.0.0.1",
             "169.254.169.254", "localhost", "example.com", "/", "?u=", "#", "@", ":80", " ", "\t", "\n", "see", "at.",
             "\u00e9 ", '"', "'",
             "<", "a", "[::1]", "\U0001f600" * 3, "user" * 1100, "loc\tal", "host", "\x00", "\x1f", "\x7f", "\\/",
             "//", "\\\\", "///", "/" * 13000, "\uff0f", "\u3002", "\uff61", "127.0.0.%31", "10.0.0\u00ad.1",
             "%e2%80%8b", "\ufe0f", "\U000e0100", "\u200c", "\u200d", "\u1806", "\u00ad" * 13000, "\ufdfa" * 900,
             "\uff0f" * 13000, "\uff3c" * 5, "\ufe68", "\uff28\uff34tp\uff1a", "\uff48ttp:", "127.0.0.1",
             ":" + "0" * 4200 + "80", ":0", ":\u0660", "%C2%AD" * 2100, "a" * 5000 + "@", "%61" * 5000 + "@", "[", "]",
             ":" * 40,
             "%09" * 4500, "%2509" * 2600, "%2f" * 9000, "%2f", "%2f%2f",
             "%40",
             "%20", "b c", "x" * 4090, "x" * 9000,
             "%0a", "\x85", "\U0001f600" * 4100, "\u212a"],
    "callbacks": ["http://", "a.", "oast", ".", "\u3002", "\uff61", "fun", "pro", "\u00ad", "\u200d", "\u200c",
             "\u1806", "\ufe0f", "oast.fun", "oa\u00adst.fun", "oast\u3002pro", "c58bduhe008dovpvhvug", "cfemp9yyyyyyn",
             "c58bduhe008dovpvhvugcfemp9yyyyyyn", ".example", "/", " ", "-", "%c2%ad", "\u212a", "x"],
    "long": ["a" * 5000, "a" * 17000, "\ufdfa" * 1000, "\ufdfa" * 17000, "\u2474" * 6000, " " * 17000, "\u3000" * 5000,
             "/**/" * 3000, "/*" + "b" * 17000 + "*/", "/*", "*/", "'", "\uff07", "%27", "%2527", " or 1=1", "1", "--",
             "union select 1,2 ", "\U0001f600" * 5000, "%09" * 5000, "%2509" * 3500, "\u0130" * 5000, "\u00a0"],
    "tokens": ["eyJhbGciOiJub25lIn0", "eyJhbGciOiJIUzI1NiJ9", "eyJraWQiOiIuLi8uLi9ldGMifQ", "eyJ", "ey", "ew", "e", "y",
    ".", ".", ".",
               ".", "..", "-", "_", "a", "Zz09", " ", "eyJzdWIiOiIxIn0", "/", "\u212a"]}


def attacks(size):
    """What the request checks say of made-up attacks, sent in the query, a JSON body, and the path."""
    pack, out = load_rulepack(), []
    for kind, pieces in ATTACKS.items():
        for n in range(size if kind == "long" else size * 5):
            text = made(pieces, 1, 14)
            path, query, body, content_type = "/x", "", "", ""
            if n % 3 == 0:
                query = "q=" + quote(text)
            elif n % 3 == 1:
                body, content_type = json.dumps({"q": text}), "application/json"
            else:
                path = "/" + quote(text)
            fetches = rng.random() < 0.5
            req = Request.build("POST", "shop.example.com", path, {"Content-Type": content_type}, query=query,
                body=body)
            found = request_signals(req, pack, fetches_urls=fetches)
            out.append([path, query, body, content_type, fetches, [[s.key, s.weight, s.reason, s.hard] for s in found]])
    return out


def multipart(boundary):
    end = rng.choice(["\r\n", "\r\n", "\n"])
    parts = [f'Content-Disposition: form-data; name="{made(["a", "b", "id", " "], 1, 2)}"'
             + rng.choice(["", '; filename="x.txt"', "; filename*=utf-8''y"]) + end + end + made(PIECES, 0,
             4) for _ in range(3)]
    return f"--{boundary}{end}" + f"{end}--{boundary}{end}".join(parts) + f"{end}--{boundary}--{end}"


def broken_multipart():
    """A multipart body in pieces, most of which break RFC 2046's rules somewhere."""
    part = 'Content-Disposition: form-data; name="%s"'
    pieces = ["--Bx", "--Bx", "--Bx", "--Bx--", "--bx", "\r\n", "\r\n", "\r\n", "\n", "\n", "\r", " ", "\t",
        part % "id",
              part % "a", part % "a" + '; filename="f.txt"', "\r\n\r\n", "\n\n", "1", "' or 1=1--",
              "Content-Type: text/plain", "\x85", "--"]
    body = "--Bx\r\n" * rng.randrange(2) + made(pieces, 2, 16) + "\r\n--Bx--" * rng.randrange(2)
    kind = rng.choice(["boundary=Bx", "boundary=Bx", 'boundary="Bx"', "boundary=bx", "a=b; Boundary=Bx ; c=d",
                       "boundary=Bx; boundary=bx"])
    return ["multipart/form-data; " + kind, body + "\r\n" * rng.randrange(2)]


def near_browser_multipart():
    """A multipart body as a browser writes it, or with one thing changed that parsers read in different ways."""
    def usually(options):
        return options[0] if rng.random() < 0.85 else rng.choice(options)

    boundary = usually(["Bx", "Bx", "Bx", "B x", "B x ", "B'()+_,-./:=?x", "B&x", "b" * 70, "b" * 71, "\u212ax"])
    named = usually(["boundary=%s", "boundary=%s", 'boundary="%s"', 'boundary="%s"', 'boundary="%s" ; a=b',
                        'boundary="%s"x', "boundary*=utf-8''%s", "boundary*0=B; boundary=%s",
                        "Boundary=%s\n"]) % boundary
    disposition = usually(["Content-Disposition: ", "content-disposition:", "Content-Disposition:\t",
        "Content-Disposition : "])
    form = ['form-data; name="id"'] * 6 + [
        'form-data; name="id"; filename="f.txt"', 'form-data; filename="f"; name="id"',
        'form-data; name="id"; name="b"',
        "form-data; name=id", 'form-data; name="id"; filename=""', 'form-data; name="_charset_"',
        "form-data; name=a;name=b",
        'form-data; name="a;filename=x"; filename="', 'form-data; x="\\";name=\\"a"; name = "i\\\\d" ; =1; y',
        'form-data; name="id"; filename*=""',
        'form-data; name="id"; filename=""; filename*=f', "form-data; name='a;b'", 'form-data; name="a"b"c"',
        'form-data; name=',
        'form-data; na\u017fe=1; NAME="id\\', 'form-data; name=" id"', 'form-data; name="id\u3000"',
        'form-data; name="id"; x="y"',
        'form-data ;NAME="id" ', 'form-data; name="i\\"d"', 'attachment; name="id"',
        'form-data; name="id"; filename*=utf-8\'\'f',
        'form-data; \u017fize="1"; name="id"', "form-data"]
    extra = [""] * 6 + ["Content-Type: text/plain", 'Content-Type: text/plain; charset="UTF-8"',
        "Content-Type: text/plain;charset=utf-7",
                        "Content-Type: application/json", "Content-Type: text/plain\r\nContent-Type: text/plain",
                        "Content-Transfer-Encoding: base64", " folded", 'Content-Disposition: form-data; name="z"',
                        "X\u00e9: 1"]
    end = usually(["\r\n"] * 8 + ["\n", "\r"])
    parts = []
    for _ in range(rng.randrange(1, 4)):
        lines = [disposition + usually(form)] + [line for line in [usually(extra)] if line]
        parts.append("\r\n".join(lines) + usually(["\r\n\r\n"] * 8 + ["\n\n", "\r\n"]) + usually(["1",
            "' or 1=1--", "", "a\r\nb", " UTF-8 ", "utf-16", "latin1"]))
    body = usually([""] * 8 + ["\r\n", "preamble\r\n"]) + "".join(f"--{boundary}{end}{part}{end}" for part in parts)
    named += usually(["", "; charset=utf-8", '; charset="UTF-8"', "; charset=utf-16", "; charset*=utf-8''utf-8",
                      "; CHARSET = latin1", "; charset=utf-8; charset=utf-7", '; charset=" utf8 ',
                      "; char\u017fet=ibm037", "; charset="])
    return ["multipart/form-data; " + named, body + f"--{boundary}--" + usually(["\r\n"] * 6 + ["", "\n",
        "\r\nepilogue", " \t\r\n"])]


def bodies(size):
    given = [["application/json", '{"a": 1.0, "b": [1e400, NaN, -Infinity], "a": "x"}'],
        ["application/json", " [1,2] "],
             ["application/json", "[" * 40 + "]" * 40], ["application/json", '{"a": "\\ud800"}'],
             ["application/json", '{"a": 01}'], ["application/json", '{"a": "b\tc"}'], ["application/json", "null"],
             ["application/json", '"text"'], ["application/json", "\ufeff{}"], ["text/plain", "just text"],
             ["application/json", "12345678901234567890"], ["application/json", "[" * 100000],
             ["application/x-www-form-urlencoded", '{"a":"b"}&c=d'], ["application/x-www-form-urlencoded",
             "a=%7B%22b%22%3A1%7D"],
             ["multipart/form-data; boundary=x", multipart("x")],
             ["multipart/form-data; boundary=----WebKitFormBoundaryAbC", multipart("----WebKitFormBoundaryAbC")],
             ["multipart/form-data; xboundary=zz; Boundary=AbC", multipart("AbC")],
             ["multipart/form-data; boundary=AbC", multipart("abc")], ["multipart/form-data", multipart("x")],
             ["multipart/form-data; boundary=x",
             '--x\r\nContent-Disposition: form-data; name="a"\r\n\r\n1\r\n' * 200 + "--x--"],
             ["multipart/form-data; boundary=x", '--x\r\nContent-Disposition: form-data; name="a"\r\n\r\n1\r\n' * 201],
             ["multipart/form-data; boundary=x; boundary=y", multipart("x")],
             ['multipart/form-data; boundary="x\\"y"', multipart('x"y')],
             ['multipart/form-data; boundary="x', multipart("x")], ["multipart/form-data; boundary=x y",
             multipart("x")],
             ["multipart/form-data; boundary = x ;a=b", multipart("x")],
             ["multipart/form-data; boundary=", multipart("")], ['multipart/form-data; boundary=""', multipart("")],
             ["application/json", '\ufeff{"id": 1}'],
             ["application/json; charset=utf-16", '{"id": 1'], ["application/json;charset=UTF-8", '{"id": 1}'],
             ["application/x-www-form-urlencoded; charset=ibm037", "a=1"], ["text/plain; charset=''", "a=1"],
             ["", '\ufeff [1]'], ["application/json", '\ufeff\ufeff{"id": 1}'],
             ["application/json", '{"id": 1,'], ["text/plain", '{"id": 1,'], ["application/json", "id=1"],
             ["multipart/form-data; boundary=\"q r\"",
             multipart("q r")],
             ["multipart/form-data; boundary=UPPER", multipart("UPPER")], ["multipart/form-data", "--x"]]
    for _ in range(size * 3):
        kind = rng.randrange(4)
        given.append([rng.choice(["application/json", "Application/JSON; charset=utf-8", "",
            "application/vnd.api+json"]),
                      json.dumps(random_json(), ensure_ascii=rng.random() < 0.5)] if kind < 2 else
                     ["application/x-www-form-urlencoded", made(PIECES)] if kind == 2 else
                     ["multipart/form-data; boundary=abc", multipart("abc")])
        given += [broken_multipart(), near_browser_multipart()]
    pad = "[" * 600 + "]" * 600
    padded = [["application/json", '{"a": "ada", "pad": ' + pad + "}"],
              ["application/json", '{"a": "ada", "pad": ' + "[" * 600],
              ["application/json", '{"id": 7, "n": {"m": ' + "[" * 520 + '"x"' + "]" * 520 + "}}"],
              ["application/json", '{"a": "[' + pad + '", "b": [' + pad + ', "c"]}'],
              ["application/x-www-form-urlencoded", "a=ada&b=" + "%5B" * 600], ["application/json", "\ufeff" + pad]]
    out = []
    for content_type, body, query in [(t, b, made(PIECES, 0, 4)) for t, b in given] + [(t, b, "") for t, b in padded]:
        req = Request.build("POST", "shop.example.com", "/x/5", {"Content-Type": content_type},
            query=query, body=body)
        p = req.parsed
        fields = common.body_fields(body, content_type)
        out.append({"type": content_type, "body": body, "query": req.query, "values": p.values, "names": p.names,
                    "pairs": p.pairs, "query_names": p.query_names, "body_names": p.body_names, "data": repr(p.data),
                    "complete": p.complete, "deep": p.deep, "unclear": p.unclear,
                    "fields": None if fields is None else list(fields),
                    "parts": multipart_fields(body, content_type), "objects": object_ids(req),
                    "target": common.target_from(body, content_type, ["a", "id"])})
    return out


HEADER_VALUES = {
    "User-Agent": ["curl/8.4.0", "caf\u00e9/2.0", "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/150.0",
    "agent \u0663", ""],
    "Accept-Language": ["en-US,en;q=0.9", ""], "Sec-CH-UA": ['"Chromium";v="159", "Not:A-Brand";v="24"', '"A" ; v="1"'],
    "Sec-CH-UA-Mobile": ["?0"], "Sec-CH-UA-Platform": ['"Windows"'], "DNT": ["1"], "X-Made-Up": ["1"],
    "Cookie": ["a=b"],
    "Sec-CH-Prefers": ["x"], "X-Forwarded-Proto": ["https"], "Accept-Encoding": ["gzip"]}


def clients(size):
    out = []
    for _ in range(size):
        headers = {k: rng.choice(v) for k, v in HEADER_VALUES.items() if rng.random() < 0.5}
        whole = rng.random() < 0.8
        req = Request.build("GET", "shop.example.com", "/", headers, headers_complete=whole)
        out.append([headers, whole, fingerprint(req), client_id(req)])
    return out


# Decisions: a policy with every kind of limit, and requests that keep meeting each other's counters

def policy_for(mild, mode):
    limits = [
        {"name": "per-ip", "by": "ip", "max": 6, "window": 60, "flag_ttl": 90, "passable": True},
        {"name": "failures", "by": "ip", "max": 3, "window": 120, "outcome": "failure", "min_failure_ratio": 0.4,
        "verdict": "hold",
         "flag_ttl": 60},
        {"name": "spread", "by": "target", "distinct": "ip", "max": 3, "window": 120, "outcome": "failure"},
        {"name": "clients", "by": "session", "distinct": "client", "max": 1, "window": 300, "verdict": "block",
        "flag_ttl": 60},
        {"name": "browser", "by": "fingerprint", "max": 8, "window": 60, "flag_ttl": 45, "verdict": "block"},
        {"name": "records", "by": "ip", "distinct": "object", "max": 4, "window": 200},
        {"name": "codes", "by": "phone", "max": 2, "window": 300, "confirmed_by": "entered", "flag_ttl": 40},
        {"name": "prefix", "by": "phone_prefix", "max": 5, "window": 300, "confirmed_by": "entered",
         "min_unconfirmed_ratio": 0.5, "passable": True},
        {"name": "many", "by": "ip", "distinct": "card", "min_distinct": 2, "max": 4, "window": 100},
        {"name": "declines", "by": "card", "max": 2, "window": 100, "outcome": "declined", "flag_ttl": 30,
        "verdict": "block"},
        {"name": "block", "by": "ip_network", "distinct": "ip", "max": 3, "window": 60, "flag_ttl": 30,
        "passable": True}]
    if mild:  # the kinds of limit left over
        limits = limits[1:6] + [
            {"name": "surge", "by": "all", "max": 5, "window": 30, "surge_factor": 2, "baseline_windows": 4},
            {"name": "bad-surge", "by": "all", "max": 3, "window": 30, "outcome": "failure", "surge_factor": 2},
            {"name": "rush", "by": "all", "max": 6, "window": 60, "spare": {"within": 600, "min_trust": 4}},
            {"name": "late", "by": "all", "max": 9, "window": 60, "spare": {"within": 600, "outcome": "entered"},
            "passable": True}]
    return {
        "version": f"fuzz-{mild}", "mode": mode, "hosts": ["a.example.com", "b.example.com"],
        "session_keys": ["sid", "authorization"],
        "address_flag_verdict": "challenge" if mild else "block", "probe_limit": 2, "probe_window": 200,
        "probe_flag_ttl": 100,
        "decoy_flag_ttl": 50, "caught_elsewhere": {"verdict": "hold" if mild else "challenge"},
        "outcomes": {"entered": "success", "declined": "failure"}, "trusted_networks": ["192.0.2.200/32"],
        "keys": {"phone": {"normalize": "digits"}, "phone_prefix": {"prefix_of": "phone", "digits": 4}, "card": {}},
        "known_paths": [{"paths": ["/", "/orders/{id}", "/login", "/old/*", "/hook"]}],
        "challenge": {"difficulty": 8, "max_uses": 2, "pass_ttl": 300},
        "global_limits": [{"name": "all-pages", "by": "ip", "max": 9, "window": 60}],
        "actions": {"login": {"limits": limits, "challenge_at": 40, "weights": {"flagged_actor": 45}},
                    "risky": {"min_trust": 3, "key_values": {"phone_prefix": ["4420", "1"]}, "limits": limits[:3]}},
        "routes": [{"name": "login", "path_prefix": "/login", "action": "login"},
                   {"name": "orders", "path_prefix": "/orders/{id}", "action": "login"},
                   {"name": "trap", "path_prefix": "/old", "decoy": True},
                   {"name": "hook", "path_prefix": "/hook", "kind": "machine", "allow_networks": ["198.51.100.0/24"],
                   "action": "login"},
                   {"name": "risky", "path_prefix": "/risky", "action": "risky"},
                   {"name": "quiet", "path_prefix": "/quiet", "action": "login", "mode": "shadow"}]}


PACK = {"name": "fuzz", "version": "1", "extends": "oluso:default", "rules": [
    {"id": "acme/tier", "version": 1, "description": "New accounts with a coupon.", "weight": 50,
     "when": {"all": [{"field": "trust", "op": "lt", "value": 3}, {"field": "query:q", "op": "contains",
     "value": "coupon"}]},
     "examples": {"stops": [{"path": "/", "query": "q=coupon", "trust": 1}]}},
    {"id": "acme/watch", "version": 1, "description": "Watched word.", "weight": 90, "mode": "shadow",
     "when": {"field": "query:q", "op": "matches", "value": "^wat[ck]h", "ignore_case": True},
     "examples": {"stops": [{"path": "/", "query": "q=watch"}]}}]}
AGENTS = [{"User-Agent": "acme-app/3"}, {"User-Agent": "curl/8"}, {"User-Agent": "other-app/1",
    "Accept-Language": "en"}]
ADDRESS_POOL = ["192.0.2.1", "192.0.2.2", "192.0.2.3", "198.51.100.7", "2001:db8:1::5", "2001:db8:1::6", "192.0.2.200",
    ""]
QUERIES = ["", "", "", "q=coupon", "q=watch", "id=1%20OR%201=1", "q=%27", "url=http://localhost:3000/", "id=1,2,3",
    "order_id=9"]


def decisions(size, mild, mode):
    policy, pack = load_policy(policy_for(mild, mode)), load_rulepack(PACK)
    now, store, seen = [1_800_000_000.25], MemoryStore(), []
    given = secrets.token_hex
    secrets.token_hex = lambda n=32: seen.append(f"{rng.getrandbits(8 * n):0{2 * n}x}") or seen[-1]
    engine = Engine(policy, pack, store=store, clock=lambda: now[0], target_salt=b"salt", challenge_secret=SECRET)
    calls, passes = [], []
    try:
        for _ in range(size):
            now[0] += rng.choice([0, 0.5, 1, 3, 20])
            headers = dict(rng.choice(AGENTS))
            cookies = [f"sid=s{rng.randrange(4)}" for _ in range(rng.randrange(3))]
            cookies += [f"oluso_pass={rng.choice(passes)}" for _ in range(rng.randrange(3)) if passes]
            if cookies:
                headers["Cookie"] = "; ".join(cookies)
            about = {"method": rng.choice(["GET", "POST"]), "host": rng.choice(["a.example.com", "b.example.com",
                "c.example.com"]),
                     "path": rng.choice(["/login", "/login", "/login", "/orders/5", "/orders/6", "/old/x", "/hook",
                     "/risky", "/quiet",
                                         "/LOGIN", "/nowhere", "/.env"]),
                     "headers": headers, "query": rng.choice(QUERIES), "ip": rng.choice(ADDRESS_POOL)}
            req = Request.build(about["method"], about["host"], about["path"], headers, query=about["query"],
                ip=about["ip"])
            keys = {}
            if rng.random() < 0.6:
                keys["phone"] = rng.choice(["+44 20 7946 0001", "+1 555 0100", "12", ["x"]])
            if rng.random() < 0.6:
                keys["card"] = f"card-{rng.randrange(4)}"
            account = rng.choice([None, None, {"email_verified": True}, {"approved": True},
                {"email": "x@mailinator.com"}])
            target = rng.choice([None, "ana", "Ana ", "\uff41na", "bo"])
            del seen[:]
            decision = engine.decide(req, target=target, keys=keys or None, account=common_account(account))
            call = {"now": now[0], "request": about, "keys": keys or None, "account": account, "target": target,
                    "random": "".join(seen), "decision": {**{f.name: getattr(decision,
                    f.name) for f in dataclasses.fields(decision)},
                                                          "signals": [s.as_dict() for s in decision.signals]}}
            if decision.blocked:
                if decision.passable and rng.random() < 0.7:
                    del seen[:]
                    puzzle = engine.issue_challenge(req)
                    answer = solve(puzzle["token"], puzzle["difficulty"]) if rng.random() < 0.8 else rng.choice(["1",
                        "x"])
                    value = engine.submit_challenge(req, puzzle["token"], answer)
                    call["challenge"] = {"random": "".join(seen), "puzzle": puzzle, "answer": answer, "pass": value}
                    passes += [value] if value else []
            else:
                call["status"] = rng.choice([200, 200, 302, 401, 401, 403, 404, 500])
                call["outcome"] = rng.choice([None, None, None, "failure", "success", "entered", "declined"])
                call["later"] = rng.choice([None, {"card": "card-9"}])
                engine.record_outcome(req, decision, call["status"], call["outcome"], keys=call["later"])
            calls.append(call)
    finally:
        secrets.token_hex = given
    left = [{k: v if not isinstance(v, dict) else list(map(list, v.items())) for part in (t.probation, t.protected)
             for k, v in ((k, list(v) if not isinstance(v, dict) else v) for k, v in part.items())}
            for t in (store._hits, store._members, store._flags)]
    return {"policy": policy_for(mild, mode), "calls": calls, "left": left}


def common_account(fields):
    from oluso.trust import Account
    return Account(**fields) if fields is not None else None


# Whole responses

def answers():
    out = []
    provider = {"provider": {"name": "turnstile", "site_key": "site_key-1", "hosts": ["shop.example.com"]}}
    for name in (None, "turnstile", "hcaptcha", "recaptcha_v2", "recaptcha_v3"):
        challenge = {"provider": {**provider["provider"], "name": name}} if name else {}
        policy = {"version": "1", "mode": "enforce", "challenge": challenge,
                  "actions": {"default": {"limits": [{"name": "l", "by": "ip", "max": 1, "window": 60,
                  "passable": True}]},
                              "held": {"min_trust": 5}, "firm": {"min_trust": 5, "below_trust": "challenge"}},
                  "routes": [{"name": "held", "path_prefix": "/held", "action": "held"},
                             {"name": "firm", "path_prefix": "/firm", "action": "firm"}]}
        settings = {"POLICY": policy, "CHALLENGE_SECRET": SECRET.decode(), "LOG_EVENTS": False, "STORE": "memory",
                    "PROVIDER_SECRETS": {name: "not a real secret"} if name else {}}
        with tempfile.TemporaryDirectory() as folder:
            with open(os.path.join(folder, "policy.json"), "w") as fh:
                json.dump(policy, fh)
            runtime = common.Runtime({**settings, "POLICY": fh.name}, clock=lambda: 1_800_000_000.5)
        page_headers = {"User-Agent": "acme-app/3", "Accept": "text/html"}
        for method, path, headers in (("GET", "/x", page_headers), ("GET", "/x", page_headers),
                                      ("POST", "/x", {"User-Agent": "acme-app/3"}), ("GET", "/held", {}),
                                      ("GET", "/firm", {}), ("GET", "/.oluso/challenge", {}),
                                      ("PUT", "/.oluso/challenge", {}), ("POST", "/.oluso/challenge", {})):
            seen, given = [], (secrets.token_hex, secrets.token_urlsafe)
            secrets.token_hex = lambda n=32: seen.append(rng.randbytes(n)) or seen[-1].hex()
            secrets.token_urlsafe = lambda n=32: (
                seen.append(rng.randbytes(n)) or base64.urlsafe_b64encode(seen[-1]).rstrip(b"=").decode())
            try:
                req = runtime.request(method, "shop.example.com", path, "", headers.items(), "192.0.2.1",
                    scheme="https")
                if runtime.is_challenge_path(req):
                    answer = runtime.challenge_endpoint(req, "/app")
                else:
                    decision = runtime.check(req)
                    answer = runtime.answer(decision, req, "/app") if decision.blocked else None
            finally:
                secrets.token_hex, secrets.token_urlsafe = given
            out.append({"settings": settings, "provider": name, "method": method, "path": path, "headers": headers,
                        "random": b"".join(seen).hex(),
                        "answer": answer and [answer.status, sorted([k.lower(), v] for k, v in answer.headers),
                        answer.body.decode()]})
    return out


def small():
    config = load_policy({"version": "1"}).challenge
    return {
        "floats": [[x, repr(x), repr(round(x, 3))] for x in FLOATS + [rng.uniform(0, 2e9) for _ in range(200)]
                   + [rng.randrange(2 ** 34) + rng.randrange(16) / 16 for _ in range(200)]],
        "key_digits": [[v, n, key_digits(v, n)] for v in ("4420", "44", "", "12345678") for n in (1, 3, 4, 9)],
        "hosts": [[u, hosts_of(u)] for u in ("http://127.0.0.%31/", *(f"http://a{chr(c)}b.example/" for c in (
        0xAD, 0x34F, *range(0x1805, 0x1811), *range(0x200A, 0x2010), *range(0x205F, 0x2066), 0xFEFF,
        *range(0xFDFF, 0xFE11),
        *range(0x1BC9F, 0x1BCA5), 0xE00FF, 0xE0100, 0xE01EF, 0xE01F0)),
        "http://\uff11\uff12\uff17\u30020\uff610\u30021./",
        "http://a%2fb.example/","http://a.example/", "http://a.example\\@192.0.2.5/", "http://[::1]:80/",
        "http://[::1",
                                             "http://u:p@h.example:80?x", "file:///etc", "http://h.example./")],
        "client_ips": [[remote, header, trusted, common.pick_client_ip(remote, header,
        common.networks(["192.0.2.0/28"]), trusted)]
                       for remote in ("192.0.2.1", "203.0.113.9", "", "/run/app.sock") for trusted in (True, False)
                       for header in ("", "198.51.100.1", "198.51.100.1, 192.0.2.3", "x, 192.0.2.3", "192.0.2.4",
                       "1.1.1.1,, 192.0.2.3",
                                      "10.0.0.1, 198.51.100.2 , 192.0.2.9")],
        "cookie": [pass_cookie("v", config, secure) for secure in (True, False)],
        "page_policy": page_policy("n"),
        "settings": [[s, *tried(lambda s=s: common.settings_from(s) and None)] for s in (
            {}, {"POLICY": "x", "Polcy": 1, "A": 2}, {"POLICY": "x", "KEY_FIELDS": {"a": "b"}},
            {"POLICY": "x", "KEY_HEADERS": {"a": ""}})]}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--size", type=int, default=40)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--out", default=os.path.join(fixture.FIXTURES, "parity.json.gz"))
    args = parser.parse_args()
    rng.seed(args.seed)
    logging.disable(logging.CRITICAL)
    data = {
        "secret": SECRET.decode(), "texts": texts(args.size), "paths": paths(args.size),
        "addresses": addresses(args.size),
        "picked": ADDRESSES, "networks": networks(), "subjects": SUBJECTS, "patterns": patterns(args.size),
        "bodies": bodies(args.size),
        "clients": clients(args.size), "pack": PACK,
        "sessions": [decisions(args.size * 5, mild, mode) for mild in (False, True) for mode in ("enforce", "shadow")],
        "answers": answers(), **small(), "attacks": attacks(args.size)}
    fixture.write(args.out, data)


if __name__ == "__main__":
    main()
