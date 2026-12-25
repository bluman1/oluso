"""Pull plain-HTTP requests, with their response codes, out of a packet capture, as Caddy-style JSON lines.

The capture streams from a zip member on a public URL (ranged reads: only that member's bytes move), from a URL, or
from a local file. Nothing is written but the output. Standard library only; run it with python3 -I. The capture is
untrusted data: it is parsed, never executed.

    python3 -I pcap_http.py --zip URL --member NAME --out out.jsonl.gz [--server IP]
    python3 -I pcap_http.py --file capture.pcap --out out.jsonl.gz

A connection counts as HTTP when the client's first bytes start with an HTTP method, on any port. TLS connections
are counted, not read. Requests whose headers never finished (slow attacks) are counted per client address.
"""
import argparse
import base64
import gzip
import hashlib
import json
import os
import socket
import struct
import sys
import time
import urllib.parse
import urllib.request
import zipfile
import zlib
from collections import Counter, deque

METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE ")
MASK = 0xFFFFFFFF
HEAD_MAX = 64 * 1024
BODY_KEEP = 16 * 1024
PENDING_MAX = 512
STATS = Counter()
SLOW = Counter()


# Input: a byte stream

class Ranged:
    """A seekable view of a URL, read with Range requests in large blocks."""

    def __init__(self, url, block=1 << 20):
        self.url, self.pos, self.block, self.cache = url, 0, block, (None, b"")
        self.size = int(urllib.request.urlopen(urllib.request.Request(url, method="HEAD"), timeout=60)
                        .headers["Content-Length"])

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, off, whence=0):
        self.pos = off if whence == 0 else (self.pos + off if whence == 1 else self.size + off)
        return self.pos

    def get(self, start, end):
        req = urllib.request.Request(self.url, headers={"Range": f"bytes={start}-{end}"})
        return urllib.request.urlopen(req, timeout=120).read()

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.size - self.pos
        n = min(n, self.size - self.pos)
        if n <= 0:
            return b""
        start, data = self.cache
        if start is None or not (start <= self.pos and self.pos + n <= start + len(data)):
            start = self.pos
            data = self.get(start, min(self.size, start + max(n, self.block)) - 1)
            self.cache = (start, data)
        out = data[self.pos - start:self.pos - start + n]
        self.pos += len(out)
        return out


def zip_member(url, name):
    """The member's uncompressed bytes, in chunks, from one ranged GET of its compressed span."""
    src = Ranged(url)
    info = zipfile.ZipFile(src).getinfo(name)
    head = src.get(info.header_offset, info.header_offset + 29)
    if head[:4] != b"PK\x03\x04":
        raise SystemExit("bad local header")
    n, m = struct.unpack("<HH", head[26:30])
    start = info.header_offset + 30 + n + m
    STATS["compressed_bytes"] = info.compress_size
    req = urllib.request.Request(url, headers={"Range": f"bytes={start}-{start + info.compress_size - 1}"})
    resp = urllib.request.urlopen(req, timeout=300)
    if info.compress_type == 0:
        while True:
            chunk = resp.read(1 << 20)
            if not chunk:
                return
            yield chunk
    if info.compress_type != 8:
        raise SystemExit(f"compression {info.compress_type} not supported")
    z = zlib.decompressobj(-15)
    while True:
        chunk = resp.read(1 << 20)
        if not chunk:
            break
        out = z.decompress(chunk)
        if out:
            yield out
    tail = z.flush()
    if tail:
        yield tail


class CookieStaysHome(urllib.request.HTTPRedirectHandler):
    """Follows a redirect with the cookie only when it leads to the same scheme, host, and port. urllib copies a
    request's ordinary headers to wherever a redirect points, so the cookie goes in as an unredirected one."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        cookie = req.unredirected_hdrs.get("Cookie")
        if new is not None and cookie and origin(new) == origin(req):
            new.add_unredirected_header("Cookie", cookie)
        return new


def origin(req):
    return urllib.parse.urlsplit(req.full_url)[:2]


def url_chunks(url, cookie=None):
    """A URL's bytes in order, with their MD5 in the stats, so a stream can be checked against a published sum."""
    req = urllib.request.Request(url)
    if cookie:
        req.add_unredirected_header("Cookie", cookie)
    digest = hashlib.md5()
    with urllib.request.build_opener(CookieStaysHome).open(req, timeout=300) as resp:
        while True:
            chunk = resp.read(1 << 20)
            if not chunk:
                break
            digest.update(chunk)
            yield chunk
    STATS["md5"] = digest.hexdigest()


def file_chunks(path):
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                return
            yield chunk


class Reader:
    def __init__(self, chunks):
        self.chunks, self.buf, self.pos = iter(chunks), bytearray(), 0

    def read(self, n):
        while len(self.buf) - self.pos < n:
            try:
                chunk = next(self.chunks)
            except StopIteration:
                return None
            if self.pos > (1 << 22):
                del self.buf[:self.pos]
                self.pos = 0
            self.buf += chunk
            STATS["pcap_bytes"] += len(chunk)
        out = bytes(self.buf[self.pos:self.pos + n])
        self.pos += n
        return out


def packets(chunks):
    """(ts, linktype, frame) for every packet in a pcap or pcapng stream."""
    r = Reader(chunks)
    magic = r.read(4)
    if magic is None:
        return
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        e = "<" if magic[0] in (0xD4, 0x4D) else ">"
        scale = 1e-9 if magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1e-6
        rest = r.read(20)
        link = struct.unpack(e + "I", rest[16:20])[0] & 0xFFFF
        STATS["format"] = "pcap"
        while True:
            h = r.read(16)
            if h is None or len(h) < 16:
                return
            sec, frac, incl, _ = struct.unpack(e + "IIII", h)
            if incl > 262144:
                STATS["bad_record"] += 1
                return
            data = r.read(incl)
            if data is None:
                return
            yield sec + frac * scale, link, data
    elif magic == b"\x0a\x0d\x0d\x0a":
        STATS["format"] = "pcapng"
        e, links, first = "<", [], True
        while True:
            if not first:
                magic = r.read(4)
                if magic is None:
                    return
            first = False
            raw_len = r.read(4)
            if raw_len is None:
                return
            if magic == b"\x0a\x0d\x0d\x0a":
                bom = r.read(4)
                e = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
                total = struct.unpack(e + "I", raw_len)[0]
                r.read(total - 12)
                links = []
                continue
            btype = struct.unpack(e + "I", magic)[0]
            total = struct.unpack(e + "I", raw_len)[0]
            if total < 12 or total > 1 << 20:
                STATS["bad_block"] += 1
                return
            body = r.read(total - 8)
            if body is None:
                return
            body = body[:-4]
            if btype == 1:
                link = struct.unpack(e + "H", body[:2])[0]
                res = 1e-6
                i = 8
                while i + 4 <= len(body):
                    code, ln = struct.unpack(e + "HH", body[i:i + 4])
                    if code == 0:
                        break
                    if code == 9 and ln >= 1:
                        v = body[i + 4]
                        res = 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
                    i += 4 + ((ln + 3) & ~3)
                links.append((link, res))
            elif btype == 6:
                iface, hi, lo, cap = struct.unpack(e + "IIII", body[:16])
                if iface < len(links):
                    link, res = links[iface]
                    yield ((hi << 32) | lo) * res, link, body[20:20 + cap]
            elif btype == 3:
                STATS["simple_blocks"] += 1
    else:
        raise SystemExit("not a pcap or pcapng stream")


# Link, IP, TCP

def tcp_of(link, f):
    """(src, dst, sport, dport, seq, flags, payload) or None."""
    if link == 1:
        if len(f) < 14:
            return None
        et = (f[12] << 8) | f[13]
        off = 14
        while et in (0x8100, 0x88A8) and len(f) >= off + 4:
            et = (f[off + 2] << 8) | f[off + 3]
            off += 4
    elif link == 113:
        et, off = (f[14] << 8) | f[15], 16
    elif link == 276:
        et, off = (f[0] << 8) | f[1], 20
    elif link in (101, 228, 12, 14):
        et, off = 0x0800 if f and f[0] >> 4 == 4 else 0x86DD, 0
    elif link == 229:
        et, off = 0x86DD, 0
    elif link == 0:
        fam = struct.unpack("<I", f[:4])[0] if len(f) >= 4 else 0
        et, off = (0x0800 if fam == 2 else 0x86DD), 4
    else:
        STATS[f"link_{link}"] += 1
        return None
    if et == 0x0800:
        if len(f) < off + 20 or f[off + 9] != 6:
            return None
        ihl = (f[off] & 0x0F) * 4
        total = (f[off + 2] << 8) | f[off + 3]
        if (struct.unpack(">H", f[off + 6:off + 8])[0] & 0x1FFF) != 0:
            return None
        src, dst = socket.inet_ntoa(f[off + 12:off + 16]), socket.inet_ntoa(f[off + 16:off + 20])
        t = off + ihl
        end = off + total if total else len(f)
    elif et == 0x86DD:
        if len(f) < off + 40:
            return None
        nh = f[off + 6]
        plen = (f[off + 4] << 8) | f[off + 5]
        src = socket.inet_ntop(socket.AF_INET6, f[off + 8:off + 24])
        dst = socket.inet_ntop(socket.AF_INET6, f[off + 24:off + 40])
        t = off + 40
        end = t + plen if plen else len(f)
        while nh in (0, 43, 60) and len(f) >= t + 2:
            nh, t = f[t], t + 8 + f[t + 1] * 8
        if nh != 6:
            return None
    else:
        return None
    if len(f) < t + 20:
        return None
    sport, dport, seq = struct.unpack(">HHI", f[t:t + 8])
    doff = (f[t + 12] >> 4) * 4
    flags = f[t + 13]
    return src, dst, sport, dport, seq, flags, f[t + doff:min(end, len(f))]


# HTTP parsing

def parse_head(head):
    lines = head.split(b"\r\n")
    fields = []
    for line in lines[1:]:
        if line[:1] in (b" ", b"\t") and fields:
            fields[-1] = (fields[-1][0], fields[-1][1] + " " + line.strip().decode("latin-1"))
        elif b":" in line:
            k, v = line.split(b":", 1)
            fields.append((k.strip().decode("latin-1"), v.strip().decode("latin-1")))
    return lines[0].decode("latin-1"), fields


def framing(fields):
    te = ",".join(v for k, v in fields if k.lower() == "transfer-encoding").lower()
    if "chunked" in te:
        return "chunked", 0
    for k, v in fields:
        if k.lower() == "content-length":
            try:
                return "length", max(0, int(v.split(",")[0].strip()))
            except ValueError:
                return "length", 0
    return "none", 0


class Body:
    """Reads a body framed by length or chunks; keep=True keeps up to BODY_KEEP bytes of it."""

    def __init__(self, kind, n, keep):
        self.kind, self.need, self.keep, self.kept, self.size = kind, n, keep, bytearray(), 0
        self.state = "data" if kind == "length" else "size"
        self.line = bytearray()

    def take(self, buf):
        """Consume from buf (a bytearray); True when the body is done."""
        while True:
            if self.state == "data":
                n = min(self.need, len(buf))
                if self.keep and len(self.kept) < BODY_KEEP:
                    self.kept += buf[:min(n, BODY_KEEP - len(self.kept))]
                self.size += n
                del buf[:n]
                self.need -= n
                if self.need:
                    return False
                if self.kind == "length":
                    return True
                self.state = "crlf"
            if self.state == "crlf":
                if len(buf) < 2:
                    return False
                del buf[:2]
                self.state = "size"
            if self.state in ("size", "trailer"):
                i = buf.find(b"\r\n")
                if i < 0:
                    if len(buf) > 4096:
                        raise ValueError("bad chunk")
                    return False
                line = bytes(buf[:i])
                del buf[:i + 2]
                if self.state == "trailer":
                    if not line:
                        return True
                    continue
                size = int(line.split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    self.state = "trailer"
                    continue
                self.need, self.state = size, "data"


class Conn:
    __slots__ = ("cli", "srv", "cport", "sport", "kind", "halves", "reqs", "fins", "last", "out")

    def __init__(self, cli, cport, srv, sport, out):
        self.cli, self.cport, self.srv, self.sport, self.out = cli, cport, srv, sport, out
        self.kind = None  # http, tls, other
        self.halves = {True: Half(self, True), False: Half(self, False)}
        self.reqs = deque()
        self.fins, self.last = 0, 0.0

    def emit(self, rec, status, resp_ts=None, location=None):
        rec["status"] = status
        if location:
            rec["resp_location"] = location[:300]
        if resp_ts is not None:
            rec["resp_ms"] = round((resp_ts - rec["ts"]) * 1000, 1)
        self.out.write(json.dumps(rec, separators=(",", ":")) + "\n")
        STATS["requests_with_status" if status else "requests_no_response"] += 1

    def close(self):
        for half in self.halves.values():
            half.finish()
        while self.reqs:
            self.emit(self.reqs.popleft(), 0)


class Half:
    __slots__ = ("conn", "client", "next", "pending", "buf", "state", "body", "cur", "dead", "ts")

    def __init__(self, conn, client):
        self.conn, self.client = conn, client
        self.next, self.pending, self.buf = None, {}, bytearray()
        self.state, self.body, self.cur, self.dead, self.ts = "head", None, None, False, 0.0

    def syn(self, seq):
        self.next = (seq + 1) & MASK

    def segment(self, seq, data, ts):
        if self.dead or not data:
            return
        if self.next is None:
            self.next = seq
        off = (seq - self.next) & MASK
        if off >= 1 << 31:
            back = (self.next - seq) & MASK
            if back >= len(data):
                STATS["retransmits"] += 1
                return
            data, off = data[back:], 0
        if off:
            if len(self.pending) >= PENDING_MAX:
                STATS["gaps"] += 1
                self.resync()
                self.next = min(self.pending, key=lambda k: (k - self.next) & MASK)
                self.drain(ts)
                self.pending[seq] = data
                self.drain(ts)
            else:
                self.pending[seq] = data
            return
        self.deliver(data, ts)
        self.drain(ts)

    def drain(self, ts):
        while self.pending:
            ready = None
            for k in self.pending:
                if ((k - self.next) & MASK) >= 1 << 31 or k == self.next:
                    ready = k
                    break
            if ready is None:
                return
            data = self.pending.pop(ready)
            back = (self.next - ready) & MASK
            if back < len(data):
                self.deliver(data[back:], ts)

    def deliver(self, data, ts):
        self.next = (self.next + len(data)) & MASK
        conn = self.conn
        if conn.kind is None and self.client:
            conn.kind = "http" if data.startswith(METHODS) else ("tls" if data[:1] == b"\x16" else "other")
            STATS[f"conns_{conn.kind}"] += 1
        if conn.kind != "http":
            self.dead = True
            return
        if not self.buf:
            self.ts = ts
        self.buf += data
        try:
            self.parse(ts)
        except (ValueError, IndexError):
            STATS["parse_errors"] += 1
            self.resync()

    def resync(self):
        self.buf.clear()
        self.state, self.body, self.cur = "head", None, None
        if not self.client:
            self.dead = True  # lost our place in the responses; the rest go unmatched

    def parse(self, ts):
        conn = self.conn
        while self.buf:
            if self.state == "rest":
                self.buf.clear()
                return
            if self.state == "head":
                while self.buf[:2] == b"\r\n":
                    del self.buf[:2]
                i = self.buf.find(b"\r\n\r\n")
                if i < 0:
                    if len(self.buf) > HEAD_MAX:
                        STATS["head_too_long"] += 1
                        self.resync()
                    return
                head = bytes(self.buf[:i])
                del self.buf[:i + 4]
                first, fields = parse_head(head)
                kind, n = framing(fields)
                if self.client:
                    parts = first.split(" ")
                    if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
                        STATS["not_http_request"] += 1
                        self.resync()
                        return
                    headers = {}
                    for k, v in fields:
                        headers.setdefault("-".join(w.capitalize() for w in k.split("-")), []).append(v)
                    host = next((v for k, v in fields if k.lower() == "host"), conn.srv)
                    self.cur = {"ts": round(self.ts, 6), "request": {
                        "remote_ip": conn.cli, "remote_port": str(conn.cport), "client_ip": conn.cli,
                        "proto": parts[2], "method": parts[0], "host": host, "uri": parts[1], "headers": headers},
                        "server": f"{conn.srv}:{conn.sport}"}
                    if kind == "none" or (kind == "length" and n == 0):
                        conn.reqs.append(self.cur)
                        STATS["requests"] += 1
                        self.cur = None
                        self.ts = ts
                        continue
                    self.body = Body(kind, n, keep=True)
                    self.state = "body"
                else:
                    parts = first.split(" ", 2)
                    if len(parts) < 2 or not parts[0].startswith("HTTP/1.") or not parts[1].isdigit():
                        STATS["not_http_response"] += 1
                        self.resync()
                        return
                    status = int(parts[1])
                    if 100 <= status < 200 and status != 101:
                        continue
                    method = conn.reqs[0]["request"]["method"] if conn.reqs else "GET"
                    if conn.reqs:
                        location = next((v for k, v in fields if k.lower() == "location"), None)
                        conn.emit(conn.reqs.popleft(), status, ts, location)
                    else:
                        STATS["responses_unmatched"] += 1
                    if status == 101:
                        self.state = "rest"
                        continue
                    if method == "HEAD" or status in (204, 304) or (kind == "length" and n == 0):
                        continue
                    if kind == "none":
                        self.state = "rest"
                        continue
                    self.body = Body(kind, n, keep=False)
                    self.state = "body"
            if self.state == "body":
                if not self.body.take(self.buf):
                    return
                if self.client and self.cur is not None:
                    body = bytes(self.body.kept)
                    self.cur["body_len"] = self.body.size
                    if body:
                        self.cur["body_b64"] = base64.b64encode(body).decode()
                    conn.reqs.append(self.cur)
                    STATS["requests"] += 1
                    self.cur = None
                self.state, self.body = "head", None
                self.ts = ts

    def finish(self):
        if self.client and self.buf and self.state == "head" and self.conn.kind == "http" and not self.dead:
            SLOW[self.conn.cli] += 1
            STATS["unfinished_heads"] += 1
        if self.client and self.state == "body" and self.cur is not None:
            STATS["unfinished_bodies"] += 1


def run(chunks, out, server=None, until=None):
    conns = {}
    n = 0
    sweep = 0.0
    for ts, link, frame in packets(chunks):
        n += 1
        STATS["packets"] += 1
        t = tcp_of(link, frame)
        if t is None:
            continue
        src, dst, sp, dp, seq, flags, payload = t
        STATS["tcp_packets"] += 1
        if server and server not in (src, dst):
            continue
        key = (src, sp, dst, dp) if (src, sp) < (dst, dp) else (dst, dp, src, sp)
        conn = conns.get(key)
        syn, ack, fin, rst = flags & 2, flags & 16, flags & 1, flags & 4
        if conn is None:
            if rst or (fin and not payload):
                continue
            if syn and not ack:
                conn = Conn(src, sp, dst, dp, out)
            elif syn and ack:
                conn = Conn(dst, dp, src, sp, out)
            elif payload.startswith(METHODS):
                conn = Conn(src, sp, dst, dp, out)
            elif payload.startswith(b"HTTP/1."):
                conn = Conn(dst, dp, src, sp, out)
            elif not payload:
                continue
            else:
                conn = Conn(src, sp, dst, dp, out) if sp > dp else Conn(dst, dp, src, sp, out)
            conns[key] = conn
            STATS["conns"] += 1
        from_client = (src == conn.cli and sp == conn.cport)
        half = conn.halves[from_client]
        conn.last = ts
        if syn:
            half.syn(seq)
        elif payload:
            half.segment(seq, bytes(payload), ts)
        if rst or fin:
            conn.fins += 2 if rst else 1
            if conn.fins >= 2:
                conn.close()
                del conns[key]
        if ts - sweep > 60:
            sweep = ts
            for k in [k for k, c in conns.items() if ts - c.last > 600]:
                conns.pop(k).close()
                STATS["idle_closed"] += 1
        if until and ts > until:
            break
        if n % 2_000_000 == 0:
            print(f"{n:,} packets, {len(conns):,} open, {STATS['requests']:,} requests", file=sys.stderr, flush=True)
    for conn in conns.values():
        conn.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--zip")
    ap.add_argument("--member")
    ap.add_argument("--url")
    ap.add_argument("--file")
    ap.add_argument("--out", required=True)
    ap.add_argument("--server", help="only connections to or from this address")
    ap.add_argument("--cookie-env", help="name of an environment variable holding a Cookie header for --url, for "
                                         "sites that hand out downloads after a sign-up form")
    args = ap.parse_args()
    if args.zip:
        chunks = zip_member(args.zip, args.member)
    elif args.url:
        chunks = url_chunks(args.url, os.environ[args.cookie_env] if args.cookie_env else None)
    else:
        chunks = file_chunks(args.file)
    started = time.time()
    with gzip.open(args.out, "wt", encoding="utf-8") as out:
        run(chunks, out, server=args.server)
    STATS["seconds"] = round(time.time() - started, 1)
    STATS["slow_clients"] = len(SLOW)
    report = dict(STATS)
    report["slow_top"] = SLOW.most_common(15)
    print(json.dumps(report, indent=1), file=sys.stderr)


if __name__ == "__main__":
    main()
