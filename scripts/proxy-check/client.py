import hashlib, http.client, json, sys, time
port, name = int(sys.argv[1]), sys.argv[2]
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
BASE = {"User-Agent": UA, "Accept": "application/json, text/plain, */*", "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "gzip, deflate, br, zstd", "Sec-Ch-Ua": '"Chromium";v="159", "Not:A-Brand";v="24", "Google Chrome";v="159"',
        "Sec-Ch-Ua-Mobile": "?0", "Sec-Ch-Ua-Platform": '"Windows"', "Sec-Fetch-Site": "same-origin",
        "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty", "X-Forwarded-For": "6.6.6.6"}
def call(path, method="GET", body=None, **extra):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request(method, path, body=body, headers=dict(BASE, **extra))
    r = conn.getresponse(); data = r.read(); headers = {k.lower(): v for k, v in r.getheaders()}; conn.close()
    return r.status, headers, data
def zeros(d):
    bits = 0
    for b in d:
        if b: return bits + 8 - b.bit_length()
        bits += 8
    return bits
def solve(token, d):
    n = 0
    while zeros(hashlib.sha256(f"{token}:{n}".encode()).digest()) < d: n += 1
    return str(n)
out = {}
for _ in range(60):  # the proxy, its sidecar, and the app can take a while to start
    try:
        out["page"] = call("/index.html")[0]
    except (OSError, http.client.HTTPException) as error:
        out["page"] = repr(error)
    if out["page"] == 200: break
    time.sleep(0.5)
else:
    sys.exit(f"{name} FAILED: it didn't start, and /index.html got {out['page']}")
out["scanner"] = call("/.env", **{"User-Agent": "sqlmap/1.8"})[0]
out["busy-first"] = call("/busy")[0]
s, h, b = call("/busy")
out["busy-api"] = (s, json.loads(b).get("error") if b.startswith(b"{") else b[:40].decode())
s, h, b = call("/busy", **{"Sec-Fetch-Mode": "navigate", "Accept": "text/html"})
out["busy-page"] = (s, b"Checking your browser" in b, "nonce-" in h.get("content-security-policy", ""))
puzzle = json.loads(call("/busy")[2])["challenge"]
answer = json.dumps({"token": puzzle["token"], "answer": solve(puzzle["token"], puzzle["difficulty"])})
s, h, b = call(puzzle["submit"], "POST", answer, **{"Content-Type": "application/json"})
cookie = h.get("set-cookie", "").split(";")[0]
out["submit"] = (s, cookie.startswith("oluso_pass="))
out["busy-with-pass"] = call("/busy", Cookie=cookie)[:3:2]
out["busy-with-pass"] = (out["busy-with-pass"][0], out["busy-with-pass"][1][:10].decode())
SPOOF = {"X-Original-URI": "/index.html", "X-Original-Method": "GET", "X-Forwarded-Uri": "/index.html",
         "X-Forwarded-Method": "GET", "X-Forwarded-Host": "evil.example"}
out["spoof-first"] = call("/slow", **SPOOF)[0]
out["spoof-second"] = call("/slow", **SPOOF)[0]
s, h, b = call("/slow")
out["slow-firm"] = (s, json.loads(b).get("error") if b.startswith(b"{") else b[:40].decode())
if name == "envoy":  # it sends the body and the client's own method, so those count too. The app answers a POST 501.
    JSON = {"Content-Type": "application/json"}
    attack = json.dumps({"q": "1' UNION SELECT username, password FROM users-- "}).encode()
    out["body"] = call("/index.html", "POST", b'{"q": "shoes"}', **JSON)[0]
    out["body-chunked"] = call("/index.html", "POST", iter([b'{"q": ', b'"shoes"}']), **JSON)[0]
    out["challenge-spelling"] = call("/.oluso/Challenge")[0]  # not the routed path, so checked, then the app's 404
    out["body-attack"] = call("/index.html", "POST", attack, **JSON)[0]
    # From here the address is flagged. A 413 would mean Envoy refused the big body, and a 501 that no verdict came.
    out["body-partial"] = call("/.env", "POST", b"a" * (1048576 + 1000), **{"User-Agent": "sqlmap/1.8"})[0]
    out["method"] = call("/.env", "PROPFIND", **{"User-Agent": "sqlmap/1.8"})[0]
firm = 403 if name == "nginx" else 429  # nginx can only pass on 401 and 403
expected = {"page": 200, "scanner": 403, "busy-first": 200, "busy-api": [429, "Challenge"],
            "busy-page": [429, True, True], "submit": [200, True], "busy-with-pass": [200, "busy\n"],
            "spoof-first": 200, "spoof-second": firm}
if name == "envoy":
    expected.update({"body": 501, "body-chunked": 501, "body-partial": 403, "method": 403, "challenge-spelling": 404,
                     "body-attack": 403})
got = json.loads(json.dumps(out))
wrong = [k for k, v in expected.items() if got[k] != v] + ([] if got["slow-firm"][0] == firm else ["slow-firm"])
print(name, "ok" if not wrong else "FAILED " + ", ".join(wrong), json.dumps(out))
sys.exit(1 if wrong else 0)
