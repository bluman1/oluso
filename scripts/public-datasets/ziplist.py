"""List the members of a zip on a public HTTPS URL with ranged reads, without downloading it."""
import sys, urllib.request, zipfile

class Ranged:
    def __init__(self, url):
        self.url, self.pos = url, 0
        req = urllib.request.Request(url, method="HEAD")
        self.size = int(urllib.request.urlopen(req, timeout=30).headers["Content-Length"])
    def seekable(self): return True
    def tell(self): return self.pos
    def seek(self, off, whence=0):
        self.pos = off if whence == 0 else (self.pos + off if whence == 1 else self.size + off)
        return self.pos
    def read(self, n=-1):
        if n is None or n < 0: n = self.size - self.pos
        if n == 0 or self.pos >= self.size: return b""
        end = min(self.size, self.pos + n) - 1
        req = urllib.request.Request(self.url, headers={"Range": f"bytes={self.pos}-{end}"})
        data = urllib.request.urlopen(req, timeout=60).read()
        self.pos += len(data)
        return data

for url in sys.argv[1:]:
    z = zipfile.ZipFile(Ranged(url))
    infos = z.infolist()
    print(url.rsplit("/", 2)[-2], len(infos), "members")
    for i in sorted(infos, key=lambda i: -i.file_size)[:100000]:
        print(f"  {i.file_size/1e9:7.3f} GB  {i.compress_type}  {i.filename[:120]}")
