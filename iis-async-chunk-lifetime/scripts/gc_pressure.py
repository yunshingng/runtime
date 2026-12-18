#!/usr/bin/env python3
"""Call the test app's loopback-only forced-GC endpoint."""
import argparse
import socket
from urllib.parse import urlsplit

p = argparse.ArgumentParser()
p.add_argument("--url", default="http://127.0.0.1:8080/gc-pressure?seconds=20")
a = p.parse_args()
u = urlsplit(a.url)
if u.scheme != "http":
    p.error("only loopback HTTP is supported")
host, port = u.hostname or "127.0.0.1", u.port or 80
infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
if not infos or not all(x[4][0].startswith(("127.", "::1")) for x in infos):
    p.error("target must resolve only to loopback")
path = u.path or "/"
if u.query:
    path += "?" + u.query
req = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").encode("ascii")
with socket.create_connection((host, port), timeout=5) as s:
    s.settimeout(90)
    s.sendall(req)
    out = []
    while True:
        part = s.recv(4096)
        if not part:
            break
        out.append(part)
print(b"".join(out).decode("utf-8", errors="replace"))
