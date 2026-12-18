#!/usr/bin/env python3
"""Open loopback HTTP response connections and deliberately never read them."""
import argparse
import socket
import time
from urllib.parse import urlsplit


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://127.0.0.1:8080/stream")
    parser.add_argument("--clients", type=int, default=8)
    parser.add_argument("--seconds", type=int, default=45)
    args = parser.parse_args()
    if not 1 <= args.clients <= 16 or not 1 <= args.seconds <= 180:
        parser.error("clients must be 1..16 and seconds 1..180")
    u = urlsplit(args.url)
    if u.scheme != "http":
        parser.error("only loopback HTTP is supported")
    host, port = u.hostname or "127.0.0.1", u.port or 80
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos or not all(x[4][0].startswith(("127.", "::1")) for x in infos):
        parser.error("target must resolve only to loopback")
    path = u.path or "/"
    if u.query:
        path += "?" + u.query
    req = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: text/event-stream\r\nConnection: keep-alive\r\n\r\n").encode("ascii")
    sockets = []
    try:
        for i in range(args.clients):
            s = socket.create_connection((host, port), timeout=5)
            s.sendall(req)
            sockets.append(s)
            print(f"OPENED client={i+1} remote={host}:{port} response_read=false", flush=True)
        print(f"HOLDING clients={len(sockets)} seconds={args.seconds}", flush=True)
        time.sleep(args.seconds)
    finally:
        for s in sockets:
            try:
                s.close()
            except OSError:
                pass
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
