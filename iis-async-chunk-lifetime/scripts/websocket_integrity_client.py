#!/usr/bin/env python3
"""Loopback-only raw WebSocket client: hold reads, then verify the complete server frame."""
import argparse
import base64
import hashlib
import os
import socket
import struct
import time
from urllib.parse import urlsplit

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class BufferedSocket:
    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.buffer = bytearray()

    def read_exact(self, count: int) -> bytes:
        while len(self.buffer) < count:
            chunk = self.sock.recv(max(4096, count - len(self.buffer)))
            if not chunk:
                raise ConnectionError("server closed before the complete WebSocket message arrived")
            self.buffer.extend(chunk)
        result = bytes(self.buffer[:count])
        del self.buffer[:count]
        return result

    def read_headers(self, limit: int = 16384) -> bytes:
        marker = b"\r\n\r\n"
        while marker not in self.buffer:
            if len(self.buffer) >= limit:
                raise ValueError("WebSocket response headers exceeded limit")
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("server closed during WebSocket handshake")
            self.buffer.extend(chunk)
        end = self.buffer.index(marker) + len(marker)
        result = bytes(self.buffer[:end])
        del self.buffer[:end]
        return result


def parse_frame_length(reader: BufferedSocket, second: int) -> tuple[int, bool]:
    masked = bool(second & 0x80)
    length = second & 0x7F
    if length == 126:
        length = struct.unpack("!H", reader.read_exact(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", reader.read_exact(8))[0]
    return length, masked


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="ws://127.0.0.1:8086/ws-send?size=16777216")
    parser.add_argument("--expected-bytes", type=int, default=16777216)
    parser.add_argument("--expected-fill", default="W")
    parser.add_argument("--delay-before-read", type=float, default=3.0)
    parser.add_argument("--receive-buffer", type=int, default=16384)
    parser.add_argument("--timeout", type=float, default=180.0)
    args = parser.parse_args()

    u = urlsplit(args.url)
    if u.scheme != "ws":
        parser.error("only loopback ws:// is supported")
    host = u.hostname or "127.0.0.1"
    port = u.port or 80
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos or not all(x[4][0].startswith(("127.", "::1")) for x in infos):
        parser.error("target must resolve only to loopback")
    if len(args.expected_fill) != 1 or ord(args.expected_fill) > 255:
        parser.error("--expected-fill must be one byte")
    if not 1 <= args.expected_bytes <= 67108864:
        parser.error("--expected-bytes must be 1..67108864")

    path = u.path or "/"
    if u.query:
        path += "?" + u.query
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    expected_accept = base64.b64encode(hashlib.sha1((key + GUID).encode("ascii")).digest()).decode("ascii")
    sock = socket.create_connection((host, port), timeout=10)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, args.receive_buffer)
    sock.settimeout(args.timeout)
    reader = BufferedSocket(sock)

    try:
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "\r\n"
        ).encode("ascii")
        sock.sendall(request)
        headers = reader.read_headers().decode("latin-1")
        lines = headers.split("\r\n")
        if not lines or " 101 " not in f" {lines[0]} ":
            raise RuntimeError(f"WebSocket upgrade failed: {lines[0] if lines else headers!r}")
        values = {}
        for line in lines[1:]:
            if ":" in line:
                name, value = line.split(":", 1)
                values[name.strip().lower()] = value.strip()
        if values.get("sec-websocket-accept") != expected_accept:
            raise RuntimeError("server returned an invalid Sec-WebSocket-Accept")
        print("UPGRADE=PASS", flush=True)
        print(f"HOLDING_READS seconds={args.delay_before_read} receiveBuffer={args.receive_buffer}", flush=True)
        time.sleep(args.delay_before_read)

        digest = hashlib.sha256()
        fill = ord(args.expected_fill)
        total = 0
        frames = 0
        first_frame = True
        message_done = False

        while not message_done:
            first, second = reader.read_exact(2)
            fin = bool(first & 0x80)
            opcode = first & 0x0F
            length, masked = parse_frame_length(reader, second)

            if masked:
                raise RuntimeError("server-to-client WebSocket frame must not be masked")
            if opcode == 0x8:
                raise RuntimeError("server closed before sending the expected binary message")
            if opcode in (0x9, 0xA):
                # Ping/pong control frames are not part of the data message.
                payload = reader.read_exact(length)
                if opcode == 0x9:
                    mask = os.urandom(4)
                    pong = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
                    sock.sendall(bytes([0x8A, 0x80 | len(payload)]) + mask + pong)
                continue
            if first_frame:
                if opcode != 0x2:
                    raise RuntimeError(f"expected binary frame opcode 2, got {opcode}")
                first_frame = False
            elif opcode != 0x0:
                raise RuntimeError(f"expected continuation frame opcode 0, got {opcode}")

            remaining = length
            while remaining:
                chunk = reader.read_exact(min(65536, remaining))
                if any(value != fill for value in chunk):
                    mismatch = next(i for i, value in enumerate(chunk) if value != fill)
                    raise RuntimeError(f"payload corruption at byte {total + mismatch}")
                digest.update(chunk)
                total += len(chunk)
                remaining -= len(chunk)
            frames += 1
            message_done = fin

        if total != args.expected_bytes:
            raise RuntimeError(f"length mismatch: received={total} expected={args.expected_bytes}")
        print(
            f"RESULT=PASS bytes={total} sha256={digest.hexdigest()} frames={frames}",
            flush=True,
        )
        return 0
    except Exception as exc:
        print(f"RESULT=FAIL error={type(exc).__name__}:{exc}", flush=True)
        return 1
    finally:
        try:
            sock.close()
        except OSError:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
