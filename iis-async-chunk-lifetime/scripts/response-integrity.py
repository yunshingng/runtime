#!/usr/bin/env python3
"""Slow loopback HTTP receiver that verifies every response byte."""
import argparse
import concurrent.futures
import hashlib
import http.client
import socket
import time
from urllib.parse import urlsplit


def make_expected(mode, size, iterations, segments, segment_size):
    if mode in ("stream", "structure-poison-stream"):
        block = b"data: " + (b"A" * size) + b"\n\n"
        return len(block) * iterations, block
    if mode == "buffered-stream":
        block = b"B" * size
        return len(block) * iterations, block
    if mode in ("poison-segments", "structure-poison-segments"):
        return segments * segment_size, b"Z"
    return segments * segment_size, b"S"

def verify_one(url, mode, size, iterations, segments, segment_size, delay_ms, receive_buffer):
    parsed = urlsplit(url)
    if parsed.scheme != "http":
        raise ValueError("only loopback HTTP is supported")
    host, port = parsed.hostname or "127.0.0.1", parsed.port or 80
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos or not all(x[4][0].startswith(("127.", "::1")) for x in infos):
        raise ValueError("target must resolve only to loopback")

    expected_length, expected_pattern = make_expected(mode, size, iterations, segments, segment_size)
    conn = http.client.HTTPConnection(host, port, timeout=90)
    received = 0
    digest = hashlib.sha256()
    poison_bytes = 0
    original_bytes = 0
    other_bytes = 0
    try:
        conn.connect()
        conn.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, receive_buffer)
        conn.request("GET", parsed.path + (("?" + parsed.query) if parsed.query else ""),
                     headers={"Connection": "close", "Accept": "*/*"})
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError(f"unexpected HTTP status: {response.status}")

        while True:
            part = response.read(4096)
            if not part:
                break
            if mode in ("stream", "buffered-stream"):
                pos = received
                end = pos + len(part)
                expected_slice = (expected_pattern * ((end // len(expected_pattern)) + 2))[pos:end]
                if part != expected_slice:
                    mismatch = next((i for i, (a, b) in enumerate(zip(part, expected_slice)) if a != b), 0)
                    raise RuntimeError(f"response corruption at absolute offset {pos + mismatch}")
            elif mode == "structure-poison-stream":
                pos = received
                end = pos + len(part)
                expected_slice = (expected_pattern * ((end // len(expected_pattern)) + 2))[pos:end]
                poison_bytes += part.count(b"Z")
                original_bytes += sum(1 for actual, expected in zip(part, expected_slice) if actual == expected)
                other_bytes += len(part) - sum(1 for actual, expected in zip(part, expected_slice) if actual == expected) - part.count(b"Z")
            elif mode in ("poison-segments", "structure-poison-segments"):
                poison_bytes += part.count(b"Z")
                original_bytes += part.count(b"S")
                other_bytes += len(part) - part.count(b"Z") - part.count(b"S")
            elif part != (b"S" * len(part)):
                mismatch = next((i for i, value in enumerate(part) if value != 0x53), 0)
                raise RuntimeError(f"response pattern mismatch at absolute offset {received + mismatch}")
            received += len(part)
            digest.update(part)
            if mode in ("structure-poison-segments", "structure-poison-stream") and received >= expected_length * 2:
                # The guarded descriptor probe is diagnostic: cap a pathological response
                # at 2x the expected body size, then classify it as a changed response.
                break
            if delay_ms:
                time.sleep(delay_ms / 1000.0)

        if mode in ("structure-poison-segments", "structure-poison-stream"):
            # Preserve malformed, mixed, and oversized output as evidence instead of
            # raising before DESCRIPTOR_STRUCTURE_POISON_EFFECT can be emitted.
            pass
        else:
            if received != expected_length:
                raise RuntimeError(f"truncated/oversized response: expected {expected_length}, received {received}")
            if mode == "poison-segments" and other_bytes:
                raise RuntimeError(f"unexpected response bytes during poison probe: Z={poison_bytes}, original-S={original_bytes}, other={other_bytes}")
        return {
            "status": response.status,
            "bytes": received,
            "sha256": digest.hexdigest(),
            "integrity": "PROBE_COMPLETE" if mode in ("structure-poison-segments", "structure-poison-stream") else "PASS",
            "mode": mode,
            "poisonBytes": poison_bytes,
            "originalBytes": original_bytes,
            "otherBytes": other_bytes,
            "expectedBytes": expected_length,
            "oversized": received > expected_length,
        }
    finally:
        conn.close()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--url", required=True)
    p.add_argument("--mode", choices=("stream", "buffered-stream", "structure-poison-stream", "segments", "poison-segments", "structure-poison-segments"), required=True)
    p.add_argument("--clients", type=int, default=2)
    p.add_argument("--size", type=int, default=65536)
    p.add_argument("--iterations", type=int, default=128)
    p.add_argument("--segments", type=int, default=256)
    p.add_argument("--segment-size", type=int, default=65536)
    p.add_argument("--delay-ms", type=int, default=5)
    p.add_argument("--receive-buffer", type=int, default=32768)
    args = p.parse_args()

    if not 1 <= args.clients <= 8:
        p.error("clients must be 1..8")
    if not 0 <= args.delay_ms <= 100:
        p.error("delay-ms must be 0..100")
    if args.mode in ("stream", "buffered-stream", "structure-poison-stream") and not (1024 <= args.size <= 1048576 and 1 <= args.iterations <= 1000):
        p.error("stream size/iterations are outside safe test bounds")
    if args.mode in ("segments", "poison-segments", "structure-poison-segments") and not (17 <= args.segments <= 512 and 4096 <= args.segment_size <= 1048576):
        p.error("segment count/size are outside safe test bounds")

    work = lambda _: verify_one(args.url, args.mode, args.size, args.iterations,
                                 args.segments, args.segment_size, args.delay_ms,
                                 args.receive_buffer)
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.clients) as pool:
            results = list(pool.map(work, range(args.clients)))
        for index, result in enumerate(results, 1):
            print(f"client={index} {result}")
        if args.mode in ("poison-segments", "structure-poison-segments", "structure-poison-stream"):
            total_poison = sum(item["poisonBytes"] for item in results)
            total_original = sum(item["originalBytes"] for item in results)
            total_other = sum(item["otherBytes"] for item in results)
            expected_total = sum(item["expectedBytes"] for item in results)
            received_total = sum(item["bytes"] for item in results)
            if args.mode in ("structure-poison-segments", "structure-poison-stream"):
                if received_total < expected_total and total_poison == received_total:
                    effect = "TRUNCATED_ALL_Z"
                elif received_total < expected_total and total_original == received_total and total_poison == 0 and total_other == 0:
                    effect = "TRUNCATED_ORIGINAL_S"
                elif received_total == expected_total and total_original == received_total:
                    effect = "NONE_ORIGINAL_S"
                elif received_total == expected_total and total_poison == received_total:
                    effect = "FULL_LENGTH_ALL_Z"
                else:
                    effect = "MIXED_OR_OTHER"
                print(f"DESCRIPTOR_STRUCTURE_POISON_EFFECT={effect} receivedBytes={received_total} expectedBytes={expected_total} poisonBytes={total_poison} originalBytes={total_original} otherBytes={total_other}")
            else:
                if total_poison == received_total:
                    effect = "ALL_Z"
                elif total_poison > 0:
                    effect = "PARTIAL_Z"
                else:
                    effect = "NONE_ORIGINAL_S"
                print(f"DESCRIPTOR_POISON_EFFECT={effect} poisonBytes={total_poison} originalBytes={total_original} otherBytes={total_other}")
        print(f"RESULT=PASS clients={len(results)}")
        return 0
    except Exception as exc:
        print(f"RESULT=FAIL error={type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
