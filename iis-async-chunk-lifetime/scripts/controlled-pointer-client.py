#!/usr/bin/env python3
"""Loopback-only HTTP client for the benign IIS stale-descriptor marker probe."""
from __future__ import annotations

import argparse
import hashlib
import sys
import time
import urllib.error
import urllib.request

MARKER = b"IIS_HTTP_DATA_CHUNK_STALE_POINTER_PROBE_7F31D9"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", required=True)
    parser.add_argument("--read-delay-ms", type=int, default=1200)
    parser.add_argument("--timeout", type=float, default=35.0)
    args = parser.parse_args()

    if not args.url.startswith("http://127.0.0.1:"):
        print("RESULT=REJECTED reason=loopback-only", file=sys.stdout)
        return 2

    request = urllib.request.Request(
        args.url,
        headers={
            "Accept": "application/octet-stream",
            "Cache-Control": "no-cache",
            "Connection": "close",
        },
    )

    status = 0
    body = bytearray()
    transport_error = ""
    try:
        try:
            response = urllib.request.urlopen(request, timeout=args.timeout)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            status = int(response.status)
            if args.read_delay_ms > 0:
                time.sleep(args.read_delay_ms / 1000.0)
            while True:
                block = response.read(64 * 1024)
                if not block:
                    break
                body.extend(block)
    except Exception as error:  # evidence-producing client; do not hide transport failures
        transport_error = f"{type(error).__name__}: {error}"

    marker_count = bytes(body).count(MARKER)
    marker_found = marker_count > 0
    digest = hashlib.sha256(body).hexdigest()

    print("RESULT=OBSERVED")
    print(f"status={status}")
    print(f"bytes={len(body)}")
    print(f"markerFound={'true' if marker_found else 'false'}")
    print(f"markerCount={marker_count}")
    print(f"sha256={digest}")
    if transport_error:
        print(f"transportError={transport_error}")
        print("RESULT=TRANSPORT_ERROR")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
