#!/usr/bin/env python3
"""Real-mongod tenant applyOps namespace-routing E2E.

The outer OP_MSG security token is tenant A, while the applyOps entry carries
tid=B and an unprefixed db.collection namespace. Authorization is disabled to
isolate the data-path collection acquisition. A misdirected write here does
not by itself prove a tenant-user authorization bypass.
"""
import argparse
import base64
import json
import pathlib
import socket
import struct
import subprocess
import sys
import time

from bson import BSON, ObjectId

OP_MSG = 2013


def b64(value):
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def tenant_token(tid):
    header = {"typ": "JWT", "alg": "none", "kid": "none"}
    claims = {
        "iss": "mongodb://testing.localhost",
        "sub": ".",
        "aud": "mongod-testing",
        "mongodb/tenantId": str(tid),
        "exp": 4102444800,
        "mongodb/expectPrefix": False,
    }
    return ".".join(
        [
            b64(json.dumps(header, separators=(",", ":")).encode()),
            b64(json.dumps(claims, separators=(",", ":")).encode()),
            "",
        ]
    )


def read_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        block = sock.recv(size - len(data))
        if not block:
            raise RuntimeError("mongod closed the connection")
        data.extend(block)
    return bytes(data)


class MongoWire:
    def __init__(self, port):
        self.port = port
        self.request_id = 0

    def exchange(self, sock, database, command, tenant=None):
        self.request_id += 1
        body = dict(command)
        body["$db"] = database
        sections = bytearray()
        if tenant is not None:
            sections.extend(b"\x02" + tenant_token(tenant).encode("ascii") + b"\x00")
        sections.extend(b"\x00" + BSON.encode(body))
        payload = struct.pack("<I", 0) + sections
        request_id = self.request_id
        packet = struct.pack("<iiii", 16 + len(payload), request_id, 0, OP_MSG) + payload
        sock.sendall(packet)

        header = read_exact(sock, 16)
        size, _, response_to, opcode = struct.unpack("<iiii", header)
        if opcode != OP_MSG or response_to != request_id or size < 21:
            raise RuntimeError(f"invalid Mongo response header: {size}/{response_to}/{opcode}")

        response = read_exact(sock, size - 16)
        offset = 4
        while offset < len(response):
            section_kind = response[offset]
            offset += 1
            if section_kind == 0:
                bson_size = struct.unpack_from("<i", response, offset)[0]
                return BSON(response[offset : offset + bson_size]).decode()
            if section_kind == 1:
                sequence_size = struct.unpack_from("<i", response, offset)[0]
                offset += sequence_size
                continue
            raise RuntimeError(f"unsupported response section {section_kind}")
        raise RuntimeError("Mongo response has no body")

    def command(self, database, command, tenant=None):
        with socket.create_connection(("127.0.0.1", self.port), timeout=10) as sock:
            sock.settimeout(10)
            self.exchange(sock, "admin", {"hello": 1, "helloOk": True})
            return self.exchange(sock, database, command, tenant)

    def ok(self, database, command, tenant=None):
        result = self.command(database, command, tenant)
        if result.get("ok") != 1:
            raise RuntimeError(f"command failed: {result}")
        return result

    def find_one(self, database, collection, tenant, doc_id):
        result = self.ok(
            database,
            {
                "find": collection,
                "filter": {"_id": doc_id},
                "limit": 1,
                "singleBatch": True,
            },
            tenant,
        )
        batch = result["cursor"]["firstBatch"]
        return batch[0] if batch else None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mongod", required=True)
    parser.add_argument("--port", type=int, default=27029)
    parser.add_argument("--work-dir", required=True)
    args = parser.parse_args()

    work = pathlib.Path(args.work_dir)
    work.mkdir(parents=True, exist_ok=True)
    dbpath = work / "db"
    dbpath.mkdir(exist_ok=True)
    log = work / "mongod.log"

    process = subprocess.Popen(
        [
            args.mongod,
            "--dbpath",
            str(dbpath),
            "--bind_ip",
            "127.0.0.1",
            "--port",
            str(args.port),
            "--replSet",
            "applyops-e2e",
            "--setParameter",
            "multitenancySupport=true",
            "--logpath",
            str(log),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.STDOUT,
    )
    mongo = MongoWire(args.port)
    try:
        deadline = time.time() + 90
        while True:
            if process.poll() is not None:
                raise RuntimeError(f"mongod exited: {log.read_text(errors='replace')[-8000:]}")
            try:
                mongo.ok("admin", {"ping": 1})
                break
            except Exception:
                if time.time() > deadline:
                    raise
                time.sleep(1)

        initiated = mongo.command(
            "admin",
            {
                "replSetInitiate": {
                    "_id": "applyops-e2e",
                    "members": [{"_id": 0, "host": f"127.0.0.1:{args.port}"}],
                }
            },
        )
        if initiated.get("ok") != 1 and initiated.get("codeName") != "AlreadyInitialized":
            raise RuntimeError(f"replSetInitiate failed: {initiated}")

        deadline = time.time() + 90
        while True:
            if process.poll() is not None:
                raise RuntimeError(
                    f"mongod exited during initiation: {log.read_text(errors='replace')[-8000:]}"
                )
            try:
                hello = mongo.ok("admin", {"hello": 1})
                if hello.get("isWritablePrimary"):
                    break
            except Exception:
                pass
            if time.time() > deadline:
                raise RuntimeError("mongod did not become primary")
            time.sleep(1)

        tenant_a, tenant_b = ObjectId(), ObjectId()
        database, collection = "applyops_tid_e2e", "same_name"
        seed_id = "tenant-marker"
        probe_id = "cross-tenant-insert-probe"
        print(f"TENANT_A={tenant_a} TENANT_B={tenant_b}", flush=True)

        for tid, owner in (
            (tenant_a, "tenant-A-original"),
            (tenant_b, "tenant-B-original"),
        ):
            mongo.ok(database, {"create": collection}, tid)
            mongo.ok(
                database,
                {"insert": collection, "documents": [{"_id": seed_id, "owner": owner}]},
                tid,
            )

        before_a = mongo.find_one(database, collection, tenant_a, seed_id)
        before_b = mongo.find_one(database, collection, tenant_b, seed_id)
        print("BEFORE_A", before_a, flush=True)
        print("BEFORE_B", before_b, flush=True)
        assert before_a and before_a["owner"] == "tenant-A-original"
        assert before_b and before_b["owner"] == "tenant-B-original"
        assert mongo.find_one(database, collection, tenant_a, probe_id) is None
        assert mongo.find_one(database, collection, tenant_b, probe_id) is None

        reply = mongo.command(
            "admin",
            {
                "applyOps": [
                    {
                        "op": "i",
                        "ns": database + "." + collection,
                        "tid": tenant_b,
                        "o": {"_id": probe_id, "owner": "inserted-by-entry-B"},
                    }
                ]
            },
            tenant_a,
        )
        print("APPLYOPS_REPLY", json.dumps(reply, default=str, sort_keys=True), flush=True)
        if reply.get("ok") != 1:
            raise RuntimeError(f"applyOps failed: {reply}")

        after_a = mongo.find_one(database, collection, tenant_a, probe_id)
        after_b = mongo.find_one(database, collection, tenant_b, probe_id)
        print("AFTER_A_PROBE", after_a, flush=True)
        print("AFTER_B_PROBE", after_b, flush=True)

        if (
            after_a
            and after_a.get("owner") == "inserted-by-entry-B"
            and after_b is None
        ):
            print("RESULT=CONFIRMED_MISDIRECTED_INSERT_OUTER_A_ENTRY_TID_B", flush=True)
        elif (
            after_b
            and after_b.get("owner") == "inserted-by-entry-B"
            and after_a is None
        ):
            print("RESULT=ENTRY_TENANT_B_RECEIVED_INSERT", flush=True)
        else:
            raise RuntimeError("unexpected postcondition; inspect BEFORE/AFTER values")
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        if log.exists():
            print("MONGOD_LOG_TAIL", flush=True)
            print("\n".join(log.read_text(errors="replace").splitlines()[-70:]), flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"E2E_FAILURE: {error}", file=sys.stderr, flush=True)
        raise

# 2027-01-01: Trigger the public Actions push workflow for the real-mongod E2E.
