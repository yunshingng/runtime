#!/usr/bin/env python3
"""MongoDB 9.0.9 applyOps cross-tenant routing proof.

Phase 1 (auth disabled) reproduces the raw collection-pointer routing mismatch.
Phase 2 creates tenant-scoped users, restarts the same replica set with auth and
signed test-only security tokens, verifies a legitimate same-tenant applyOps
insert, then tests whether tenant A can route an applyOps entry to tenant B.

The signed token feature and shared key are MongoDB's test-only mechanism;
they are not production authentication configuration.
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import pathlib
import socket
import struct
import subprocess
import sys
import time

from bson import BSON, ObjectId

OP_MSG = 2013
TEST_TOKEN_SECRET = "tenant-applyops-e2e-test-secret"


def b64(value):
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def unsigned_tenant_token(tid):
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


def signed_user_token(tid, subject, expect_prefix=False):
    # Mirrors ValidatedTenancyScopeFactory::parseToken() test-token contract.
    header = {"typ": "JWT", "alg": "HS256", "kid": "test-only-kid"}
    claims = {
        "iss": "mongodb://test.kernel.localhost",
        "sub": subject,
        "aud": "mongod-testing",
        "mongodb/tenantId": str(tid),
        "exp": int(time.time()) + 600,
        "mongodb/expectPrefix": expect_prefix,
    }
    payload = ".".join(
        [
            b64(json.dumps(header, separators=(",", ":")).encode()),
            b64(json.dumps(claims, separators=(",", ":")).encode()),
        ]
    )
    signature = hmac.new(
        TEST_TOKEN_SECRET.encode(), payload.encode(), hashlib.sha256
    ).digest()
    return payload + "." + b64(signature)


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

    def exchange(self, sock, database, command, security_token=None):
        self.request_id += 1
        body = dict(command)
        body["$db"] = database
        sections = bytearray()
        if security_token is not None:
            sections.extend(b"\x02" + security_token.encode("ascii") + b"\x00")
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

    def command(self, database, command, tenant=None, security_token=None):
        if tenant is not None and security_token is not None:
            raise ValueError("specify either tenant or security_token, not both")
        if tenant is not None:
            security_token = unsigned_tenant_token(tenant)
        with socket.create_connection(("127.0.0.1", self.port), timeout=10) as sock:
            sock.settimeout(10)
            # hello is intentionally sent without a tenant token; the command request carries it.
            self.exchange(sock, "admin", {"hello": 1, "helloOk": True})
            return self.exchange(sock, database, command, security_token)

    def ok(self, database, command, tenant=None, security_token=None):
        result = self.command(database, command, tenant, security_token)
        if result.get("ok") != 1:
            raise RuntimeError(f"command failed: {result}")
        return result

    def find_one(self, database, collection, tenant=None, security_token=None, doc_id=None):
        result = self.ok(
            database,
            {
                "find": collection,
                "filter": {"_id": doc_id},
                "limit": 1,
                "singleBatch": True,
            },
            tenant=tenant,
            security_token=security_token,
        )
        batch = result["cursor"]["firstBatch"]
        return batch[0] if batch else None


def start_mongod(args, dbpath, log, keyfile, authenticated):
    command = [
        args.mongod,
        "--dbpath", str(dbpath),
        "--bind_ip", "127.0.0.1",
        "--port", str(args.port),
        "--replSet", "applyops-e2e",
        "--setParameter", "multitenancySupport=true",
        "--logpath", str(log),
        "--logappend",
    ]
    if authenticated:
        command.extend([
            "--auth",
            "--keyFile", str(keyfile),
            "--setParameter", "featureFlagSecurityToken=true",
            "--setParameter", "enableTestCommands=true",
            "--setParameter", f"testOnlyValidatedTenancyScopeKey={TEST_TOKEN_SECRET}",
        ])
    # Preserve pre-logger startup diagnostics too (option/auth/keyfile failures
    # can occur before mongod begins writing through --logpath).
    startup_output = open(log, "ab", buffering=0)
    process = subprocess.Popen(
        command,
        stdout=startup_output,
        stderr=subprocess.STDOUT,
    )
    startup_output.close()
    mongo = MongoWire(args.port)
    deadline = time.time() + 90
    while True:
        if process.poll() is not None:
            raise RuntimeError(
                f"mongod exited (authenticated={authenticated}): "
                f"{log.read_text(errors='replace')[-10000:]}"
            )
        try:
            mongo.ok("admin", {"ping": 1})
            break
        except Exception:
            if time.time() > deadline:
                raise RuntimeError("mongod did not become ready")
            time.sleep(1)
    return process, mongo


def wait_primary(process, mongo, log):
    deadline = time.time() + 90
    while True:
        if process.poll() is not None:
            raise RuntimeError(f"mongod exited while waiting for primary: {log.read_text(errors='replace')[-8000:]}")
        try:
            hello = mongo.ok("admin", {"hello": 1})
            if hello.get("isWritablePrimary"):
                return
        except Exception:
            pass
        if time.time() > deadline:
            raise RuntimeError("mongod did not become primary")
        time.sleep(1)


def stop_mongod(process):
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=20)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def apply_insert(mongo, tenant_outer, tenant_entry, database, collection, probe_id, owner,
                 security_token=None):
    command = {
        "applyOps": [
            {
                "op": "i",
                "ns": database + "." + collection,
                "tid": tenant_entry,
                "o": {"_id": probe_id, "owner": owner},
            }
        ]
    }
    return mongo.command(
        "admin",
        command,
        tenant=tenant_outer if security_token is None else None,
        security_token=security_token,
    )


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
    keyfile = work / "replset-key"
    keyfile.write_text(base64.b64encode(b"mongodb-applyops-e2e-replica-set-key-2027").decode())
    os.chmod(keyfile, 0o600)

    process = None
    mongo = None
    tenant_a, tenant_b = ObjectId(), ObjectId()
    database, collection = "applyops_tid_e2e", "same_name"
    seed_id = "tenant-marker"
    unauth_probe = "cross-tenant-insert-probe"
    auth_control_probe = "authenticated-same-tenant-control"
    auth_cross_probe = "authenticated-cross-tenant-probe"

    try:
        # Phase 1: reproduce the routing mismatch without auth, isolated from authorization.
        process, mongo = start_mongod(args, dbpath, log, keyfile, authenticated=False)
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
        wait_primary(process, mongo, log)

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

        before_a = mongo.find_one(database, collection, tenant=tenant_a, doc_id=seed_id)
        before_b = mongo.find_one(database, collection, tenant=tenant_b, doc_id=seed_id)
        print("BEFORE_A", before_a, flush=True)
        print("BEFORE_B", before_b, flush=True)
        assert before_a and before_a["owner"] == "tenant-A-original"
        assert before_b and before_b["owner"] == "tenant-B-original"

        unauth_reply = apply_insert(
            mongo, tenant_a, tenant_b, database, collection,
            unauth_probe, "inserted-by-entry-B",
        )
        print("UNAUTH_APPLYOPS_REPLY", json.dumps(unauth_reply, default=str, sort_keys=True), flush=True)
        if unauth_reply.get("ok") != 1:
            raise RuntimeError(f"unauthenticated baseline applyOps failed: {unauth_reply}")
        unauth_after_a = mongo.find_one(
            database, collection, tenant=tenant_a, doc_id=unauth_probe
        )
        unauth_after_b = mongo.find_one(
            database, collection, tenant=tenant_b, doc_id=unauth_probe
        )
        print("UNAUTH_AFTER_A", unauth_after_a, flush=True)
        print("UNAUTH_AFTER_B", unauth_after_b, flush=True)
        if not (
            unauth_after_a
            and unauth_after_a.get("owner") == "inserted-by-entry-B"
            and unauth_after_b is None
        ):
            raise RuntimeError("unauthenticated baseline did not reproduce the known A/B routing mismatch")
        print("UNAUTH_RESULT=CONFIRMED_MISDIRECTED_INSERT_OUTER_A_ENTRY_TID_B", flush=True)

        # Still without auth, provision realistic tenant-scoped users and roles.
        # Tenant A can applyOps in A and read/write A's test database, but has no B privileges.
        mongo.ok(
            "admin",
            {
                "createRole": "applyOpsAndReadWriteA",
                "privileges": [
                    {"resource": {"cluster": True}, "actions": ["applyOps"]}
                ],
                "roles": [{"role": "readWrite", "db": database}],
            },
            tenant_a,
        )
        mongo.ok(
            "admin",
            {
                "createUser": "tenantAOperator",
                "pwd": "unused-e2e-password",
                "roles": [{"role": "applyOpsAndReadWriteA", "db": "admin"}],
            },
            tenant_a,
        )
        mongo.ok(
            "admin",
            {
                "createUser": "tenantBReader",
                "pwd": "unused-e2e-password",
                "roles": [{"role": "read", "db": database}],
            },
            tenant_b,
        )
        # This principal has changeStream + find on any normal namespace of tenant A only.
        # It must not be able to observe data belonging to tenant B.
        mongo.ok(
            "admin",
            {
                "createRole": "tenantAClusterStreamReader",
                "privileges": [
                    {
                        "resource": {"db": "", "collection": ""},
                        "actions": ["find", "changeStream"],
                    }
                ],
                "roles": [],
            },
            tenant_a,
        )
        mongo.ok(
            "admin",
            {
                "createUser": "tenantAClusterStreamReader",
                "pwd": "unused-e2e-password",
                "roles": [{"role": "tenantAClusterStreamReader", "db": "admin"}],
            },
            tenant_a,
        )
        mongo.ok(
            "admin",
            {
                "createUser": "tenantBWriter",
                "pwd": "unused-e2e-password",
                "roles": [{"role": "readWrite", "db": database}],
            },
            tenant_b,
        )
        print(
            "AUTH_FIXTURES=TENANT_A_APPLYOPS_READWRITE_CLUSTER_STREAM_READER;"
            "TENANT_B_READONLY_AND_WRITER",
            flush=True,
        )

        # Restart the exact same replica-set data with auth and signed test-only security tokens.
        stop_mongod(process)
        process = None
        process, mongo = start_mongod(args, dbpath, log, keyfile, authenticated=True)
        wait_primary(process, mongo, log)

        token_a = signed_user_token(tenant_a, "admin.tenantAOperator")
        token_b = signed_user_token(tenant_b, "admin.tenantBReader")
        token_a_stream = signed_user_token(
            tenant_a, "admin.tenantAClusterStreamReader"
        )
        token_b_writer = signed_user_token(tenant_b, "admin.tenantBWriter")
        print("AUTHENTICATED_TENANT_TOKENS=SIGNED_HS256_TEST_ONLY", flush=True)

        # Prove both identities authenticate and can read only their own tenant's collection.
        auth_before_a = mongo.find_one(
            database, collection, security_token=token_a, doc_id=seed_id
        )
        auth_before_b = mongo.find_one(
            database, collection, security_token=token_b, doc_id=seed_id
        )
        print("AUTH_BEFORE_A", auth_before_a, flush=True)
        print("AUTH_BEFORE_B", auth_before_b, flush=True)
        assert auth_before_a and auth_before_a["owner"] == "tenant-A-original"
        assert auth_before_b and auth_before_b["owner"] == "tenant-B-original"

        # Ordinary tenant-scoped writes derive their oplog tenant from the parsed namespace.
        # With Atlas Proxy prefix mode, the server must reject a B-prefixed database under A's
        # signed token before executing the write.
        token_a_prefix = signed_user_token(tenant_a, "admin.tenantAOperator", expect_prefix=True)
        token_b_prefix = signed_user_token(tenant_b, "admin.tenantBReader", expect_prefix=True)
        prefix_db_a = f"{tenant_a}_{database}"
        prefix_db_b = f"{tenant_b}_{database}"
        prefix_probe = "authenticated-prefix-control"
        prefix_ok = mongo.ok(
            prefix_db_a,
            {"insert": collection, "documents": [{"_id": prefix_probe, "owner": "tenant-A-prefix"}]},
            security_token=token_a_prefix,
        )
        print("PREFIX_A_INSERT_REPLY", json.dumps(prefix_ok, default=str, sort_keys=True), flush=True)
        prefix_after_a = mongo.find_one(
            prefix_db_a, collection, security_token=token_a_prefix, doc_id=prefix_probe
        )
        prefix_after_b = mongo.find_one(
            prefix_db_b, collection, security_token=token_b_prefix, doc_id=prefix_probe
        )
        print("PREFIX_AFTER_A", prefix_after_a, flush=True)
        print("PREFIX_AFTER_B", prefix_after_b, flush=True)
        assert prefix_after_a and prefix_after_a.get("owner") == "tenant-A-prefix"
        assert prefix_after_b is None

        # A tenant-A token must not be able to name tenant B by supplying a prefixed $db.
        prefix_mismatch_probe = "cross-tenant-prefix-mismatch-probe"
        prefix_mismatch_reply = mongo.command(
            prefix_db_b,
            {"insert": collection, "documents": [{"_id": prefix_mismatch_probe, "owner": "wrong-prefix"}]},
            security_token=token_a_prefix,
        )
        print(
            "PREFIX_MISMATCH_REPLY",
            json.dumps(prefix_mismatch_reply, default=str, sort_keys=True),
            flush=True,
        )
        mismatch_after_a = mongo.find_one(
            prefix_db_a, collection, security_token=token_a_prefix, doc_id=prefix_mismatch_probe
        )
        mismatch_after_b = mongo.find_one(
            prefix_db_b, collection, security_token=token_b_prefix, doc_id=prefix_mismatch_probe
        )
        print("PREFIX_MISMATCH_AFTER_A", mismatch_after_a, flush=True)
        print("PREFIX_MISMATCH_AFTER_B", mismatch_after_b, flush=True)
        if not (
            prefix_mismatch_reply.get("ok") == 0
            and prefix_mismatch_reply.get("code") == 8423384
            and mismatch_after_a is None
            and mismatch_after_b is None
        ):
            raise RuntimeError(
                "tenant-prefix mismatch was not rejected as expected: "
                + json.dumps(
                    {
                        "reply": prefix_mismatch_reply,
                        "afterA": mismatch_after_a,
                        "afterB": mismatch_after_b,
                    },
                    default=str,
                    sort_keys=True,
                )
            )
        print("PREFIX_RESULT=TENANT_A_TOKEN_CANNOT_ADDRESS_TENANT_B", flush=True)

        # The only user-supplied per-entry tid path is applyOps. A signed tenant principal is
        # explicitly blocked by the command's default allowedWithSecurityToken=false guard.
        blocked_applyops = apply_insert(
            mongo,
            None,
            tenant_b,
            database,
            collection,
            "authenticated-applyops-must-be-blocked",
            "must-not-be-written",
            security_token=token_a,
        )
        print(
            "AUTH_APPLYOPS_REPLY",
            json.dumps(blocked_applyops, default=str, sort_keys=True),
            flush=True,
        )
        blocked_after_a = mongo.find_one(
            database, collection, security_token=token_a,
            doc_id="authenticated-applyops-must-be-blocked"
        )
        blocked_after_b = mongo.find_one(
            database, collection, security_token=token_b,
            doc_id="authenticated-applyops-must-be-blocked"
        )
        print("AUTH_APPLYOPS_AFTER_A", blocked_after_a, flush=True)
        print("AUTH_APPLYOPS_AFTER_B", blocked_after_b, flush=True)
        if not (
            blocked_applyops.get("ok") == 0
            and blocked_applyops.get("codeName") == "Unauthorized"
            and blocked_after_a is None
            and blocked_after_b is None
        ):
            raise RuntimeError(
                "authenticated applyOps command was not blocked as expected: "
                + json.dumps(
                    {
                        "reply": blocked_applyops,
                        "afterA": blocked_after_a,
                        "afterB": blocked_after_b,
                    },
                    default=str,
                    sort_keys=True,
                )
            )
        print(
            "AUTH_RESULT=APPLYOPS_BLOCKED_AND_CROSS_TENANT_NAMESPACE_PREFIX_REJECTED",
            flush=True,
        )

        # Test whether a tenant-A-only principal can open a cluster-scoped change stream
        # and receive a write performed only in tenant B.
        stream_socket = socket.create_connection(("127.0.0.1", args.port), timeout=10)
        try:
            stream_socket.settimeout(12)
            mongo.exchange(
                stream_socket, "admin", {"hello": 1, "helloOk": True}
            )
            stream_open = mongo.exchange(
                stream_socket,
                "admin",
                {
                    "aggregate": 1,
                    "pipeline": [
                        {"$changeStream": {"allChangesForCluster": True}}
                    ],
                    "cursor": {"batchSize": 10},
                },
                security_token=token_a_stream,
            )
            print(
                "TENANT_A_CLUSTER_STREAM_OPEN",
                json.dumps(stream_open, default=str, sort_keys=True),
                flush=True,
            )
            if stream_open.get("ok") != 1:
                raise RuntimeError(
                    "tenant-A-only change stream could not be opened: "
                    + json.dumps(stream_open, default=str, sort_keys=True)
                )
            stream_cursor = stream_open.get("cursor", {})
            stream_id = int(stream_cursor.get("id", 0))
            if stream_id == 0:
                raise RuntimeError(
                    "change stream returned a closed cursor before the tenant-B write"
                )

            stream_probe = "tenant-B-change-stream-isolation-probe"
            tenant_b_write = mongo.command(
                database,
                {
                    "insert": collection,
                    "documents": [
                        {
                            "_id": stream_probe,
                            "owner": "tenant-B-only-secret",
                        }
                    ],
                    "writeConcern": {"w": "majority"},
                },
                security_token=token_b_writer,
            )
            print(
                "TENANT_B_CHANGE_STREAM_PROBE_WRITE",
                json.dumps(tenant_b_write, default=str, sort_keys=True),
                flush=True,
            )
            if tenant_b_write.get("ok") != 1:
                raise RuntimeError(
                    "tenant-B writer could not create the change-stream probe: "
                    + json.dumps(tenant_b_write, default=str, sort_keys=True)
                )

            cursor_ns = stream_cursor.get("ns", "admin.$cmd.aggregate")
            cursor_collection = cursor_ns.split(".", 1)[1]
            get_more = mongo.exchange(
                stream_socket,
                "admin",
                {
                    "getMore": stream_id,
                    "collection": cursor_collection,
                    "batchSize": 100,
                    "maxTimeMS": 8000,
                },
                security_token=token_a_stream,
            )
            print(
                "TENANT_A_CLUSTER_STREAM_GETMORE",
                json.dumps(get_more, default=str, sort_keys=True),
                flush=True,
            )
            if get_more.get("ok") != 1:
                raise RuntimeError(
                    "tenant-A change stream getMore failed: "
                    + json.dumps(get_more, default=str, sort_keys=True)
                )

            next_batch = get_more.get("cursor", {}).get("nextBatch", [])
            leaked = [
                event
                for event in next_batch
                if event.get("fullDocument", {}).get("_id") == stream_probe
            ]
            if leaked:
                print(
                    "CHANGE_STREAM_LEAKED_TENANT_B_EVENT_TO_TENANT_A",
                    json.dumps(leaked[0], default=str, sort_keys=True),
                    flush=True,
                )
                print(
                    "CHANGE_STREAM_RESULT=CONFIRMED_CROSS_TENANT_EVENT_DISCLOSURE",
                    flush=True,
                )
            else:
                print(
                    "CHANGE_STREAM_RESULT=NO_TENANT_B_EVENT_IN_FIRST_BATCH",
                    flush=True,
                )
                raise RuntimeError(
                    "tenant-A cluster stream did not expose tenant-B probe in first getMore batch"
                )
        finally:
            stream_socket.close()
    finally:
        stop_mongod(process)
        if log.exists():
            print("MONGOD_LOG_TAIL", flush=True)
            print("\n".join(log.read_text(errors="replace").splitlines()[-100:]), flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"E2E_FAILURE: {error}", file=sys.stderr, flush=True)
        raise
