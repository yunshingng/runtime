#!/usr/bin/env python3
"""Focused authenticated cross-tenant cluster change-stream isolation E2E.

Reuses the raw OP_MSG/security-token helpers from mongodb-tenant-applyops-e2e.py.
Runs against the real mongod binary supplied by the workflow.
The Atlas-proxy prefix protocol is required in this run to test the production tenant-routing path.
"""
import argparse
import importlib.util
import json
import pathlib
import sys
import time
from bson import ObjectId

_BASE_PATH = pathlib.Path(__file__).with_name("mongodb-tenant-applyops-e2e.py")
_spec = importlib.util.spec_from_file_location("tenant_applyops_helpers", _BASE_PATH)
_base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_base)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mongod", required=True)
    parser.add_argument("--port", type=int, default=27030)
    parser.add_argument("--work-dir", required=True)
    args = parser.parse_args()

    work = pathlib.Path(args.work_dir)
    work.mkdir(parents=True, exist_ok=True)
    dbpath = work / "db"
    dbpath.mkdir(exist_ok=True)
    log = work / "mongod.log"
    keyfile = work / "replset-key"
    keyfile.write_text("bW9uZ29kYi1jaGFuZ2Utc3RyZWFtLWVudGVyLXJlcGxpY2Etc2V0LWtleQ==")
    import os
    os.chmod(keyfile, 0o600)

    tenant_a, tenant_b = ObjectId(), ObjectId()
    database, collection = "tenant_change_stream_e2e", "records"
    process = None
    try:
        process, mongo = _base.start_mongod(
            args, dbpath, log, keyfile, authenticated=False, require_tenant_id=False
        )
        initiated = mongo.command(
            "admin",
            {
                "replSetInitiate": {
                    "_id": "applyops-e2e",
                    "members": [{"_id": 0, "host": "127.0.0.1:" + str(args.port)}],
                }
            },
        )
        if initiated.get("ok") != 1 and initiated.get("codeName") != "AlreadyInitialized":
            raise RuntimeError("replSetInitiate failed: " + json.dumps(initiated))
        _base.wait_primary(process, mongo, log)

        for tid, owner in ((tenant_a, "A"), (tenant_b, "B")):
            mongo.ok(database, {"create": collection}, tid)
            mongo.ok(
                database,
                {"insert": collection, "documents": [{"_id": "tenant-marker", "owner": owner}]},
                tid,
            )

        # Tenant A receives only readAnyDatabase within tenant A. Tenant B can write
        # its own data. The users are persisted before restarting with auth enabled.
        mongo.ok(
            "admin",
            {
                "createUser": "tenantAReader",
                "pwd": "unused-test-password",
                "roles": [{"role": "readAnyDatabase", "db": "admin"}],
            },
            tenant_a,
        )
        mongo.ok(
            "admin",
            {
                "createUser": "tenantBWriter",
                "pwd": "unused-test-password",
                "roles": [{"role": "readWrite", "db": database}],
            },
            tenant_b,
        )
        _base.stop_mongod(process)
        process = None

        process, mongo = _base.start_mongod(
            args, dbpath, log, keyfile, authenticated=True, require_tenant_id=False
        )
        _base.wait_primary(process, mongo, log)

        token_a = _base.signed_user_token(tenant_a, "admin.tenantAReader", expect_prefix=True)
        token_b = _base.signed_user_token(tenant_b, "admin.tenantBWriter", expect_prefix=True)
        database_a = str(tenant_a) + "_" + database
        database_b = str(tenant_b) + "_" + database
        admin_a = str(tenant_a) + "_admin"

        marker_a = mongo.find_one(
            database_a, collection, security_token=token_a, doc_id="tenant-marker"
        )
        marker_b = mongo.find_one(
            database_b, collection, security_token=token_b, doc_id="tenant-marker"
        )
        print("AUTH_MARKER_A", marker_a, flush=True)
        print("AUTH_MARKER_B", marker_b, flush=True)
        if not (marker_a and marker_a.get("owner") == "A"):
            raise RuntimeError("tenant A authentication/read control failed")
        if not (marker_b and marker_b.get("owner") == "B"):
            raise RuntimeError("tenant B authentication/read control failed")

        # Open a whole-cluster stream using only tenant A's token and tenant-scoped
        # readAnyDatabase privilege.
        stream_socket = __import__("socket").create_connection(
            ("127.0.0.1", args.port), timeout=10
        )
        try:
            stream_socket.settimeout(12)
            mongo.exchange(stream_socket, "admin", {"hello": 1, "helloOk": True})
            opened = mongo.exchange(
                stream_socket,
                admin_a,
                {
                    "aggregate": 1,
                    "pipeline": [{"$changeStream": {"allChangesForCluster": True}}],
                    "cursor": {"batchSize": 20},
                },
                security_token=token_a,
            )
            print("TENANT_A_CLUSTER_STREAM_OPEN", json.dumps(opened, default=str, sort_keys=True), flush=True)
            if opened.get("ok") != 1:
                raise RuntimeError("tenant A could not open cluster stream: " + json.dumps(opened))
            cursor = opened.get("cursor", {})
            cursor_id = int(cursor.get("id", 0))
            if cursor_id == 0:
                raise RuntimeError("cluster stream returned no live cursor")

            probe_id = "tenant-B-secret-cross-tenant-stream-probe"
            written = mongo.command(
                database_b,
                {
                    "insert": collection,
                    "documents": [{"_id": probe_id, "secret": "B-only-secret-value"}],
                    "writeConcern": {"w": "majority"},
                },
                security_token=token_b,
            )
            print("TENANT_B_WRITE", json.dumps(written, default=str, sort_keys=True), flush=True)
            if written.get("ok") != 1:
                raise RuntimeError("tenant B probe write failed: " + json.dumps(written))

            # Critical negative control: A's ordinary tenant-scoped find must not
            # see the B-only document, while B's own token must see it.
            direct_a = mongo.find_one(
                database_a, collection, security_token=token_a, doc_id=probe_id
            )
            direct_b = mongo.find_one(
                database_b, collection, security_token=token_b, doc_id=probe_id
            )
            print("DIRECT_READ_A_OF_B_PROBE", direct_a, flush=True)
            print("DIRECT_READ_B_OF_B_PROBE", direct_b, flush=True)
            if direct_a is not None:
                raise RuntimeError("control failed: tenant A directly read tenant B's document")
            if not (direct_b and direct_b.get("secret") == "B-only-secret-value"):
                raise RuntimeError("control failed: tenant B cannot read its own probe")

            cursor_ns = cursor.get("ns", "admin.$cmd.aggregate")
            get_more = mongo.exchange(
                stream_socket,
                admin_a,
                {
                    "getMore": cursor_id,
                    "collection": cursor_ns.split(".", 1)[1],
                    "batchSize": 100,
                    "maxTimeMS": 8000,
                },
                security_token=token_a,
            )
            print("TENANT_A_CLUSTER_STREAM_GETMORE", json.dumps(get_more, default=str, sort_keys=True), flush=True)
            if get_more.get("ok") != 1:
                raise RuntimeError("tenant A getMore failed: " + json.dumps(get_more, default=str, sort_keys=True))
            events = get_more.get("cursor", {}).get("nextBatch", [])
            leaked = [
                event for event in events
                if event.get("fullDocument", {}).get("_id") == probe_id
            ]
            if not leaked:
                raise RuntimeError(
                    "tenant A cluster stream did not return tenant B probe; "
                    + json.dumps(events, default=str, sort_keys=True)
                )
            event = leaked[0]
            if event.get("fullDocument", {}).get("secret") != "B-only-secret-value":
                raise RuntimeError("stream event did not contain the B-only secret field")
            print("CONFIRMED_TENANT_A_STREAM_LEAKED_TENANT_B_FULLDOCUMENT", json.dumps(event, default=str, sort_keys=True), flush=True)
            print("RESULT=CONFIRMED_CROSS_TENANT_CHANGE_STREAM_DISCLOSURE_WITH_DIRECT_READ_DENIED", flush=True)
        finally:
            stream_socket.close()
    finally:
        _base.stop_mongod(process)
        if log.exists():
            print("MONGOD_LOG_TAIL", flush=True)
            print("\n".join(log.read_text(errors="replace").splitlines()[-60:]), flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print("E2E_FAILURE: " + str(error), file=sys.stderr, flush=True)
        raise
