#!/usr/bin/env bash
set -euo pipefail
IMAGE=mongo:9.0.9
NETWORK=mongo-view-check
NAMES=(cfg shard0 shard1 shard2 mongos)
TMP=$(mktemp -d)
KEY="$TMP/key"
cleanup() {
  docker rm -f "${NAMES[@]}" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  rm -rf "$TMP"
}
trap cleanup EXIT
docker network create "$NETWORK"
openssl rand -base64 756 > "$KEY"
chmod 400 "$KEY"
chown 999:999 "$KEY"
docker run -d --name cfg --network "$NETWORK" -v "$KEY:/key:ro" "$IMAGE" mongod --configsvr --replSet cfg --port 27019 --bind_ip_all --keyFile /key
