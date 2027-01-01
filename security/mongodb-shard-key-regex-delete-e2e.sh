#!/usr/bin/env bash
set -euo pipefail

MONGO_IMAGE="mongo:9.0.9"
NETWORK="mongodb-regex-shard-e2e"
CONTAINERS=(cfg shard0 shard1 shard2 mongos)

cleanup() {
  docker rm -f "${CONTAINERS[@]}" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
}
trap cleanup EXIT

wait_ping() {
  local container="$1"
  local endpoint="$2"
  for _ in $(seq 1 90); do
    if docker exec "$container" mongosh --quiet --host "$endpoint" --eval 'db.adminCommand({ping: 1}).ok' 2>/dev/null | grep -q '^1$'; then
      return 0
    fi
    sleep 2
  done
  echo "Timed out waiting for $endpoint"
  docker logs "$container" || true
  return 1
}

wait_primary() {
  local container="$1"
  local endpoint="$2"
  for _ in $(seq 1 90); do
    if docker exec "$container" mongosh --quiet --host "$endpoint" --eval 'db.hello().isWritablePrimary' 2>/dev/null | grep -q '^true$'; then
      return 0
    fi
    sleep 2
  done
  echo "Timed out waiting for replica-set primary $endpoint"
  docker logs "$container" || true
  return 1
}

init_rs() {
  local container="$1"
  local endpoint="$2"
  local rs_name="$3"
  docker exec "$container" mongosh --quiet --host "$endpoint" --eval \
    "rs.initiate({_id: '$rs_name', members: [{_id: 0, host: '$endpoint'}]})"
  wait_primary "$container" "$endpoint"
}

docker network create "$NETWORK"
docker pull "$MONGO_IMAGE"

docker run -d --name cfg --network "$NETWORK" "$MONGO_IMAGE" \
  mongod --configsvr --replSet cfg --port 27019 --bind_ip_all
wait_ping cfg cfg:27019
init_rs cfg cfg:27019 cfg

for spec in "shard0:s0" "shard1:s1" "shard2:s2"; do
  container="${spec%%:*}"
  rs_name="${spec##*:}"
  docker run -d --name "$container" --network "$NETWORK" "$MONGO_IMAGE" \
    mongod --shardsvr --replSet "$rs_name" --port 27018 --bind_ip_all
  wait_ping "$container" "$container:27018"
  init_rs "$container" "$container:27018" "$rs_name"
done

docker run -d --name mongos --network "$NETWORK" -p 27017:27017 "$MONGO_IMAGE" \
  mongos --configdb cfg/cfg:27019 --port 27017 --bind_ip_all
wait_ping mongos mongos:27017

docker exec -i mongos mongosh --quiet --host mongos:27017 <<'MONGO'
const admin = db.getSiblingDB("admin");
assert.commandWorked(admin.runCommand({addShard: "s0/shard0:27018"}));
assert.commandWorked(admin.runCommand({addShard: "s1/shard1:27018"}));
assert.commandWorked(admin.runCommand({addShard: "s2/shard2:27018"}));
assert.commandWorked(admin.runCommand({enableSharding: "regexlab"}));
assert.commandWorked(admin.runCommand({shardCollection: "regexlab.docs", key: {sk: 1}}));

// Three ordered chunks: ordinary matching strings on shard0, destination on shard1,
// and the BSON-RegExp shard-key value on shard2.
assert.commandWorked(admin.runCommand({split: "regexlab.docs", middle: {sk: "b"}}));
assert.commandWorked(admin.runCommand({split: "regexlab.docs", middle: {sk: "y"}}));
assert.commandWorked(admin.runCommand({moveChunk: "regexlab.docs", find: {sk: "b"}, to: "s1"}));
assert.commandWorked(admin.runCommand({moveChunk: "regexlab.docs", find: {sk: "y"}, to: "s2"}));

const coll = db.getSiblingDB("regexlab").docs;
assert.commandWorked(coll.insertMany([
    {_id: 1, sk: /^a/, payload: "same"},
    {_id: 1, sk: "aaa", payload: "same"},
    {_id: 2, sk: "a1", payload: "control"}
]));

// Verify that the setup created two duplicate _id values on separate shards and a RegExp key.
const before = coll.find({_id: 1}).toArray();
assert.eq(2, before.length, tojson(before));
assert.eq(1, before.filter(d => d.sk instanceof RegExp).length, tojson(before));
assert.eq(1, before.filter(d => d.sk === "aaa").length, tojson(before));
print("SETUP=THREE_SHARD_CHUNKS_READY");
print("BEFORE=" + tojson(before));

// Control case: a normal string shard-key move must delete only its pre-image.
const controlUpdate = coll.updateOne({_id: 2, sk: "a1"}, {$set: {sk: "n", controlMoved: true}});
assert.eq(1, controlUpdate.matchedCount, tojson(controlUpdate));
assert.eq(1, controlUpdate.modifiedCount, tojson(controlUpdate));
const controlAfter = coll.find({_id: 2}).toArray();
assert.eq(1, controlAfter.length, tojson(controlAfter));
assert.eq("n", controlAfter[0].sk, tojson(controlAfter));
assert.eq(true, controlAfter[0].controlMoved, tojson(controlAfter));
print("CONTROL=PASS_NORMAL_STRING_SHARD_KEY_MIGRATION");

// The filter selects the BSON RegExp-valued shard-key document specifically.
const update = coll.updateOne({_id: 1, sk: {$type: "regex"}}, {$set: {sk: "m", moved: true}});
print("REGEX_UPDATE=" + tojson(update));
assert.eq(1, update.matchedCount, tojson(update));
assert.eq(1, update.modifiedCount, tojson(update));

const after = coll.find({_id: 1}).toArray();
const oldRegex = after.filter(d => d.sk instanceof RegExp).length;
const neighbor = after.filter(d => d.sk === "aaa").length;
const moved = after.filter(d => d.sk === "m" && d.moved === true).length;
print("AFTER=" + tojson(after));
print("COUNTS=" + tojson({oldRegex, neighbor, moved}));

if (oldRegex === 1 && neighbor === 0 && moved === 1) {
    print("RESULT=CONFIRMED_WRONG_DOCUMENT_DELETED");
    print("IMPACT=Shard-key update deleted the string-valued neighbor matching the regex pre-image, left the original BSON-RegExp document behind, and inserted the post-image on the destination shard.");
} else if (oldRegex === 0 && neighbor === 1 && moved === 1) {
    print("RESULT=NO_REPRODUCTION_EXPECTED_BEHAVIOR");
    quit(1);
} else {
    print("RESULT=UNEXPECTED_STATE");
    quit(2);
}
MONGO
