#!/usr/bin/env bash
set -euo pipefail

MONGO_IMAGE="mongo:9.0.9"
NETWORK="mongodb-regex-shard-e2e"
CONTAINERS=(cfg shard0 shard1 shard2 mongos)
JS_FILE="${RUNNER_TEMP:-/tmp}/mongodb-regex-shard-e2e.js"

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

cat > "$JS_FILE" <<'MONGO'
function dump(value) {
    return EJSON.stringify(value, {relaxed: false});
}
function check(condition, label, details) {
    if (!condition) {
        throw new Error(label + (details === undefined ? "" : ": " + dump(details)));
    }
}
function commandWorked(result, label) {
    check(result && result.ok === 1, label, result);
    return result;
}
function checkEq(expected, actual, label) {
    check(EJSON.stringify(expected) === EJSON.stringify(actual),
          label + " expected=" + dump(expected) + " actual=" + dump(actual));
}

const admin = db.getSiblingDB("admin");
commandWorked(admin.runCommand({addShard: "s0/shard0:27018"}), "add shard0");
commandWorked(admin.runCommand({addShard: "s1/shard1:27018"}), "add shard1");
commandWorked(admin.runCommand({addShard: "s2/shard2:27018"}), "add shard2");
commandWorked(admin.runCommand({enableSharding: "regexlab"}), "enable sharding");
commandWorked(admin.runCommand({shardCollection: "regexlab.docs", key: {sk: 1}}),
              "shard collection");

commandWorked(admin.runCommand({split: "regexlab.docs", middle: {sk: "b"}}), "split at b");
commandWorked(admin.runCommand({split: "regexlab.docs", middle: {sk: "y"}}), "split at y");
commandWorked(admin.runCommand({moveChunk: "regexlab.docs", find: {sk: "b"}, to: "s1"}),
              "move middle chunk");
commandWorked(admin.runCommand({moveChunk: "regexlab.docs", find: {sk: "y"}, to: "s2"}),
              "move upper chunk");

const coll = db.getSiblingDB("regexlab").docs;
const inserted = coll.insertMany([
    {_id: 1, sk: /^a/, payload: "same"},
    {_id: 1, sk: "aaa", payload: "same"},
    {_id: 2, sk: "a1", payload: "control"}
]);
check(inserted.acknowledged === true, "insert fixture docs", inserted);

const before = coll.find({_id: 1}).toArray();
print("FIXTURE_BEFORE=" + dump(before));
checkEq(2, before.length, "two same-_id documents must exist on separate shards");
checkEq(1, coll.countDocuments({_id: 1, sk: {$eq: /^a/}}),
       "one BSON Regex shard-key document must exist");
checkEq(1, coll.countDocuments({_id: 1, sk: "aaa"}),
       "one string neighbour must exist");
print("SETUP=THREE_SHARD_CHUNKS_READY");
print("BEFORE=" + dump(before));

// Use an explicit retryable session. MongoDB requires retryWrites or a transaction for
// a shard-key update that changes the owning shard on 9.0.9.
const session = db.getMongo().startSession({retryWrites: true});
const sessionDb = session.getDatabase("regexlab");

// Control case: a normal string shard-key move must delete only its pre-image.
const controlUpdate = sessionDb.docs.updateOne(
    {_id: 2, sk: "a1"},
    {$set: {sk: "n", controlMoved: true}}
);
checkEq(1, controlUpdate.matchedCount, "control update matched");
checkEq(1, controlUpdate.modifiedCount, "control update modified");
const controlAfter = coll.find({_id: 2}).toArray();
checkEq(1, controlAfter.length, "control document count after shard-key move");
checkEq("n", controlAfter[0].sk, "control shard-key post-image");
checkEq(true, controlAfter[0].controlMoved, "control update marker");
print("CONTROL=PASS_NORMAL_STRING_SHARD_KEY_MIGRATION");

// Select the Regex-valued shard-key document using an exact Regex-value equality predicate.
// The migration delete's pre-image includes sk: /^a/. convertDocumentIntoQuery() currently
// appends Regex values unwrapped, changing this to a pattern match against strings.
const update = sessionDb.docs.updateOne(
    {_id: 1, sk: {$eq: /^a/}},
    {$set: {sk: "m", moved: true}}
);
print("REGEX_UPDATE=" + dump(update));
checkEq(1, update.matchedCount, "regex update matched");
checkEq(1, update.modifiedCount, "regex update modified");

const after = coll.find({_id: 1}).toArray();
const oldRegex = coll.countDocuments({_id: 1, sk: {$eq: /^a/}});
const neighbor = coll.countDocuments({_id: 1, sk: "aaa"});
const moved = coll.countDocuments({_id: 1, sk: "m", moved: true});
print("AFTER=" + dump(after));
print("COUNTS=" + dump({oldRegex, neighbor, moved}));

session.endSession();

if (oldRegex === 1 && neighbor === 0 && moved === 1) {
    print("RESULT=CONFIRMED_WRONG_DOCUMENT_DELETED");
    print("IMPACT=Shard-key update deleted the string-valued neighbour matching the Regex pre-image, left the original BSON-RegExp document behind, and inserted the post-image on the destination shard.");
} else if (oldRegex === 0 && neighbor === 1 && moved === 1) {
    print("RESULT=NO_REPRODUCTION_EXPECTED_BEHAVIOR");
    throw new Error("The pre-image Regex was treated as a literal; no incorrect deletion occurred.");
} else {
    print("RESULT=UNEXPECTED_STATE");
    throw new Error("Unexpected post-update data distribution");
}
MONGO

docker cp "$JS_FILE" mongos:/tmp/mongodb-regex-shard-e2e.js
docker exec mongos mongosh --quiet --host mongos:27017 --file /tmp/mongodb-regex-shard-e2e.js
