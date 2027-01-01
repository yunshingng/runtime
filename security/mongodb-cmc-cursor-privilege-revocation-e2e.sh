#!/usr/bin/env bash
set -Eeuo pipefail

IMAGE=mongo:9.0.9
NETWORK=mongo-cmc-revocation-e2e
KEY_VOLUME=mongo-cmc-revocation-key
NAMES=(cfg shard0 shard1 shard2 mongos)
ROOT_PASS=$(openssl rand -hex 20)
SHARD1_PASS=$(openssl rand -hex 20)
READER_PASS="ReaderPass-$(openssl rand -hex 12)"
WORK="$(mktemp -d)"

cleanup() {
  local status=$?
  if [[ "$status" -ne 0 ]]; then
    for name in "${NAMES[@]}"; do
      echo "::group::Docker logs $name"
      docker logs "$name" 2>&1 || true
      echo "::endgroup::"
    done
  fi
  docker rm -f "${NAMES[@]}" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  docker volume rm "$KEY_VOLUME" >/dev/null 2>&1 || true
  rm -rf "$WORK"
  trap - EXIT
  exit "$status"
}
trap cleanup EXIT

wait_for() {
  local name="$1" port="$2" expression="$3"
  for _ in $(seq 1 90); do
    if docker exec "$name" mongosh --quiet --host "localhost:$port" --eval "$expression" \
      2>/dev/null | grep -qE '^(1|true)$'; then
      return 0
    fi
    sleep 2
  done
  echo "Timeout waiting for $name:$port"
  return 1
}

init_rs() {
  local name="$1" port="$2" rs="$3" is_config="$4"
  if [[ "$is_config" == yes ]]; then
    docker exec "$name" mongosh --quiet --host "localhost:$port" --eval \
      "rs.initiate({_id:'$rs',configsvr:true,members:[{_id:0,host:'$name:$port'}]})"
  else
    docker exec "$name" mongosh --quiet --host "localhost:$port" --eval \
      "rs.initiate({_id:'$rs',members:[{_id:0,host:'$name:$port'}]})"
  fi
  wait_for "$name" "$port" 'db.hello().isWritablePrimary'
}

docker network create "$NETWORK"
docker pull "$IMAGE"
docker volume create "$KEY_VOLUME" >/dev/null
docker run --rm --user root --entrypoint bash -v "$KEY_VOLUME:/keydir" "$IMAGE" \
  -c 'openssl rand -base64 756 > /keydir/key && chown 999:999 /keydir/key && chmod 400 /keydir/key'

docker run -d --name cfg --network "$NETWORK" -v "$KEY_VOLUME:/keydir:ro" "$IMAGE" \
  mongod --configsvr --replSet cfg --port 27019 --bind_ip_all --keyFile /keydir/key
wait_for cfg 27019 'db.adminCommand({ping:1}).ok'
init_rs cfg 27019 cfg yes

for spec in "shard0:s0" "shard1:s1" "shard2:s2"; do
  name="${spec%%:*}"
  rs="${spec##*:}"
  docker run -d --name "$name" --network "$NETWORK" -v "$KEY_VOLUME:/keydir:ro" "$IMAGE" \
    mongod --shardsvr --replSet "$rs" --port 27018 --bind_ip_all --keyFile /keydir/key
  wait_for "$name" 27018 'db.adminCommand({ping:1}).ok'
  init_rs "$name" 27018 "$rs" no
done

# Create a shard-local fixture administrator before adding the shard to mongos.
docker exec -i shard1 mongosh --quiet --host localhost:27018 <<MONGO
const result = db.getSiblingDB("admin").runCommand({
  createUser:"shardFixtureAdmin",
  pwd:"$SHARD1_PASS",
  roles:[{role:"root",db:"admin"}]
});
if (result.ok !== 1) throw new Error("create shard fixture admin: " + EJSON.stringify(result));
print("SHARD_LOCAL_ADMIN=PASS");
MONGO

docker run -d --name mongos --network "$NETWORK" -v "$KEY_VOLUME:/keydir:ro" "$IMAGE" \
  mongos --configdb cfg/cfg:27019 --port 27017 --bind_ip_all --keyFile /keydir/key
wait_for mongos 27017 'db.adminCommand({ping:1}).ok'

# Bootstrap the cluster and the administrator using the localhost exception.
docker exec -i mongos mongosh --quiet --host localhost:27017 <<MONGO
const admin = db.getSiblingDB("admin");
for (const shard of ["s0/shard0:27018", "s1/shard1:27018", "s2/shard2:27018"]) {
  const result = admin.runCommand({addShard: shard});
  if (result.ok !== 1) throw new Error("addShard failed: " + EJSON.stringify(result));
}
const createRoot = admin.runCommand({createUser:"root",pwd:"$ROOT_PASS",roles:[{role:"root",db:"admin"}]});
if (createRoot.ok !== 1) throw new Error("create root: " + EJSON.stringify(createRoot));
print("AUTH_BOOTSTRAP=PASS");
MONGO

# Configure two database primaries so shard1 participates in the cluster-level check.
docker exec -i mongos mongosh --quiet --host localhost:27017 \
  -u root -p "$ROOT_PASS" --authenticationDatabase admin <<MONGO
function ok(r, name) {
  if (!r || r.ok !== 1) throw new Error(name + ": " + EJSON.stringify(r));
}
const admin = db.getSiblingDB("admin");
print("ROOT_LOGIN=PASS");
ok(admin.runCommand({enableSharding:"cmclab", primaryShard:"s0"}), "enable cmclab on s0");
print("ENABLE_CMC_DB=PASS");
ok(admin.runCommand({enableSharding:"s1owner", primaryShard:"s1"}), "enable s1owner on s1");
print("ENABLE_S1_DB=PASS");
ok(admin.runCommand({
  createRole:"cmcReaderRole",
  privileges:[{resource:{cluster:true},actions:["checkMetadataConsistency"]}],
  roles:[]
}), "create restricted CMC role");
print("CREATE_CMC_ROLE=PASS");
ok(admin.runCommand({
  createUser:"cmcReader",
  pwd:"$READER_PASS",
  roles:[{role:"cmcReaderRole",db:"admin"},{role:"read",db:"auth_placeholder"}]
}), "create restricted CMC user");
print("CREATE_CMC_USER=PASS");
print("AUTHZ_FIXTURE=READER_HAS_ONLY_CHECK_METADATA_CONSISTENCY");
MONGO

cat > "$WORK/misplaced.js" <<'MONGO'
const d = db.getSiblingDB("cmclab");
for (let i = 0; i < 12; i++) {
  const name = "orphan_" + i;
  const result = d.runCommand({create:name});
  if (result.ok !== 1) throw new Error("create " + name + ": " + EJSON.stringify(result));
}
print("MISPLACED_COLLECTIONS=12_CREATED_ON_NON_PRIMARY_SHARD");
MONGO
docker exec -i shard1 mongosh --quiet --host localhost:27018 \
  -u shardFixtureAdmin -p "$SHARD1_PASS" --authenticationDatabase admin < "$WORK/misplaced.js"

# Open a cluster-level cursor with batchSize=1 and record its first cursor id.
FIRST_OUTPUT=$(docker exec -i mongos mongosh --quiet --host localhost:27017 \
  -u cmcReader -p "$READER_PASS" --authenticationDatabase admin <<'MONGO'
const result = db.getSiblingDB("admin").runCommand({
  checkMetadataConsistency: 1,
  cursor: {batchSize: 1}
});
if (result.ok !== 1) throw new Error("initial CMC denied: " + EJSON.stringify(result));
if (!result.cursor || result.cursor.id.toString() === "0") {
  throw new Error("fixture did not create a live CMC cursor: " + EJSON.stringify(result));
}
if (result.cursor.firstBatch.length !== 1) {
  throw new Error("expected one initial result: " + EJSON.stringify(result.cursor));
}
print("FIRST_BATCH_COUNT=" + result.cursor.firstBatch.length);
print("FIRST_BATCH_ITEM=" + EJSON.stringify(result.cursor.firstBatch[0]));
print("CURSOR_ID=" + result.cursor.id.toString());
print("CURSOR_NS=" + result.cursor.ns);
MONGO
)
echo "$FIRST_OUTPUT"
CURSOR_ID=$(sed -n 's/.*CURSOR_ID=//p' <<<"$FIRST_OUTPUT" | tail -n1)
CURSOR_NS=$(sed -n 's/.*CURSOR_NS=//p' <<<"$FIRST_OUTPUT" | tail -n1)
if [[ -z "$CURSOR_ID" || -z "$CURSOR_NS" || "$CURSOR_ID" == "0" ]]; then
  echo "Failed to capture the live cursor id and namespace"
  exit 1
fi
CURSOR_COLL="${CURSOR_NS#*.}"
if [[ -z "$CURSOR_COLL" || "$CURSOR_COLL" == "$CURSOR_NS" ]]; then
  echo "Unexpected cursor namespace: $CURSOR_NS"
  exit 1
fi

# Revoke the command privilege and force the auth cache to refresh.
docker exec -i mongos mongosh --quiet --host localhost:27017 \
  -u root -p "$ROOT_PASS" --authenticationDatabase admin <<'MONGO'
function ok(r, name) {
  if (!r || r.ok !== 1) throw new Error(name + ": " + EJSON.stringify(r));
}
const admin = db.getSiblingDB("admin");
ok(admin.runCommand({
  revokeRolesFromUser:"cmcReader",
  roles:[{role:"cmcReaderRole",db:"admin"}]
}), "revoke CMC role");
ok(admin.runCommand({invalidateUserCache:1}), "invalidate user cache");
print("PRIVILEGE_REVOKED=PASS");
MONGO

# A new CMC command must now be denied, while getMore on the already-issued router cursor
# should be tested separately.
docker exec -i mongos mongosh --quiet --host localhost:27017 \
  -u cmcReader -p "$READER_PASS" --authenticationDatabase admin \
  --eval '
const admin = db.getSiblingDB("admin");
let fresh;
try {
  fresh = admin.runCommand({checkMetadataConsistency:1,cursor:{batchSize:1}});
} catch (error) {
  if (error.code !== 13) throw error;
  print("NEW_COMMAND=BLOCKED_UNAUTHORIZED");
}
if (fresh && (fresh.ok === 1 || fresh.code !== 13)) {
  throw new Error("new CMC request should be Unauthorized after revocation: " + EJSON.stringify(fresh));
}
if (!fresh) print("NEW_COMMAND=BLOCKED_UNAUTHORIZED");
' 

GETMORE_OUTPUT=$(docker exec -i mongos mongosh --quiet --host localhost:27017 \
  -u cmcReader -p "$READER_PASS" --authenticationDatabase admin \
  --eval "const result = db.getSiblingDB('admin').runCommand({getMore: NumberLong('$CURSOR_ID'), collection: '$CURSOR_COLL', batchSize: 1}); print('GETMORE_RESULT=' + EJSON.stringify(result)); if (result.ok !== 1) throw new Error('getMore rejected: ' + EJSON.stringify(result)); if (!result.cursor || result.cursor.nextBatch.length < 1) throw new Error('getMore did not return a follow-up batch: ' + EJSON.stringify(result)); print('GETMORE_BATCH_COUNT=' + result.cursor.nextBatch.length);")
echo "$GETMORE_OUTPUT"
if ! grep -q '^GETMORE_BATCH_COUNT=1$' <<<"$GETMORE_OUTPUT"; then
  echo "Expected getMore to return one result after revocation"
  exit 1
fi

echo "RESULT=CONFIRMED_GETMORE_AFTER_COMMAND_PRIVILEGE_REVOCATION"
echo "IMPACT=An authenticated user whose checkMetadataConsistency action was revoked could still read the next batch from the already-created cluster metadata cursor; a new checkMetadataConsistency command was rejected."
