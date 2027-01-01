#!/usr/bin/env bash
set -Eeuo pipefail

IMAGE=mongo:9.0.9
NETWORK=mongo-view-authz-e2e
NAMES=(cfg shard0 shard1 shard2 mongos)
TMP=$(mktemp -d)
KEY_VOLUME=mongo-view-authz-key
ROOT_PASS=$(openssl rand -hex 20)
READER_PASS=$(openssl rand -hex 20)

cleanup() {
  local status=$?
  if [[ "$status" -ne 0 ]]; then
    for name in "${NAMES[@]}"; do
      echo "::group::Logs $name"
      docker logs "$name" 2>&1 || true
      echo "::endgroup::"
    done
  fi
  docker rm -f "${NAMES[@]}" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  docker volume rm "$KEY_VOLUME" >/dev/null 2>&1 || true
  rm -rf "$TMP"
  trap - EXIT
  exit "$status"
}
trap cleanup EXIT

wait_for() {
  local name="$1" port="$2" expression="$3"
  for _ in $(seq 1 90); do
    if docker exec "$name" mongosh --quiet --host "localhost:$port" --eval "$expression" 2>/dev/null | grep -qE '^(1|true)$'; then
      return 0
    fi
    sleep 2
  done
  echo "Timeout: $name:$port"
  return 1
}
init_rs() {
  local name="$1" port="$2" rs="$3" config="$4"
  if [[ "$config" == yes ]]; then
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

docker run -d --name mongos --network "$NETWORK" -v "$KEY_VOLUME:/keydir:ro" "$IMAGE" \
  mongos --configdb cfg/cfg:27019 --port 27017 --bind_ip_all --keyFile /keydir/key
wait_for mongos 27017 'db.adminCommand({ping:1}).ok'

docker exec -i mongos mongosh --quiet --host localhost:27017 <<MONGO
const admin = db.getSiblingDB("admin");
for (const shard of ["s0/shard0:27018","s1/shard1:27018","s2/shard2:27018"]) {
  const result = admin.adminCommand({addShard: shard});
  if (result.ok !== 1) throw new Error(EJSON.stringify(result));
}
admin.createUser({user:"root",pwd:"$ROOT_PASS",roles:[{role:"root",db:"admin"}]});
print("AUTH_BOOTSTRAP=PASS");
MONGO

cat > "$TMP/setup.js" <<'MONGO'
function ok(r, name) {
  if (!r || r.ok !== 1) throw new Error(name + ": " + EJSON.stringify(r));
}
const admin = db.getSiblingDB("admin");
ok(admin.adminCommand({enableSharding:"viewlab",primaryShard:"s0"}), "enable sharding");
ok(admin.adminCommand({shardCollection:"viewlab.source",key:{_id:1}}), "shard source");
ok(admin.adminCommand({split:"viewlab.source",middle:{_id:0}}), "split zero");
ok(admin.adminCommand({split:"viewlab.source",middle:{_id:2}}), "split two");
ok(admin.adminCommand({moveChunk:"viewlab.source",find:{_id:1},to:"s1",_waitForDelete:true}), "move s1");
ok(admin.adminCommand({moveChunk:"viewlab.source",find:{_id:2},to:"s2",_waitForDelete:true}), "move s2");
const d = db.getSiblingDB("viewlab");
ok(d.runCommand({insert:"source",documents:[
  {_id:-1,visibility:"public",code:"PUBLIC_NEG",next:2},
  {_id:1,visibility:"public",code:"PUBLIC_ONE",next:2},
  {_id:2,visibility:"private",code:"PRIVATE_TWO",privatePayload:"CANARY_VALUE_7F3A",next:1}
]}), "insert source");
ok(d.runCommand({insert:"entry",documents:[
  {_id:"a",refId:-1,next:2},
  {_id:"b",refId:1,next:2},
  {_id:"c",refId:2,next:2}
]}), "insert entry");
ok(d.runCommand({create:"filtered",viewOn:"source",pipeline:[{$match:{visibility:"public"}}]}),
   "create filtered view");
ok(d.runCommand({create:"filteredNested",viewOn:"filtered",pipeline:[{$addFields:{viewLevel:2}}]}),
   "create nested view");
ok(d.runCommand({
  createRole:"viewOnly",
  privileges:[
    {resource:{db:"viewlab",collection:"entry"},actions:["find"]},
    {resource:{db:"viewlab",collection:"filtered"},actions:["find"]},
    {resource:{db:"viewlab",collection:"filteredNested"},actions:["find"]}
  ],
  roles:[]
}), "create view-only role");
ok(d.runCommand({createUser:"reader",pwd:"__READER_PASS__",roles:[{role:"viewOnly",db:"viewlab"}]}),
   "create reader");
print("FIXTURE=THREE_SHARDS_FILTERED_AND_NESTED_VIEWS_READY");
MONGO
sed -i "s/__READER_PASS__/$READER_PASS/" "$TMP/setup.js"
docker exec -i mongos mongosh --quiet --host localhost:27017 -u root -p "$ROOT_PASS" \
  --authenticationDatabase admin < "$TMP/setup.js"

cat > "$TMP/probe.js" <<'MONGO'
const d = db.getSiblingDB("viewlab");
const entry = d.entry;
let passed = 0, denied = 0, otherErrors = 0;
const leaks = [];
function check(v, message, details) {
  if (!v) throw new Error(message + (details === undefined ? "" : ": " + EJSON.stringify(details)));
}
function containsCanary(v) {
  if (typeof v === "string") return v.includes("CANARY_VALUE_7F3A");
  if (Array.isArray(v)) return v.some(containsCanary);
  if (v && typeof v === "object") return Object.keys(v).some(k => containsCanary(v[k]));
  return false;
}
function unauthorized(e) { return e && (e.code === 13 || e.codeName === "Unauthorized"); }
function mustBeDenied(name, fn) {
  try { fn(); throw new Error(name + " unexpectedly returned data"); }
  catch (e) {
    if (e.message && e.message.includes("unexpectedly returned data")) throw e;
    check(unauthorized(e), name + " unexpected error", {code:e.code,codeName:e.codeName,message:e.message});
    denied++;
    print("CONTROL=" + name + " BLOCKED");
  }
}
function test(name, pipeline) {
  try {
    const rows = entry.aggregate(pipeline).toArray();
    if (rows.some(containsCanary)) {
      leaks.push(name);
      print("CASE=" + name + " CANARY_RETURNED");
    } else {
      passed++;
      print("CASE=" + name + " CLEAN rows=" + rows.length);
    }
  } catch (e) {
    if (unauthorized(e)) {
      denied++;
      print("CASE=" + name + " BLOCKED");
    } else {
      otherErrors++;
      print("CASE=" + name + " ERROR " + EJSON.stringify({code:e.code,codeName:e.codeName,message:e.message}));
    }
  }
}
const baseView = d.filtered.find().toArray();
check(baseView.length === 2 && !baseView.some(containsCanary), "filtered view baseline", baseView);
const nestedView = d.filteredNested.find().toArray();
check(nestedView.length === 2 && !nestedView.some(containsCanary), "nested view baseline", nestedView);
print("BASELINE=PASS_VIEW_ONLY_CAN_SEE_FILTERED_ROWS");
mustBeDenied("raw_collection_find", () => d.source.find().toArray());
mustBeDenied("lookup_raw_source", () => entry.aggregate([
  {$lookup:{from:"source",localField:"refId",foreignField:"_id",as:"raw"}}
]).toArray());
mustBeDenied("union_raw_source", () => entry.aggregate([{$unionWith:"source"}]).toArray());

test("lookup_filtered_view", [
  {$lookup:{from:"filtered",localField:"refId",foreignField:"_id",as:"joined"}}
]);
test("facet_lookup_filtered_view", [
  {$facet:{joined:[{$lookup:{from:"filtered",localField:"refId",foreignField:"_id",as:"joined"}}]}}
]);
test("nested_lookup_filtered_nested_view", [
  {$lookup:{from:"entry",pipeline:[
    {$lookup:{from:"filteredNested",localField:"refId",foreignField:"_id",as:"inner"}}
  ],as:"outer"}}
]);
test("union_filtered_view", [{$unionWith:"filtered"}]);
test("union_nested_view", [{$unionWith:"filteredNested"}]);
test("graph_lookup_filtered_view", [
  {$graphLookup:{from:"filtered",startWith:"$next",connectFromField:"next",
    connectToField:"_id",maxDepth:2,as:"graph"}}
]);
test("facet_graph_lookup_nested_view", [
  {$facet:{graph:[{$graphLookup:{from:"filteredNested",startWith:"$next",
    connectFromField:"next",connectToField:"_id",maxDepth:2,as:"graph"}}]}}
]);
test("lookup_subpipeline_union_filtered_view", [
  {$lookup:{from:"entry",pipeline:[{$unionWith:"filtered"}],as:"combined"}}
]);
test("nested_facet_lookup_nested_view", [
  {$lookup:{from:"entry",pipeline:[{$facet:{joined:[
    {$lookup:{from:"filteredNested",localField:"refId",foreignField:"_id",as:"inner"}}
  ]}}],as:"faceted"}}
]);
print("MATRIX={passed:"+passed+",denied:"+denied+",errors:"+otherErrors+",canaryReturns:"+leaks.length+"}");
if (leaks.length) {
  print("RESULT=CONFIRMED_FILTERED_VIEW_DATA_EXPOSED cases="+EJSON.stringify(leaks));
  throw new Error("A view-only reader received data excluded by the view pipeline");
}
if (otherErrors) throw new Error("Some matrix cases failed to parse or execute");
print("RESULT=NO_FILTERED_DATA_RETURNED_IN_MATRIX");
MONGO
docker exec -i mongos mongosh --quiet --host localhost:27017 -u reader -p "$READER_PASS" \
  --authenticationDatabase viewlab < "$TMP/probe.js"
