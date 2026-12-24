#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
OUT="$ROOT/evidence"
CLUSTER="nodecidr-impact"
SECRET_DIR="$(mktemp -d)"
CREATED=0
mkdir -p "$OUT"
cleanup() {
  local rc=$?
  if (( CREATED )); then
    kubectl get nodes -o json > "$OUT/nodes-final.json" 2>&1 || true
    docker exec "$CLUSTER-control-plane" kubeadm token list > "$OUT/token-list-after.txt" 2>&1 || true
    kind export logs "$OUT/kind-logs" --name "$CLUSTER" > "$OUT/kind-export.log" 2>&1 || true
    kind delete cluster --name "$CLUSTER" > "$OUT/kind-delete.log" 2>&1 || true
  fi
  rm -f "$OUT/bootstrap-token-secret-redacted.json"
  rm -rf "$SECRET_DIR"
  echo "$rc" > "$OUT/exit-status.txt"
  exit "$rc"
}
trap cleanup EXIT
for c in kind kubectl docker curl jq python3 tar; do command -v "$c" >/dev/null; done

kind create cluster --name "$CLUSTER" --image kindest/node:v1.38.0 --config "$ROOT/kind-config.yaml" --wait 240s
CREATED=1
kubectl version -o json > "$OUT/kubernetes-version.json"
jq -e '.serverVersion.gitVersion == "v1.38.0"' "$OUT/kubernetes-version.json" >/dev/null
kubectl wait --for=condition=Ready nodes --all --timeout=180s
kubectl get nodes -o json > "$OUT/nodes-after-join.json"

WORKER_CONTAINER="$CLUSTER-worker"
if docker exec "$WORKER_CONTAINER" test -e /etc/kubernetes/bootstrap-kubelet.conf; then
  echo "present" > "$OUT/worker-bootstrap-kubelet-conf-state.txt"
else
  echo "absent-after-join" > "$OUT/worker-bootstrap-kubelet-conf-state.txt"
fi
docker exec "$WORKER_CONTAINER" sh -c 'test -s /etc/kubernetes/kubelet.conf' \
  && echo "kubelet.conf-present" > "$OUT/worker-kubelet-conf-state.txt"

# Generate a normal kubeadm join command using the default token TTL.
JOIN_CMD="$(docker exec "$CLUSTER-control-plane" kubeadm token create --print-join-command)"
printf '%s\n' "$JOIN_CMD" | sed -E 's/--token [A-Za-z0-9._-]+/--token <REDACTED>/' > "$OUT/redacted-kubeadm-join-command.txt"
TOKEN="$(printf '%s\n' "$JOIN_CMD" | sed -nE 's/.*--token ([a-z0-9]{6}\.[a-z0-9]{16}).*/\1/p')"
test -n "$TOKEN"
TOKEN_ID="$(printf '%s' "$TOKEN" | cut -d. -f1)"
SECRET_NAME="bootstrap-token-$TOKEN_ID"
kubectl -n kube-system get secret "$SECRET_NAME" -o json | \
  jq 'del(.data["token-secret"])' > "$OUT/bootstrap-token-secret-redacted.json"
python3 - "$OUT/bootstrap-token-secret-redacted.json" "$OUT/token-expiry-summary.txt" <<'PY'
import json,sys,datetime,base64
obj=json.load(open(sys.argv[1],encoding="utf-8"))
data=obj.get("data",{})
exp=data.get("expiration")
if not exp:
    raise SystemExit("Bootstrap token Secret has no expiration field")
expires=base64.b64decode(exp).decode()
dt=datetime.datetime.fromisoformat(expires.replace("Z","+00:00"))
now=datetime.datetime.now(datetime.timezone.utc)
remaining=(dt-now).total_seconds()
with open(sys.argv[2],"w",encoding="utf-8") as f:
    print(f"expiration={expires}",file=f)
    print(f"remaining_seconds={int(remaining)}",file=f)
    print(f"default_ttl_about_24h={23*3600 <= remaining <= 25*3600}",file=f)
if not (23*3600 <= remaining <= 25*3600):
    raise SystemExit(f"Unexpected default TTL remaining: {remaining}")
PY
echo "token_id=$TOKEN_ID" > "$OUT/token-provisioning-summary.txt"
echo "join_command_contains_token=yes" >> "$OUT/token-provisioning-summary.txt"
echo "secret_name=$SECRET_NAME" >> "$OUT/token-provisioning-summary.txt"
if grep -R -F "$TOKEN" "$OUT"; then
  echo "Token leaked into evidence output" >&2
  exit 1
fi

# Install and execute the real CNI host-local IPAM plugin.
CNI_VERSION="v1.6.2"
curl -fsSLo "$SECRET_DIR/cni-plugins.tgz" \
  "https://github.com/containernetworking/plugins/releases/download/$CNI_VERSION/cni-plugins-linux-amd64-$CNI_VERSION.tgz"
mkdir -p "$SECRET_DIR/cni-bin"
tar -xzf "$SECRET_DIR/cni-plugins.tgz" -C "$SECRET_DIR/cni-bin" ./host-local
test -x "$SECRET_DIR/cni-bin/host-local"

# Separate dataDirs model independent per-node host-local databases.
for NODE in node-a node-b; do
  mkdir -p "$SECRET_DIR/$NODE/state"
  cat > "$SECRET_DIR/$NODE/config.json" <<EOF
{
  "cniVersion": "1.0.0",
  "name": "podnet",
  "type": "bridge",
  "ipam": {
    "type": "host-local",
    "dataDir": "$SECRET_DIR/$NODE/state",
    "ranges": [[{"subnet": "10.244.0.0/24"}]]
  }
}
EOF
done

run_host_local() {
  local node="$1" id="$2" cfg="$3" outfile="$4"
  CNI_COMMAND=ADD \
  CNI_CONTAINERID="$id" \
  CNI_NETNS=/proc/1/ns/net \
  CNI_IFNAME=eth0 \
  CNI_PATH="$SECRET_DIR/cni-bin" \
    "$SECRET_DIR/cni-bin/host-local" < "$cfg" > "$outfile"
}
run_host_local node-a node-a-pod-1 "$SECRET_DIR/node-a/config.json" "$OUT/node-a-ipam.json"
run_host_local node-b node-b-pod-1 "$SECRET_DIR/node-b/config.json" "$OUT/node-b-ipam.json"
IP_A="$(jq -r '.ips[0].address' "$OUT/node-a-ipam.json")"
IP_B="$(jq -r '.ips[0].address' "$OUT/node-b-ipam.json")"
printf 'node_a_pod_ip=%s\nnode_b_pod_ip=%s\nsame_pod_ip=%s\n' "$IP_A" "$IP_B" "$([[ "$IP_A" == "$IP_B" ]] && echo yes || echo no)" > "$OUT/host-local-duplicate-ip-summary.txt"
[[ "$IP_A" == "$IP_B" ]] || {
  echo "Host-local allocations unexpectedly differ: $IP_A vs $IP_B" >&2
  exit 1
}
echo "PASS: two independent host-local state directories allocated the same Pod IP from the same PodCIDR" >> "$OUT/host-local-duplicate-ip-summary.txt"

kubectl get nodes -o json > "$OUT/nodes-after-join.json"
kubectl -n kube-system get pods -o wide > "$OUT/kube-system-pods.txt"
{
  echo "KUBERNETES_VERSION=v1.38.0"
  echo "KIND_VERSION=v0.33.0"
  cat "$OUT/token-expiry-summary.txt"
  cat "$OUT/token-provisioning-summary.txt"
  cat "$OUT/worker-bootstrap-kubelet-conf-state.txt"
  cat "$OUT/host-local-duplicate-ip-summary.txt"
} | tee "$OUT/RESULT.txt"
echo "PASS: kubeadm default token TTL/provisioning and two-host host-local duplicate IP allocation."

# Reproducibility marker: this script performs only disposable-cluster and local-plugin tests.
