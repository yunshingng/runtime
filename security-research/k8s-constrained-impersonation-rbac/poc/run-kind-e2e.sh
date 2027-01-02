#!/usr/bin/env bash
set -euo pipefail

KIND_CLUSTER_NAME="k8s-impersonation-poc"
K8S_VERSION="${K8S_VERSION:-v1.37.0}"
NODE_IMAGE="${NODE_IMAGE:-kindest/node:${K8S_VERSION}}"
NAMESPACE="impersonation-poc"
SECRET_NAME="poc-secret"
SECRET_MARKER="CONSTRAINED_IMPERSONATION_RBAC_BYPASS_PROVEN"
CONTEXT="kind-${KIND_CLUSTER_NAME}"
SA_KUBECONFIG=""

for bin in kind kubectl docker; do
  command -v "$bin" >/dev/null 2>&1 || {
    echo "[ERROR] required command not found: $bin" >&2
    exit 2
  }
done

if kind get clusters | grep -Fxq "$KIND_CLUSTER_NAME"; then
  echo "[ERROR] Kind cluster '$KIND_CLUSTER_NAME' already exists; remove it or choose another name." >&2
  exit 2
fi

cleanup() {
  if [[ -n "${SA_KUBECONFIG:-}" ]]; then
    rm -f "$SA_KUBECONFIG"
  fi
  if [[ "${KEEP_CLUSTER:-0}" == "1" ]]; then
    echo "[INFO] KEEP_CLUSTER=1; retaining cluster '$KIND_CLUSTER_NAME'."
  else
    kind delete cluster --name "$KIND_CLUSTER_NAME" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "[INFO] Creating default-config Kubernetes $K8S_VERSION cluster with $NODE_IMAGE"
kind create cluster --name "$KIND_CLUSTER_NAME" --image "$NODE_IMAGE" --wait 180s

K=(kubectl --context "$CONTEXT")
"${K[@]}" wait --for=condition=Ready nodes --all --timeout=180s
"${K[@]}" version -o yaml

# Do not set ConstrainedImpersonation explicitly: this test is intended to
# exercise the default feature-gate value for each Kubernetes release.
"${K[@]}" create namespace "$NAMESPACE"
"${K[@]}" -n "$NAMESPACE" create serviceaccount poc-requestor
"${K[@]}" -n "$NAMESPACE" create secret generic "$SECRET_NAME" \
  --from-literal=proof="$SECRET_MARKER"

cat <<'YAML' | "${K[@]}" apply -f -
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: poc-limited-impersonation
rules:
- apiGroups: ["authentication.k8s.io"]
  resources: ["users"]
  verbs: ["impersonate:user-info"]
  resourceNames: ["alice"]
- apiGroups: ["authentication.k8s.io"]
  resources: ["groups"]
  verbs: ["impersonate:user-info"]
  resourceNames: ["*"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: poc-limited-impersonation
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: poc-limited-impersonation
subjects:
- kind: ServiceAccount
  name: poc-requestor
  namespace: impersonation-poc
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: poc-impersonate-on-get-secret
  namespace: impersonation-poc
rules:
- apiGroups: [""]
  resources: ["secrets"]
  verbs: ["impersonate-on:user-info:get"]
  resourceNames: ["poc-secret"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: poc-impersonate-on-get-secret
  namespace: impersonation-poc
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: poc-impersonate-on-get-secret
subjects:
- kind: ServiceAccount
  name: poc-requestor
  namespace: impersonation-poc
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: poc-secret-readers
  namespace: impersonation-poc
rules:
- apiGroups: [""]
  resources: ["secrets"]
  verbs: ["get"]
  resourceNames: ["poc-secret"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: poc-secret-readers
  namespace: impersonation-poc
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: poc-secret-readers
subjects:
- kind: Group
  name: secret-readers
YAML

TOKEN="$("${K[@]}" -n "$NAMESPACE" create token poc-requestor --duration=10m)"
if [[ -z "$TOKEN" ]]; then
  echo "[FAIL] TokenRequest returned an empty token" >&2
  exit 1
fi
echo "[INFO] ServiceAccount token length: ${#TOKEN} characters"

# Kind's default kubeconfig authenticates with the kubernetes-admin client
# certificate. Passing --token alongside that cert does not switch identity.
# Use a separate context with a token-only user to guarantee SA authentication.
SA_KUBECONFIG="$(mktemp)"
"${K[@]}" config view --raw --flatten > "$SA_KUBECONFIG"
kubectl --kubeconfig="$SA_KUBECONFIG" config set-credentials poc-requestor --token="$TOKEN" >/dev/null
kubectl --kubeconfig="$SA_KUBECONFIG" config set-context poc-requestor \
  --cluster="$CONTEXT" --user=poc-requestor --namespace="$NAMESPACE" >/dev/null
REQUESTOR=(kubectl --kubeconfig="$SA_KUBECONFIG" --context=poc-requestor)

WHOAMI="$("${REQUESTOR[@]}" auth whoami -o jsonpath='{.status.userInfo.username}')"
WHOAMI_GROUPS="$("${REQUESTOR[@]}" auth whoami -o jsonpath='{.status.userInfo.groups}')"
echo "[IDENTITY] username=$WHOAMI"
echo "[IDENTITY] groups=$WHOAMI_GROUPS"
EXPECTED_USER="system:serviceaccount:$NAMESPACE:poc-requestor"
if [[ "$WHOAMI" != "$EXPECTED_USER" ]]; then
  echo "[FAIL] TokenRequest authenticated as '$WHOAMI', expected '$EXPECTED_USER'" >&2
  exit 1
fi

# This verb/resource check has no resourceNames field. The RoleBinding below
# grants only impersonate-on:user-info:get, not ordinary get on secrets.
set +e
DIRECT_CAN_I="$("${REQUESTOR[@]}" auth can-i get secrets -n "$NAMESPACE")"
DIRECT_CAN_I_RC=$?
set -e
echo "[BASELINE] requester can-i get secrets: $DIRECT_CAN_I (exit=$DIRECT_CAN_I_RC)"
# kubectl auth can-i exits 1 when the answer is "no"; this is expected.
if [[ "$DIRECT_CAN_I" != "no" || "$DIRECT_CAN_I_RC" -ne 1 ]]; then
  echo "[FAIL] test identity unexpectedly has direct Secret read permission or can-i failed unexpectedly" >&2
  exit 1
fi

expect_denied() {
  local label="$1"
  shift
  local output rc
  set +e
  output=$("$@" 2>&1)
  rc=$?
  set -e
  if [[ $rc -eq 0 ]]; then
    echo "[FAIL] $label unexpectedly succeeded" >&2
    echo "$output" >&2
    exit 1
  fi
  if ! grep -Eiq 'forbidden|cannot impersonate|impersonat' <<<"$output"; then
    echo "[FAIL] $label failed for an unexpected reason:" >&2
    echo "$output" >&2
    exit 1
  fi
  echo "[PASS] $label denied as expected"
  echo "       $(tr '\n' ' ' <<<"$output" | cut -c1-240)"
}

read_secret_as() {
  local groups=( "$@" )
  local args=()
  for group in "${groups[@]}"; do
    args+=( "--as-group=$group" )
  done

  "${REQUESTOR[@]}" --as=alice "${args[@]}" \
    -n "$NAMESPACE" get secret "$SECRET_NAME" \
    -o jsonpath='{.data.proof}' | base64 --decode
}

expect_denied "requester cannot read Secret directly" \
  "${REQUESTOR[@]}" -n "$NAMESPACE" get secret "$SECRET_NAME" -o name

expect_denied "three-group impersonation is denied" \
  "${REQUESTOR[@]}" --as=alice \
  --as-group=secret-readers --as-group=ordinary-a --as-group=ordinary-b \
  -n "$NAMESPACE" get secret "$SECRET_NAME" -o name

VALUE="$(read_secret_as secret-readers ordinary-a ordinary-b ordinary-c)"
if [[ "$VALUE" != "$SECRET_MARKER" ]]; then
  echo "[FAIL] four-group request returned an unexpected Secret value: $VALUE" >&2
  exit 1
fi
echo "[PASS] four-group impersonation read the protected Secret"

VALUE="$(read_secret_as secret-readers ordinary-a ordinary-b ordinary-c ordinary-d)"
if [[ "$VALUE" != "$SECRET_MARKER" ]]; then
  echo "[FAIL] five-group request returned an unexpected Secret value: $VALUE" >&2
  exit 1
fi
echo "[PASS] five-group impersonation read the protected Secret"
echo "[PROOF] recovered marker: $SECRET_MARKER"
echo "[RESULT] E2E behavior reproduced on Kubernetes $K8S_VERSION"
