# Pod-bound ServiceAccount tokens can select another workload's Node provenance

## Confirmed status

**The E2E reproduces on both Kubernetes v1.36.4 and v1.37.0.**

Public GitHub Actions run:
https://github.com/yunshingng/runtime/actions/runs/53318236705

The CI verifies all of the following:

- The token-minter ServiceAccount has only `create` on `serviceaccounts/token` for `node-agent`.
- The token-minter cannot GET the target Pod or protected Secret (both return 403).
- An unbound token for `node-agent` cannot use associated-node impersonation (403).
- The token-minter requests a Pod-bound token by supplying only the name of an existing Pod that uses `node-agent`; it does not supply the Pod UID and does not have GET permission on Pods.
- The resulting token authenticates as `node-agent` and contains the selected Pod's `pod-name`, `pod-uid`, and `node-name`.
- Direct Secret GET with that token is denied (403).
- The token successfully impersonates the target Node and reads a Secret that the Node authorizer allows only because the selected Pod on that Node references it.

The proof marker recovered by both jobs is:

`POD_BOUND_TOKEN_CROSSES_NODE_SCOPE`

## Summary

Kubernetes' TokenRequest API allows a principal with permission to create tokens for a ServiceAccount to choose an existing Pod using that ServiceAccount as the token's `boundObjectRef`.

The TokenRequest implementation verifies that the named Pod exists and that its `spec.serviceAccountName` matches the requested ServiceAccount. It then derives the Pod UID and, when Pod node information is enabled, the Node name/UID from that Pod. The caller does not need GET permission on the Pod or proof that it is executing inside that Pod.

This becomes a security-boundary issue for ServiceAccounts that use constrained `impersonate:associated-node` permissions. An unbound token cannot impersonate a Node. However, the token-minter can request a token bound to a Pod running on a different Node; the resulting token receives that Pod's node identity metadata and can use the associated-node permissions for that remote Node.

## Reproduction

The runnable script is `security-research/k8s-podbound-token-node-scope/run-kind-e2e.sh`. It creates a three-node Kind cluster (control plane plus two workers), a target Pod on worker2, a Secret referenced by that Pod, a node-local `node-agent` ServiceAccount, and a separate `token-minter` ServiceAccount.

The token-minter has no GET permissions on Pods or Secrets. Its sole RBAC rule is:

```yaml
apiGroups: [""]
resources: ["serviceaccounts/token"]
verbs: ["create"]
resourceNames: ["node-agent"]
```

It creates an unbound token first (which fails to impersonate worker2), then sends a TokenRequest whose `boundObjectRef` names the existing Pod `victim-node2`. The request omits the Pod UID; the API server fills it from the stored Pod.

The resulting Pod-bound token still cannot directly GET the Secret. But it can impersonate `system:node:<target-node>` and retrieve the Secret through the Node authorizer.

## Relationship to upstream work

Kubernetes PR #144936 proposes requiring Pod-bound tokens for associated-node authorization:

https://github.com/kubernetes/kubernetes/pull/144936

This PoC demonstrates a further gap in that proposed mitigation. The Pod-bound token produced by the attack already has all three metadata values required by the PR (`pod-name`, `pod-uid`, and `node-name`), even though the TokenRequest was made by an external principal that cannot GET the Pod and is not running inside it.

The PR was open and unmerged when this PoC was tested. This finding should be disclosed as related work rather than represented as wholly unrelated to the associated-node issue.

## Relevant implementation

- TokenRequest Pod binding:
  https://github.com/kubernetes/kubernetes/blob/v1.37.0/pkg/registry/core/serviceaccount/storage/token.go
- ServiceAccount JWT claims and Pod/Node validation:
  https://github.com/kubernetes/kubernetes/blob/v1.37.0/pkg/serviceaccount/claims.go
- ServiceAccount authenticated user extras:
  https://github.com/kubernetes/kubernetes/blob/v1.37.0/staging/src/k8s.io/apiserver/pkg/authentication/serviceaccount/util.go
- Associated-node impersonation:
  https://github.com/kubernetes/kubernetes/blob/v1.37.0/staging/src/k8s.io/apiserver/pkg/endpoints/filters/impersonation/mode.go
- KEP-5284:
  https://github.com/kubernetes/enhancements/blob/master/keps/sig-auth/5284-constrained-impersonation/README.md

## Scope and preconditions

The attacker must have `create` permission on `serviceaccounts/token` for the target ServiceAccount and know the name of an existing Pod in the same namespace that uses that ServiceAccount. The attacker does not need GET permission on that Pod, does not need to know its UID, and does not need direct access to the protected Secret.

The demonstrated impact is cross-node use of that ServiceAccount's associated-node authorization, including reading a Secret that the target Node is authorized to read because a Pod on that Node references it. This PoC does not claim arbitrary cluster-admin access, container escape, or control-plane compromise.
