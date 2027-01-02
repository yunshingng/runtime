# NodeRestriction same-name Pod replacement deletion race

## Hypothesis

NodeAuthorizer allows node identities to submit Pod DELETE requests and relies on
NodeRestriction to restrict deletion to Pods assigned to that Node. The delete
admission check currently looks up the Pod by namespace/name through an informer
lister, rather than validating the current Pod object supplied by the storage
delete path.

The generic registry invokes delete validation against the current object read
from storage. However, NodeRestriction's `admitPod` ignores that object and
performs a second, cache-backed lookup by name. If a Pod has been deleted and
recreated under the same name on another Node, and the NodeRestriction informer
has not yet processed the delete/add events, the lister can still return the old
Pod from Node A. A request authenticated as Node A may then pass admission while
the storage layer is deleting the replacement Pod on Node B.

## Public E2E

The workflow creates a three-node Kind cluster, extracts the actual kubelet
client certificate from worker A, and repeatedly:
1. creates a Pod with a stable name on worker A;
2. lets the worker-A kubelet identity issue concurrent zero-grace DELETEs;
3. immediately recreates the same Pod name on worker B;
4. checks whether any successful DELETE response identifies the new Pod UID.

To reduce the timing gap, the concurrent Go client issues the replacement Pod's
admin-authenticated POST itself immediately after the first successful DELETE
response for the old Pod. The same Go process continues issuing concurrent DELETEs
with worker A's actual kubelet client certificate. It also polls the replacement
Pod through the admin connection for a UID match plus a non-empty
`metadata.deletionTimestamp`.

The test includes a negative control after cache convergence: worker A's DELETE
must then be rejected with 403. The disposable control-plane container is CPU
throttled during the race to widen informer scheduling delay without changing
Kubernetes code.

This is a race hypothesis until the public CI run logs show the new Pod UID being
deleted by the old Node identity. A failure to hit the window is not proof that
the code path is safe; it means the runtime race was not reproduced in that run.

## Source

- Node authorizer allows Pod DELETE and delegates the node binding check to NodeRestriction:
  https://github.com/kubernetes/kubernetes/blob/master/plugin/pkg/auth/authorizer/node/node_authorizer.go
- NodeRestriction Pod DELETE checks the informer lister by namespace/name:
  https://github.com/kubernetes/kubernetes/blob/master/plugin/pkg/admission/noderestriction/admission.go
- Delete admission callback receives the current object from the registry:
  https://github.com/kubernetes/kubernetes/blob/master/staging/src/k8s.io/apiserver/pkg/registry/rest/delete.go
- Generic registry invokes the callback during the storage deletion transaction:
  https://github.com/kubernetes/kubernetes/blob/master/staging/src/k8s.io/apiserver/pkg/registry/generic/registry/store.go

## Related work / duplicate risk

Kubernetes issue #141365 covers Node name reuse causing stale Pod relationships
in NodeAuthorizer and PodGC. This test targets a different race: reuse of a
Pod name between deletion and recreation, with an old Node identity racing the
NodeRestriction informer cache. It should still be disclosed as related work if
submitted, because both involve name-keyed node/workload relationships.
