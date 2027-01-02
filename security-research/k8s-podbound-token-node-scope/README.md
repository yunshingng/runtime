# Pod-bound ServiceAccount token can select another workload's Node provenance

This experiment tests a distinct Kubernetes authorization boundary: a principal with only
`create` on one `serviceaccounts/token` resource requests a Pod-bound token for an existing
Pod using that ServiceAccount, without having `get` permission on Pods.

The token authenticates as the selected ServiceAccount and includes the selected Pod's
`pod-name`, `pod-uid`, and `node-name` metadata. The test then checks whether the token
can use `impersonate:associated-node` to access a Secret which is readable by the Pod's
Node identity but not by the ServiceAccount itself.

## Status

This is an experimental security hypothesis until the public CI run succeeds. Do not treat
it as a confirmed Kubernetes vulnerability before reviewing the run logs and exact version
matrix.

## Run

The workflow creates a three-node Kind cluster (control plane plus two workers), creates a
target ServiceAccount with only constrained associated-node permissions, and grants a
separate token-minter ServiceAccount only `create serviceaccounts/token` for that target SA.

The token-minter is explicitly checked to have no GET permission for the target Pod or
Secret. It first obtains an unbound token (expected to fail node impersonation), then requests
a Pod-bound token by naming the target Pod without supplying its UID.

## Security boundary under test

The KEP describes associated-node impersonation as allowing a node-local workload to act
on behalf of the Node it is running on. The question here is whether the TokenRequest API
lets a different principal choose an existing Pod as the source of that node association.

Related upstream change under review:
https://github.com/kubernetes/kubernetes/pull/144936

That PR proposes requiring Pod-bound token metadata for associated-node authorization.
This PoC tests whether the mere presence of Pod-bound metadata is enough when the token
requester, rather than the workload in the selected Pod, chose the binding.

## Relevant implementation

- TokenRequest Pod binding:
  https://github.com/kubernetes/kubernetes/blob/master/pkg/registry/core/serviceaccount/storage/token.go
- ServiceAccount JWT claims and Pod/Node validation:
  https://github.com/kubernetes/kubernetes/blob/master/pkg/serviceaccount/claims.go
- ServiceAccount authenticated user extras:
  https://github.com/kubernetes/kubernetes/blob/master/staging/src/k8s.io/apiserver/pkg/authentication/serviceaccount/util.go
- Associated-node impersonation filter:
  https://github.com/kubernetes/kubernetes/blob/master/staging/src/k8s.io/apiserver/pkg/endpoints/filters/impersonation/mode.go
- KEP-5284:
  https://github.com/kubernetes/enhancements/blob/master/keps/sig-auth/5284-constrained-impersonation/README.md

## Important limitation

The test deliberately grants the token-minter permission to create tokens for the target
ServiceAccount. It does not claim that a principal without that permission can mint the token.
The asserted boundary is narrower: token creation permission should not let the caller claim
that it is executing inside an arbitrary Pod on another Node merely by selecting that Pod as
the bound object.
