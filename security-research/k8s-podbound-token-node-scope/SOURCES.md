# Sources and validation evidence

## E2E evidence

- Complete public CI run (both jobs passed):
  https://github.com/yunshingng/runtime/actions/runs/53318236705
- Kubernetes v1.36.4 job: https://github.com/yunshingng/runtime/actions/runs/53318236705/job/165120656424
- Kubernetes v1.37.0 job: https://github.com/yunshingng/runtime/actions/runs/53318236705/job/165120656700

Each job confirms:
- token-minter cannot GET the target Pod or protected Secret;
- unbound target-ServiceAccount token cannot impersonate the worker Node;
- Pod-bound token contains the target Pod and Node metadata;
- Pod-bound token cannot directly GET the Secret;
- associated-node impersonation succeeds and Node-authorized Secret GET recovers `POD_BOUND_TOKEN_CROSSES_NODE_SCOPE`.

## Relevant Kubernetes code

- TokenRequest REST logic (v1.37.0):
  https://github.com/kubernetes/kubernetes/blob/v1.37.0/pkg/registry/core/serviceaccount/storage/token.go
- Token claim construction and validation (v1.37.0):
  https://github.com/kubernetes/kubernetes/blob/v1.37.0/pkg/serviceaccount/claims.go
- ServiceAccount UserInfo extras (v1.37.0):
  https://github.com/kubernetes/kubernetes/blob/v1.37.0/staging/src/k8s.io/apiserver/pkg/authentication/serviceaccount/util.go
- Associated-node impersonation (v1.37.0):
  https://github.com/kubernetes/kubernetes/blob/v1.37.0/staging/src/k8s.io/apiserver/pkg/endpoints/filters/impersonation/mode.go
- Constrained Impersonation design:
  https://github.com/kubernetes/enhancements/blob/master/keps/sig-auth/5284-constrained-impersonation/README.md

## Related upstream mitigation

- PR #144936, "Require Pod-bound tokens for associated-node authorization":
  https://github.com/kubernetes/kubernetes/pull/144936

The PR requires `pod-name` and `pod-uid` in addition to `node-name`. The PoC's remote Pod-bound token contains all three values, while its TokenRequest was made by a separate ServiceAccount that has no Pod GET permission. This makes the test relevant to the completeness of that proposed mitigation.
