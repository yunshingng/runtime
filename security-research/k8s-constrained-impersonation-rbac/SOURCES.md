# Source review notes

## Impersonation batch authorization

File: `staging/src/k8s.io/apiserver/pkg/endpoints/filters/impersonation/mode.go`

- `manyAuthorizationChecksInLoop` is 4.
- `authorizeGroups()` assigns `groupAttributes.Name = "*"` when the request
  contains at least four groups.
- If the wildcard authorization succeeds, the function returns before iterating
  over the actual group values.
- The synthetic group authorization request is cluster-scoped; the PoC therefore
  binds the test ClusterRole through a ClusterRoleBinding.

## RBAC exact-name semantics

File: `pkg/apis/rbac/v1/evaluation_helpers.go`

`ResourceNameMatches()` returns true for a restricted rule only when
`ruleName == requestedName`. It does not expand the literal name `*`.

File: `plugin/pkg/auth/authorizer/rbac/rbac.go`

`RuleAllows()` applies `ResourceNameMatches()` to the authorization
attributes' `GetName()`.

## Feature gate

File: `pkg/features/kube_features.go`

`ConstrainedImpersonation` changed from Alpha/default-false in 1.35 to
Beta/default-true in 1.36. The current upstream branch and release branches
`release-1.36` and `release-1.37` were checked. The test deliberately does
not override the gate; a successful positive case demonstrates that the
behavior is active under default version settings.

## RBAC construction in the E2E

The test caller is a namespace-scoped ServiceAccount. Its ClusterRole grants:

- `impersonate:user-info` on user `alice`;
- `impersonate:user-info` on the literal group name `*`.

A namespace Role grants only `impersonate-on:user-info:get` for one named
Secret. A separate RoleBinding grants `get` on that Secret to the
`secret-readers` group.

The three-group control should fail because each real group name is checked
individually and none is `*`. The four- and five-group attempts should take
the synthetic wildcard branch. If they return the marker Secret, the
end-to-end authorization bypass is established for this configuration.

## Related public work

Kubernetes issue #145158 / PR #145181 report the same class of synthetic
wildcard name being mistaken for a literal RBAC resource name in Admission
Policy `paramKind` authorization. The current PoC is a separate enforcement
path, but a shared-root-cause duplicate assessment is possible.
