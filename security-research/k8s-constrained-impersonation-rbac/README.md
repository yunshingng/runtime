# Kubernetes Constrained Impersonation / RBAC wildcard PoC

Status: source-supported candidate. The public Kind E2E workflow is the confirmation gate.

## Hypothesis

Kubernetes 1.36 and 1.37 enable the ConstrainedImpersonation feature gate by default. In
`staging/src/k8s.io/apiserver/pkg/endpoints/filters/impersonation/mode.go`,
`impersonationModeState.authorizeGroups()` uses a synthetic authorization request with
`Name="*"` when an impersonation request supplies four or more groups. If this
single check is allowed, it returns without checking the actual group names.

RBAC `resourceNames` are compared literally. A ClusterRole rule with
`resourceNames: ["*"]` therefore matches the synthetic name `*`, but not a real
group name such as `secret-readers`.

The test checks whether a caller who has permission to impersonate user `alice`,
permission to impersonate only the literal group name `*`, and permission to perform
one named Secret read while impersonating can bypass the per-group check by sending
four groups.

## E2E controls

The script creates a disposable Kind cluster and checks:

1. The requester ServiceAccount cannot read the marker Secret directly.
2. Impersonating `alice` with three groups, including `secret-readers`, is denied.
3. Impersonating `alice` with four groups, including `secret-readers`, unexpectedly
   succeeds and returns the marker Secret.
4. A five-group request also succeeds, confirming the `>= 4` branch.

The cluster's feature gate is **not explicitly overridden**. A positive result therefore
tests the version's default feature-gate behavior.

The Secret contains only a synthetic marker and the cluster is deleted after the test.
No real credentials or cluster data are accessed.

## Run locally

Requirements: Docker, Kind v0.33.0, kubectl v1.37.0, and a Linux shell.

```bash
./security-research/k8s-constrained-impersonation-rbac/poc/run-kind-e2e.sh
```

The script uses Kind's v1.37.0 node image by default. Set `K8S_VERSION` and
`NODE_IMAGE` to select the alternate pinned matrix image. Set `KEEP_CLUSTER=1`
to retain the cluster for manual inspection.

## Public CI

`.github/workflows/k8s-constrained-impersonation-rbac-e2e.yml` runs the same
E2E test on Kubernetes v1.37.0 and v1.36.4 using the matching digest-pinned
Kind node images. These are prebuilt node images officially listed by Kind v0.33.0.

The source review also checked the corresponding `release-1.36` and
`release-1.37` branches. The CI result, not the source hypothesis, determines
whether the E2E behavior is established.

## Related-work / duplicate caveat

Kubernetes issue [#145158](https://github.com/kubernetes/kubernetes/issues/145158)
and open PR [#145181](https://github.com/kubernetes/kubernetes/pull/145181)
cover a similar synthetic-wildcard-name / RBAC-literal-name mismatch in Admission
Policy `paramKind` authorization. This PoC exercises the distinct
ConstrainedImpersonation path, but the root-cause family overlaps. Any security
report must disclose this related work; do not describe the finding as wholly
unrelated.

## Source anchors

- [Constrained impersonation group batch check](https://github.com/kubernetes/kubernetes/blob/master/staging/src/k8s.io/apiserver/pkg/endpoints/filters/impersonation/mode.go)
- [RBAC literal ResourceNameMatches](https://github.com/kubernetes/kubernetes/blob/master/pkg/apis/rbac/v1/evaluation_helpers.go)
- [RBAC RuleAllows](https://github.com/kubernetes/kubernetes/blob/master/plugin/pkg/auth/authorizer/rbac/rbac.go)
- [Feature-gate default](https://github.com/kubernetes/kubernetes/blob/master/pkg/features/kube_features.go)
- [Kind v0.33.0 pinned node image digests](https://github.com/kubernetes-sigs/kind/releases/tag/v0.33.0)
