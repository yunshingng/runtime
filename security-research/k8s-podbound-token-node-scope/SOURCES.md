# Sources

- Kubernetes TokenRequest REST implementation:
  https://github.com/kubernetes/kubernetes/blob/master/pkg/registry/core/serviceaccount/storage/token.go
- Kubernetes ServiceAccount token claims:
  https://github.com/kubernetes/kubernetes/blob/master/pkg/serviceaccount/claims.go
- Kubernetes ServiceAccount UserInfo extras:
  https://github.com/kubernetes/kubernetes/blob/master/staging/src/k8s.io/apiserver/pkg/authentication/serviceaccount/util.go
- Kubernetes constrained impersonation:
  https://github.com/kubernetes/kubernetes/blob/master/staging/src/k8s.io/apiserver/pkg/endpoints/filters/impersonation/mode.go
- KEP-5284:
  https://github.com/kubernetes/enhancements/blob/master/keps/sig-auth/5284-constrained-impersonation/README.md
- Related PR, token origin requirement:
  https://github.com/kubernetes/kubernetes/pull/144936
