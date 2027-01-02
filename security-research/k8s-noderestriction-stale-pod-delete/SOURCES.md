# Source references

- `NodeAuthorizer.authorizePod` allows Pod DELETE and delegates restriction to NodeRestriction:
  https://github.com/kubernetes/kubernetes/blob/master/plugin/pkg/auth/authorizer/node/node_authorizer.go
- `NodeRestriction.admitPod` performs a namespace/name lookup through `podsGetter` on DELETE:
  https://github.com/kubernetes/kubernetes/blob/master/plugin/pkg/admission/noderestriction/admission.go
- `AdmissionToValidateObjectDeleteFunc` wraps the current object supplied by registry delete validation:
  https://github.com/kubernetes/kubernetes/blob/master/staging/src/k8s.io/apiserver/pkg/registry/rest/delete.go
- `Store.Delete` and `updateForGracefulDeletionAndFinalizers` execute delete validation against the current storage object:
  https://github.com/kubernetes/kubernetes/blob/master/staging/src/k8s.io/apiserver/pkg/registry/generic/registry/store.go
- Related name-reuse issue #141365:
  https://github.com/kubernetes/kubernetes/issues/141365
