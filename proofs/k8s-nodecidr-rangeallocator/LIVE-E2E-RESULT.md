# Live E2E result — Kubernetes NodeCIDR / RangeAllocator

**Status: PASS**

- Repository: `yunshingng/runtime` (public)
- Branch: `proof/k8s-nodecidr-rangeallocator-e2e`
- Tested revision: `61857bd82899f6ccb5bf7d87d49f9385d8bfb07a`
- Kubernetes server: `v1.38.0`
- Kind: `v0.33.0`
- GitHub Actions run: [#51624815998](https://github.com/yunshingng/runtime/actions/runs/51624815998)
- E2E job: `159569368712`; hosted runner ID `1000001956`
- Artifact: [k8s-nodecidr-rangeallocator-e2e](https://github.com/yunshingng/runtime/actions/runs/51624815998/artifacts/17783158295)
- Artifact SHA-256: `75a4d06fa1928b9bb12de17e545a2aeb589081c2fcbe7efec64b1b917c0cbd93`

## Observed results

1. A genuine kubeadm bootstrap token submitted a CSR. The API server recorded:
   - username: `system:bootstrap:4h9mqu`
   - groups: `system:bootstrappers`, `system:bootstrappers:kubeadm:default-node-token`, `system:authenticated`
2. The Kubernetes in-cluster kubelet CSR auto-approver approved the request with reason `AutoApproved`; the signer issued a client certificate. No manual CSR approval was performed.
3. The resulting Node client certificate was denied when creating a Node with a different name: HTTP `403`.
4. The same identity created its own Node successfully: HTTP `201`.
5. The API server persisted the supplied fields unchanged:
   - `spec.podCIDR = 0.0.0.0/1`
   - `spec.podCIDRs = ["0.0.0.0/1"]`
   - `spec.providerID = e2e://attacker-controlled-provider-id`
6. With the claim present, a normal `blocked-node` remained without a PodCIDR. The real kube-controller-manager logged: `CIDR allocation failed; there are no remaining CIDRs left to allocate in the accepted range`.
7. After deleting the claimant, the actual NodeIPAM RangeAllocator assigned `10.244.0.0/24` to `postdelete-252` while that same CIDR remained assigned to the live control-plane Node `nodecidr-e2e-control-plane`.

The duplicate was observed directly in the final Node API objects:

```text
VICTIM_NODE=nodecidr-e2e-control-plane
VICTIM_CIDR=10.244.0.0/24
DUPLICATE_CIDR=10.244.0.0/24 OWNERS=nodecidr-e2e-control-plane,postdelete-252
VICTIM_CIDR_OWNERS=nodecidr-e2e-control-plane,postdelete-252
COHORT_ASSIGNED=256
E2E exit code: 0
```

## Scope

This is a live API Server + kube-controller-manager + NodeIPAM test against a disposable Kubernetes v1.38.0 Kind cluster. It establishes the bootstrap-token CSR, Node self-CREATE, pre-populated field persistence, pool exhaustion, and delete-time duplicate CIDR allocation chain.

It does **not** test AWS cloud-route injection, EC2 route-table mutation, packet forwarding, or traffic interception. Those remain separate, conditional cloud-provider impact claims and are not represented as E2E-proven here.

The downloadable Actions artifact contains the CSR object and identity metadata, certificate subject/issuer summary, HTTP status and response bodies, persisted Node object, controller-manager logs, Node snapshots, duplicate-owner analysis, cluster manifests, and cleanup record. Bootstrap token and private client key were not uploaded.
