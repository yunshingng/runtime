# Supplemental practical-impact evidence

## 1. Bootstrap-token availability and lifecycle — runtime evidence

Workflow: [#51644310560](https://github.com/yunshingng/runtime/actions/runs/51644310560)

Artifact: [#17790909508](https://github.com/yunshingng/runtime/actions/runs/51644310560/artifacts/17790909508)

Tested with a disposable Kubernetes v1.38.0 Kind cluster with one control-plane and one worker.

Observed:
- `kubeadm token create --print-join-command` returned a normal join command containing a bootstrap bearer token.
- The matching bootstrap-token Secret had an expiration timestamp with `86,399` seconds remaining (approximately 24 hours), matching kubeadm's documented default `--ttl=24h`.
- Only the token ID, expiration timestamp, and a redacted join command were retained. No token-secret value is present in this successful run's artifact.
- The joined worker had `/etc/kubernetes/kubelet.conf` and no longer had `/etc/kubernetes/bootstrap-kubelet.conf`.

Interpretation:
- A valid bootstrap token is a real short-lived credential deliberately distributed to a machine joining a cluster. It is not a credential ordinarily held by every already-joined Node.
- Plausible exposure paths include a not-yet-bootstrapped worker, its provisioning process, or an automation system that distributes/logs the kubeadm join command. Those are deployment-dependent scenarios, not a claim that arbitrary Pod users can read the token.
- After TLS bootstrap, kubeadm removes the temporary bootstrap kubeconfig and the kubelet uses its node client certificate. The PoC does not claim that a normal joined worker retains the bootstrap token.

## 2. CNI host-local IPAM — real plugin execution

The workflow downloaded and executed the real CNI `host-local` IPAM plugin (CNI plugins v1.6.2) with two separate local allocation-state directories and the same PodCIDR, `10.244.0.0/24`.

Observed plugin outputs:

```text
node_a_pod_ip=10.244.0.2/24
node_b_pod_ip=10.244.0.2/24
same_pod_ip=yes
PASS: two independent host-local state directories allocated the same Pod IP from the same PodCIDR
```

This tests the host-local allocator's actual behavior. The two state directories model the independent local allocation stores of two different worker nodes. It is not a full Flannel, Calico, or Cilium deployment and does not include packet forwarding.

## 3. CNI-specific evidence and limits

### Flannel

The Flannel Kubernetes subnet manager reads the current Node's `spec.podCIDR/spec.podCIDRs` when acquiring its subnet lease. Its informer also translates Flannel-managed Node objects into leases for VXLAN/host-gw backends.

Flannel's official troubleshooting documentation explicitly says its Kubernetes subnet manager relies on each Node having a PodCIDR and that Node subnet ranges must not overlap.

- Documentation: https://github.com/flannel-io/flannel/blob/master/Documentation/troubleshooting.md
- Source: https://github.com/flannel-io/flannel/blob/master/pkg/subnet/kube/kube.go
- VXLAN backend lease/route handling: https://github.com/flannel-io/flannel/blob/master/pkg/backend/vxlan/vxlan_network.go

Expected operational consequence in this mode: duplicate per-node leases violate Flannel's non-overlap invariant and can produce conflicting/ambiguous subnet routes. No packet-level Flannel cluster test was run.

### Calico

Calico's official documentation distinguishes:
- Default `calico-ipam`: allocates from Calico IPPools and does not use Kubernetes Node PodCIDR for Pod IP allocation.
- `host-local` IPAM: uses `Node.Spec.PodCIDR` as the per-node allocation range.

The actual host-local plugin duplicate-allocation test above is relevant to Calico deployments configured for host-local IPAM, not to the default calico-ipam mode.

- Documentation: https://docs.tigera.io/calico/latest/networking/ipam/get-started-ip-addresses
- Configuration: https://docs.tigera.io/calico/latest/reference/configure-calico-node

### Cilium

Cilium's Kubernetes Host Scope IPAM mode allocates Pod IPs from the PodCIDR associated with each Kubernetes Node. Cilium's Kubernetes Node watcher parses `spec.podCIDRs` (or `spec.podCIDR`) into the node's `IPv4AllocCIDR` / `IPv6AllocCIDR`; the Cilium Node type defines these as address pools for local endpoint allocation.

Cilium Cluster Scope (the documented default) is different: the Cilium operator manages per-node ranges via `CiliumNode.spec.ipam.podCIDRs`, so it does not depend on Kubernetes NodeIPAM assigning `v1.Node.spec.podCIDR`.

- Kubernetes Host Scope docs: https://docs.cilium.io/en/stable/network/concepts/ipam/kubernetes/
- Cluster Scope docs: https://docs.cilium.io/en/latest/network/concepts/ipam/cluster-pool/
- Node CIDR ingestion source: https://github.com/cilium/cilium/blob/main/pkg/k8s/node.go
- Local endpoint allocation-pool fields: https://github.com/cilium/cilium/blob/main/pkg/node/types/node.go

The Cilium Host Scope source/configuration dependency is confirmed; no live Cilium host-scope cluster test or packet test was run.

## 4. What is proven vs. not proven

Proven by runtime:
- Bootstrap token default lifetime and join-command exposure in a normal kubeadm provisioning flow.
- Bootstrap kubeconfig removal after worker TLS bootstrap.
- The actual host-local IPAM binary assigns the same first Pod IP from the same PodCIDR when each node has an independent local allocation store.
- Core Kubernetes v1.38.0 E2E from the main live test: bootstrap CSR auto-approval, arbitrary Node self-CREATE fields, RangeAllocator exhaustion, delete-time CIDR bitmap release, and duplicate allocation to a still-live Node.

Proven by official docs/source:
- Flannel depends on Node PodCIDRs and prohibits overlap.
- Calico host-local uses Node.Spec.PodCIDR; default calico-ipam is distinct.
- Cilium Kubernetes Host Scope consumes Node PodCIDR; Cilium Cluster Scope uses CiliumNode allocations.

Not proven:
- Full live Flannel/Calico/Cilium cluster behavior under this exploit.
- Packet capture, packet interception, NetworkPolicy bypass, or cross-tenant information disclosure.
- The frequency at which real organizations expose bootstrap tokens in CI/cloud-init/provisioning systems.

## 5. CI result metadata

- Core exploit E2E: [#51624815998](https://github.com/yunshingng/runtime/actions/runs/51624815998)
- Supplemental token/host-local test: [#51644310560](https://github.com/yunshingng/runtime/actions/runs/51644310560)
- Supplemental artifact SHA-256: `104167f69152f2772a24d44fd8d4b3beab60200bb06dbbdf25fbbddd2012d6e5`
- Test revision: `567b1f3ab01e3f457f415752f53c7b0a3e98ef55`
