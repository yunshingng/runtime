# Kubernetes NodeCIDR RangeAllocator E2E

This branch runs a disposable Kubernetes v1.38.0 Kind cluster on a GitHub-hosted Linux runner.

The E2E sequence is:

1. A real kubeadm bootstrap token authenticates a CSR request for the node identity `system:node:attacker-node`.
2. Kubernetes' in-cluster CSR approver and signer issue a `kubernetes.io/kube-apiserver-client-kubelet` certificate without manual approval.
3. The resulting Node certificate is denied when creating a different Node name, but is allowed to create its own Node.
4. The API server persists the supplied `spec.podCIDR`, `spec.podCIDRs`, and `spec.providerID`.
5. The real kube-controller-manager / RangeAllocator fails to assign a PodCIDR to another Node while the submitted claim occupies the pool.
6. After deleting the claimant, the test checks whether the allocator reissues a CIDR that remains set on the live control-plane Node.

The workflow uses no external cluster, cloud credentials, or user kubeconfig. It creates and deletes its own ephemeral Kind cluster. Bootstrap tokens and private keys stay in a temporary directory and are not uploaded as artifacts.

A passing result is required before calling the issue live-E2E verified. A failing test is a result to inspect, not proof the issue is absent. AWS cloud-route behavior is outside this test.
