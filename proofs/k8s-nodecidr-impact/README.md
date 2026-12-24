# NodeCIDR impact evidence tests

This workflow extends the core NodeIPAM E2E with two scoped checks:

1. Creates a real kubeadm token using kubeadm's default TTL and --print-join-command, records only a redacted join command, and inspects the bootstrap-token Secret expiry.
2. Executes the real CNI host-local IPAM binary twice with the same /24 subnet and separate per-host state directories, modelling two nodes that consume an overlapping Kubernetes Node PodCIDR. It compares assigned Pod IP addresses.

The host-local test demonstrates the plugin's documented per-host uniqueness boundary: each host-local database enforces uniqueness only within that host. It does not, by itself, demonstrate packet forwarding, packet interception, NetworkPolicy bypass, or a full Flannel/Calico/Cilium cluster.

A real Kind worker is also inspected after bootstrap for the presence of /etc/kubernetes/bootstrap-kubelet.conf. The kubeadm join token itself is created for the normal provisioning flow; token values and secret data are never uploaded.
