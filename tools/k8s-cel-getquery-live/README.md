# Live Kubernetes CEL getQuery cost-accounting test

This workflow creates a disposable kind cluster and sends requests only to that local cluster. It does not target any external Kubernetes service.

The kind node image is Kubernetes v1.37.0. The URL getQuery implementation and fixed runtime-cost branch are present in this release and the later audited source.

## Test design

- Scaled policy: invokes variables.parsedURL.getQuery() inside the requiredQueryKeys.all() comprehension.
- Baseline policy: evaluates getQuery() once into the parsedQuery composition variable and reuses it.
- Smoke stage: 65,535-byte URL and 10 iterations.
- Large completion stage: 2,499,999-byte URL, 2,499,977-byte RawQuery, 5,000 iterations, four concurrent requests per scenario. The earlier 50,000-iteration live run is separately archived; all four scaled requests hit the API request context timeout after approximately 34 seconds.
- The generator checks request size against the 3 MiB cap.

The script records API-server /metrics deltas for process CPU and Go allocations, samples /readyz and a normal namespace GET during each batch, and captures kind control-plane container CPU. The workflow uploads all measurements and cluster diagnostics as an Actions artifact.

A successful live proof requires both policies to be accepted, all requests to produce the configured denial, and the scaled run to show higher API-server resource use or ordinary API latency than baseline. A budget-exhaustion response, request-size rejection, policy compilation failure, or unavailable metrics is recorded as such rather than counted as proof.
