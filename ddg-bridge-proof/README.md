# DuckDuckGo Android Native Bridge validation

This folder contains a reproducible, read-only source audit and the research report.

## Run locally

Clone the public research branch with the three source repositories checked out beside the harness, then run:

```bash
bash ddg-bridge-proof/scripts/prove.sh ./ddg-android ./ddg-content-scope-scripts ./ddg-privacy-configuration ./evidence
```

## GitHub Actions

Run **DuckDuckGo Android Native Bridge Validation** from the Actions tab. The workflow checks the current public source snapshots and runs the existing Android unit-test tasks for the two affected modules. Logs and the generated source report are uploaded as an artifact.

## Safety and evidence boundary

The harness never requests, prints, persists, or transmits a real user's access token. Static code and existing unit tests can establish the implementation behavior. They do not prove that a remote attacker can control a production DuckDuckGo subdomain. That requires an independently demonstrated attacker-controlled in-scope origin.
