# Security Report — DuckDuckGo Android Native Bridge subdomain authorization

## Current finding status

**Static implementation chain supported; remote exploitability not yet fully demonstrated.**

This is a research report with a reproducible source audit and test harness. It is not a claim that a production user's token has been extracted.

## Affected components

- Android Content Scope Scripts native message dispatcher.
- Android Subscriptions content-scope message handler and JS helper.
- Content Scope Scripts navigator interface and page-world message bridge.
- Android privacy-configuration overrides for the message bridge.

## Technical details

### 1. Native message dispatcher broadens a host allowlist to eTLD+1

The Android dispatcher obtains the sending page's host and applies the handler allowlist against both the full host and the host's registrable eTLD+1. If the handler allows `duckduckgo.com`, the subdomain `sub.duckduckgo.com` can satisfy the eTLD+1 check.

### 2. JavaScript-side privileged-domain matching also treats subdomains as matches

The Content Scope Scripts hostname matcher accepts an exact hostname or a hostname ending with `.<allowed-domain>`. The navigator interface only exposes the page-world bridge when its `privilegedDomains` condition matches, and provides `navigator.duckduckgo.createMessageBridge(featureName)`.

The navigator-interface configuration includes `duckduckgo.com` as a privileged domain. The Android message-bridge override has a `duckduckgo.com` domain rule enabling the `subscriptions` feature.

### 3. The native subscriptions handler exposes a credential-returning method

The Android Subscriptions handler allows `AppUrl.Url.HOST` and `duck.ai`, and includes `getAuthAccessToken` in its supported methods. The JS helper calls `subscriptionsManager.getAccessToken()` and places a successful token into callback data.

### 4. Existing test coverage

The Android source tree contains:
- a dispatcher test that verifies a message from a subdomain of an allowed domain is processed;
- a subscriptions helper test that verifies a successful `getAuthAccessToken` call places a token in the callback response.

The workflow runs these existing unit-test suites. Test fixtures and mocks establish code behavior, not remote attacker control.

## Security impact (conditional)

If an attacker can execute JavaScript on a DuckDuckGo subdomain for which the relevant bridge configuration is active, the subdomain may be able to request the subscriptions access token through the native bridge. The actual impact depends on the token's audience, scopes, validity, server-side authorization, and revocation behavior.

## Reproduction / validation

Run the GitHub Actions workflow **DuckDuckGo Android Native Bridge Validation** on the `ddg-android-bridge-proof` branch. It:
1. checks out the public harness and current DuckDuckGo Android, Content Scope Scripts, and privacy-configuration sources;
2. records the source revisions;
3. runs a read-only source-chain audit;
4. runs the existing Android unit tests for the dispatcher and subscriptions modules;
5. uploads the audit report and test logs as a workflow artifact.

The harness does not retrieve, print, persist, or transmit a real user's access token.

## Missing evidence required for a full remote exploit claim

1. A concrete attacker-controlled production `*.duckduckgo.com` origin (for example, a reproducible XSS or subdomain takeover) must be established.
2. That origin must be confirmed in the applicable DuckDuckGo HackerOne program scope.
3. The exact production bridge configuration and feature activation on that origin must be validated.
4. A live end-to-end test must be performed only on an explicitly authorized test origin and test account, with the token value kept secret.

Until those points are addressed, do not call this `FULLY_PROVEN` and do not claim remote token theft as an observed fact.

## Recommended remediation

- Use exact-host allowlisting for privileged native bridge handlers unless wildcard subdomains are explicitly required.
- If subdomains must be supported, maintain an explicit allowlist of trusted subdomains rather than matching every registrable-domain child.
- Bind the bridge to the committed, verified top-level origin and re-check the exact origin at dispatch time.
- Add regression tests proving that `sub.duckduckgo.com` is rejected by the subscriptions handler unless explicitly authorized.
- Narrow the set of origins and features capable of calling `getAuthAccessToken`; use short-lived, audience-restricted credentials with least privilege.

## Severity

A final CVSS score is not assigned. Severity depends on demonstrating an attacker-controlled in-scope origin and determining the actual privileges and lifetime of the returned token.
