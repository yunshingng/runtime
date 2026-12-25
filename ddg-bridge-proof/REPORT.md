# Security Report — DuckDuckGo Android Native Bridge subdomain authorization

## Current finding status

**The production Android bridge configuration and subdomain authorization chain are confirmed. A current attacker-controlled production origin and remote token-impact path are not confirmed.**

This report contains a reproducible source audit, Android unit-test evidence, a direct read of the production Android remote configuration, and limited benign origin probes. It is not a claim that a production user's token has been extracted.

## Affected components

- Android Content Scope Scripts native message dispatcher.
- Android Subscriptions content-scope message handler and JS helper.
- Content Scope Scripts navigator interface and page-world message bridge.
- Android remote privacy configuration for the messageBridge and navigatorInterface features.

## Technical details

### 1. Native message dispatcher broadens a host allowlist to eTLD+1

The Android dispatcher obtains the sending page's host and applies the handler allowlist against both the full host and the host's registrable eTLD+1. If the handler allows duckduckgo.com, a subdomain such as sub.duckduckgo.com can satisfy the eTLD+1 check.

### 2. JavaScript-side privileged-domain matching also treats subdomains as matches

The Content Scope Scripts hostname matcher accepts an exact hostname or a hostname ending with .<allowed-domain>. The navigator interface only exposes the page-world bridge when its privilegedDomains condition matches, and provides navigator.duckduckgo.createMessageBridge(featureName).

### 3. The live production Android configuration enables the relevant bridge

The Android source defines the production remote-config URL as:

https://staticcdn.duckduckgo.com/trackerblocking/config/v6/android-config.json

The Android app schedules remote-config downloads and persists the downloaded feature JSON through its PrivacyFeaturePlugin implementations. A read-only fetch of that production URL from a hosted GitHub runner on **2026-12-25 18:47:51 UTC** returned HTTP 200 with:

- Config version: 1798187931001
- messageBridge.state = enabled
- messageBridge.minSupportedVersion = 52250000
- messageBridge.exceptions = []
- messageBridge.settings.subscriptions = disabled as the default
- A domain rule for duckduckgo.com, duck.co, and duck.ai patches /subscriptions to enabled
- navigatorInterface.state = enabled
- navigatorInterface.minSupportedVersion = 52250000
- navigatorInterface.settings.privilegedDomains includes duckduckgo.com and duck.co

Combined with the JavaScript suffix matcher and native eTLD+1 check, this confirms that the production configuration is not limited to the exact root host. It applies to subdomains under those configured domains for app versions meeting the configured minimum version.

The raw bundled privacy_config.json does not contain messageBridge; that alone is not evidence that the feature is inactive because the Android app downloads and persists the live remote configuration. The live endpoint fetch above resolves that ambiguity.

### 4. The native subscriptions handler exposes a credential-returning method

The Android Subscriptions handler allows AppUrl.Url.HOST and duck.ai, and includes getAuthAccessToken in its supported methods. The JS helper calls subscriptionsManager.getAccessToken() and places a successful token into callback data.

The Android access-token validator checks the token for issuer https://quack.duckduckgo.com, audience PrivacyPro, and scope privacypro. This is evidence of a PrivacyPro-scoped credential, not evidence that the token grants general access to all DuckDuckGo account services. Its exact server-side permissions, validity, and revocation behavior have not been independently established here.

### 5. Existing Android tests

The Android source tree contains:
- a dispatcher test that verifies a message from a subdomain of an allowed domain is processed;
- a subscriptions helper test that verifies a successful getAuthAccessToken call places a token in the callback response.

The hosted workflow ran both real unit-test suites with Predictive Test Selection disabled. JUnit reports recorded 178 tests for Content Scope Scripts and 1,666 for Subscriptions, with 0 failures and 0 errors (33 skipped in the Subscriptions suite). These tests establish implementation behavior; they do not prove a remote attacker can control a production subdomain.

## Remote-origin probes performed

### Historical start-page audio endpoint

A previous public DuckDuckGo report documented attacker-controlled content being fetched by start.duckduckgo.com/audio/ and returned under the DuckDuckGo origin. The public disclosure describes a logged-in browser session and user interaction as prerequisites, and lists the issue as fixed. It is a historical lead, not a current exploit.

A benign request from a clean hosted browser, without a DuckDuckGo account session, returned HTTP 400 and did not return the canary HTML. A second request included the HackerOne test-identification header and had the same result. Because the historical route required a logged-in session, these unauthenticated probes do not independently verify the post-fix behavior in an authenticated session.

### External-content image proxy

A benign SVG with an inert DOM marker was hosted in the researcher's public repository and requested once through external-content.duckduckgo.com/iu/. The response was HTTP 400 with X-Content-Type-Options: nosniff; the canary body and SVG execution marker were absent. This did not establish an attacker-controlled HTML/script origin.

### Current result

Neither probe produced a currently reproducible attacker-controlled origin. Passive subdomain inventories were not treated as authorization to scan or test every listed hostname.

## Security impact (conditional)

If an attacker can execute JavaScript on a production DuckDuckGo subdomain for which the active bridge configuration applies, the suffix-based configuration and native eTLD+1 authorization may allow that page to request the Subscriptions bridge's getAuthAccessToken method. A successful callback would expose a PrivacyPro-scoped access token to that page.

That attack precondition has not been demonstrated. No live user token was requested, read, logged, saved, or transmitted. No end-to-end remote token disclosure has been observed.

## Reproduction / validation

Run the GitHub Actions workflow **DuckDuckGo Android Native Bridge Validation** on the ddg-android-bridge-proof branch. It:
1. checks out the public harness and current DuckDuckGo Android, Content Scope Scripts, and privacy-configuration sources;
2. records the source revisions;
3. runs a read-only source-chain audit;
4. runs the Android unit tests for the dispatcher and subscriptions modules with a non-zero JUnit-result guard;
5. uploads the audit report and test logs.

The **DuckDuckGo Remote Origin Canary** workflow:
1. reads the public production Android remote-config endpoint and records only relevant feature settings;
2. performs a single benign SVG request through the external-content image proxy;
3. records the DOM and response evidence without reading cookies, storage, account data, or tokens.

Evidence:
- Android source audit and real unit tests: [run #6](https://github.com/yunshingng/runtime/actions/runs/51828887876)
- Live production remote-config read and external-content canary: [run #6](https://github.com/yunshingng/runtime/actions/runs/51831624998)
- Remote-config and canary artifact: [artifact 17866318446](https://github.com/yunshingng/runtime/actions/runs/51831624998/artifacts/17866318446)
- Start-page unauthenticated canary: [run #5](https://github.com/yunshingng/runtime/actions/runs/51830746800)

## Missing evidence required for a full remote exploit claim

1. A concrete attacker-controlled production *.duckduckgo.com origin (for example, a reproducible current XSS, content-hosting primitive, or subdomain takeover) must be established.
2. That origin must be confirmed in the applicable current DuckDuckGo HackerOne program scope.
3. A browser session and test account authorized for the historically session-gated route are needed to validate any authenticated-only origin behavior. Do not use a real user's production token.
4. Only after an in-scope controlled origin exists, perform a live end-to-end test that confirms the callback receives a synthetic/canary credential or equivalent non-secret proof.

Until those points are addressed, do not call this FULLY_PROVEN and do not claim remote token theft as an observed fact.

## Recommended remediation

- Use exact-host allowlisting for privileged native bridge handlers unless wildcard subdomains are explicitly required.
- If subdomains must be supported, maintain an explicit allowlist of trusted subdomains rather than matching every registrable-domain child.
- Bind the bridge to the committed, verified top-level origin and re-check the exact origin at dispatch time.
- Add regression tests proving that sub.duckduckgo.com is rejected by the subscriptions handler unless explicitly authorized.
- Narrow the set of origins and features capable of calling getAuthAccessToken; use short-lived, audience-restricted credentials with least privilege.

## Severity

A final CVSS score is not assigned. Severity depends on demonstrating an attacker-controlled in-scope origin and determining the actual permissions and lifetime of the PrivacyPro token.
