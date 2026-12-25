# Security Report — DuckDuckGo Android Native Bridge subdomain authorization

## Finding status

**Production authorization path confirmed. Complete remote exploitability is NOT proven.**

The current evidence establishes that the production Android configuration makes the Subscriptions native bridge available to child hosts under duckduckgo.com, and that the native dispatcher accepts those child hosts. The native handler can return a PrivacyPro-scoped access token through its callback.

What is still missing is a currently working attacker-controlled production origin under that domain. No present-day remote XSS, content-hosting primitive, or subdomain takeover has been demonstrated. Do not describe this as observed remote token theft.

## Affected components

- Android Content Scope Scripts native message dispatcher.
- Android Subscriptions content-scope message handler and JS helper.
- Content Scope Scripts navigator interface and page-world message bridge.
- Android production remote configuration for messageBridge and navigatorInterface.
- PrivacyPro remote feature flag duckAISubscriptionMessaging.

## Confirmed authorization and data-flow chain

1. **JavaScript privileged-domain gate.** The navigator interface exposes navigator.duckduckgo.createMessageBridge(featureName) when the top-level hostname matches a privilegedDomains entry. The current matcher accepts either an exact host or a child hostname ending in .<configured-domain>.

2. **Content-world bridge gate.** MessageBridge accepts the page-world INSTALL_BRIDGE event, but calls getFeatureSettingEnabled(featureName) before installing that feature proxy. For featureName subscriptions, the live Android config currently resolves the setting to enabled for hosts under duckduckgo.com.

3. **Native dispatcher gate.** Android ContentScopeScriptsJsMessaging checks both the exact sender host and its registrable eTLD+1 against the handler allowlist. The Subscriptions handler allowlist contains duckduckgo.com (and duck.ai). Therefore a sender such as start.duckduckgo.com passes the eTLD+1 check.

4. **Credential-returning method.** The Subscriptions handler supports getAuthAccessToken. The JS helper calls subscriptionsManager.getAccessToken() and places a successful result in callback data.

5. **Native feature kill-switch.** The helper additionally checks duckAISubscriptionMessaging. RealSubscriptions.kt defines this toggle with DefaultFeatureValue.TRUE and documents it as controlling Duck.ai/subscription JS messaging. The current production remote config contains the parent privacyPro feature in the enabled state but does not contain a duckAISubscriptionMessaging subfeature entry. Thus the current public config does not publish an explicit disabling override; the source default is TRUE. A particular pre-existing installation may retain an earlier persisted local toggle state, which has not been inspected.

6. **Token scope.** The Android Auth JWT validator checks issuer https://quack.duckduckgo.com, audience PrivacyPro, and scope privacypro. This establishes a PrivacyPro-scoped credential, not an unrestricted DuckDuckGo account master token. The full server-side authorization surface, expiry, and revocation behavior have not been independently measured.

## Live production configuration evidence

The Android source defines the production remote-config URL as:

https://staticcdn.duckduckgo.com/trackerblocking/config/v6/android-config.json

A read-only fetch from a hosted GitHub runner returned HTTP 200. The most recent saved run-9 snapshot records:

- Config version: 1798187931001
- messageBridge.state = enabled
- messageBridge.minSupportedVersion = 52250000
- messageBridge.exceptions = []
- messageBridge.settings.subscriptions defaults to disabled
- A domain rule for duckduckgo.com, duck.co, and duck.ai patches /subscriptions to enabled
- navigatorInterface.state = enabled
- navigatorInterface.minSupportedVersion = 52250000
- navigatorInterface.settings.privilegedDomains contains duckduckgo.com and duck.co
- No exception was found for start.duckduckgo.com, external-content.duckduckgo.com, or internalapps.duckduckgo.com in the relevant feature gates
- privacyPro.state = enabled
- privacyPro.features does not currently list duckAISubscriptionMessaging; the source-defined default is TRUE

The harness mirrors the current repository implementations for:
- exact-or-suffix hostname matching;
- the exception walk from the full host to parent domains;
- matching every applicable messageBridge domain rule;
- applying matching JSON patches in order.

The computed current policy is:

| Test host | subscriptions setting | navigatorInterface privileged bridge | Native eTLD+1 allowlist |
|---|---|---|---|
| duckduckgo.com | enabled | available | pass |
| sub.duckduckgo.com | enabled | available | pass |
| start.duckduckgo.com | enabled | available | pass |
| external-content.duckduckgo.com | enabled | available | pass |
| internalapps.duckduckgo.com | enabled | available | pass |
| nested.internalapps.duckduckgo.com | enabled | available | pass |
| example.com | disabled | unavailable | reject |

This is a deterministic evaluation of the current production configuration against the current source matching rules. It proves that the configuration gates are broad; it does not prove that an attacker controls any of these hosts.

The app-version minimum in the remote config is 52250000. The public F-Droid build observed during this investigation was 5.307.0 / versionCode 53070000, above that minimum. This version comparison does not imply that every distribution channel has the same rollout or build.

## Android test evidence

The public validation workflow disables Develocity Predictive Test Selection and requires non-zero JUnit XML results from both target modules.

A completed run recorded:
- Content Scope Scripts: 178 tests
- Subscriptions: 1,666 tests
- Failures: 0
- Errors: 0
- Skipped: 33 (Subscriptions)

These tests establish implementation behavior; they do not prove a remote attacker can control a production subdomain or obtain a production token.

## Remote-origin probes

### Historical start.duckduckgo.com/audio/

A public historical disclosure described a content-fetching issue at start.duckduckgo.com/audio/ that could return externally hosted content under a DuckDuckGo origin. The public disclosure marks it fixed. A benign unauthenticated canary request from a clean hosted browser returned HTTP 400 and did not return the canary HTML. A second request included the HackerOne test-identification header and also did not return the content. These requests do not establish whether an authenticated-only path remains, and they did not reproduce a current origin primitive.

### external-content.duckduckgo.com/iu/

A benign SVG canary was hosted in the researcher's public repository and requested once through the image proxy. The response was HTTP 400, content-type image/svg+xml, with X-Content-Type-Options: nosniff and X-Frame-Options: SAMEORIGIN. The SVG body was not returned and its onload marker did not execute. This did not establish an attacker-controlled HTML/script origin.

### Historical search norw parameter

A single harmless regression check replayed a historical norw reflected-XSS parameter using only a local DOM marker. The response was HTTP 200 but redirected to /static-pages/home-error/418.html. The payload element and marker were absent, and no script executed. Because the request reached the home-error page, the result is classified as NOT_REPRODUCED / inconclusive for the normal search page; it is not evidence that the historical issue is currently exploitable or conclusively fixed.

### Other observed host

A read-only browser check of internalapps.duckduckgo.com reached a Microsoft SSO sign-in page rather than an anonymous content-hosting surface. No sign-in attempt or further testing was performed.

### Probe conclusion

None of the tested candidates yielded a current attacker-controlled production origin. No broad hostname scan or intrusive endpoint testing was performed.

## Conditional security impact

If an attacker can execute JavaScript on a production DuckDuckGo subdomain for which the active configuration applies, the suffix-based configuration and native eTLD+1 authorization may permit that page to create the subscriptions bridge and request getAuthAccessToken. If the callback succeeds for a signed-in PrivacyPro user, the page would receive a PrivacyPro-scoped access token.

The prerequisite attacker-controlled origin has not been demonstrated. No real user token was requested, read, logged, saved, or transmitted. No end-to-end remote token disclosure has been observed.

## Reproduction / evidence links

- Android source audit and real unit tests: [run #6](https://github.com/yunshingng/runtime/actions/runs/51828887876)
- Latest Android source/unit validation: [run #22](https://github.com/yunshingng/runtime/actions/runs/51833859993)
- Latest production-config and benign-origin probes: [run #9](https://github.com/yunshingng/runtime/actions/runs/51833859979)
- Latest live-config and canary artifact: [artifact 17866823462](https://github.com/yunshingng/runtime/actions/runs/51833859979/artifacts/17866823462)
- Report source: [REPORT.md](https://github.com/yunshingng/runtime/blob/ddg-android-bridge-proof/ddg-bridge-proof/REPORT.md)
- Branch: [ddg-android-bridge-proof](https://github.com/yunshingng/runtime/tree/ddg-android-bridge-proof)

## Missing evidence required for a complete remote exploit claim

1. A concrete attacker-controlled production *.duckduckgo.com origin, such as a reproducible current XSS, content-hosting primitive, or subdomain takeover.
2. Confirmation that the exact attack host and Android app are in the current official HackerOne scope and that the planned test is permitted.
3. If the origin primitive depends on login state, an authorized test account/session for that exact path. Do not use another person's credentials or a real user's production token.
4. Only after an in-scope controlled origin exists, a live end-to-end test on an authorized test account, proving that the callback receives a synthetic/canary credential or equivalent non-secret evidence. Never publish or exfiltrate a real token.

Until those points are addressed, do not classify this as FULLY_PROVEN or claim remote token theft as an observed fact.

## Recommended remediation

- Use exact-host allowlisting for privileged native bridge handlers unless wildcard subdomains are explicitly required.
- If subdomains must be supported, maintain an explicit allowlist of trusted subdomains rather than matching every registrable-domain child.
- Bind the bridge to the committed, verified top-level origin and re-check the exact origin at dispatch time.
- Add regression tests proving that sub.duckduckgo.com is rejected by the subscriptions handler unless explicitly authorized.
- Narrow the set of origins and features capable of calling getAuthAccessToken; use short-lived, audience-restricted credentials with least privilege.

## Severity

A final CVSS score is not assigned. Severity depends on demonstrating an attacker-controlled origin and verifying the actual permissions and lifetime of the PrivacyPro token.
