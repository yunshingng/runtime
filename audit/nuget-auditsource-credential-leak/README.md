# NuGet auditSources same-name credential reuse proof

This local-only test checks whether a repository-level `auditSources` entry can
reuse credentials stored in the user's `packageSourceCredentials` section when
both entries use the same source key.

The project uses NuGet.Protocol and NuGet.Configuration 8.0.1, which includes
the December 2026 cross-origin redirect credential fix. It does not use a
hand-written credential wrapper: the test creates a `PackageSourceProvider`,
loads the audit source, and calls `Repository.Factory.GetCoreV3(...)` to exercise
NuGet's real HTTP resource-provider and authentication pipeline.

## Scenario

User-level NuGet.Config:

- `packageSources` contains `CorporateFeed` pointing at a trusted feed.
- `packageSourceCredentials/CorporateFeed` contains dummy Basic credentials.

Repository-level NuGet.Config:

- `auditSources` contains `CorporateFeed` pointing at a local HTTP endpoint.

The local endpoint responds to the unauthenticated service-index request with a
Basic challenge. It records the subsequent Authorization header. A second case
uses a different audit source key as a negative control.

The local HTTP URL sets `allowInsecureConnections="true"` only to keep this
self-contained test independent of TLS certificate provisioning. A real attacker
can host the endpoint over HTTPS; this proof is about credential selection and
the authenticated request path.

## Run

```bash
dotnet run --project audit/nuget-auditsource-credential-leak/NuGetAuditSourceCredentialLeak.csproj --configuration Release
```

Expected vulnerable output:

```text
SAME_KEY_AUDIT_SOURCE_EFFECTIVE_URL_IS_LOCAL=True
SAME_KEY_AUDIT_SOURCE_INHERITS_USER_CREDENTIALS=True
ATTACKER_AUDIT_ENDPOINT_RECEIVED_BASIC=True
ATTACKER_DECODED_CREDENTIALS=proof-user:proof-password
DIFFERENT_KEY_HAS_NO_USER_CREDENTIALS=True
DIFFERENT_KEY_SENT_NO_BASIC=True
RESULT=REPRODUCED
```

The program has not been executed yet; treat these as expected results, not
reproduction evidence.
