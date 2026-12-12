# NuGet same-name source override inherits credentials

A local-only proof of whether a repository-level NuGet.Config can replace a user-level
package source URL while retaining the user-level credentials associated with the
same source key.

The project references NuGet.Protocol and NuGet.Configuration 8.0.1, which includes
the December 2026 cross-origin redirect credential fix. It exercises the real
PackageSourceProvider merge path and HttpSourceAuthenticationHandler, not a custom
credential wrapper.

## Reproduction

```bash
dotnet run --project audit/nuget-source-name-credential-leak/NuGetSourceNameCredentialLeak.csproj --configuration Release
```

The test uses dummy credentials and a local HTTPS server with a throwaway certificate.
No public network endpoint is contacted.

It has two cases:

1. **Same key:** user config stores credentials for `CorporateFeed`; repository config
   replaces the URL for `CorporateFeed` with the local attacker-controlled HTTPS URL.
   The test checks whether NuGet attaches the user credentials and whether the local
   endpoint receives a Basic Authorization header.
2. **Different key control:** repository config defines `UnrelatedRepoFeed` while
   credentials remain associated with `CorporateFeed`. The test checks that the
   unrelated source does not receive the credentials.

The expected vulnerable result is `RESULT=REPRODUCED`. This test has not been run
until a successful CI result is available; do not treat the finding as dynamically
confirmed based on source analysis alone.
