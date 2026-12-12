# NuGet same-name package source override reuses user credentials

Local-only proof for a possible residual credential disclosure after NuGet's
December 2026 cross-origin redirect fix (GHSA-hq73-g22q-j6rf).

## Security question

Can an untrusted repository-level `NuGet.Config` replace the URL for a package
source key that already has credentials in the user's NuGet configuration, and
then receive those credentials directly from NuGet?

The test uses **NuGet.Protocol and NuGet.Configuration 8.0.1**, which includes
the December 2026 redirect credential fix. It does not need an HTTP redirect:
the repository-level configuration changes the effective source origin before
the first request.

## Source-level path being tested

The current NuGet.Client implementation appears to join the two configuration
sections independently:

1. Repository/user settings are merged by setting key. A repository-level
   `packageSources` item with the same key replaces the user-level item.
2. `PackageSourceProvider.ReadPackageSource` takes the URL from the winning
   `SourceItem`, then separately calls `ReadCredential(name, settings, ...)`.
3. `ReadCredential` looks up `packageSourceCredentials` by source name, so
   credentials from the user-level config remain associated with that name.
4. The December 2026 fix scopes `HttpSourceCredentials` to the effective
   `packageSource.SourceUri`. Since that URI is now the attacker-controlled
   repository URL, the fix's same-origin check permits the initial request.

Relevant current source:
- [Settings merge](https://github.com/NuGet/NuGet.Client/blob/7a84dac70389380433c19c244f6c26fc2df55688/src/NuGet.Core/NuGet.Configuration/Settings/Settings.cs)
- [Virtual section merge](https://github.com/NuGet/NuGet.Client/blob/7a84dac70389380433c19c244f6c26fc2df55688/src/NuGet.Core/NuGet.Configuration/Settings/VirtualSettingSection.cs)
- [Source and credential binding](https://github.com/NuGet/NuGet.Client/blob/7a84dac70389380433c19c244f6c26fc2df55688/src/NuGet.Core/NuGet.Configuration/PackageSource/PackageSourceProvider.cs)
- [Post-fix origin check](https://github.com/NuGet/NuGet.Client/blob/7a84dac70389380433c19c244f6c26fc2df55688/src/NuGet.Core/NuGet.Protocol/HttpSource/HttpSourceCredentials.cs)
- [Fix PR #7953](https://github.com/NuGet/NuGet.Client/pull/7953)

## Why the scenario is realistic

NuGet documents that source definitions can be committed in a repository-level
`nuget.config`, while credentials should be stored in the user's config or
provided through `NuGetPackageSourceCredentials_{name}` environment variables.
The credential environment variable is indexed by the source key, not the URL.

NuGet/Home issue [#7200](https://github.com/NuGet/Home/issues/7200) records the
supported layered-configuration behavior: a repository source and user-level
credentials with the same key are combined. NuGet/Home issue
[#14461](https://github.com/NuGet/Home/issues/14461) also documents the common
pattern of committing source definitions while providing secrets separately
through environment variables.

The relevant CLI scenario is a victim running a NuGet install/restore operation
in a repository that contains an untrusted `NuGet.Config`. The test does not
rely on executing a custom project target or running package code. This is
important to distinguish the issue from the general risk of building untrusted
source code.

## Test design

The test uses fake credentials and a local HTTPS server with a throwaway
certificate. No public network endpoint is contacted.

**Same-key case:** the user config stores credentials for `CorporateFeed`;
the repository config replaces the URL for `CorporateFeed` with the local
attacker-controlled HTTPS URL. The local endpoint responds with a Basic
challenge and records the subsequent Authorization header.

**Different-key control:** the repository config defines `UnrelatedRepoFeed`
while the user's credentials remain associated with `CorporateFeed`. A fake
credential service disables machine-default credentials so the negative
control cannot pass because of Windows Integrated Authentication.

Expected vulnerable output:

```text
SAME_KEY_REPO_URL_OVERRIDES_USER_URL=True
SAME_KEY_INHERITS_USER_CREDENTIALS=True
ATTACKER_ORIGIN_RECEIVED_BASIC=True
ATTACKER_DECODED_CREDENTIALS=proof-user:proof-password
DIFFERENT_KEY_HAS_NO_CREDENTIALS=True
DIFFERENT_KEY_SENT_NO_AUTH=True
RESULT=REPRODUCED
```

Run:

```bash
dotnet run --project audit/nuget-source-name-credential-leak/NuGetSourceNameCredentialLeak.csproj --configuration Release
```

## Validation status and limits

The program has **not** been executed in the authoring environment: no .NET SDK
or compiler is installed, and outbound DNS/network access is unavailable. The
branch has no successful GitHub Actions run. The output above is an expected
result, not reproduction evidence.

This may still be considered related to the published GHSA because the high-level
impact is the same: authenticated package-source credentials reach an attacker
origin. The distinction is the trigger: the GHSA's fix blocks a redirect to a
different origin, while this candidate changes the effective source URI through
normal configuration precedence before the initial request. Do not submit until
the PoC is run and Microsoft confirms this configuration-confusion case is not
covered by the existing advisory.

