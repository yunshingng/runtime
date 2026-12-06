# NuGet cross-origin redirect credential proof

This is a local-only .NET 10 test of the actual NuGet 8.0.0 credential wrapper.

## Run

```bash
dotnet run --project audit/nuget-redirect-credential-leak/NuGetRedirectCredentialLeak.csproj --configuration Release
```

The test starts two loopback HTTP servers on different loopback addresses:

1. The configured package-source origin returns an unauthenticated HTTP 302 to a second origin.
2. The second origin responds with a Basic authentication challenge.
3. The test records whether the client sends the configured credentials to the second origin.

It compares three credential implementations:

- NuGet's `PackageSourceCredential.ToICredentials()` wrapped in `HttpSourceCredentials`.
- A raw `NetworkCredential` (control; .NET should suppress authentication after a redirect).
- A real URI-scoped `CredentialCache` (control; it should not return credentials for the second origin).

Expected output on the vulnerable path:

```text
NUGET_WRAPPER_SENT_CREDENTIALS=True
RAW_NETWORK_CREDENTIAL_SENT_CREDENTIALS=False
SCOPED_CREDENTIAL_CACHE_SENT_CREDENTIALS=False
RESULT=REPRODUCED
```

The test uses dummy credentials only and does not make requests to the public Internet. It has not yet been executed in this session; run it before treating the finding as dynamically confirmed.
