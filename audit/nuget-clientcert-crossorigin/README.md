# NuGet client certificate on cross-origin redirect

Local-only reproduction for the question: does a client certificate configured for
one NuGet package source get sent by the same `HttpClientHandler` to a different
HTTPS origin reached through an automatic redirect?

## Why this is a post-fix residual-vector test

NuGet's December 2026 fix (GHSA-hq73-g22q-j6rf; NuGet.Client PR #7953,
commit `f39589b5ce7f503dc8722e81b9d92a7f8deb0c02`) scopes
`HttpSourceCredentials.GetCredential(uri, authType)` to the original source's
scheme and authority. The test deliberately uses NuGet.Protocol 8.0.1, which
contains that fix.

The PR's regression test checks that the redirected request has no HTTP
`Authorization` header. This PoC tests a different channel: TLS client-certificate
authentication. The current NuGet resource provider still adds the source's
`PackageSource.ClientCertificates` to `HttpClientHandler.ClientCertificates`.
The current .NET manual certificate-selection callback chooses an eligible
certificate from that collection without applying the `targetHost` parameter.

This overlap with the public GHSA is important: even if the client-certificate
path reproduces, Microsoft may treat it as part of the already-published
cross-origin credential-disclosure issue rather than a separate bounty.

## Test design

The program creates two loopback HTTPS origins with throwaway self-signed
certificates:

1. The original feed does **not** request a client certificate. It returns a
   redirect to the second origin.
2. The redirect target requests a TLS client certificate and records the
   certificate thumbprint presented in the handshake.

It constructs the same relevant NuGet handler path as
`HttpHandlerResourceV3Provider`:

- configure `PackageSource.ClientCertificates` for the original feed;
- add the certificate collection to `HttpClientHandler.ClientCertificates`;
- wrap the handler in `HttpSourceAuthenticationHandler`;
- let the handler perform its default automatic redirect.

The program reports both the server-side TLS result and any client request error,
so a handshake failure is distinguishable from a successful certificate capture.

A received X.509 client certificate is public material. This test does **not** extract
the private key, and a TLS handshake signature is bound to that session; do not claim
that a captured certificate alone enables replay or impersonation to another service.
The demonstrated effect, if reproduced, is cross-origin disclosure of certificate
identity plus proof of possession to the redirect target. Any larger impact needs a
separate, concrete authorization scenario.
The server-certificate callback accepts only the throwaway local server certificates;
this is test scaffolding, not a production recommendation.

## Run

```bash
dotnet run --project audit/nuget-clientcert-crossorigin/NuGetClientCertRedirect.csproj --configuration Release
```

A successful reproduction must show:

```text
CLIENT_CERT_CONFIGURED_FOR_SOURCE=True
REDIRECT_TARGET_REQUESTED_CLIENT_CERT=True
REDIRECT_TARGET_RECEIVED_CLIENT_CERT=True
RECEIVED_THUMBPRINT=<same as EXPECTED_THUMBPRINT>
RESULT=REPRODUCED
```

The program has **not** been executed in the authoring environment because no
.NET SDK is installed and outbound DNS/network access is unavailable there.
There is no successful GitHub Actions run attached to this branch. Treat the
above as an expected result, not reproduction evidence.
