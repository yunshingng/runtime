# NuGet client certificate on cross-origin redirect

Local-only reproduction for the question: does a client certificate configured for
one NuGet package source get sent by the same `HttpClientHandler` to a different
HTTPS origin reached through an automatic redirect?

The test uses NuGet.Protocol and NuGet.Configuration 8.0.1, after the December 2026
cross-origin HTTP-credentials fix. It creates throwaway certificates and two local
HTTPS listeners. The source listener does not request a client certificate and
returns a redirect to the second HTTPS origin. The redirect target requests a client
certificate and records the certificate presented during TLS.

The test constructs the production NuGet handler path used by
`HttpHandlerResourceV3Provider`:

1. Configure `PackageSource.ClientCertificates` for the original feed.
2. Add those certificates to `HttpClientHandler.ClientCertificates`.
3. Wrap that handler in `HttpSourceAuthenticationHandler`.
4. Let `HttpClientHandler` perform its default automatic redirect.

The test-only server-certificate callback accepts the self-signed local server
certificate. It does not disable any validation in the production default; the code
under test is only the client-certificate selection and redirect behavior.

Run:

```bash
dotnet run --project audit/nuget-clientcert-crossorigin/NuGetClientCertRedirect.csproj --configuration Release
```

Expected result if the issue is reproducible:

```text
CLIENT_CERT_CONFIGURED_FOR_SOURCE=True
REDIRECT_TARGET_REQUESTED_CLIENT_CERT=True
REDIRECT_TARGET_RECEIVED_CLIENT_CERT=True
RESULT=REPRODUCED
```

The test has not been executed in the authoring environment (no .NET SDK is installed).
Do not treat the expected result as reproduction evidence until it is run.
