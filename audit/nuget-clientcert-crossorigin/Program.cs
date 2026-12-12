using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using NuGet.Configuration;
using NuGet.Protocol;

internal static class Program
{
    private static async Task<int> Main()
    {
        using X509Certificate2 serverCertificate = CreateCertificate(
            "CN=127.0.0.1",
            serverAuthentication: true);

        using X509Certificate2 clientCertificate = CreateCertificate(
            "CN=NuGet private-feed client",
            serverAuthentication: false);

        ScenarioResult result = await RunRedirectScenarioAsync(serverCertificate, clientCertificate);

        Console.WriteLine($"SOURCE_ORIGIN={result.SourceOrigin}");
        Console.WriteLine($"REDIRECT_ORIGIN={result.RedirectOrigin}");
        Console.WriteLine("CLIENT_CERT_CONFIGURED_FOR_SOURCE=True");
        Console.WriteLine("REDIRECT_TARGET_REQUESTED_CLIENT_CERT=True");
        Console.WriteLine($"REDIRECT_TARGET_RECEIVED_CLIENT_CERT={result.ReceivedClientCertificate}");
        Console.WriteLine($"RECEIVED_THUMBPRINT={result.ReceivedThumbprint ?? "<none>"}");
        Console.WriteLine($"EXPECTED_THUMBPRINT={clientCertificate.Thumbprint}");
        if (result.ServerHandshakeError is not null)
        {
            Console.WriteLine($"TARGET_TLS_ERROR={result.ServerHandshakeError}");
        }
        if (result.ClientRequestError is not null)
        {
            Console.WriteLine($"CLIENT_REQUEST_ERROR={result.ClientRequestError}");
        }

        bool reproduced =
            result.ReceivedClientCertificate &&
            string.Equals(result.ReceivedThumbprint, clientCertificate.Thumbprint, StringComparison.OrdinalIgnoreCase);

        Console.WriteLine(reproduced ? "RESULT=REPRODUCED" : "RESULT=NOT_REPRODUCED");
        return reproduced ? 0 : 1;
    }

    private static async Task<ScenarioResult> RunRedirectScenarioAsync(
        X509Certificate2 serverCertificate,
        X509Certificate2 clientCertificate)
    {
        using var sourceListener = new TcpListener(IPAddress.Loopback, 0);
        using var redirectListener = new TcpListener(IPAddress.Loopback, 0);
        sourceListener.Start();
        redirectListener.Start();

        int sourcePort = ((IPEndPoint)sourceListener.LocalEndpoint).Port;
        int redirectPort = ((IPEndPoint)redirectListener.LocalEndpoint).Port;

        var sourceUri = new Uri($"https://127.0.0.1:{sourcePort}/v3/index.json");
        var redirectUri = new Uri($"https://127.0.0.1:{redirectPort}/collect");

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        Task sourceServerTask = ServeRedirectAsync(sourceListener, serverCertificate, redirectUri, timeout.Token);
        Task<ServerCapture> redirectServerTask = CaptureClientCertificateAsync(
            redirectListener,
            serverCertificate,
            timeout.Token);

        var packageSource = new PackageSource(sourceUri.AbsoluteUri, "PrivateFeed")
        {
            ClientCertificates = new X509Certificate[] { clientCertificate }
        };

        // Mirror the production setup in NuGet.Protocol's HttpHandlerResourceV3Provider:
        //   clientHandler.ClientCertificates.AddRange(packageSource.ClientCertificates.ToArray());
        //   new HttpSourceAuthenticationHandler(packageSource, clientHandler, credentialService)
        //
        // The callback accepts only the throwaway local server certificate used by this test.
        // Production server-certificate validation remains unchanged.
        using var clientHandler = new HttpClientHandler
        {
            UseProxy = false,
            AllowAutoRedirect = true,
            ClientCertificateOptions = ClientCertificateOption.Manual,
            ServerCertificateCustomValidationCallback = (_, _, _, _) => true
        };

        clientHandler.ClientCertificates.AddRange(packageSource.ClientCertificates.ToArray());

        using var authHandler = new HttpSourceAuthenticationHandler(
            packageSource,
            clientHandler,
            credentialService: null);

        using var client = new HttpClient(authHandler)
        {
            Timeout = TimeSpan.FromSeconds(10)
        };

        HttpResponseMessage? response = null;
        string? clientRequestError = null;

        try
        {
            response = await client.GetAsync(sourceUri, timeout.Token);
        }
        catch (Exception ex) when (ex is HttpRequestException or AuthenticationException or OperationCanceledException)
        {
            clientRequestError = $"{ex.GetType().Name}: {ex.Message}";
        }

        await sourceServerTask;
        ServerCapture capture = await redirectServerTask;

        using (response)
        {
            Console.WriteLine(response is null
                ? "FINAL_STATUS=<request failed during TLS/HTTP>"
                : $"FINAL_STATUS={(int)response.StatusCode} {response.StatusCode}");
        }

        return new ScenarioResult(
            sourceUri.GetLeftPart(UriPartial.Authority),
            redirectUri.GetLeftPart(UriPartial.Authority),
            capture.ReceivedClientCertificate,
            capture.Thumbprint,
            capture.HandshakeError,
            clientRequestError);
    }

    private static async Task ServeRedirectAsync(
        TcpListener listener,
        X509Certificate2 serverCertificate,
        Uri redirectUri,
        CancellationToken cancellationToken)
    {
        using TcpClient tcpClient = await listener.AcceptTcpClientAsync(cancellationToken);
        using var ssl = new SslStream(tcpClient.GetStream(), leaveInnerStreamOpen: false);

        await ssl.AuthenticateAsServerAsync(
            new SslServerAuthenticationOptions
            {
                ServerCertificate = serverCertificate,
                ClientCertificateRequired = false,
                EnabledSslProtocols = SslProtocols.Tls12
            },
            cancellationToken);

        _ = await ReadHeadersAsync(ssl, cancellationToken);

        string response =
            "HTTP/1.1 302 Found\r\n" +
            $"Location: {redirectUri.AbsoluteUri}\r\n" +
            "Content-Length: 0\r\n" +
            "Connection: close\r\n\r\n";

        await WriteAsync(ssl, response, cancellationToken);
    }

    private static async Task<ServerCapture> CaptureClientCertificateAsync(
        TcpListener listener,
        X509Certificate2 serverCertificate,
        CancellationToken cancellationToken)
    {
        using TcpClient tcpClient = await listener.AcceptTcpClientAsync(cancellationToken);
        using var ssl = new SslStream(tcpClient.GetStream(), leaveInnerStreamOpen: false);

        try
        {
            await ssl.AuthenticateAsServerAsync(
                new SslServerAuthenticationOptions
                {
                    ServerCertificate = serverCertificate,
                    ClientCertificateRequired = true,
                    EnabledSslProtocols = SslProtocols.Tls12,
                    RemoteCertificateValidationCallback = (_, _, _, _) => true
                },
                cancellationToken);
        }
        catch (AuthenticationException ex)
        {
            return new ServerCapture(false, null, $"{ex.GetType().Name}: {ex.Message}");
        }

        X509Certificate? receivedCertificate = ssl.RemoteCertificate;
        string? thumbprint = receivedCertificate?.GetCertHashString();

        _ = await ReadHeadersAsync(ssl, cancellationToken);
        await WriteAsync(
            ssl,
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            cancellationToken);

        return new ServerCapture(receivedCertificate is not null, thumbprint, null);
    }

    private static X509Certificate2 CreateCertificate(string subject, bool serverAuthentication)
    {
        using RSA rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            subject,
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(
            certificateAuthority: false,
            hasPathLengthConstraint: false,
            pathLengthConstraint: 0,
            critical: true));

        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            serverAuthentication
                ? X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment
                : X509KeyUsageFlags.DigitalSignature,
            critical: true));

        var usages = new OidCollection
        {
            new Oid(serverAuthentication ? "1.3.6.1.5.5.7.3.1" : "1.3.6.1.5.5.7.3.2")
        };
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(usages, critical: true));

        var subjectAlternativeName = new SubjectAlternativeNameBuilder();
        subjectAlternativeName.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(subjectAlternativeName.Build());

        return request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddMinutes(-5),
            DateTimeOffset.UtcNow.AddHours(1));
    }

    private static async Task<string> ReadHeadersAsync(Stream stream, CancellationToken cancellationToken)
    {
        var bytes = new List<byte>();
        var oneByte = new byte[1];

        while (bytes.Count < 64 * 1024)
        {
            int count = await stream.ReadAsync(oneByte.AsMemory(), cancellationToken);
            if (count == 0)
            {
                break;
            }

            bytes.Add(oneByte[0]);
            int length = bytes.Count;

            if (length >= 4 &&
                bytes[length - 4] == 13 &&
                bytes[length - 3] == 10 &&
                bytes[length - 2] == 13 &&
                bytes[length - 1] == 10)
            {
                return Encoding.ASCII.GetString(bytes.ToArray());
            }
        }

        throw new IOException("HTTP request headers were not completed.");
    }

    private static async Task WriteAsync(
        Stream stream,
        string response,
        CancellationToken cancellationToken)
    {
        byte[] bytes = Encoding.ASCII.GetBytes(response);
        await stream.WriteAsync(bytes.AsMemory(), cancellationToken);
        await stream.FlushAsync(cancellationToken);
    }

    private sealed record ServerCapture(
        bool ReceivedClientCertificate,
        string? Thumbprint,
        string? HandshakeError);

    private sealed record ScenarioResult(
        string SourceOrigin,
        string RedirectOrigin,
        bool ReceivedClientCertificate,
        string? ReceivedThumbprint,
        string? ServerHandshakeError,
        string? ClientRequestError);
}
