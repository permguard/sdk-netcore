// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0
// Temporary diagnostic, never merged: what each TLS version negotiates toward the fake's listeners.

using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Xunit;
using Xunit.Abstractions;

namespace Permguard.Tests;

public sealed class WindowsTlsDiag(ITestOutputHelper output) : IDisposable
{
    private const string Developer = "permguard://localhost/global/local/authority-plane/tenants/application/identity/developer";
    private readonly TestPki pki = new();
    public void Dispose() => pki.Dispose();

    [Fact]
    public async Task WhatEachHandshakeShows()
    {
        var (certificateFile, keyFile) = pki.Attestation("developer", [Developer]);
        var loaded = X509Certificate2.CreateFromPemFile(certificateFile, keyFile);
#pragma warning disable SYSLIB0057
        var client = OperatingSystem.IsWindows() ? new X509Certificate2(loaded.Export(X509ContentType.Pkcs12)) : loaded;
#pragma warning restore SYSLIB0057
        foreach (var mtls in new[] { true, false })
        {
            await using var fake = await FakePermguard.StartAsync(pki, mtls);
            foreach (var (name, port) in new[] { ("data", fake.Data), ("platform/authority", new Uri(fake.Platform).Port) })
            foreach (var protocol in new[] { SslProtocols.None, SslProtocols.Tls12, SslProtocols.Tls13 })
            foreach (var how in new[] { "context", "callback", "none" })
            {
                var calls = new List<string>();
                var options = new SslClientAuthenticationOptions
                {
                    TargetHost = "localhost",
                    EnabledSslProtocols = protocol,
                    RemoteCertificateValidationCallback = (_, _, _, _) => true,
                    ApplicationProtocols = [SslApplicationProtocol.Http11],
                };
                if (how == "context") options.ClientCertificateContext = SslStreamCertificateContext.Create(client, null, offline: true);
                if (how == "callback")
                {
                    options.ClientCertificates = [client];
                    options.LocalCertificateSelectionCallback = (_, _, _, remote, issuers) =>
                    {
                        calls.Add($"issuers={issuers.Length},remote={remote is not null}");
                        return client;
                    };
                }
                string line;
                try
                {
                    using var tcp = new TcpClient();
                    await tcp.ConnectAsync("127.0.0.1", port);
                    await using var ssl = new SslStream(tcp.GetStream());
                    await ssl.AuthenticateAsClientAsync(options);
                    var after = $"{ssl.SslProtocol} mutual={ssl.IsMutuallyAuthenticated} local={ssl.LocalCertificate is not null}";
                    var request = Encoding.ASCII.GetBytes("GET /.well-known/permguard-platform HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
                    await ssl.WriteAsync(request);
                    var buffer = new byte[64];
                    var read = await ssl.ReadAsync(buffer);
                    var status = Encoding.ASCII.GetString(buffer, 0, read).Split('\r')[0];
                    line = $"{after} | after a request: mutual={ssl.IsMutuallyAuthenticated} local={ssl.LocalCertificate is not null} status='{status}'";
                }
                catch (Exception error)
                {
                    line = $"{error.GetType().Name}: {error.Message}";
                }
                output.WriteLine($"mtls={mtls} {name} asked={protocol} cert={how}: {line} calls=[{string.Join("; ", calls)}]");
            }
        }
    }
}
