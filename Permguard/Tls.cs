// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Permguard;

/// <summary>How a listener authenticates its callers, as its handshake showed.</summary>
internal enum Listener
{
    /// <summary>It asked for no client certificate: a key-bound token travels with a DPoP proof.</summary>
    Tls,
    /// <summary>It asked for a client certificate: a token bound to it travels beside it.</summary>
    Mtls,
}

/// <summary>
/// How the client trusts the servers it reaches, the Platform Plane, the Authority Plane and the Data Plane: by their
/// DNS name, under the system's authorities or the ones <see cref="ClientOptions.CaFile"/> names, and, with
/// <see cref="ClientOptions.ExpectIdentifier"/>, a Data Plane also by its URI SAN, which must be the identifier the
/// caller named (<c>req1-iam-community.md</c> SDKs, Who the server is).
/// </summary>
internal sealed class TlsTrust
{
    private readonly X509Certificate2Collection? anchors;

    internal TlsTrust(string? caFile)
    {
        if (caFile is null) return;
        anchors = new X509Certificate2Collection();
        try
        {
            anchors.ImportFromPem(CredentialFiles.ReadPublic(caFile, "the CA file"));
        }
        catch (CryptographicException error)
        {
            throw Refusal.Usage($"the CA file {caFile} does not read: {error.Message}", error);
        }
        if (anchors.Count == 0) throw Refusal.Usage($"the CA file {caFile} holds no certificate");
    }

    /// <summary>Whether a client of the SDK's own must make the handshake: a given HTTP client or handler could not.</summary>
    internal bool Custom => anchors is not null;

    /// <summary>
    /// The options of a handshake with <paramref name="host"/>, showing <paramref name="attested"/> when there is one,
    /// and checking that the server is <paramref name="expected"/> when it is named.
    /// </summary>
    internal SslClientAuthenticationOptions Options(string host, Attested? attested, string? expected)
    {
        var options = new SslClientAuthenticationOptions
        {
            TargetHost = host,
            RemoteCertificateValidationCallback = (_, certificate, chain, errors) =>
                Trusted(certificate, chain, errors, expected),
        };
        if (attested is not null) options.ClientCertificateContext = attested.Context;
        return options;
    }

    private bool Trusted(X509Certificate? presented, X509Chain? sent, SslPolicyErrors errors, string? expected)
    {
        if (presented is null) return false;
        using var certificate = new X509Certificate2(presented);
        if (anchors is null)
        {
            if (errors != SslPolicyErrors.None) return false;
        }
        else
        {
            if ((errors & (SslPolicyErrors.RemoteCertificateNameMismatch | SslPolicyErrors.RemoteCertificateNotAvailable)) != 0)
                return false;
            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.AddRange(anchors);
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            if (sent is not null)
            {
                foreach (var element in sent.ChainElements) chain.ChainPolicy.ExtraStore.Add(element.Certificate);
            }
            if (!chain.Build(certificate)) return false;
        }
        return expected is null || Attested.UriNames(certificate).Contains(expected, StringComparer.Ordinal);
    }

    /// <summary>
    /// The profile of the listener at <paramref name="host"/>:<paramref name="port"/>, from a handshake of its own
    /// that shows <paramref name="attested"/>: a listener that asks for a client certificate runs mTLS
    /// (<c>req1-iam-community.md</c> SDKs, D-227). A handshake that fails is the Data Plane not reached.
    /// </summary>
    internal async Task<Listener> ProbeAsync(string host, int port, Attested attested, CancellationToken cancellationToken)
    {
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(host, port, cancellationToken).ConfigureAwait(false);
        await using var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false);
        var options = Options(host, attested, null);
        options.ApplicationProtocols = [SslApplicationProtocol.Http2, SslApplicationProtocol.Http11];
        try
        {
            await ssl.AuthenticateAsClientAsync(options, cancellationToken).ConfigureAwait(false);
        }
        catch (AuthenticationException error)
        {
            throw new IOException($"the TLS handshake with {host}:{port} failed: {error.Message}", error);
        }
        return ssl.IsMutuallyAuthenticated ? Listener.Mtls : Listener.Tls;
    }

    /// <summary>A handler whose connections show <paramref name="attested"/> and check the server as this trust says.</summary>
    internal SocketsHttpHandler Handler(string host, Attested? attested, string? expected) =>
        new() { SslOptions = Options(host, attested, expected) };
}
