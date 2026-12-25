// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Asn1;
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

/// <summary>A server reached whose certificate does not name the identifier expected as its URI SAN.</summary>
internal sealed class IdentityMismatchException(string message) : AuthenticationException(message);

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
        foreach (var anchor in anchors) CheckNoUriSubtree(caFile, anchor);
    }

    /// <summary>
    /// Refuses an authority whose name constraints state a URI subtree, permitted or excluded, naming the DNS form to
    /// use (<c>req1-iam-community.md</c> Credentials, 1. Create the CA, as the server's own check): a TLS client
    /// refuses every certificate with a URI SAN under a URI subtree, so no Plane serving its credential could be
    /// reached. Never stripped, never skipped.
    /// </summary>
    internal static void CheckNoUriSubtree(string caFile, X509Certificate2 certificate)
    {
        bool constrainsUris;
        try
        {
            constrainsUris = ConstrainsUris(certificate);
        }
        catch (AsnContentException error)
        {
            throw Refusal.Usage($"the CA file {caFile}: the name constraints of `{certificate.Subject}` do not read", error);
        }
        if (constrainsUris)
        {
            throw Refusal.Usage($"the CA file {caFile}: `{certificate.Subject}` constrains URI names, which TLS clients " +
                "cannot verify: every certificate with a URI SAN under it is refused, so no Plane serving its " +
                "credential could be reached; limit the CA with a DNS subtree, `nameConstraints=critical,permitted;DNS:<domain>`");
        }
    }

    /// <summary>
    /// Whether a certificate's name constraints (RFC 5280, section 4.2.1.10) hold a <c>uniformResourceIdentifier</c>
    /// subtree: NameConstraints ::= SEQUENCE { permittedSubtrees [0] GeneralSubtrees OPTIONAL, excludedSubtrees [1]
    /// GeneralSubtrees OPTIONAL }, each GeneralSubtree a SEQUENCE whose base, a GeneralName, is a URI under tag [6].
    /// </summary>
    internal static bool ConstrainsUris(X509Certificate2 certificate)
    {
        if (certificate.Extensions["2.5.29.30"] is not { } extension) return false;
        var uri = new Asn1Tag(TagClass.ContextSpecific, 6);
        var reader = new AsnReader(extension.RawData, AsnEncodingRules.DER);
        var constraints = reader.ReadSequence();
        reader.ThrowIfNotEmpty();
        while (constraints.HasData)
        {
            var tag = constraints.PeekTag();
            if (tag.TagClass != TagClass.ContextSpecific || tag.TagValue > 1)
                throw new AsnContentException("a name constraint is a permitted or an excluded subtree list");
            var subtrees = constraints.ReadSequence(tag);
            while (subtrees.HasData)
            {
                var subtree = subtrees.ReadSequence();
                if (subtree.PeekTag().HasSameClassAndValue(uri)) return true;
            }
        }
        return false;
    }

    /// <summary>
    /// The options of a handshake with <paramref name="host"/>, showing <paramref name="shown"/> when there is one,
    /// and checking that the server is <paramref name="expected"/> when it is named.
    /// </summary>
    internal SslClientAuthenticationOptions Options(string host, CredentialCertificate? shown, string? expected)
    {
        var options = new SslClientAuthenticationOptions
        {
            TargetHost = host,
            RemoteCertificateValidationCallback = (_, certificate, chain, errors) =>
                Trusted(certificate, chain, errors, expected),
        };
        if (shown is not null) options.ClientCertificateContext = shown.Context;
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
        if (expected is null || CredentialCertificate.UriNames(certificate).Contains(expected, StringComparer.Ordinal)) return true;
        // A server reached that is not the Plane named: told apart from one not reached (D-WP27-1).
        throw new IdentityMismatchException($"the server is not {expected}: its certificate names no such URI SAN");
    }

    /// <summary>
    /// The profile of the listener at <paramref name="host"/>:<paramref name="port"/>, from a handshake of its own: a
    /// listener that asks for a client certificate runs mTLS (<c>req1-iam-community.md</c> SDKs, D-227). The handshake
    /// shows no certificate, and tells the asking by the certificate selection the server's request calls for: a
    /// selection made once the server has shown its own certificate. .NET's <see cref="SslStream.IsMutuallyAuthenticated"/>
    /// says only whether a certificate was offered, and on Windows not even that: it is not read. A handshake that
    /// fails after the listener asked is a listener that requires one; one that fails before, or on a server this
    /// trust does not accept, is the Data Plane not reached.
    /// </summary>
    internal async Task<Listener> ProbeAsync(string host, int port, CancellationToken cancellationToken)
    {
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(host, port, cancellationToken).ConfigureAwait(false);
        await using var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false);
        var options = Options(host, null, null);
        var asked = false;
        var refused = false;
        var trusted = options.RemoteCertificateValidationCallback!;
        options.RemoteCertificateValidationCallback = (sender, certificate, chain, errors) =>
        {
            var accepted = trusted(sender, certificate, chain, errors);
            refused |= !accepted;
            return accepted;
        };
        // Called before the handshake with no server certificate, and again when the server asks for one.
        options.LocalCertificateSelectionCallback = (_, _, _, remote, _) =>
        {
            asked |= remote is not null;
            return null!;
        };
        options.ApplicationProtocols = [SslApplicationProtocol.Http2, SslApplicationProtocol.Http11];
        // A full handshake, never a resumed one: a resumed session carries no request for a certificate. Windows keeps
        // sessions by target name, not by port, so a probe would otherwise resume a session of another listener.
        options.AllowTlsResume = false;
        try
        {
            await ssl.AuthenticateAsClientAsync(options, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception error) when (error is AuthenticationException or IOException)
        {
            if (asked && !refused) return Listener.Mtls;
            throw new IOException($"the TLS handshake with {host}:{port} failed: {error.Message}", error);
        }
        return asked ? Listener.Mtls : Listener.Tls;
    }

    /// <summary>
    /// A handler whose connections show <paramref name="shown"/> and check the server as this trust says. It
    /// connects to the server itself: no proxy of the environment stands between the client and the listener whose
    /// profile, certificate and DPoP nonce a connection carries (D-WP27-7).
    /// </summary>
    internal SocketsHttpHandler Handler(string host, CredentialCertificate? shown, string? expected) =>
        new() { SslOptions = Options(host, shown, expected), UseProxy = false };
}
