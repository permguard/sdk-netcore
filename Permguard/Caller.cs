// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

namespace Permguard;

/// <summary>What a connection shows: the attestation as read now, none without one, and its listener's profile.</summary>
internal sealed record Showing(Attested? Attested, Listener Listener);

/// <summary>
/// What a client shows on its connections and sends on its calls (<c>req1-iam-community.md</c> SDKs, Token profiles,
/// After the token): with a certificate or an SVID it always offers it on the wire and asks the token of the
/// listener's profile, learnt from the handshake: <c>x5t#S256</c> for mTLS, sent as <c>Bearer</c> beside the
/// certificate; <c>jkt</c> for TLS, sent as <c>DPoP</c> with a proof. When the certificate or the SVID rotates, a new
/// token is asked and a new connection opened. An access key's token is a bearer on TLS; a token given is sent as it is.
/// </summary>
internal sealed class Caller
{
    private readonly Credentials? credentials;
    private readonly TokenSource? tokens;
    private readonly SemaphoreSlim gate = new(1, 1);
    private (string Digest, Listener Listener)? probed;
    /// <summary>The profile of the listener a credential without a certificate reached, once probed.</summary>
    private Listener? reached;

    internal Caller(Uri endpoint, Credentials? credentials, TokenSource? tokens, TlsTrust trust, string? expected)
    {
        Host = endpoint.Host;
        Port = endpoint.Port;
        this.credentials = credentials;
        this.tokens = tokens;
        Trust = trust;
        Expected = expected;
    }

    internal string Host { get; }
    internal int Port { get; }
    internal TlsTrust Trust { get; }
    /// <summary>The identifier the server must show as its URI SAN, when the caller asked it to be checked.</summary>
    internal string? Expected { get; }

    /// <summary>A handler whose connections show <paramref name="attested"/> and check the server.</summary>
    internal SocketsHttpHandler Handler(Attested? attested) => Trust.Handler(Host, attested, Expected);

    /// <summary>The attestation read now, and the profile of the listener its handshake reached.</summary>
    internal async Task<Showing> ShowingAsync(CancellationToken cancellationToken)
    {
        if (credentials is AccessKeyCredentials or TokenCredentials) return await WithoutCertificateAsync(cancellationToken).ConfigureAwait(false);
        if (credentials is not AttestationCredentials attestation) return new Showing(null, Listener.Tls);
        var attested = await attestation.CurrentAsync(cancellationToken).ConfigureAwait(false);
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (probed is not { } known || known.Digest != attested.Digest)
            {
                var listener = await Trust.ProbeAsync(Host, Port, attested, cancellationToken).ConfigureAwait(false);
                probed = (attested.Digest, listener);
            }
            return new Showing(attested, probed.Value.Listener);
        }
        finally
        {
            gate.Release();
        }
    }

    /// <summary>
    /// What an access key or a given token shows: nothing, toward a listener without mutual TLS. A listener that asks for
    /// a client certificate is refused <c>tls_client_certificate_required</c> before anything is sent, as every
    /// Permguard SDK refuses it.
    /// </summary>
    private async Task<Showing> WithoutCertificateAsync(CancellationToken cancellationToken)
    {
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            reached ??= await Trust.ProbeWithoutCertificateAsync(Host, Port, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            gate.Release();
        }
        if (reached == Listener.Mtls)
        {
            var held = credentials is TokenCredentials ? "a token" : "an access key";
            throw new Refusal("validation", Codes.TlsClientCertificateRequired,
                $"{Host}:{Port} asks for a client certificate, and this client holds only {held}: use a certificate " +
                $"({Credentials.CertificateFileVariable}, {Credentials.KeyFileVariable}) or a listener without mutual TLS");
        }
        return new Showing(null, Listener.Tls);
    }

    /// <summary>
    /// The headers of one call of <paramref name="method"/> to <paramref name="url"/> on a connection showing
    /// <paramref name="showing"/>, with the <paramref name="nonce"/> the listener gave, once it gave one:
    /// <c>authorization</c>, and toward a TLS listener a key-bound token's <c>dpop</c> proof.
    /// </summary>
    internal async Task<IReadOnlyList<KeyValuePair<string, string>>> HeadersAsync(Showing showing, string method,
        string url, string? nonce, CancellationToken cancellationToken)
    {
        switch (credentials)
        {
            case null:
                return [];
            case TokenCredentials given:
                return [new("authorization", $"Bearer {given.Token}")];
        }
        var issued = await tokens!.TokenAsync(showing.Listener, showing.Attested, cancellationToken).ConfigureAwait(false);
        if (issued.Profile != TokenProfile.Dpop) return [new("authorization", $"Bearer {issued.Token}")];
        return
        [
            new("authorization", $"DPoP {issued.Token}"),
            new("dpop", issued.Key!.Proof(method, url, issued.Token, nonce, DateTimeOffset.UtcNow)),
        ];
    }

    /// <summary>The listener refused what was sent: the tokens held are dropped, and the next call obtains another.</summary>
    internal void Refused() => tokens?.Forget();
}
