// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

namespace Permguard;

/// <summary>What a connection shows: the credential's certificate as read now, none without one, and its listener's profile.</summary>
internal sealed record Showing(CredentialCertificate? Shown, Listener Listener);

/// <summary>
/// What a client shows on its connections and sends on its calls (<c>req1-iam-community.md</c> SDKs, Token profiles,
/// After the token): the certificate its credential gives, always offered on the wire, and the token of the listener's
/// profile, learnt from the handshake: <c>x5t#S256</c> for mTLS, sent as <c>Bearer</c> beside the certificate;
/// <c>jkt</c> for TLS, sent as <c>DPoP</c> with a proof of the credential's proof key. When the certificate changes, a
/// new token is asked and a new connection opened. A credential without a certificate is refused toward a listener that
/// asks for one before anything is sent.
/// </summary>
internal sealed class Caller
{
    private readonly ICredential? credential;
    private readonly TokenSource? tokens;
    private readonly SemaphoreSlim gate = new(1, 1);
    private (string? Digest, Listener Listener)? probed;

    internal Caller(Uri endpoint, ICredential? credential, TokenSource? tokens, TlsTrust trust, string? expected)
    {
        Host = endpoint.Host;
        Port = endpoint.Port;
        this.credential = credential;
        this.tokens = tokens;
        Trust = trust;
        Expected = expected;
    }

    internal string Host { get; }
    internal int Port { get; }
    internal TlsTrust Trust { get; }
    /// <summary>The identifier the server must show as its URI SAN, when the caller asked it to be checked.</summary>
    internal string? Expected { get; }

    /// <summary>A handler whose connections show <paramref name="shown"/> and check the server.</summary>
    internal SocketsHttpHandler Handler(CredentialCertificate? shown) => Trust.Handler(Host, shown, Expected);

    /// <summary>The certificate read now, and the profile of the listener its handshake reached.</summary>
    internal async Task<Showing> ShowingAsync(CancellationToken cancellationToken)
    {
        if (credential is null) return new Showing(null, Listener.Tls);
        var shown = await credential.CertificateAsync(cancellationToken).ConfigureAwait(false);
        Listener listener;
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (probed is not { } known || known.Digest != shown?.Digest)
                probed = (shown?.Digest, await Trust.ProbeAsync(Host, Port, cancellationToken).ConfigureAwait(false));
            listener = probed.Value.Listener;
        }
        finally
        {
            gate.Release();
        }
        if (listener == Listener.Mtls && shown is null)
        {
            throw new Refusal("validation", Codes.TlsClientCertificateRequired,
                $"{Host}:{Port} asks for a client certificate, and this client's credential has none: use a certificate " +
                $"({Credential.CertificateVariable}, {Credential.KeyVariable}) or an SVID ({Credential.SpiffeSocketVariable}), " +
                "or a listener without mutual TLS");
        }
        return new Showing(shown, listener);
    }

    /// <summary>
    /// The headers of one call of <paramref name="method"/> to <paramref name="url"/> on a connection showing
    /// <paramref name="showing"/>, with the <paramref name="nonce"/> the listener gave, once it gave one:
    /// <c>authorization</c>, and toward a TLS listener a <c>dpop</c> proof of the credential's proof key.
    /// </summary>
    internal async Task<IReadOnlyList<KeyValuePair<string, string>>> HeadersAsync(Showing showing, string method,
        string url, string? nonce, CancellationToken cancellationToken)
    {
        if (credential is null) return [];
        var token = await tokens!.TokenAsync(showing.Listener, showing.Shown, cancellationToken).ConfigureAwait(false);
        if (token.Type != TokenType.DPoP) return [new("authorization", $"Bearer {token.Value}")];
        var proofKey = await credential.ProofKeyAsync(cancellationToken).ConfigureAwait(false);
        return
        [
            new("authorization", $"DPoP {token.Value}"),
            new("dpop", proofKey.Proof(method, url, token.Value, nonce, DateTimeOffset.UtcNow)),
        ];
    }

    /// <summary>The listener refused what was sent: the tokens held are dropped, and the next call asks another.</summary>
    internal void Refused() => tokens?.Forget();
}
