// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

namespace Permguard;

/// <summary>A token held, and when it stops serving: its own end or its certificate's, whichever comes first.</summary>
internal sealed record Held(Token Token, DateTimeOffset EndsAt, TimeSpan Ahead)
{
    /// <summary>Whether it still serves at <paramref name="now"/>, ahead of its end: a third of its lifetime left.</summary>
    internal bool Serves(DateTimeOffset now) => EndsAt > now + Ahead;

    /// <summary>Whether it has not ended at <paramref name="now"/>.</summary>
    internal bool Valid(DateTimeOffset now) => EndsAt > now;
}

/// <summary>
/// A client's tokens (<c>req1-iam-community.md</c> SDKs, Token profiles, After the token): asked of its
/// <see cref="ICredential"/> for the one <c>resource</c> the caller names, bound as the listener's profile asks, with
/// the token endpoint of the Authority Plane the Platform Plane names; held per binding and certificate while a third of
/// their lifetime is left, then asked again; never past the certificate's <c>notAfter</c>.
/// </summary>
/// <remarks>
/// | Listener | Binding asked                                  | Sent as                                                   |
/// | -------- | ---------------------------------------------- | --------------------------------------------------------- |
/// | TLS      | <c>cnf.jkt</c> of the credential's proof key   | <c>DPoP</c>, with a proof of that key                     |
/// | mTLS     | <c>cnf.x5t#S256</c> of the certificate shown   | <c>Bearer</c>, beside the certificate on the connection   |
/// A token is held only once checked to be what was asked: of the scheme asked, bound to the key or the certificate
/// asked, not expired. While the credential cannot give another, the one held serves until it ends.
/// </remarks>
internal sealed class TokenSource
{
    private readonly ICredential credential;
    private readonly string resource;
    private readonly PlatformPlane? platform;
    private readonly TlsTrust trust;
    private readonly Nonce nonce = new();
    private readonly SemaphoreSlim gate = new(1, 1);
    private readonly Dictionary<string, Held> held = new(StringComparer.Ordinal);

    internal TokenSource(ICredential credential, string resource, PlatformPlane? platform, TlsTrust trust)
    {
        this.credential = credential;
        this.resource = resource;
        this.platform = platform;
        this.trust = trust;
    }

    /// <summary>
    /// The token toward the resource for a connection to <paramref name="listener"/> showing <paramref name="shown"/>:
    /// the one held while it serves, otherwise a new one.
    /// </summary>
    internal async Task<Token> TokenAsync(Listener listener, CredentialCertificate? shown, CancellationToken cancellationToken)
    {
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var binding = listener == Listener.Mtls ? TokenBinding.Certificate : TokenBinding.Dpop;
            var key = $"{binding} {shown?.Digest}";
            var now = DateTimeOffset.UtcNow;
            Held? kept;
            lock (held) held.TryGetValue(key, out kept);
            if (kept is not null && kept.Serves(now)) return kept.Token;
            try
            {
                if (shown is not null && shown.NotAfter <= now)
                {
                    throw Refusal.Usage(
                        $"the credential's certificate expired at {shown.NotAfter:O}: no new token is asked with it; renew it");
                }
                var endpoint = new TokenEndpoint(platform, trust, resource, binding, credential, nonce);
                var token = await credential.TokenAsync(new TokenRequest(resource, binding, endpoint), cancellationToken)
                    .ConfigureAwait(false);
                await CheckAsync(token, binding, shown, now, cancellationToken).ConfigureAwait(false);
                var ends = shown is not null && shown.NotAfter < token.ExpiresAt ? shown.NotAfter : token.ExpiresAt;
                lock (held) held[key] = new Held(token, ends, (token.ExpiresAt - now) / 3);
                return token;
            }
            catch (Exception) when (kept is not null && kept.Valid(now))
            {
                return kept.Token;
            }
        }
        finally
        {
            gate.Release();
        }
    }

    /// <summary>Drops every token held: a listener refused one, and the next call asks another.</summary>
    internal void Forget()
    {
        lock (held) held.Clear();
    }

    /// <summary>Refuses a token that is not of the scheme asked, not bound as asked, or expired.</summary>
    private async Task CheckAsync(Token? token, TokenBinding binding, CredentialCertificate? shown, DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        if (token is null) throw Refusal.NotAuthenticated("the credential gave no token");
        var type = binding == TokenBinding.Dpop ? TokenType.DPoP : TokenType.Bearer;
        if (token.Type != type)
            throw Refusal.NotAuthenticated($"the credential gave a {token.Type} token where a {type} one was asked");
        var bound = binding == TokenBinding.Dpop
            ? (await credential.ProofKeyAsync(cancellationToken).ConfigureAwait(false)).Jkt
            : shown!.X5t;
        if (token.Bound != bound)
            throw Refusal.NotAuthenticated("the credential gave a token bound to another confirmation than the one asked");
        if (token.ExpiresAt <= now) throw Refusal.NotAuthenticated("the credential gave a token that has expired");
    }
}
