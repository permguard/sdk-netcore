// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

namespace Permguard;

/// <summary>How a token is bound to its caller's key: exactly one confirmation, never both, never none.</summary>
public enum TokenBinding
{
    /// <summary>
    /// <c>cnf.x5t#S256</c> of the certificate shown, toward a listener that asks for it (mTLS): sent as <c>Bearer</c>
    /// beside the certificate on the connection.
    /// </summary>
    Certificate,
    /// <summary>
    /// <c>cnf.jkt</c> of <see cref="ICredential.ProofKeyAsync"/>, toward a TLS listener: sent as <c>DPoP</c> with a
    /// proof of that key.
    /// </summary>
    Dpop,
}

/// <summary>The scheme a token is sent with, its <c>token_type</c>.</summary>
public enum TokenType
{
    /// <summary><c>authorization: DPoP</c> with a <c>dpop</c> proof, toward a TLS listener.</summary>
    DPoP,
    /// <summary><c>authorization: Bearer</c> beside the certificate it is bound to, toward an mTLS listener.</summary>
    Bearer,
}

/// <summary>
/// What a client asks its <see cref="ICredential"/> for: a token for <paramref name="Resource"/>, the Data Plane's
/// identifier, bound as the listener's profile, learnt from the handshake, asks; <paramref name="Endpoint"/> is the
/// Authority Plane's token endpoint, which the SDK gives, for a credential that exchanges there.
/// </summary>
/// <param name="Resource">The Data Plane's identifier, the token's <c>aud</c>.</param>
/// <param name="Binding">How the token is bound to the caller's key.</param>
/// <param name="Endpoint">The token endpoint of the Authority Plane the Platform Plane names.</param>
public sealed record TokenRequest(string Resource, TokenBinding Binding, TokenEndpoint Endpoint);

/// <summary>
/// A token a credential gives for one <see cref="TokenRequest"/>: the access token, the scheme it is sent with, when
/// it expires, and the confirmation it is bound to, the <c>cnf.jkt</c> or <c>cnf.x5t#S256</c> it carries. The client
/// sends it only when it is bound as asked. <see cref="ToString"/> never prints the token.
/// </summary>
/// <param name="Value">The access token.</param>
/// <param name="Type"><see cref="TokenType.DPoP"/> for a token bound to a proof key, <see cref="TokenType.Bearer"/> for one bound to a certificate.</param>
/// <param name="ExpiresAt">When it expires.</param>
/// <param name="Bound">The thumbprint its <c>cnf</c> names: the proof key's <c>jkt</c>, or the certificate's <c>x5t#S256</c>.</param>
public sealed record Token(string Value, TokenType Type, DateTimeOffset ExpiresAt, string Bound)
{
    /// <summary>The scheme as the <c>authorization</c> header and <c>token_type</c> write it.</summary>
    public string Scheme => Type == TokenType.DPoP ? "DPoP" : "Bearer";

    /// <summary>Never the token: its scheme and when it expires.</summary>
    public override string ToString() => $"Token {{ {Scheme}, expires {ExpiresAt:O} }}";
}
