// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace Permguard;

/// <summary>
/// The key a DPoP proof (RFC 9449) is signed with: an attestation's own private key, or one the client generates to
/// bind an access key's token. A proof carries <c>typ</c> <c>dpop+jwt</c>, the key's <c>alg</c> and public
/// <c>jwk</c>, and <c>jti</c> (128 random bits), <c>htm</c>, <c>htu</c> without query, <c>iat</c>, <c>ath</c> beside
/// a token and the nonce the listener gave. Its RFC 7638 thumbprint is what a token's <c>cnf.jkt</c> names.
/// </summary>
internal sealed class ProofKey
{
    /// <summary>The OID of an Ed25519 public key (RFC 8410).</summary>
    private const string Ed25519 = "1.3.101.112";

    private readonly ECDsa? ecdsa;
    private readonly RSA? rsa;
    private readonly string alg;
    private readonly string jwk;

    private ProofKey(ECDsa? ecdsa, RSA? rsa, string alg, string jwk)
    {
        this.ecdsa = ecdsa;
        this.rsa = rsa;
        this.alg = alg;
        this.jwk = jwk;
        Jkt = Thumbprint(jwk);
    }

    /// <summary>The RFC 7638 thumbprint of a JWK written with its required members only, in lexicographic order.</summary>
    internal static string Thumbprint(string jwk) => Base64Url.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(jwk)));

    /// <summary>The RFC 7638 thumbprint of the public key: what <c>cnf.jkt</c> names.</summary>
    internal string Jkt { get; }

    /// <summary>
    /// The proof key of <paramref name="certificate"/>'s private key: EC P-256 <c>ES256</c>, P-384 <c>ES384</c>, or
    /// RSA <c>PS256</c>, the algorithms the Planes accept.
    /// </summary>
    internal static ProofKey Of(X509Certificate2 certificate)
    {
        if (certificate.PublicKey.Oid.Value == Ed25519)
        {
            throw Refusal.Usage(
                "the attestation's key is Ed25519, which .NET does not sign with: use an EC P-256, P-384 or RSA key");
        }
        if (certificate.GetECDsaPrivateKey() is { } ec)
        {
            var parameters = ec.ExportParameters(false);
            var (curve, algorithm) = parameters.Curve.Oid.Value switch
            {
                "1.2.840.10045.3.1.7" => ("P-256", "ES256"),
                "1.3.132.0.34" => ("P-384", "ES384"),
                _ => throw Refusal.Usage(
                    "the attestation's EC key is of a curve a proof is not signed with: use P-256 or P-384"),
            };
            return new ProofKey(ec, null, algorithm, EcJwk(curve, parameters.Q));
        }
        if (certificate.GetRSAPrivateKey() is { } key)
        {
            var parameters = key.ExportParameters(false);
            var jwk = $$"""{"e":"{{Base64Url.Encode(parameters.Exponent!)}}","kty":"RSA","n":"{{Base64Url.Encode(parameters.Modulus!)}}"}""";
            return new ProofKey(null, key, "PS256", jwk);
        }
        throw Refusal.Usage("the attestation's key is none a proof is signed with: EC P-256, P-384 or RSA");
    }

    /// <summary>A new EC P-256 key, kept in memory only: what binds an access key's tokens.</summary>
    internal static ProofKey Generate()
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return new ProofKey(key, null, "ES256", EcJwk("P-256", key.ExportParameters(false).Q));
    }

    private static string EcJwk(string curve, ECPoint point) =>
        $$"""{"crv":"{{curve}}","kty":"EC","x":"{{Base64Url.Encode(point.X!)}}","y":"{{Base64Url.Encode(point.Y!)}}"}""";

    /// <summary>
    /// A proof of a request of <paramref name="method"/> to <paramref name="url"/>, beside
    /// <paramref name="accessToken"/> when there is one, carrying <paramref name="nonce"/> once one was given.
    /// </summary>
    internal string Proof(string method, string url, string? accessToken, string? nonce, DateTimeOffset now)
    {
        var header = $$"""{"typ":"dpop+jwt","alg":"{{alg}}","jwk":{{jwk}}}""";
        using var payload = new MemoryStream();
        using (var writer = new Utf8JsonWriter(payload))
        {
            writer.WriteStartObject();
            writer.WriteString("jti", Base64Url.Encode(RandomNumberGenerator.GetBytes(16)));
            writer.WriteString("htm", method);
            writer.WriteString("htu", WithoutQuery(url));
            writer.WriteNumber("iat", now.ToUnixTimeSeconds());
            if (accessToken is not null)
                writer.WriteString("ath", Base64Url.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(accessToken))));
            if (nonce is not null) writer.WriteString("nonce", nonce);
            writer.WriteEndObject();
        }
        var signing = $"{Base64Url.Encode(Encoding.UTF8.GetBytes(header))}.{Base64Url.Encode(payload.ToArray())}";
        var data = Encoding.ASCII.GetBytes(signing);
        // ECDsa signs r ‖ s (IEEE P1363), the form JWS carries; PSS uses a salt as long as the hash.
        var signature = ecdsa is not null
            ? ecdsa.SignData(data, alg == "ES384" ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA256)
            : rsa!.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        return $"{signing}.{Base64Url.Encode(signature)}";
    }

    private static string WithoutQuery(string url)
    {
        var end = url.IndexOfAny(['?', '#']);
        return end < 0 ? url : url[..end];
    }
}

/// <summary>Base64url without padding (RFC 4648, section 5), as JOSE writes it.</summary>
internal static class Base64Url
{
    internal static string Encode(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    internal static byte[] Decode(string text)
    {
        var padded = text.Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(padded.PadRight(padded.Length + (4 - padded.Length % 4) % 4, '='));
    }
}
