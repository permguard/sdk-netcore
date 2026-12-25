// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace Permguard;

/// <summary>
/// The key a DPoP proof (RFC 9449) is signed with: a certificate's own private key, or a key a credential holds, such as
/// the one a JWT's tokens are bound to. A proof carries <c>typ</c> <c>dpop+jwt</c>, the key's <c>alg</c> and public
/// <c>jwk</c>, and <c>jti</c> (128 random bits), <c>htm</c>, <c>htu</c> without query, <c>iat</c>, <c>ath</c> beside
/// a token and the nonce the listener gave. Its RFC 7638 thumbprint is what a token's <c>cnf.jkt</c> names.
/// </summary>
public sealed class ProofKey
{
    /// <summary>The OID of an Ed25519 public key (RFC 8410).</summary>
    internal const string Ed25519 = "1.3.101.112";

    /// <summary>Why an Ed25519 certificate is refused: .NET's base library signs no Ed25519 (D-WP79-30).</summary>
    internal const string Ed25519Refused =
        "the certificate's key is Ed25519, which .NET does not sign with: use an EC P-256, P-384 or RSA key";

    /// <summary>
    /// How a proof, its JWK and a thumbprint's members are written: escaping only what JSON requires, so
    /// <c>dpop+jwt</c> is written as it reads (the default encoder writes <c>+</c> as <c>\u002B</c>).
    /// </summary>
    private static readonly JsonWriterOptions Written = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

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
        Jkt = Thumbprint(jwk) ?? throw new InvalidOperationException("a proof key has a thumbprint");
    }

    /// <summary>
    /// The RFC 7638 thumbprint of the JWK <paramref name="jwk"/>: the SHA-256 of its required members, in
    /// lexicographic order, without spaces; none for a key type a proof does not carry, a symmetric key among them.
    /// </summary>
    internal static string? Thumbprint(string jwk)
    {
        using var document = JsonDocument.Parse(jwk);
        var key = document.RootElement;
        string[]? names = Member(key, "kty") switch
        {
            "EC" => ["crv", "kty", "x", "y"],
            "OKP" => ["crv", "kty", "x"],
            "RSA" => ["e", "kty", "n"],
            _ => null,
        };
        if (names is null) return null;
        using var canonical = new MemoryStream();
        using (var writer = new Utf8JsonWriter(canonical, Written))
        {
            writer.WriteStartObject();
            foreach (var name in names)
            {
                if (Member(key, name) is not { } value) return null;
                writer.WriteString(name, value);
            }
            writer.WriteEndObject();
        }
        return Base64Url.Encode(SHA256.HashData(canonical.ToArray()));
    }

    private static string? Member(JsonElement key, string name) =>
        key.ValueKind == JsonValueKind.Object && key.TryGetProperty(name, out var value) &&
        value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    /// <summary>The RFC 7638 thumbprint of the public key: what <c>cnf.jkt</c> names.</summary>
    public string Jkt { get; }

    /// <summary>The public JWK a proof's header carries.</summary>
    public string Jwk => jwk;

    /// <summary>The algorithm a proof is signed with.</summary>
    public string Alg => alg;

    /// <summary>
    /// The proof key of <paramref name="certificate"/>'s private key: EC P-256 <c>ES256</c>, P-384 <c>ES384</c>, or
    /// RSA <c>PS256</c>, the algorithms the Planes accept that .NET signs with.
    /// </summary>
    public static ProofKey Of(X509Certificate2 certificate)
    {
        if (certificate.PublicKey.Oid.Value == Ed25519)
        {
            throw Refusal.Usage(Ed25519Refused);
        }
        if (certificate.GetECDsaPrivateKey() is { } ec) return Of(ec);
        if (certificate.GetRSAPrivateKey() is { } key) return Of(key);
        throw Refusal.Usage("the certificate's key is none a proof is signed with: EC P-256, P-384 or RSA");
    }

    /// <summary>The proof key of the EC key <paramref name="key"/>: P-256 signs <c>ES256</c>, P-384 <c>ES384</c>.</summary>
    public static ProofKey Of(ECDsa key)
    {
        var parameters = key.ExportParameters(false);
        var (curve, algorithm) = parameters.Curve.Oid.Value switch
        {
            "1.2.840.10045.3.1.7" => ("P-256", "ES256"),
            "1.3.132.0.34" => ("P-384", "ES384"),
            _ => throw Refusal.Usage(
                "the EC key is of a curve a proof is not signed with: use P-256 or P-384"),
        };
        return new ProofKey(key, null, algorithm, WrittenJwk(
            ("kty", "EC"), ("crv", curve), ("x", Base64Url.Encode(parameters.Q.X!)), ("y", Base64Url.Encode(parameters.Q.Y!))));
    }

    /// <summary>The proof key of the RSA key <paramref name="key"/>, signing <c>PS256</c>.</summary>
    public static ProofKey Of(RSA key)
    {
        var parameters = key.ExportParameters(false);
        return new ProofKey(null, key, "PS256", WrittenJwk(
            ("kty", "RSA"), ("n", Base64Url.Encode(parameters.Modulus!)), ("e", Base64Url.Encode(parameters.Exponent!))));
    }

    /// <summary>A new EC P-256 key, kept in memory only: what a JWT's tokens are bound to.</summary>
    public static ProofKey Generate() => Of(ECDsa.Create(ECCurve.NamedCurves.nistP256));

    /// <summary>
    /// The proof key of <paramref name="pem"/>, an unencrypted PEM private key, EC P-256 or P-384 or RSA; anything
    /// else is refused <c>usage</c>. Where the PEM comes from, a file, a vault or a hardware module's export, is the
    /// caller's.
    /// </summary>
    public static ProofKey FromPem(string pem)
    {
        ArgumentNullException.ThrowIfNull(pem);
        var ec = ECDsa.Create();
        try
        {
            ec.ImportFromPem(pem);
            ec.ExportParameters(true);
            return Of(ec);
        }
        catch (Exception error) when (error is CryptographicException or ArgumentException)
        {
            ec.Dispose();
        }
        var rsa = RSA.Create();
        try
        {
            rsa.ImportFromPem(pem);
            rsa.ExportParameters(true);
            return Of(rsa);
        }
        catch (Exception error) when (error is CryptographicException or ArgumentException)
        {
            rsa.Dispose();
            throw Refusal.Usage(
                $"the proof key: not an unencrypted PEM private key of EC P-256, P-384 or RSA: {error.Message}", error);
        }
    }

    /// <summary>A public JWK as a proof's header carries it: <c>kty</c> first, then its type's members in RFC 7518's order.</summary>
    private static string WrittenJwk(params (string Name, string Value)[] members)
    {
        using var written = new MemoryStream();
        using (var writer = new Utf8JsonWriter(written, Written))
        {
            writer.WriteStartObject();
            foreach (var (name, value) in members) writer.WriteString(name, value);
            writer.WriteEndObject();
        }
        return Encoding.UTF8.GetString(written.ToArray());
    }

    /// <summary>
    /// A proof of a request of <paramref name="method"/> to <paramref name="url"/>, signed now, beside
    /// <paramref name="accessToken"/> when there is one (<c>ath</c>), carrying the <paramref name="nonce"/> the server
    /// gave, once it gave one.
    /// </summary>
    public string Proof(string method, string url, string? accessToken, string? nonce) =>
        Proof(method, url, accessToken, nonce, DateTimeOffset.UtcNow);

    /// <summary>
    /// A proof of a request of <paramref name="method"/> to <paramref name="url"/>, beside
    /// <paramref name="accessToken"/> when there is one, carrying <paramref name="nonce"/> once one was given.
    /// </summary>
    internal string Proof(string method, string url, string? accessToken, string? nonce, DateTimeOffset now) =>
        ProofWithJti(Base64Url.Encode(RandomNumberGenerator.GetBytes(16)), method, url, accessToken, nonce, now);

    /// <summary>
    /// The proof of <see cref="Proof(string, string, string?, string?, DateTimeOffset)"/> with its <c>jti</c> given: what the DPoP vectors fix. Its header and claims are
    /// written in the order of the specification's example, so an RSASSA-PKCS1-v1_5 proof is the vectors' to the byte.
    /// </summary>
    internal string ProofWithJti(
        string jti, string method, string url, string? accessToken, string? nonce, DateTimeOffset now)
    {
        using var header = new MemoryStream();
        using (var writer = new Utf8JsonWriter(header, Written))
        {
            writer.WriteStartObject();
            writer.WriteString("typ", "dpop+jwt");
            writer.WriteString("alg", alg);
            writer.WritePropertyName("jwk");
            writer.WriteRawValue(jwk);
            writer.WriteEndObject();
        }
        using var payload = new MemoryStream();
        using (var writer = new Utf8JsonWriter(payload, Written))
        {
            writer.WriteStartObject();
            writer.WriteString("jti", jti);
            writer.WriteString("htm", method);
            writer.WriteString("htu", WithoutQuery(url));
            writer.WriteNumber("iat", now.ToUnixTimeSeconds());
            if (nonce is not null) writer.WriteString("nonce", nonce);
            if (accessToken is not null)
                writer.WriteString("ath", Base64Url.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(accessToken))));
            writer.WriteEndObject();
        }
        var signing = $"{Base64Url.Encode(header.ToArray())}.{Base64Url.Encode(payload.ToArray())}";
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
