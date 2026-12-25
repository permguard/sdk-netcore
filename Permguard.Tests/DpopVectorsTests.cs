// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xunit;

namespace Permguard.Tests;

/// <summary>
/// The DPoP vectors of Permguard's contract, <c>contracts/vectors/dpop.json</c>, the copy
/// <c>scripts/check-contract.sh</c> proves to be the one of the commit PERMGUARD_CONTRACT pins, run whole: the keys
/// load as the client's proof keys with their RFC 7638 thumbprints, every thumbprint, <c>ath</c> and <c>htu</c> is
/// computed exactly, and for every proof the client builds the proof of the same key, request, token, <c>jti</c>,
/// <c>iat</c> and nonce. An accepted proof's header and claims are the vector's and its signature verifies with the
/// key's public JWK. A refused proof differs from the
/// client's at the member its check names, where the client decides that member. <c>htu.compare</c> is the Planes'
/// comparison, which the client never makes. The client signs only what it offers: an RSA key signs <c>PS256</c>, so the
/// <c>RS256</c> proof is asserted not produced, and .NET signs no Ed25519 (D-WP79-30), so the <c>EdDSA</c> key and its
/// proofs are asserted refused.
/// </summary>
public sealed class DpopVectorsTests
{
    private static readonly JsonNode Vectors = JsonNode.Parse(
        File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "contracts", "vectors", "dpop.json")))!;

    private static string Text(JsonNode? node) => node!.GetValue<string>();

    private static byte[] Bytes(JsonNode jwk, string name) => Base64Url.Decode(Text(jwk[name]));

    /// <summary><paramref name="bytes"/> as an unsigned big-endian integer of <paramref name="length"/> bytes.</summary>
    private static byte[] Padded(byte[] bytes, int length)
    {
        if (bytes.Length >= length) return bytes;
        var padded = new byte[length];
        bytes.CopyTo(padded, length - bytes.Length);
        return padded;
    }

    /// <summary>
    /// The vector key <paramref name="entry"/> as the client's proof key: its public JWK is the one the client writes
    /// from the key, never the vector's. None for Ed25519, which .NET does not sign with.
    /// </summary>
    private static ProofKey? Key(JsonNode entry)
    {
        var jwk = entry["private_jwk"]!;
        switch (Text(jwk["kty"]))
        {
            case "EC":
                var p256 = Text(jwk["crv"]) == "P-256";
                var size = p256 ? 32 : 48;
                return ProofKey.Of(ECDsa.Create(new ECParameters
                {
                    Curve = p256 ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP384,
                    D = Padded(Bytes(jwk, "d"), size),
                    Q = new ECPoint { X = Padded(Bytes(jwk, "x"), size), Y = Padded(Bytes(jwk, "y"), size) },
                }));
            case "RSA":
                var modulus = Bytes(jwk, "n");
                var half = (modulus.Length + 1) / 2;
                return ProofKey.Of(RSA.Create(new RSAParameters
                {
                    Modulus = modulus,
                    Exponent = Bytes(jwk, "e"),
                    D = Padded(Bytes(jwk, "d"), modulus.Length),
                    P = Padded(Bytes(jwk, "p"), half),
                    Q = Padded(Bytes(jwk, "q"), half),
                    DP = Padded(Bytes(jwk, "dp"), half),
                    DQ = Padded(Bytes(jwk, "dq"), half),
                    InverseQ = Padded(Bytes(jwk, "qi"), half),
                }));
            default:
                Assert.Equal("OKP", Text(jwk["kty"]));
                return null;
        }
    }

    /// <summary>The header and claims of <paramref name="proof"/>, its signature verified with <paramref name="jwk"/>.</summary>
    private static (JsonNode Header, JsonNode Claims) Verified(string proof, JsonNode jwk)
    {
        var parts = proof.Split('.');
        Assert.Equal(3, parts.Length);
        var header = JsonNode.Parse(Base64Url.Decode(parts[0]))!;
        var claims = JsonNode.Parse(Base64Url.Decode(parts[1]))!;
        var data = Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}");
        var signature = Base64Url.Decode(parts[2]);
        bool verified;
        switch (Text(header["alg"]))
        {
            case "ES256" or "ES384":
                var p256 = Text(jwk["crv"]) == "P-256";
                using (var key = ECDsa.Create(new ECParameters
                {
                    Curve = p256 ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP384,
                    Q = new ECPoint { X = Bytes(jwk, "x"), Y = Bytes(jwk, "y") },
                }))
                {
                    Assert.Equal(p256 ? "ES256" : "ES384", Text(header["alg"]));
                    verified = key.VerifyData(data, signature, p256 ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA384);
                }
                break;
            case "PS256" or "RS256":
                using (var key = RSA.Create(new RSAParameters { Modulus = Bytes(jwk, "n"), Exponent = Bytes(jwk, "e") }))
                {
                    verified = key.VerifyData(data, signature, HashAlgorithmName.SHA256,
                        Text(header["alg"]) == "RS256" ? RSASignaturePadding.Pkcs1 : RSASignaturePadding.Pss);
                }
                break;
            default:
                throw new InvalidOperationException($"no verifier for {header["alg"]}");
        }
        Assert.True(verified, $"the proof verifies with its key: {proof}");
        return (header, claims);
    }

    /// <summary>
    /// The URL the client calls for <paramref name="path"/> at <paramref name="publicUrl"/>: a gRPC method over
    /// <c>grpcs://</c>, the token endpoint at the Authority Plane's address, any other path at the Data Plane's
    /// HTTPS endpoint.
    /// </summary>
    private static string UrlOf(string publicUrl, string path)
    {
        if (path.StartsWith("/permguard.", StringComparison.Ordinal))
        {
            var endpoint = new Uri("grpcs" + publicUrl["https".Length..]);
            return GrpcTransport.UrlOf(GrpcTransport.ProofAddress(endpoint), path);
        }
        if (path == "/authority/v1/token") return TokenEndpoint.TokenUrl(new Uri(publicUrl));
        return HttpTransport.UrlOf(HttpTransport.BaseAddress(new Uri(publicUrl)), path);
    }

    private static string Ath(string token) => Base64Url.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(token)));

    [Fact]
    public void DpopVectorsKeysLoadAsProofKeysWithTheirThumbprints()
    {
        Assert.Equal(1, Vectors["version"]!.GetValue<int>());
        var algorithms = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var skipped = new List<string>();
        foreach (var entry in Vectors["keys"]!.AsArray())
        {
            Assert.True(entry!["test_key"]!.GetValue<bool>());
            var key = Key(entry);
            if (key is null)
            {
                // Not produced: the client refuses an Ed25519 certificate before it signs anything.
                Assert.Equal("EdDSA", Text(entry["alg"]));
                AssertEd25519Refused(entry);
                skipped.Add(Text(entry["alg"]));
                continue;
            }
            Assert.Equal(Text(entry["alg"]), key.Alg);
            Assert.True(JsonNode.DeepEquals(entry["public_jwk"], JsonNode.Parse(key.Jwk)), Text(entry["name"]));
            Assert.Equal(Text(entry["thumbprint"]), key.Jkt);
            algorithms[key.Alg] = algorithms.GetValueOrDefault(key.Alg) + 1;
        }
        Assert.Equal(new SortedDictionary<string, int>(StringComparer.Ordinal) { ["ES256"] = 1, ["ES384"] = 1, ["PS256"] = 1 },
            algorithms);
        Assert.Equal(new[] { "EdDSA" }, skipped);
    }

    [Fact]
    public void DpopVectorsThumbprintsAthAndHtuAreComputedExactly()
    {
        var thumbprints = Vectors["thumbprints"]!.AsArray();
        Assert.Equal(7, thumbprints.Count);
        foreach (var entry in thumbprints)
        {
            var expected = entry!["thumbprint"]?.GetValue<string>();
            Assert.Equal(expected, ProofKey.Thumbprint(entry["jwk"]!.ToJsonString()));
        }
        Assert.Null(ProofKey.Thumbprint(thumbprints.Single(entry => Text(entry!["name"]) == "symmetric_key")!["jwk"]!.ToJsonString()));

        var hashes = Vectors["ath"]!.AsArray();
        Assert.Equal(3, hashes.Count);
        foreach (var entry in hashes) Assert.Equal(Text(entry!["ath"]), Ath(Text(entry["access_token"])));

        var urls = Vectors["htu"]!["url_of"]!.AsArray();
        Assert.Equal(5, urls.Count);
        foreach (var entry in urls)
            Assert.Equal(Text(entry!["htu"]), UrlOf(Text(entry["public_url"]), Text(entry["path"])));
    }

    /// <summary>
    /// The member of a proof a refusal's check names; none for a check the builder does not decide (the clock's
    /// <c>iat</c>, the replica's <c>jti</c> cache).
    /// </summary>
    private static (bool Decided, JsonNode? Member) Checked(string check, JsonNode header, JsonNode claims) => check switch
    {
        "htm" or "htu" or "ath" or "jti" or "nonce" => (true, claims[check]),
        "typ" or "alg" or "jwk" => (true, header[check]),
        "nonce_type" => (true, claims["nonce"]),
        "private_key" => (true, header["jwk"]),
        _ => (false, null),
    };

    [Fact]
    public void DpopVectorsProofsAreTheOnesTheClientBuilds()
    {
        var keys = Vectors["keys"]!.AsArray().ToDictionary(entry => Text(entry!["name"]), entry => entry!);
        var now = Vectors["now"]!.GetValue<long>();
        var nonce = Text(Vectors["nonce"]);
        int accepted = 0, refused = 0, asserted = 0;
        var notProduced = new List<string>();
        var rs256 = new List<string>();
        var byAlgorithm = new SortedDictionary<string, int>(StringComparer.Ordinal);
        foreach (var vector in Vectors["proofs"]!.AsArray())
        {
            var name = Text(vector!["name"]);
            var entry = keys[Text(vector["key"])];
            var publicJwk = entry["public_jwk"]!;
            var alg = Text(vector["header"]!["alg"]);
            var key = Key(entry);
            if (key is null)
            {
                // Not produced: an Ed25519 certificate is refused before any proof is signed.
                AssertEd25519Refused(entry);
                notProduced.Add(name);
                continue;
            }
            var request = vector["request"]!;
            var url = UrlOf(Text(vector["public_url"]), Text(vector["path"]));
            Assert.Equal(Text(request["url"]), url);
            var token = vector["access_token"]?.GetValue<string>();
            Assert.Equal(Text(vector["plane"]) == "data-plane", token is not null);
            var claims = vector["claims"]!;
            var jti = claims["jti"]?.GetValue<string>() ?? "a-jti-of-the-client";
            var iat = claims["iat"] is { } given && given.GetValueKind() == JsonValueKind.Number
                ? given.GetValue<long>()
                : now;
            var built = key.ProofWithJti(jti, Text(request["method"]), url, token, nonce,
                DateTimeOffset.FromUnixTimeSeconds(iat));
            var (header, written) = Verified(built, publicJwk);
            Assert.Equal("dpop+jwt", Text(header["typ"]));
            Assert.True(JsonNode.DeepEquals(publicJwk, header["jwk"]), name);
            Assert.Equal(Text(entry["thumbprint"]), ProofKey.Thumbprint(header["jwk"]!.ToJsonString()));
            Assert.Equal(Text(request["method"]), Text(written["htm"]));
            Assert.Equal(Text(request["url"]), Text(written["htu"]));
            Assert.Equal(nonce, Text(written["nonce"]));
            Assert.Equal(token is null ? null : Ath(token), written["ath"]?.GetValue<string>());

            if (alg == "RS256")
            {
                // Not produced: the client offers no RS256, so the vector's RSA key signs PS256, never RS256.
                Assert.Equal("PS256", Text(header["alg"]));
                Assert.Equal("PS256", key.Alg);
                rs256.Add(name);
                continue;
            }

            var outcomes = vector["outcomes"]!.AsArray();
            var outcome = outcomes[0]!;
            if (outcome["accepted"]!.GetValue<bool>())
            {
                accepted++;
                byAlgorithm[alg] = byAlgorithm.GetValueOrDefault(alg) + 1;
                Assert.Equal(Text(entry["thumbprint"]), Text(outcome["jkt"]));
                if (vector["jkt"]?.GetValue<string>() is { } jkt) Assert.Equal(key.Jkt, jkt);
                Assert.True(JsonNode.DeepEquals(vector["header"], header), name);
                // The vector's own proof verifies with the key too, and decodes to its header.
                Assert.True(JsonNode.DeepEquals(vector["header"], Verified(Text(vector["proof"]), publicJwk).Header));
                if (Text(written["htu"]) == claims["htu"]?.GetValue<string>())
                {
                    Assert.True(JsonNode.DeepEquals(claims, written), name);
                }
                else
                {
                    // A client that sent the query, the fragment or another case: the client sends the URL it calls,
                    // which the Planes compare the same.
                    var sent = claims.DeepClone();
                    sent["htu"] = Text(request["url"]);
                    Assert.True(JsonNode.DeepEquals(sent, written), name);
                }
                // A replay: the client's next proof of the same request carries a new `jti`.
                if (outcomes.Count > 1)
                {
                    var at = DateTimeOffset.FromUnixTimeSeconds(iat);
                    var again = Verified(key.Proof(Text(request["method"]), url, token, nonce, at), publicJwk).Claims;
                    var next = Verified(key.Proof(Text(request["method"]), url, token, nonce, at), publicJwk).Claims;
                    Assert.NotEqual(Text(again["jti"]), Text(next["jti"]));
                    Assert.Equal("jti_replayed", Text(outcomes[1]!["check"]));
                    asserted++;
                }
            }
            else
            {
                refused++;
                var check = Text(outcome["check"]);
                if (check == "signature")
                {
                    // Altered after signing, or signed under another key type's algorithm: the client's proof is
                    // signed under its key's algorithm and verifies.
                    Assert.Equal(key.Alg, Text(header["alg"]));
                    asserted++;
                }
                else if (check == "jkt")
                {
                    // Proved with another key than the token's: the client proves the key it holds.
                    Assert.NotEqual(Text(entry["thumbprint"]), Text(vector["jkt"]));
                    Assert.Equal(Text(entry["thumbprint"]), key.Jkt);
                    asserted++;
                }
                else if (Checked(check, header, written) is (true, var member))
                {
                    var (_, theirs) = Checked(check, vector["header"]!, claims);
                    Assert.NotNull(member);
                    Assert.False(JsonNode.DeepEquals(member, theirs), $"{name}: the client writes {check} otherwise");
                    if (check == "private_key") Assert.Null(member!["d"]);
                    if (check == "nonce_type") Assert.Equal(JsonValueKind.String, member!.GetValueKind());
                    asserted++;
                }
                else if (check == "iat" && claims["iat"]!.GetValueKind() != JsonValueKind.Number)
                {
                    // An `iat` that is not a number: the client writes the time as one.
                    Assert.Equal(JsonValueKind.Number, written["iat"]!.GetValueKind());
                    asserted++;
                }
                else
                {
                    // An `iat` outside the window: the client's clock decides it, not the builder.
                    Assert.Equal("iat", check);
                }
            }
        }
        Assert.Equal((8, 25), (accepted, refused));
        // The replay, and every refusal run but the two of an `iat` outside the window.
        Assert.Equal(1 + 23, asserted);
        Assert.Equal(new SortedDictionary<string, int>(StringComparer.Ordinal)
        {
            ["ES256"] = 6,
            ["ES384"] = 1,
            ["PS256"] = 1,
        }, byAlgorithm);
        // Not produced: RS256, which the client does not offer, and Ed25519's proofs, two accepted and two refused.
        Assert.Equal(new[] { "rs256_grpc_accepted" }, rs256);
        Assert.Equal(new[]
        {
            "eddsa_grpc_accepted", "token_endpoint_grpc_accepted", "alg_of_another_key_type", "token_endpoint_no_nonce",
        }, notProduced);
    }

    /// <summary>
    /// The certificate of the DPoP vectors' Ed25519 key, <c>CN=orders</c> with the URI SAN
    /// <c>permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders</c>, self-signed by
    /// that key, valid from 2026 to 2126: <c>openssl req -x509 -new -key &lt;the vector's PKCS#8&gt; -subj /CN=orders
    /// -addext subjectAltName=URI:… -not_before 20260101000000Z -not_after 21260101000000Z</c>.
    /// </summary>
    private const string Ed25519VectorCertificate = """
        -----BEGIN CERTIFICATE-----
        MIIBfjCCATCgAwIBAgIUdNXAbX7mEP/ZklPQtDa1BmI/H8AwBQYDK2VwMBExDzAN
        BgNVBAMMBm9yZGVyczAgFw0yNjAxMDEwMDAwMDBaGA8yMTI2MDEwMTAwMDAwMFow
        ETEPMA0GA1UEAwwGb3JkZXJzMCowBQYDK2VwAyEA11qYAYKxCrfVS/7TyWQHOg7h
        cvPapiMlrwIaaPcHURqjgZcwgZQwHQYDVR0OBBYEFFsnqlWJF5dw5HV1sWKh3tl7
        i/xtMA8GA1UdEwEB/wQFMAMBAf8wYgYDVR0RBFswWYZXcGVybWd1YXJkOi8vYWNt
        ZS5jb20vZ2xvYmFsL2V1LXdlc3QtMS9wbGF0Zm9ybS9pZGVudGl0eS1wb29sL2Rl
        ZmF1bHQvYXBwbGljYXRpb24vb3JkZXJzMAUGAytlcANBAObGcmoGiFG+d8Ald+Cc
        7UrssKCHIO9XuC3GO3rbn4/PUAlgm31aqxm9d1+w2eEGNrnuyAOS5fad5Gzh9i2O
        yw4=
        -----END CERTIFICATE-----
        """;

    /// <summary>
    /// The Ed25519 vector key <paramref name="entry"/> as a credential's certificate, issued by a test authority:
    /// the client refuses it as a usage error naming Ed25519, before any proof is signed.
    /// </summary>
    private static void AssertEd25519Refused(JsonNode entry)
    {
        var jwk = entry["private_jwk"]!;
        Assert.Equal("Ed25519", Text(jwk["crv"]));
        // The vector key's certificate, self-signed by that key and naming the same URI SAN, made with OpenSSL: .NET
        // cannot encode an Ed25519 public key on Windows, whose algorithm takes no parameters (RFC 8410), so the
        // certificate is written here rather than built by CertificateRequest. It is the vector's key, checked below.
        using var certificate = X509Certificate2.CreateFromPem(Ed25519VectorCertificate);
        Assert.Equal(Bytes(jwk, "x"), certificate.PublicKey.EncodedKeyValue.RawData);
        // RFC 8410's PKCS#8 of an Ed25519 key: its algorithm, then the 32-byte seed.
        var pkcs8 = Convert.FromHexString("302e020100300506032b657004220420").Concat(Bytes(jwk, "d")).ToArray();
        var refusal = Assert.Throws<Refusal>(() => CredentialCertificate.FromPem(Ed25519VectorCertificate,
            PemEncoding.WriteString("PRIVATE KEY", pkcs8), "the eddsa vector"));
        Assert.Equal(("validation", Codes.Usage), (refusal.ErrorClass, refusal.Code));
        Assert.Contains("Ed25519, which .NET does not sign with", refusal.Message);
    }
}
