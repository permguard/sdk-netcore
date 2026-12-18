// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using Xunit;
using PdpAction = Permguard.Action;
using PdpClient = Permguard.Client;

namespace Permguard.Tests;

/// <summary>
/// The credentials and tokens of the SDKs (<c>req1-iam-community.md</c> SDKs, Token profiles, Accept or refuse, What a
/// Plane checks), against a fake Platform, Authority and Data Plane that check what a real one checks.
/// </summary>
public sealed class CredentialTests : IDisposable
{
    private const string Developer = "permguard://localhost/global/local/authority-plane/tenants/application/identity/developer";
    private readonly TestPki pki = new();

    public void Dispose() => pki.Dispose();

    private static EvaluateRequest Ask() => new("e2e", "policies")
    {
        Subject = new Entity("User", "alice"),
        Resource = new Entity("Document", "d"),
        Action = new PdpAction("read"),
    };

    private PdpClient ClientOf(FakePermguard fake, string scheme, Credentials credentials, bool expect = false) =>
        new($"{scheme}://127.0.0.1:{fake.Data}", new ClientOptions
        {
            Resource = FakePermguard.Resource,
            Credentials = credentials,
            PlatformEndpoint = fake.Platform,
            CaFile = pki.CaFile,
            ExpectIdentifier = expect,
            Timeout = TimeSpan.FromSeconds(20),
        });

    private string SecretKeyFile(string accessKey = "pgak_orders")
    {
        var path = Path.Combine(pki.Directory, "orders.key");
        File.WriteAllText(path, $"access_key: {accessKey}\nsecret_key: pgsk_not-a-real-secret\n");
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        return path;
    }

    private static string X5t(string certificateFile) =>
        Base64Url.Encode(SHA256.HashData(X509Certificate2.CreateFromPem(File.ReadAllText(certificateFile)).RawData));

    /// <summary>An access key's token is a bearer for the resource the caller names, sent as `Bearer` on TLS.</summary>
    [Fact]
    public async Task AnAccessKeyAsksABearerTokenForTheResourceAndSendsIt()
    {
        await using var fake = await FakePermguard.StartAsync(pki, mtls: false);
        var credentials = Credentials.FromSecretKeyFile(SecretKeyFile());
        foreach (var scheme in new[] { "https", "grpcs" })
        {
            await using var client = ClientOf(fake, scheme, credentials);
            Assert.True((await client.EvaluateAsync(Ask())).Decision);
            Assert.True((await client.EvaluateAsync(Ask())).Decision);
        }
        var ask = Assert.Single(fake.Asks.Distinct());
        Assert.Equal(new TokenAsk(null, FakePermguard.Resource, "pgak_orders", null, null, null), ask);
        Assert.Equal(4, fake.Calls.Count);
        Assert.All(fake.Calls, call =>
        {
            Assert.Equal("Bearer", call.Scheme);
            Assert.Equal(FakePermguard.Resource, call.Claims!["aud"]!.GetValue<string>());
            Assert.Null(call.Claims["cnf"]);
        });
    }

    /// <summary>
    /// A certificate toward a TLS listener: the client shows it at `/token` with its identifier as `client_id` and a
    /// DPoP proof of its key, holds the `DPoP` token bound to that key (`cnf.jkt`), and proves the key on every call
    /// with the listener's nonce, signing again once when refused `use_dpop_nonce`.
    /// </summary>
    [Fact]
    public async Task ACertificateTowardATlsListenerTakesADpopTokenAndProvesItsKeyOnEveryCall()
    {
        await using var fake = await FakePermguard.StartAsync(pki, mtls: false);
        var (certificate, key) = pki.Attestation("developer", [Developer]);
        var credentials = Credentials.FromFiles(certificate, key);
        foreach (var scheme in new[] { "https", "grpcs" })
        {
            await using var client = ClientOf(fake, scheme, credentials);
            Assert.True((await client.EvaluateAsync(Ask())).Decision);
            Assert.True((await client.EvaluateAsync(Ask())).Decision);
        }
        var ask = Assert.Single(fake.Asks.Distinct());
        Assert.Equal((Developer, FakePermguard.Resource, X5t(certificate)), (ask.ClientId, ask.Resource, ask.CertificateX5t));
        Assert.NotNull(ask.ProofJkt);
        Assert.Equal(4, fake.Calls.Count);
        Assert.All(fake.Calls, call =>
        {
            Assert.Equal(("DPoP", ask.ProofJkt, "n-1"), (call.Scheme, call.ProofJkt, call.ProofNonce));
            Assert.Null(call.CertificateX5t);
        });
    }

    /// <summary>
    /// A certificate toward an mTLS listener: the token is bound to the certificate (`cnf.x5t#S256`), asked without a
    /// proof, and sent as `Bearer` on a connection that shows that certificate.
    /// </summary>
    [Fact]
    public async Task ACertificateTowardAnMtlsListenerTakesACertificateBoundToken()
    {
        await using var fake = await FakePermguard.StartAsync(pki, mtls: true);
        var (certificate, key) = pki.Attestation("developer", [Developer], rsa: true);
        var credentials = Credentials.FromFiles(certificate, key);
        foreach (var scheme in new[] { "https", "grpcs" })
        {
            await using var client = ClientOf(fake, scheme, credentials);
            Assert.True((await client.EvaluateAsync(Ask())).Decision);
        }
        var ask = Assert.Single(fake.Asks.Distinct());
        Assert.Equal(new TokenAsk(Developer, FakePermguard.Resource, null, null, null, X5t(certificate)), ask);
        Assert.All(fake.Calls, call =>
        {
            Assert.Equal(("Bearer", X5t(certificate)), (call.Scheme, call.CertificateX5t));
            Assert.Equal(X5t(certificate), call.Claims!["cnf"]!["x5t#S256"]!.GetValue<string>());
        });
    }

    /// <summary>
    /// SEC-004, SEC-017: a token is held only when it is the one asked, of the profile asked, bound to the key or the
    /// certificate asked, for the resource asked and from the issuer the Platform Plane publishes; anything else is
    /// refused `unauthenticated` and never sent.
    /// </summary>
    [Fact]
    public async Task Sec004ATokenIsHeldOnlyWhenItIsTheOneAsked()
    {
        await using var fake = await FakePermguard.StartAsync(pki, mtls: false);
        var (certificate, key) = pki.Attestation("developer", [Developer]);
        var credentials = Credentials.FromFiles(certificate, key);
        var tampers = new (string Why, Action<JsonObject>? Tamper, string? Type)[]
        {
            ("another destination", claims => claims["aud"] = "permguard://localhost/global/local/data-plane/dp-02", null),
            ("another issuer", claims => claims["iss"] = "https://elsewhere:8443", null),
            ("another key", claims => claims["cnf"] = new JsonObject { ["jkt"] = "another" }, null),
            ("a bearer where a DPoP one was asked", claims => claims.Remove("cnf"), null),
            ("both confirmations", claims => claims["cnf"]!["x5t#S256"] = X5t(certificate), null),
            ("another type", null, "Bearer"),
        };
        foreach (var (why, tamper, type) in tampers)
        {
            (fake.Tamper, fake.TokenType) = (tamper, type);
            await using var client = ClientOf(fake, "https", credentials);
            var refusal = await Assert.ThrowsAsync<Refusal>(() => client.EvaluateAsync(Ask()));
            Assert.Equal((why, "authorization", Codes.Unauthenticated), (why, refusal.ErrorClass, refusal.Code));
        }
        Assert.Empty(fake.Calls);
    }

    /// <summary>
    /// After the token: a token is renewed at the source when a third of its lifetime is left; while the Authority
    /// Plane cannot give another, the one held serves until it ends.
    /// </summary>
    [Fact]
    public async Task ATokenIsRenewedWhenAThirdOfItsLifetimeIsLeftAndServesWhileTheAuthorityPlaneIsDown()
    {
        await using var fake = await FakePermguard.StartAsync(pki, mtls: false);
        fake.Lifetime = 9;
        await using var client = ClientOf(fake, "https", Credentials.FromSecretKeyFile(SecretKeyFile()));
        await client.EvaluateAsync(Ask());
        await client.EvaluateAsync(Ask());
        Assert.Single(fake.Asks);
        await Task.Delay(TimeSpan.FromSeconds(6.5));
        fake.AuthorityDown = true;
        Assert.True((await client.EvaluateAsync(Ask())).Decision);
        Assert.Single(fake.Asks);
        fake.AuthorityDown = false;
        await client.EvaluateAsync(Ask());
        Assert.Equal(2, fake.Asks.Count);
        Assert.Equal(2, fake.Calls.Select(call => call.Claims!["jti"]!.GetValue<string>()).Distinct().Count());
    }

    /// <summary>
    /// SEC-020: a certificate replaced on disk is the one the next connection shows, with a new token bound to it: a
    /// certificate, its token and the connection that shows them rotate together.
    /// </summary>
    [Fact]
    public async Task Sec020ACertificateItsTokenAndItsConnectionRotateTogether()
    {
        await using var fake = await FakePermguard.StartAsync(pki, mtls: true);
        var (certificate, key) = pki.Attestation("developer", [Developer]);
        await using var client = ClientOf(fake, "grpcs", Credentials.FromFiles(certificate, key));
        await client.EvaluateAsync(Ask());
        var first = X5t(certificate);
        await Task.Delay(TimeSpan.FromMilliseconds(20));
        pki.Attestation("developer", [Developer]);
        var second = X5t(certificate);
        Assert.NotEqual(first, second);
        await client.EvaluateAsync(Ask());
        Assert.Equal(new[] { first, second }, fake.Asks.Select(ask => ask.CertificateX5t));
        Assert.Equal(new[] { first, second }, fake.Calls.Select(call => call.CertificateX5t));
    }

    /// <summary>What a Plane checks: on `use_dpop_nonce` the client signs again once; a second refusal is the answer, never a loop.</summary>
    [Fact]
    public async Task ASecondUseDpopNonceRefusalIsReturnedNeverRetriedAgain()
    {
        await using var fake = await FakePermguard.StartAsync(pki, mtls: false);
        fake.AlwaysNewNonce = true;
        var (certificate, key) = pki.Attestation("developer", [Developer]);
        foreach (var scheme in new[] { "https", "grpcs" })
        {
            await using var client = ClientOf(fake, scheme, Credentials.FromFiles(certificate, key));
            var refusal = await Assert.ThrowsAsync<Refusal>(() => client.EvaluateAsync(Ask()));
            Assert.Equal(Codes.UseDpopNonce, refusal.Code);
        }
        Assert.Empty(fake.Calls);
    }

    /// <summary>
    /// D-269: where the Authority Plane binds every token, as under `regulated`, a bearer ask is refused
    /// `invalid_dpop_proof`; the access key binds a key of its own and sends `DPoP` tokens with its proofs.
    /// </summary>
    [Fact]
    public async Task AnAccessKeyBindsAKeyOfItsOwnWhenTheAuthorityPlaneRequiresIt()
    {
        await using var fake = await FakePermguard.StartAsync(pki, mtls: false);
        fake.BearerNeedsProof = true;
        fake.TokenNeedsNonce = true;
        await using var client = ClientOf(fake, "https", Credentials.FromSecretKeyFile(SecretKeyFile()));
        Assert.True((await client.EvaluateAsync(Ask())).Decision);
        Assert.Equal(new string?[] { null, "n-1" }, fake.Asks.Select(ask => ask.ProofNonce));
        var bound = fake.Asks.Last();
        Assert.NotNull(bound.ProofJkt);
        var call = Assert.Single(fake.Calls);
        Assert.Equal(("DPoP", bound.ProofJkt), (call.Scheme, call.ProofJkt));
    }

    /// <summary>
    /// Expect identifier: the Data Plane must show the identifier the caller named as its URI SAN; one that shows
    /// another is never reached.
    /// </summary>
    [Fact]
    public async Task ExpectIdentifierRefusesAServerThatShowsAnotherIdentifier()
    {
        var credentials = Credentials.FromSecretKeyFile(SecretKeyFile());
        await using (var fake = await FakePermguard.StartAsync(pki, mtls: false, FakePermguard.Resource))
        {
            await using var client = ClientOf(fake, "https", credentials, expect: true);
            Assert.True((await client.EvaluateAsync(Ask())).Decision);
        }
        await using (var fake = await FakePermguard.StartAsync(pki, mtls: false, "permguard://localhost/global/local/data-plane/dp-02"))
        {
            foreach (var scheme in new[] { "https", "grpcs" })
            {
                await using var client = ClientOf(fake, scheme, credentials, expect: true);
                var refusal = await Assert.ThrowsAsync<Refusal>(() => client.EvaluateAsync(Ask()));
                Assert.Equal((Refusal.Conflict, Codes.IdentityMismatch), (refusal.ErrorClass, refusal.Code));
            }
            Assert.Empty(fake.Calls);
        }
    }

    /// <summary>
    /// An access key or a given token toward a listener that asks for a client certificate is refused
    /// <c>tls_client_certificate_required</c>, as in every Permguard SDK, before anything is sent.
    /// </summary>
    [Fact]
    public async Task AnAccessKeyOrATokenTowardAnMtlsListenerIsRefusedBeforeAnythingIsSent()
    {
        await using var fake = await FakePermguard.StartAsync(pki, mtls: true);
        var given = $"{Base64Url.Encode("""{"alg":"EdDSA","typ":"at+jwt"}"""u8)}.{Base64Url.Encode(Encoding.UTF8.GetBytes($$"""{"aud":"{{FakePermguard.Resource}}"}"""))}.c2ln";
        foreach (var credentials in new[] { Credentials.FromSecretKeyFile(SecretKeyFile()), Credentials.FromToken(given) })
        {
            foreach (var scheme in new[] { "https", "grpcs" })
            {
                await using var client = ClientOf(fake, scheme, credentials);
                var refusal = await Assert.ThrowsAsync<Refusal>(() => client.EvaluateAsync(Ask()));
                Assert.Equal(("validation", Codes.TlsClientCertificateRequired), (refusal.ErrorClass, refusal.Code));
            }
        }
        Assert.Empty(fake.Calls);
    }

    /// <summary>A token given is sent as it is, a bearer; one bound to a key, or for another destination, is refused.</summary>
    [Fact]
    public async Task ATokenGivenIsABearerForItsDestination()
    {
        await using var fake = await FakePermguard.StartAsync(pki, mtls: false);
        string Token(string claims) =>
            $"{Base64Url.Encode("""{"alg":"EdDSA","typ":"at+jwt"}"""u8)}.{Base64Url.Encode(Encoding.UTF8.GetBytes(claims))}.c2ln";
        var given = Token($$"""{"aud":"{{FakePermguard.Resource}}","jti":"given"}""");
        await using (var client = ClientOf(fake, "grpcs", Credentials.FromToken(given)))
        {
            Assert.True((await client.EvaluateAsync(Ask())).Decision);
        }
        Assert.Equal(("Bearer", "given"), (fake.Calls.Single().Scheme, fake.Calls.Single().Claims!["jti"]!.GetValue<string>()));
        Assert.Empty(fake.Asks);
        Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() => Credentials.FromToken(Token("""{"cnf":{"jkt":"k"}}"""))).Code);
        Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() =>
            ClientOf(fake, "https", Credentials.FromToken(Token("""{"aud":"permguard://localhost/global/local/data-plane/dp-02"}""")))).Code);
        // A bearer for one Data Plane: an access token, and the resource required to check its audience.
        var untyped = $"{Base64Url.Encode("""{"alg":"EdDSA","typ":"JWT"}"""u8)}.{Base64Url.Encode(Encoding.UTF8.GetBytes($$"""{"aud":"{{FakePermguard.Resource}}"}"""))}.c2ln";
        foreach (var refused in new[] { untyped, "opaque-token" })
        {
            Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() => ClientOf(fake, "https", Credentials.FromToken(refused))).Code);
        }
        Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() => new PdpClient($"https://127.0.0.1:{fake.Data}",
            new ClientOptions { Credentials = Credentials.FromToken(given), CaFile = pki.CaFile })).Code);
    }

    /// <summary>
    /// Attestation, 1. Create the CA (D-1141): a CA file holding an authority that constrains URI names, permitted or
    /// excluded, is refused before any connection, naming the file and the DNS form; a CA constrained to DNS names is
    /// trusted as any other, and a call goes through it.
    /// </summary>
    [Fact]
    public async Task ACaFileThatConstrainsUriNamesIsRefused()
    {
        foreach (var list in new[] { 0, 1 })
        {
            using var constrained = new TestPki(NameConstraints(list, 6, "acme.com"));
            var refusal = Assert.Throws<Refusal>(() => new PdpClient("https://localhost:7443",
                new ClientOptions { CaFile = constrained.CaFile }));
            Assert.Equal(Codes.Usage, refusal.Code);
            foreach (var says in new[] { constrained.CaFile, "constrains URI names", "DNS:<domain>" })
                Assert.Contains(says, refusal.Message);
        }
        // The listener's certificate names `localhost`, inside the DNS subtree, and the data plane's identifier as its
        // URI SAN, which a DNS subtree leaves alone: proved with ExpectIdentifier.
        using var dns = new TestPki(NameConstraints(0, 2, "localhost"));
        await using var fake = await FakePermguard.StartAsync(dns, mtls: false, serverUri: FakePermguard.Resource);
        var given = $"{Base64Url.Encode("""{"alg":"EdDSA","typ":"at+jwt"}"""u8)}.{Base64Url.Encode(Encoding.UTF8.GetBytes($$"""{"aud":"{{FakePermguard.Resource}}"}"""))}.c2ln";
        await using var client = new PdpClient($"https://localhost:{fake.Data}", new ClientOptions
        {
            Resource = FakePermguard.Resource,
            Credentials = Credentials.FromToken(given),
            CaFile = dns.CaFile,
            ExpectIdentifier = true,
            Timeout = TimeSpan.FromSeconds(20),
        });
        Assert.True((await client.EvaluateAsync(Ask())).Decision);
    }

    /// <summary>The DER of a NameConstraints with one subtree, permitted (list 0) or excluded (list 1), of the GeneralName tag given.</summary>
    private static byte[] NameConstraints(int list, int name, string value)
    {
        var writer = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);
        using (writer.PushSequence())
        using (writer.PushSequence(new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, list, true)))
        using (writer.PushSequence())
        {
            writer.WriteCharacterString(System.Formats.Asn1.UniversalTagNumber.IA5String, value,
                new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, name));
        }
        return writer.Encode();
    }

    /// <summary>SPIFFE: the SVID the Workload API gives is the credential, its SPIFFE ID the `client_id`, the one named when it gives several.</summary>
    [Fact]
    public async Task AnSvidFromTheWorkloadApiIsTheCredential()
    {
        const string checkout = "spiffe://localhost/ns/checkout/sa/checkout";
        const string other = "spiffe://localhost/ns/checkout/sa/other";
        await using var fake = await FakePermguard.StartAsync(pki, mtls: true);
        await using var agent = await FakeWorkloadApi.StartAsync();
        FakeWorkloadApi.Svids.Clear();
        var (chain, key) = pki.Svid(checkout);
        FakeWorkloadApi.Svids.Add((checkout, chain, key));
        await using (var client = ClientOf(fake, "https", Credentials.FromSpiffe(agent.Socket)))
        {
            Assert.True((await client.EvaluateAsync(Ask())).Decision);
        }
        var x5t = Base64Url.Encode(SHA256.HashData(new X509Certificate2(chain[..^pki.Ca.RawData.Length]).RawData));
        Assert.Equal(new TokenAsk(checkout, FakePermguard.Resource, null, null, null, x5t), fake.Asks.Single());
        Assert.Equal(x5t, fake.Calls.Single().CertificateX5t);

        var (otherChain, otherKey) = pki.Svid(other);
        FakeWorkloadApi.Svids.Add((other, otherChain, otherKey));
        await using (var client = ClientOf(fake, "https", Credentials.FromSpiffe(agent.Socket)))
        {
            var refusal = await Assert.ThrowsAsync<Refusal>(() => client.EvaluateAsync(Ask()));
            Assert.Equal(Codes.Usage, refusal.Code);
        }
        await using (var client = ClientOf(fake, "https", Credentials.FromSpiffe(agent.Socket, other)))
        {
            Assert.True((await client.EvaluateAsync(Ask())).Decision);
        }
        Assert.Equal(other, fake.Asks.Last().ClientId);
        Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() => Credentials.FromSpiffe("/run/agent.sock")).Code);
        Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() => Credentials.FromSpiffe(agent.Socket, "spiffe://localhost")).Code);
    }

    /// <summary>The environment names one credential: none, two, or a certificate without its key is refused `usage`.</summary>
    [Fact]
    public void FromEnvTakesTheOneCredentialTheEnvironmentNames()
    {
        var (certificate, key) = pki.Attestation("developer", [Developer]);
        var secret = SecretKeyFile();
        Credentials Of(params (string, string)[] variables) =>
            Credentials.FromVariables(name => variables.FirstOrDefault(variable => variable.Item1 == name).Item2);
        Assert.IsType<AccessKeyCredentials>(Of((Credentials.SecretKeyFileVariable, secret)));
        Assert.IsType<AttestationCredentials>(Of((Credentials.CertificateFileVariable, certificate), (Credentials.KeyFileVariable, key)));
        Assert.IsType<AttestationCredentials>(Of((Credentials.SpiffeSocketVariable, "unix:///run/spire/agent.sock")));
        foreach (var refused in new[]
                 {
                     Array.Empty<(string, string)>(),
                     [(Credentials.SecretKeyFileVariable, secret), (Credentials.CertificateFileVariable, certificate), (Credentials.KeyFileVariable, key)],
                     [(Credentials.SecretKeyFileVariable, secret), (Credentials.SpiffeSocketVariable, "unix:///run/spire/agent.sock")],
                     [(Credentials.CertificateFileVariable, certificate)],
                 })
        {
            Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() => Of(refused)).Code);
        }
    }

    /// <summary>
    /// The key is the identity: an attestation holds exactly one URI SAN, a workload identifier in canonical form,
    /// and the key of its certificate; a private key or a secret key others may read is refused.
    /// </summary>
    [Fact]
    public void CredentialFilesAreCheckedBeforeAnythingIsSent()
    {
        var (two, twoKey) = pki.Attestation("two", [Developer, "permguard://localhost/global/local/application/orders"]);
        Assert.Contains("2 URI SANs", Assert.Throws<Refusal>(() => Credentials.FromFiles(two, twoKey)).Detail);
        var (spiffe, spiffeKey) = pki.Attestation("spiffe", ["spiffe://localhost/ns/x/sa/y"]);
        Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() => Credentials.FromFiles(spiffe, spiffeKey)).Code);
        var (mine, _) = pki.Attestation("mine", [Developer]);
        var (_, theirs) = pki.Attestation("theirs", [Developer]);
        Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() => Credentials.FromFiles(mine, theirs)).Code);
        var secret = SecretKeyFile();
        File.WriteAllText(secret, "secret_key: pgsk_alone\n");
        Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() => Credentials.FromSecretKeyFile(secret)).Code);
        if (OperatingSystem.IsWindows()) return;
        var (open, openKey) = pki.Attestation("open", [Developer]);
        File.SetUnixFileMode(openKey, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.OtherRead);
        Assert.Contains("chmod 600", Assert.Throws<Refusal>(() => Credentials.FromFiles(open, openKey)).Detail);
        var readable = SecretKeyFile();
        File.SetUnixFileMode(readable, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.OtherRead);
        Assert.Contains("chmod 600", Assert.Throws<Refusal>(() => Credentials.FromSecretKeyFile(readable)).Detail);
        // The CLI's rule and words: the group is judged too, and the reader's own file is named, not linked to.
        File.SetUnixFileMode(readable, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead);
        Assert.Equal($"the secret key file {readable}: may be read by others than its owner: chmod 600 it",
            Assert.Throws<Refusal>(() => Credentials.FromSecretKeyFile(readable)).Detail);
        File.SetUnixFileMode(readable, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        var linked = Path.Combine(pki.Directory, "linked.key");
        File.CreateSymbolicLink(linked, readable);
        Assert.Contains("is a link: name the file itself",
            Assert.Throws<Refusal>(() => Credentials.FromSecretKeyFile(linked)).Detail);
        Assert.NotNull(Credentials.FromSecretKeyFile(readable));
        Assert.Null(CredentialFiles.SecretFileRefusal(0, 0b100_100_000, 1000, linked: true));
        Assert.NotNull(CredentialFiles.SecretFileRefusal(0, 0b100_110_000, 1000, linked: false));
        Assert.Equal("belongs to another user", CredentialFiles.SecretFileRefusal(1001, 0b100_000_000, 1000, false));
    }

    /// <summary>
    /// ARCH-004: a proof is signed with every key a Plane accepts, EC P-256 and P-384 and RSA, its `jwk` the
    /// certificate's public key and `cnf.jkt` its RFC 7638 thumbprint.
    /// </summary>
    [Fact]
    public void Arch004ProofsAreSignedWithEveryKeyAPlaneAccepts()
    {
        // RFC 7638, section 3.1.
        Assert.Equal("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", ProofKey.Thumbprint(
            """{"e":"AQAB","kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"}"""));
        var cases = new (string Name, ECCurve? Curve, bool Rsa)[]
        {
            ("p256", ECCurve.NamedCurves.nistP256, false),
            ("p384", ECCurve.NamedCurves.nistP384, false),
            ("rsa", null, true),
        };
        foreach (var (name, curve, rsa) in cases)
        {
            var (certificate, key) = pki.Attestation(name, [Developer], curve, rsa);
            var attested = Attested.FromPem(File.ReadAllText(certificate), File.ReadAllText(key), certificate);
            const string url = "https://dp-01.billing.acme.internal:7443/permguard.data.v1.PolicyDecisionPoint/Evaluate";
            var proof = attested.ProofKey.Proof("POST", url + "?query", "the.token.x", "n-7", DateTimeOffset.UtcNow);
            Assert.Equal((attested.ProofKey.Jkt, "n-7"), Proofs.Verify(proof, "POST", url, "the.token.x"));
        }
    }

    /// <summary>A credential goes only where it can be used: over TLS, toward the Data Plane the caller names.</summary>
    [Fact]
    public void CredentialsAreRefusedWhereTheyCannotBeUsed()
    {
        var credentials = Credentials.FromSecretKeyFile(SecretKeyFile());
        ClientOptions Options(string? resource = FakePermguard.Resource) => new()
        {
            Resource = resource,
            Credentials = credentials,
            PlatformEndpoint = "https://localhost:11443",
        };
        Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() => new PdpClient("http://127.0.0.1:7443", Options())).Code);
        Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() => new PdpClient("grpc://127.0.0.1:7443", Options())).Code);
        Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() => new PdpClient("https://127.0.0.1:7443", Options(null))).Code);
        Assert.Equal(Codes.InvalidArgument, Assert.Throws<Refusal>(() =>
            new PdpClient("https://127.0.0.1:7443", Options("permguard://localhost/global/local/control-plane/local"))).Code);
        Assert.Equal(Codes.InvalidArgument, Assert.Throws<Refusal>(() =>
            new PdpClient("https://127.0.0.1:7443", Options("permguard://localhost/global/local/data-plane/DP"))).Code);
        Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() => new PdpClient("https://127.0.0.1:7443", new ClientOptions
        {
            Headers = new Dictionary<string, string> { ["Authorization"] = "Bearer x" },
        })).Code);
        Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() => new PdpClient("https://127.0.0.1:7443", new ClientOptions
        {
            Resource = FakePermguard.Resource,
            Credentials = credentials,
            PlatformEndpoint = "http://localhost:11443",
        })).Code);
        // The client makes every connection itself: a gRPC handler of the caller's is refused.
        Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() => new PdpClient("grpcs://127.0.0.1:7443", new ClientOptions
        {
            GrpcChannelOptions = new Grpc.Net.Client.GrpcChannelOptions { HttpHandler = new SocketsHttpHandler() },
        })).Code);
    }

    /// <summary>
    /// Platform Plane: its document names the Authority Plane and its issuer; a document of another version, or
    /// naming an Authority Plane of another org or partition, is refused; another Authority Plane on a refresh is
    /// another installation and is never followed.
    /// </summary>
    [Fact]
    public async Task ThePlatformPlaneOfAnotherInstallationIsNeverFollowed()
    {
        static byte[] Document(int version, string authority, string url) => Encoding.UTF8.GetBytes(
            $$$"""{"version":{{{version}}},"platform":"permguard://acme.com/global/eu-west-1/platform-plane","org":"acme.com","partition":"global","authority":{"identifier":"{{{authority}}}","url":"{{{url}}}","issuer":"{{{url}}}"}}""");
        Assert.NotNull(PlatformPlane.Parse(Document(1, "permguard://acme.com/global/eu-west-1/authority-plane", "https://ap.acme.com:8443")));
        Assert.Null(PlatformPlane.Parse(Document(2, "permguard://acme.com/global/eu-west-1/authority-plane", "https://ap.acme.com:8443")));
        Assert.Null(PlatformPlane.Parse(Document(1, "permguard://pluto.com/global/eu-west-1/authority-plane", "https://ap.acme.com:8443")));
        Assert.Null(PlatformPlane.Parse(Document(1, "permguard://acme.com/global/eu-west-1/control-plane/billing", "https://ap.acme.com:8443")));
        Assert.Null(PlatformPlane.Parse(Document(1, "permguard://acme.com/global/eu-west-1/authority-plane", "http://ap.acme.com:8443")));

        await using var fake = await FakePermguard.StartAsync(pki, mtls: false);
        var platform = new PlatformPlane(fake.Platform, new TlsTrust(pki.CaFile), TimeSpan.Zero);
        var first = await platform.RecordAsync(CancellationToken.None);
        Assert.Equal((FakePermguard.AuthorityIdentifier, fake.Issuer), (first.Authority.ToString(), first.Issuer));
        fake.DocumentAuthority = "permguard://localhost/global/other/authority-plane";
        Assert.Same(first, await platform.RecordAsync(CancellationToken.None));
    }
}
