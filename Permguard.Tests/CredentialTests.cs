// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using Xunit;
using PdpAction = Permguard.Action;
using PdpClient = Permguard.Client;

namespace Permguard.Tests;

/// <summary>
/// The credential and tokens of the SDKs (<c>req1-iam-community.md</c> SDKs, Token profiles, Accept or refuse, What a
/// Plane checks), against a fake Platform, Authority and Data Plane that check what a real one checks: each built-in
/// credential, and an extension implementing the abstraction.
/// </summary>
public sealed class CredentialTests : IDisposable
{
    private const string Developer = "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/developer";
    private readonly TestPki pki = new();

    public void Dispose() => pki.Dispose();

    private static EvaluateRequest Ask() => new("e2e", "policies")
    {
        Subject = new Entity("User", "alice"),
        Resource = new Entity("Document", "d"),
        Action = new PdpAction("read"),
    };

    private PdpClient ClientOf(FakePermguard fake, string scheme, ICredential credential, bool expect = false) =>
        new($"{scheme}://127.0.0.1:{fake.Data}", new ClientOptions
        {
            Resource = FakePermguard.Resource,
            Credential = credential,
            PlatformEndpoint = fake.Platform,
            CaFile = pki.CaFile,
            ExpectIdentifier = expect,
            Timeout = TimeSpan.FromSeconds(20),
        });

    /// <summary>A file holding <paramref name="jwt"/>, readable by its owner alone.</summary>
    private string JwtFile(string jwt)
    {
        var path = Path.Combine(pki.Directory, "billing.jwt");
        File.WriteAllText(path, jwt + "\n");
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        return path;
    }

    /// <summary>A JWT of an issuer, its signature a placeholder: the Authority Plane checks it, never the client.</summary>
    private static string IssuerJwt(string jti) =>
        $"{Base64Url.Encode("""{"alg":"ES256","kid":"k1"}"""u8)}.{Base64Url.Encode(Encoding.UTF8.GetBytes($$"""{"iss":"https://issuer.example","sub":"pipeline/billing","aud":"permguard","jti":"{{jti}}"}"""))}.c2ln";

    /// <summary>An access token for the resource, bound by <paramref name="cnf"/>, expiring <paramref name="seconds"/> from now.</summary>
    private static string AccessToken(string cnf, long seconds, string resource = FakePermguard.Resource) =>
        $"{Base64Url.Encode("""{"alg":"EdDSA","typ":"at+jwt"}"""u8)}.{Base64Url.Encode(Encoding.UTF8.GetBytes($$"""{"aud":"{{resource}}","jti":"given","exp":{{DateTimeOffset.UtcNow.ToUnixTimeSeconds() + seconds}},"cnf":{{cnf}}}"""))}.c2ln";

    private static string X5t(string certificateFile) =>
        Base64Url.Encode(SHA256.HashData(X509Certificate2.CreateFromPem(File.ReadAllText(certificateFile)).RawData));

    /// <summary>
    /// SDKs, Present the JWT at `/token`: a JWT file is read again for each token and presented as a client assertion
    /// with a DPoP proof of a key the credential makes once, in memory, and shows no certificate; the token is bound to
    /// that key and sent as `DPoP` with a proof of it on every call.
    /// </summary>
    [Fact]
    public async Task AJwtFileIsAClientAssertionBoundByDpopToAKeyOfItsOwn()
    {
        await using var fake = await FakePermguard.StartAsync(pki, mtls: false);
        fake.Lifetime = 3;
        var file = JwtFile(IssuerJwt("first"));
        var credential = Credential.FromJwtFile(file);
        await using (var client = ClientOf(fake, "https", credential))
        {
            Assert.True((await client.EvaluateAsync(Ask())).Decision);
            File.WriteAllText(file, IssuerJwt("second") + "\n");
            await Task.Delay(TimeSpan.FromMilliseconds(3200));
            Assert.True((await client.EvaluateAsync(Ask())).Decision);
        }
        var asks = fake.Asks.ToArray();
        Assert.Equal(new[] { IssuerJwt("first"), IssuerJwt("second") }, asks.Select(ask => ask.Assertion));
        Assert.All(asks, ask =>
        {
            Assert.Equal((null, FakePermguard.Resource, null), (ask.ClientId, ask.Resource, ask.CertificateX5t));
            Assert.Equal(asks[0].ProofJkt, ask.ProofJkt);
        });
        Assert.NotNull(asks[0].ProofJkt);
        Assert.All(fake.Calls, call =>
        {
            Assert.Equal(("DPoP", asks[0].ProofJkt), (call.Scheme, call.ProofJkt));
            Assert.Equal(FakePermguard.Workload, call.Claims!["sub"]!.GetValue<string>());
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
        var (certificate, key) = pki.CertificateFor("developer", [Developer]);
        var credential = Credential.FromFiles(certificate, key);
        foreach (var scheme in new[] { "https", "grpcs" })
        {
            await using var client = ClientOf(fake, scheme, credential);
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
    /// An external PKI, 5. Exchange it for a token (step 4): a certificate an external PKI names by its own names, DNS
    /// names or a URI of its own, is read and asks its token with no `client_id`, its source's rules naming it; one with
    /// its `permguard://` URI SAN among them sends that Permguard ID; one naming two Permguard IDs is refused when the
    /// credential is made, from its files or given with a token.
    /// </summary>
    [Fact]
    public async Task ACertificateSendsAClientIdOnlyWhenItNamesAPermguardId()
    {
        await using var fake = await FakePermguard.StartAsync(pki, mtls: true);
        var cases = new (string[] Uris, string[] Dns, string? ClientId)[]
        {
            ([], ["orders.apps.acme.internal"], null),
            (["https://id.acme.internal/app/orders"], [], null),
            (["https://id.acme.internal/app/orders", Developer], ["orders.acme.com"], Developer),
            ([Developer], [], Developer),
        };
        for (var index = 0; index < cases.Length; index++)
        {
            var (uris, dns, clientId) = cases[index];
            var (certificate, key) = pki.CertificateFor($"external-{index}", uris, dns: dns);
            var credential = Credential.FromFiles(certificate, key);
            Assert.Equal(clientId, (await credential.CertificateAsync(default))!.ClientId);
            await using var client = ClientOf(fake, "https", credential);
            Assert.True((await client.EvaluateAsync(Ask())).Decision);
            var ask = fake.Asks.Last();
            Assert.Equal((clientId, X5t(certificate)), (ask.ClientId, ask.CertificateX5t));
            Assert.Equal(index + 1, fake.Asks.Count);
        }
        var (two, twoKey) = pki.CertificateFor("two-given", [Developer, "permguard://cluster.local/global/local-region/platform/identity-pool/default/application/orders"]);
        using var withKey = X509Certificate2.CreateFromPemFile(two, twoKey);
        Assert.Contains("names 2 Permguard IDs", Assert.Throws<Refusal>(() => new CredentialCertificate(withKey)).Detail);
    }

    /// <summary>
    /// A certificate toward an mTLS listener: the token is bound to the certificate (`cnf.x5t#S256`), asked without a
    /// proof, and sent as `Bearer` on a connection that shows that certificate.
    /// </summary>
    [Fact]
    public async Task ACertificateTowardAnMtlsListenerTakesACertificateBoundToken()
    {
        await using var fake = await FakePermguard.StartAsync(pki, mtls: true);
        var (certificate, key) = pki.CertificateFor("developer", [Developer], rsa: true);
        var credential = Credential.FromFiles(certificate, key);
        foreach (var scheme in new[] { "https", "grpcs" })
        {
            await using var client = ClientOf(fake, scheme, credential);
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
        var (certificate, key) = pki.CertificateFor("developer", [Developer]);
        var credential = Credential.FromFiles(certificate, key);
        var tampers = new (string Why, Action<JsonObject>? Tamper, string? Type)[]
        {
            ("another destination", claims => claims["aud"] = "permguard://cluster.local/global/local-region/platform/data-plane/dp-02", null),
            ("another issuer", claims => claims["iss"] = "https://elsewhere:8443", null),
            ("another key", claims => claims["cnf"] = new JsonObject { ["jkt"] = "another" }, null),
            ("a bearer where a DPoP one was asked", claims => claims.Remove("cnf"), null),
            ("both confirmations", claims => claims["cnf"]!["x5t#S256"] = X5t(certificate), null),
            ("another type", null, "Bearer"),
        };
        foreach (var (why, tamper, type) in tampers)
        {
            (fake.Tamper, fake.TokenType) = (tamper, type);
            await using var client = ClientOf(fake, "https", credential);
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
        var (certificate, key) = pki.CertificateFor("developer", [Developer]);
        await using var client = ClientOf(fake, "https", Credential.FromFiles(certificate, key));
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
    /// D-G6-3: a refusal of the Authority Plane drops the token held, which then no longer serves while the Authority
    /// Plane is down.
    /// </summary>
    [Fact]
    public async Task ARefusalAtTheAuthorityPlaneDropsTheHeldToken()
    {
        await using var fake = await FakePermguard.StartAsync(pki, mtls: false);
        fake.Lifetime = 9;
        var (certificate, key) = pki.CertificateFor("developer", [Developer]);
        await using var client = ClientOf(fake, "https", Credential.FromFiles(certificate, key));
        await client.EvaluateAsync(Ask());
        var sent = fake.Calls.Count;
        await Task.Delay(TimeSpan.FromSeconds(6.5));
        fake.AuthorityRefuses = true;
        var refused = await Assert.ThrowsAsync<Refusal>(() => client.EvaluateAsync(Ask()));
        Assert.Equal(("invalid_client", "authorization"), (refused.Code, refused.ErrorClass));
        Assert.Equal(sent, fake.Calls.Count);
        fake.AuthorityRefuses = false;
        fake.AuthorityDown = true;
        var down = await Assert.ThrowsAsync<Refusal>(() => client.EvaluateAsync(Ask()));
        Assert.Equal(Refusal.Unavailable, down.ErrorClass);
        Assert.Equal(sent, fake.Calls.Count);
    }

    /// <summary>An expired certificate gets no new token: <c>usage</c>, before anything is asked.</summary>
    [Fact]
    public async Task AnExpiredCertificateGetsNoToken()
    {
        await using var fake = await FakePermguard.StartAsync(pki, mtls: false);
        var (certificate, key) = pki.CertificateFor("expired", [Developer], notAfter: DateTimeOffset.UtcNow.AddSeconds(-10));
        await using var client = ClientOf(fake, "https", Credential.FromFiles(certificate, key));
        var refusal = await Assert.ThrowsAsync<Refusal>(() => client.EvaluateAsync(Ask()));
        Assert.Equal((Codes.Usage, "validation"), (refusal.Code, refusal.ErrorClass));
        Assert.StartsWith($"the certificate of {Developer} expired at ", refusal.Detail);
        Assert.Matches(@"expired at \d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z: no new token is asked with it; renew the certificate$",
            refusal.Detail);
        Assert.Empty(fake.Asks);
    }

    /// <summary>
    /// SEC-020: a certificate replaced on disk is the one the next connection shows, with a new token bound to it: a
    /// certificate, its token and the connection that shows them rotate together.
    /// </summary>
    [Fact]
    public async Task Sec020ACertificateItsTokenAndItsConnectionRotateTogether()
    {
        await using var fake = await FakePermguard.StartAsync(pki, mtls: true);
        var (certificate, key) = pki.CertificateFor("developer", [Developer]);
        await using var client = ClientOf(fake, "grpcs", Credential.FromFiles(certificate, key));
        await client.EvaluateAsync(Ask());
        var first = X5t(certificate);
        await Task.Delay(TimeSpan.FromMilliseconds(20));
        pki.CertificateFor("developer", [Developer]);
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
        var (certificate, key) = pki.CertificateFor("developer", [Developer]);
        foreach (var scheme in new[] { "https", "grpcs" })
        {
            await using var client = ClientOf(fake, scheme, Credential.FromFiles(certificate, key));
            var refusal = await Assert.ThrowsAsync<Refusal>(() => client.EvaluateAsync(Ask()));
            Assert.Equal(Codes.UseDpopNonce, refusal.Code);
        }
        Assert.Empty(fake.Calls);
    }

    /// <summary>
    /// A JWT provider is asked for each token; the token endpoint's nonce is signed again once; a JWT already spent is
    /// refused `invalid_client`, saying to replace it, and never printed.
    /// </summary>
    [Fact]
    public async Task AJwtProviderIsAskedForEachTokenAndASpentJwtIsRefused()
    {
        await using var fake = await FakePermguard.StartAsync(pki, mtls: false);
        fake.TokenNeedsNonce = true;
        fake.Lifetime = 3;
        var spent = IssuerJwt("once");
        var calls = 0;
        await using var client = ClientOf(fake, "grpcs", Credential.FromJwtProvider(_ =>
        {
            Interlocked.Increment(ref calls);
            return Task.FromResult(spent);
        }));
        Assert.True((await client.EvaluateAsync(Ask())).Decision);
        Assert.Equal("n-1", Assert.Single(fake.Asks).ProofNonce);
        await Task.Delay(TimeSpan.FromMilliseconds(3200));
        var refusal = await Assert.ThrowsAsync<Refusal>(() => client.EvaluateAsync(Ask()));
        Assert.Equal(2, calls);
        Assert.Equal("invalid_client", refusal.Code);
        Assert.Contains("already used", refusal.Detail);
        Assert.Contains("replace it", refusal.Detail);
        Assert.DoesNotContain(spent, refusal.Message);

        await using var none = ClientOf(fake, "https", Credential.FromJwtProvider(_ => Task.FromResult<string>(null!)));
        var empty = await Assert.ThrowsAsync<Refusal>(() => none.EvaluateAsync(Ask()));
        Assert.Equal(Codes.Usage, empty.Code);
        Assert.Contains("returned no JWT", empty.Detail);
    }

    /// <summary>
    /// Expect identifier: the Data Plane must show the identifier the caller named as its URI SAN; one that shows
    /// another is never reached.
    /// </summary>
    [Fact]
    public async Task ExpectIdentifierRefusesAServerThatShowsAnotherIdentifier()
    {
        var (certificate, key) = pki.CertificateFor("developer", [Developer]);
        var credential = Credential.FromFiles(certificate, key);
        await using (var fake = await FakePermguard.StartAsync(pki, mtls: false, FakePermguard.Resource))
        {
            await using var client = ClientOf(fake, "https", credential, expect: true);
            Assert.True((await client.EvaluateAsync(Ask())).Decision);
        }
        await using (var fake = await FakePermguard.StartAsync(pki, mtls: false, "permguard://cluster.local/global/local-region/platform/data-plane/dp-02"))
        {
            foreach (var scheme in new[] { "https", "grpcs" })
            {
                await using var client = ClientOf(fake, scheme, credential, expect: true);
                var refusal = await Assert.ThrowsAsync<Refusal>(() => client.EvaluateAsync(Ask()));
                Assert.Equal((Refusal.Conflict, Codes.IdentityMismatch), (refusal.ErrorClass, refusal.Code));
            }
            Assert.Empty(fake.Calls);
        }
    }

    /// <summary>
    /// Who can use mTLS: a credential without a certificate, a JWT or a `DPoP` token given, toward a listener that asks
    /// for one is refused <c>tls_client_certificate_required</c>, as in every Permguard SDK, before anything is sent.
    /// </summary>
    [Fact]
    public async Task ACredentialWithoutACertificateTowardAnMtlsListenerIsRefusedBeforeAnythingIsSent()
    {
        await using var fake = await FakePermguard.StartAsync(pki, mtls: true);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var given = AccessToken($$"""{"jkt":"{{ProofKey.Of(key).Jkt}}"}""", 600);
        var read = 0;
        var jwt = Credential.FromJwtProvider(_ =>
        {
            Interlocked.Increment(ref read);
            return Task.FromResult(IssuerJwt("never"));
        });
        foreach (var credential in new[] { jwt, Credential.FromToken(given, ProofKey.Of(key)) })
        {
            foreach (var scheme in new[] { "https", "grpcs" })
            {
                await using var client = ClientOf(fake, scheme, credential);
                var refusal = await Assert.ThrowsAsync<Refusal>(() => client.EvaluateAsync(Ask()));
                Assert.Equal(("validation", Codes.TlsClientCertificateRequired), (refusal.ErrorClass, refusal.Code));
                Assert.Contains(Credential.CertificateVariable, refusal.Detail);
            }
        }
        Assert.Equal(0, read);
        Assert.Empty(fake.Asks);
        Assert.Empty(fake.Calls);
    }

    /// <summary>
    /// SDKs, Token: a `DPoP` token given with the key of its `cnf.jkt` is sent with a proof of that key, never renewed
    /// nor asked of the Authority Plane; one for another destination, or expired, is refused before anything is sent;
    /// one not bound to the key given, without `exp`, or not an access token is refused when it is given.
    /// </summary>
    [Fact]
    public async Task ADpopTokenGivenIsSentWithAProofOfItsKey()
    {
        await using var fake = await FakePermguard.StartAsync(pki, mtls: false);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var jkt = ProofKey.Of(key).Jkt;
        var given = AccessToken($$"""{"jkt":"{{jkt}}"}""", 600);
        foreach (var scheme in new[] { "https", "grpcs" })
        {
            await using var client = ClientOf(fake, scheme, Credential.FromToken(given, ProofKey.Of(key)));
            Assert.True((await client.EvaluateAsync(Ask())).Decision);
        }
        Assert.Empty(fake.Asks);
        Assert.All(fake.Calls, call => Assert.Equal(("DPoP", jkt, "given"),
            (call.Scheme, call.ProofJkt, call.Claims!["jti"]!.GetValue<string>())));
        var elsewhere = Credential.FromToken(
            AccessToken($$"""{"jkt":"{{jkt}}"}""", 600, "permguard://cluster.local/global/local-region/platform/data-plane/dp-02"), ProofKey.Of(key));
        var expired = Credential.FromToken(AccessToken($$"""{"jkt":"{{jkt}}"}""", -5), ProofKey.Of(key));
        foreach (var (credential, code) in new[] { (elsewhere, Codes.Usage), (expired, Codes.Unauthenticated) })
        {
            await using var client = ClientOf(fake, "https", credential);
            Assert.Equal(code, (await Assert.ThrowsAsync<Refusal>(() => client.EvaluateAsync(Ask()))).Code);
        }
        Assert.Equal(2, fake.Calls.Count);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var untyped = $"{Base64Url.Encode("""{"alg":"EdDSA","typ":"JWT"}"""u8)}.{Base64Url.Encode(Encoding.UTF8.GetBytes($$$"""{"aud":"{{{FakePermguard.Resource}}}","exp":1,"cnf":{"jkt":"{{{jkt}}}"}}"""))}.c2ln";
        var noExp = $"{Base64Url.Encode("""{"alg":"EdDSA","typ":"at+jwt"}"""u8)}.{Base64Url.Encode(Encoding.UTF8.GetBytes($$$"""{"aud":"{{{FakePermguard.Resource}}}","cnf":{"jkt":"{{{jkt}}}"}}"""))}.c2ln";
        foreach (var refused in new[]
                 {
                     AccessToken($$"""{"jkt":"{{ProofKey.Of(other).Jkt}}"}""", 600),
                     AccessToken($$"""{"jkt":"{{jkt}}","x5t#S256":"x"}""", 600),
                     untyped, noExp, "opaque-token", "two words",
                 })
        {
            Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() => Credential.FromToken(refused, ProofKey.Of(key))).Code);
        }
        Assert.DoesNotContain("given", Credential.FromToken(given, ProofKey.Of(key)).ToString()!.Replace("a token given", ""));
    }

    /// <summary>
    /// SDKs, Token: a certificate-bound token given with its certificate and key is sent as `Bearer` beside the
    /// certificate toward an mTLS listener; a TLS listener cannot check it, and it is refused there before anything is sent.
    /// </summary>
    [Fact]
    public async Task ACertificateBoundTokenGivenTravelsBesideItsCertificate()
    {
        var (certificateFile, keyFile) = pki.CertificateFor("developer", [Developer]);
        var certificate = new CredentialCertificate(
            X509Certificate2.CreateFromPem(File.ReadAllText(certificateFile), File.ReadAllText(keyFile)));
        var given = AccessToken($$"""{"x5t#S256":"{{X5t(certificateFile)}}"}""", 600);
        await using (var mtls = await FakePermguard.StartAsync(pki, mtls: true))
        {
            await using var client = ClientOf(mtls, "grpcs", Credential.FromToken(given, certificate));
            Assert.True((await client.EvaluateAsync(Ask())).Decision);
            var call = Assert.Single(mtls.Calls);
            Assert.Equal(("Bearer", X5t(certificateFile)), (call.Scheme, call.CertificateX5t));
            Assert.Empty(mtls.Asks);
        }
        await using (var tls = await FakePermguard.StartAsync(pki, mtls: false))
        {
            await using var client = ClientOf(tls, "https", Credential.FromToken(given, certificate));
            var refusal = await Assert.ThrowsAsync<Refusal>(() => client.EvaluateAsync(Ask()));
            Assert.Equal((Codes.Usage, "validation"), (refusal.Code, refusal.ErrorClass));
            Assert.Equal("the token given is bound to its certificate (cnf.x5t#S256) and is sent beside it to listeners " +
                "with mutual TLS only: this listener asks for no client certificate", refusal.Detail);
            Assert.Empty(tls.Calls);
        }
        Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() =>
            Credential.FromToken(AccessToken("""{"x5t#S256":"another"}""", 600), certificate)).Code);
    }

    /// <summary>
    /// D-G6-2: a token given names its one Plane by `aud`, a string or an array of one, checked when it is given; asked,
    /// it is refused for another Plane, then toward a listener it does not reach, then expired.
    /// </summary>
    [Fact]
    public async Task AGivenTokensAudIsAStringOrAnArrayOfOne()
    {
        await using var fake = await FakePermguard.StartAsync(pki, mtls: false);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var jkt = ProofKey.Of(key).Jkt;
        var exp = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 600;
        string Given(string aud) =>
            $"{Base64Url.Encode("""{"alg":"EdDSA","typ":"at+jwt"}"""u8)}.{Base64Url.Encode(Encoding.UTF8.GetBytes($$$"""{"exp":{{{exp}}}{{{aud}}},"cnf":{"jkt":"{{{jkt}}}"}}"""))}.c2ln";
        var listed = Given($$""","aud":["{{FakePermguard.Resource}}"]""");
        await using (var client = ClientOf(fake, "https", Credential.FromToken(listed, ProofKey.Of(key))))
        {
            Assert.True((await client.EvaluateAsync(Ask())).Decision);
        }
        Assert.Equal(FakePermguard.Resource, Assert.Single(fake.Calls).Claims!["aud"]![0]!.GetValue<string>());
        foreach (var aud in new[] { "", ""","aud":[]""", $$""","aud":["{{FakePermguard.Resource}}","other"]""", ""","aud":7""" })
        {
            var refusal = Assert.Throws<Refusal>(() => Credential.FromToken(Given(aud), ProofKey.Of(key)));
            Assert.Equal((Codes.Usage, "the token given names no `aud`, the one Plane it is for: a string, or an array of one"),
                (refusal.Code, refusal.Detail));
        }
        var other = "permguard://cluster.local/global/local-region/platform/data-plane/dp-02";
        var elsewhere = Assert.Throws<Refusal>(() => Credential.FromToken(listed, ProofKey.Of(key))
            .TokenAsync(new TokenRequest(other, TokenBinding.Dpop, null!), CancellationToken.None).AsTask().GetAwaiter().GetResult());
        Assert.Equal((Codes.Usage, $"the token given is not for {other}: its `aud` names another destination"),
            (elsewhere.Code, elsewhere.Detail));
        var expired = Assert.Throws<Refusal>(() => Credential.FromToken(AccessToken($$"""{"jkt":"{{jkt}}"}""", -5), ProofKey.Of(key))
            .TokenAsync(new TokenRequest(FakePermguard.Resource, TokenBinding.Dpop, null!), CancellationToken.None).AsTask()
            .GetAwaiter().GetResult());
        Assert.Equal((Codes.Unauthenticated, "authorization"), (expired.Code, expired.ErrorClass));
        Assert.Matches(@"^the token given expired at \d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z: a token given is never renewed$",
            expired.Detail);
    }

    /// <summary>D-G6-2: a token is held by the thumbprint it is bound to: a proof key that changes asks a new token.</summary>
    [Fact]
    public async Task AProofKeyThatChangesIsANewToken()
    {
        await using var fake = await FakePermguard.StartAsync(pki, mtls: false);
        var own = new OwnTokens();
        await using var client = new PdpClient($"https://127.0.0.1:{fake.Data}", new ClientOptions
        {
            Resource = FakePermguard.Resource,
            Credential = own,
            CaFile = pki.CaFile,
        });
        Assert.True((await client.EvaluateAsync(Ask())).Decision);
        var before = own.Key.Jkt;
        own.Key = ProofKey.Generate();
        Assert.True((await client.EvaluateAsync(Ask())).Decision);
        Assert.Equal(2, own.Asked.Count);
        var last = fake.Calls.Last();
        Assert.Equal((own.Key.Jkt, own.Key.Jkt), (last.ProofJkt, last.Claims!["cnf"]!["jkt"]!.GetValue<string>()));
        Assert.NotEqual(before, last.ProofJkt);
    }

    /// <summary>An extension: a credential of its own, outside the SDK, whose tokens come from a token service of its own.</summary>
    private sealed class OwnTokens : ICredential
    {
        internal volatile ProofKey Key = ProofKey.Generate();
        internal readonly ConcurrentQueue<TokenRequest> Asked = new();
        internal string? Bound { get; init; }

        public ValueTask<CredentialCertificate?> CertificateAsync(CancellationToken cancellationToken) =>
            ValueTask.FromResult<CredentialCertificate?>(null);

        public ValueTask<ProofKey> ProofKeyAsync(CancellationToken cancellationToken) => ValueTask.FromResult(Key);

        public ValueTask<Token> TokenAsync(TokenRequest request, CancellationToken cancellationToken)
        {
            Asked.Enqueue(request);
            var value = AccessToken($$"""{"jkt":"{{Key.Jkt}}"}""", 600, request.Resource);
            return ValueTask.FromResult(new Token(value, TokenType.DPoP, DateTimeOffset.UtcNow.AddMinutes(10), Bound ?? Key.Jkt));
        }
    }

    /// <summary>An extension that reuses the SDK's token endpoint with a JWT of its own.</summary>
    private sealed class OwnAssertion : ICredential
    {
        internal readonly ProofKey Key = ProofKey.Generate();

        public ValueTask<CredentialCertificate?> CertificateAsync(CancellationToken cancellationToken) =>
            ValueTask.FromResult<CredentialCertificate?>(null);

        public ValueTask<ProofKey> ProofKeyAsync(CancellationToken cancellationToken) => ValueTask.FromResult(Key);

        public async ValueTask<Token> TokenAsync(TokenRequest request, CancellationToken cancellationToken) =>
            await request.Endpoint.ExchangeAssertionAsync(IssuerJwt("extension"), cancellationToken);
    }

    /// <summary>
    /// D31: a package outside the SDK implements the abstraction with no change to the SDK. The client asks it the three
    /// questions: no certificate, so a TLS listener and a DPoP token; its proofs signed with its key; a token for the
    /// resource, held while it serves; one bound to another key is never sent. One reuses the SDK's token endpoint.
    /// </summary>
    [Fact]
    public async Task AnExtensionImplementsTheAbstraction()
    {
        await using var fake = await FakePermguard.StartAsync(pki, mtls: false);
        var own = new OwnTokens();
        await using (var client = new PdpClient($"https://127.0.0.1:{fake.Data}", new ClientOptions
               {
                   Resource = FakePermguard.Resource, Credential = own, CaFile = pki.CaFile, Timeout = TimeSpan.FromSeconds(20),
               }))
        {
            Assert.True((await client.EvaluateAsync(Ask())).Decision);
            Assert.True((await client.EvaluateAsync(Ask())).Decision);
        }
        var asked = Assert.Single(own.Asked);
        Assert.Equal((FakePermguard.Resource, TokenBinding.Dpop), (asked.Resource, asked.Binding));
        Assert.All(fake.Calls, call => Assert.Equal(("DPoP", own.Key.Jkt), (call.Scheme, call.ProofJkt)));
        var calls = fake.Calls.Count;
        await using (var client = ClientOf(fake, "https", new OwnTokens { Bound = "another" }))
        {
            var refusal = await Assert.ThrowsAsync<Refusal>(() => client.EvaluateAsync(Ask()));
            Assert.Equal(Codes.Unauthenticated, refusal.Code);
        }
        Assert.Equal(calls, fake.Calls.Count);
        var reusing = new OwnAssertion();
        await using (var client = ClientOf(fake, "https", reusing))
        {
            Assert.True((await client.EvaluateAsync(Ask())).Decision);
        }
        var ask = Assert.Single(fake.Asks);
        Assert.Equal((IssuerJwt("extension"), reusing.Key.Jkt), (ask.Assertion, ask.ProofJkt));
    }

    /// <summary>
    /// Credentials, 1. Create the CA (D-1141): a CA file holding an authority that constrains URI names, permitted or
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
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var given = AccessToken($$"""{"jkt":"{{ProofKey.Of(key).Jkt}}"}""", 600);
        await using var client = new PdpClient($"https://localhost:{fake.Data}", new ClientOptions
        {
            Resource = FakePermguard.Resource,
            Credential = Credential.FromToken(given, ProofKey.Of(key)),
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
        await using (var client = ClientOf(fake, "https", Credential.FromSpiffe(agent.Socket)))
        {
            Assert.True((await client.EvaluateAsync(Ask())).Decision);
        }
        var x5t = Base64Url.Encode(SHA256.HashData(new X509Certificate2(chain[..^pki.Ca.RawData.Length]).RawData));
        Assert.Equal(new TokenAsk(checkout, FakePermguard.Resource, null, null, null, x5t), fake.Asks.Single());
        Assert.Equal(x5t, fake.Calls.Single().CertificateX5t);

        var (otherChain, otherKey) = pki.Svid(other);
        FakeWorkloadApi.Svids.Add((other, otherChain, otherKey));
        await using (var client = ClientOf(fake, "https", Credential.FromSpiffe(agent.Socket)))
        {
            var refusal = await Assert.ThrowsAsync<Refusal>(() => client.EvaluateAsync(Ask()));
            Assert.Equal(Codes.Usage, refusal.Code);
        }
        await using (var client = ClientOf(fake, "https", Credential.FromSpiffe(agent.Socket, other)))
        {
            Assert.True((await client.EvaluateAsync(Ask())).Decision);
        }
        Assert.Equal(other, fake.Asks.Last().ClientId);
        Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() => Credential.FromSpiffe("/run/agent.sock")).Code);
        Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() => Credential.FromSpiffe(agent.Socket, "spiffe://localhost")).Code);
    }

    /// <summary>
    /// SDKs: the one credential the environment names, by the `PERMGUARD_CREDENTIAL_*` variables; none, two, or half of
    /// one is refused `usage`, naming the variables; `SPIFFE_ENDPOINT_SOCKET` alone is no credential.
    /// </summary>
    [Fact]
    public void FromEnvTakesTheOneCredentialTheEnvironmentNames()
    {
        var (certificate, key) = pki.CertificateFor("developer", [Developer]);
        ICredential Of(params (string, string)[] variables) =>
            Credential.FromVariables(name => variables.FirstOrDefault(variable => variable.Item1 == name).Item2);
        Assert.IsType<CertificateFiles>(Of((Credential.CertificateVariable, certificate), (Credential.KeyVariable, key)));
        Assert.Contains("its chain", Of((Credential.CertificateVariable, certificate), (Credential.KeyVariable, key),
            (Credential.ChainVariable, pki.CaFile)).ToString());
        Assert.IsType<WorkloadApi>(Of((Credential.SpiffeSocketVariable, "unix:///run/spire/agent.sock")));
        Assert.Contains("spiffe://localhost/ns/checkout", Of((Credential.SpiffeSocketVariable, "unix:///run/spire/agent.sock"),
            (Credential.SpiffeIdVariable, "spiffe://localhost/ns/checkout")).ToString());
        var jwt = JwtFile(IssuerJwt("env"));
        Assert.IsType<JwtAssertion>(Of((Credential.JwtFileVariable, jwt)));
        const string none = "the environment names no credential: a certificate, PERMGUARD_CREDENTIAL_CERT and " +
            "PERMGUARD_CREDENTIAL_KEY (PERMGUARD_CREDENTIAL_CHAIN for its intermediates); an SVID, " +
            "PERMGUARD_CREDENTIAL_SPIFFE_SOCKET (PERMGUARD_CREDENTIAL_SPIFFE_ID when it gives several); or a JWT, " +
            "PERMGUARD_CREDENTIAL_JWT_FILE. SPIFFE_ENDPOINT_SOCKET alone names none";
        const string halfCertificate = "a certificate is named by both PERMGUARD_CREDENTIAL_CERT and PERMGUARD_CREDENTIAL_KEY";
        var refusals = new ((string, string)[] Variables, string Message)[]
        {
            ([], none),
            ([(Credential.SpiffeEndpointSocketVariable, "unix:///s")], none),
            ([(Credential.CertificateVariable, certificate)], halfCertificate),
            ([(Credential.ChainVariable, pki.CaFile), (Credential.KeyVariable, key)], halfCertificate),
            ([(Credential.SpiffeIdVariable, "spiffe://localhost/x")],
                "an SVID is read from the Workload API PERMGUARD_CREDENTIAL_SPIFFE_SOCKET names: PERMGUARD_CREDENTIAL_SPIFFE_ID alone names none"),
            ([(Credential.JwtFileVariable, jwt), (Credential.SpiffeSocketVariable, "unix:///s")],
                "the environment names more than one credential (PERMGUARD_CREDENTIAL_SPIFFE_SOCKET, PERMGUARD_CREDENTIAL_JWT_FILE): a client has one"),
            ([(Credential.JwtFileVariable, jwt), (Credential.KeyVariable, key)],
                "the environment names more than one credential (PERMGUARD_CREDENTIAL_KEY, PERMGUARD_CREDENTIAL_JWT_FILE): a client has one"),
        };
        foreach (var (variables, message) in refusals)
        {
            var refusal = Assert.Throws<Refusal>(() => Of(variables));
            Assert.Equal((Codes.Usage, "validation", message), (refusal.Code, refusal.ErrorClass, refusal.Detail));
        }
    }

    /// <summary>
    /// The key is the identity: a credential's certificate names at most one Permguard ID as a URI SAN, a workload
    /// identifier in canonical form, and holds the key of its certificate; a private key others may read is refused.
    /// </summary>
    [Fact]
    public async Task CredentialFilesAreCheckedBeforeAnythingIsSent()
    {
        var (two, twoKey) = pki.CertificateFor("two", [Developer, "permguard://cluster.local/global/local-region/platform/identity-pool/default/application/orders"]);
        Assert.Contains("names 2 Permguard IDs", Assert.Throws<Refusal>(() => Credential.FromFiles(two, twoKey)).Detail);
        Assert.Contains("names 2 Permguard IDs", Assert.Throws<Refusal>(
            () => CredentialCertificate.FromPem(File.ReadAllText(two), File.ReadAllText(twoKey))).Detail);
        var (malformed, malformedKey) = pki.CertificateFor("malformed", ["permguard://cluster.local/global/local-region/platform/Not-Canonical"]);
        Assert.Contains("canonical form", Assert.Throws<Refusal>(() => Credential.FromFiles(malformed, malformedKey)).Detail);
        // An SVID written to files names its SPIFFE ID, its client_id, as the Workload API's.
        var (spiffe, spiffeKey) = pki.CertificateFor("spiffe", ["spiffe://localhost/ns/x/sa/y"]);
        var svid = await Credential.FromFiles(spiffe, spiffeKey).CertificateAsync(default);
        Assert.Equal("spiffe://localhost/ns/x/sa/y", svid!.ClientId);
        var (mine, _) = pki.CertificateFor("mine", [Developer]);
        var (_, theirs) = pki.CertificateFor("theirs", [Developer]);
        Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() => Credential.FromFiles(mine, theirs)).Code);
        if (OperatingSystem.IsWindows()) return;
        var (open, openKey) = pki.CertificateFor("open", [Developer]);
        File.SetUnixFileMode(openKey, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.OtherRead);
        Assert.Contains("chmod 600", Assert.Throws<Refusal>(() => Credential.FromFiles(open, openKey)).Detail);
        Assert.Null(CredentialFiles.SecretFileRefusal(0, 0b100_100_000, 1000, linked: true));
        Assert.NotNull(CredentialFiles.SecretFileRefusal(0, 0b100_110_000, 1000, linked: false));
        Assert.Equal("belongs to another user", CredentialFiles.SecretFileRefusal(1001, 0b100_000_000, 1000, false));
    }

    /// <summary>
    /// SEC-015: a JWT file others may read, or named through a link, is refused when the credential is made, in the
    /// CLI's words.
    /// </summary>
    [Fact]
    public void Sec015AJwtFileOthersMayReadIsRefused()
    {
        if (OperatingSystem.IsWindows()) return;
        var file = JwtFile(IssuerJwt("j"));
        File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead);
        Assert.Equal($"the JWT file {file}: may be read by others than its owner: chmod 600 it",
            Assert.Throws<Refusal>(() => Credential.FromJwtFile(file)).Detail);
        File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        var linked = Path.Combine(pki.Directory, "linked.jwt");
        File.CreateSymbolicLink(linked, file);
        Assert.Contains("is a link: name the file itself", Assert.Throws<Refusal>(() => Credential.FromJwtFile(linked)).Detail);
    }

    /// <summary>D-G6-2: a JWT file is read when the credential is made: a missing file, or one that holds no JWT, is refused then.</summary>
    [Fact]
    public void AJwtFileIsReadWhenMade()
    {
        var missing = Assert.Throws<Refusal>(() => Credential.FromJwtFile(Path.Combine(pki.Directory, "none.jwt")));
        Assert.Equal(Codes.Usage, missing.Code);
        Assert.Contains("the JWT file", missing.Detail);
        var garbage = JwtFile("not a jwt");
        var refusal = Assert.Throws<Refusal>(() => Credential.FromJwtFile(garbage));
        Assert.Equal(Codes.Usage, refusal.Code);
        Assert.DoesNotContain("not a jwt", refusal.Detail);
    }

    /// <summary>
    /// D-G6-3: the certificate, key and chain files are read when the credential is made, so a missing one is refused
    /// then; read again when they change, the certificate held serving while a replacement is half-written.
    /// </summary>
    [Fact]
    public async Task CertificateFilesAreReadWhenMadeAndAgainWhenTheyChange()
    {
        var missing = Assert.Throws<Refusal>(() =>
            Credential.FromFiles(Path.Combine(pki.Directory, "none.pem"), Path.Combine(pki.Directory, "none.key")));
        Assert.Equal((Codes.Usage, "validation"), (missing.Code, missing.ErrorClass));
        var (certificate, key) = pki.CertificateFor("rotating", [Developer]);
        var credential = Credential.FromFiles(certificate, key);
        var first = (await credential.CertificateAsync(CancellationToken.None))!;
        File.WriteAllText(certificate, "-----BEGIN CERTIFICATE-----\nhalf");
        File.SetLastWriteTimeUtc(certificate, DateTime.UtcNow.AddSeconds(3));
        Assert.Same(first, await credential.CertificateAsync(CancellationToken.None));
        pki.CertificateFor("rotating", [Developer]);
        File.SetLastWriteTimeUtc(certificate, DateTime.UtcNow.AddSeconds(6));
        var second = (await credential.CertificateAsync(CancellationToken.None))!;
        Assert.NotEqual(first.X5t, second.X5t);
        Assert.Equal(second.ProofKey.Jkt, (await credential.ProofKeyAsync(CancellationToken.None)).Jkt);
    }

    /// <summary>D-G6-2: <c>FromSpiffe</c> with no socket reads <c>SPIFFE_ENDPOINT_SOCKET</c>; neither is refused naming both.</summary>
    [Fact]
    public void FromSpiffeWithoutASocketReadsTheStandardVariable()
    {
        Assert.Equal("unix:///run/spire/agent.sock", WorkloadApi.Socket(null,
            name => name == Credential.SpiffeEndpointSocketVariable ? "unix:///run/spire/agent.sock" : null));
        Assert.Equal("tcp://127.0.0.1:8081", WorkloadApi.Socket("tcp://127.0.0.1:8081", _ => "unix:///run/spire/agent.sock"));
        var refusal = Assert.Throws<Refusal>(() => WorkloadApi.Socket(null, _ => null));
        Assert.Equal((Codes.Usage, "an SVID is read from the Workload API: its socket, or SPIFFE_ENDPOINT_SOCKET"),
            (refusal.Code, refusal.Detail));
        if (Environment.GetEnvironmentVariable(Credential.SpiffeEndpointSocketVariable) is not null) return;
        Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() => Credential.FromSpiffe()).Code);
        Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() => Credential.FromSpiffe(null, "spiffe://localhost/x")).Code);
    }

    /// <summary>
    /// D-G6-5 and <c>req1-iam-community.md</c> SDKs: a client checks of the Platform Plane's document what the
    /// specification asks a client, the same in every SDK: its <c>version</c>, 1, its <c>org</c> and
    /// <c>partition</c>, and the Authority Plane's <c>identifier</c>, of that org and partition, <c>url</c>, an
    /// <c>https://</c> address, and <c>issuer</c>. Every other member is a Host's, or unknown, and is ignored: the
    /// Platform Plane's identifier, the Audit and Inventory Planes, the infrastructure's sources and the digest.
    /// </summary>
    [Fact]
    public void ThePlatformDocumentIsCheckedAsTheSpecificationAsksAClient()
    {
        const string plane = "permguard://acme.com/global/eu-west-1/platform/authority-plane";
        const string address = "\"url\":\"https://ap.acme.com:8443\",\"issuer\":\"https://ap.acme.com:8443\"";
        static string Document(string version = "1", string? org = "\"acme.com\"", string? partition = "\"global\"",
            string? identifier = "\"" + plane + "\"", string? rest = address, string extra = "")
        {
            var members = new List<string>();
            if (version.Length > 0) members.Add("\"version\":" + version);
            if (org is not null) members.Add("\"org\":" + org);
            if (partition is not null) members.Add("\"partition\":" + partition);
            var authority = new List<string>();
            if (identifier is not null) authority.Add("\"identifier\":" + identifier);
            if (rest is not null) authority.Add(rest);
            members.Add("\"authority\":{" + string.Join(",", authority) + "}");
            if (extra.Length > 0) members.Add(extra);
            return "{" + string.Join(",", members) + "}";
        }
        foreach (var read in new[]
                 {
                     Document(),
                     Document(extra: "\"platform\":\"permguard://pluto.com/other/us-east-1/platform/audit-plane/default\"," +
                                     "\"infrastructure\":{\"sources\":\"none\"}," +
                                     "\"audit\":{\"identifier\":7,\"url\":\"http://audit\",\"history\":\"none\"}," +
                                     "\"inventory\":[]," +
                                     "\"digest\":\"sha256:not-the-digest\",\"a-later-member\":{\"any\":[1]}"),
                 })
        {
            var record = PlatformPlane.Parse(Encoding.UTF8.GetBytes(read));
            Assert.NotNull(record);
            Assert.Equal(("acme.com", "global", plane, "https://ap.acme.com:8443/", "https://ap.acme.com:8443"),
                (record.Org, record.Partition, record.Authority.ToString(), record.AuthorityUrl.ToString(), record.Issuer));
        }
        foreach (var refused in new[]
                 {
                     Document(version: ""),
                     Document(version: "2"),
                     Document(version: "\"1\""),
                     "not json", "[]",
                     Document(org: null),
                     Document(org: "\"\""),
                     Document(org: "7"),
                     Document(partition: null),
                     Document(partition: "\"\""),
                     "{\"version\":1,\"org\":\"acme.com\",\"partition\":\"global\"}",
                     "{\"version\":1,\"org\":\"acme.com\",\"partition\":\"global\",\"authority\":\"" + plane + "\"}",
                     Document(identifier: null),
                     Document(identifier: "\"not an identifier\""),
                     Document(identifier: "7"),
                     Document(identifier: "\"permguard://acme.com/global/eu-west-1/platform/audit-plane/default\""),
                     Document(identifier: "\"permguard://acme.com/global/eu-west-1/platform/control-plane/billing\""),
                     Document(identifier: "\"permguard://pluto.com/global/eu-west-1/platform/authority-plane\""),
                     Document(identifier: "\"permguard://acme.com/0198f2aa-0000-7000-8000-000000000010/eu-west-1/platform/authority-plane\""),
                     Document(org: "\"pluto.com\""),
                     Document(partition: "\"0198f2aa-0000-7000-8000-000000000010\""),
                     Document(rest: "\"url\":\"http://ap.acme.com:8443\",\"issuer\":\"i\""),
                     Document(rest: "\"url\":\"not a url\",\"issuer\":\"i\""),
                     Document(rest: "\"url\":\"https://\",\"issuer\":\"i\""),
                     Document(rest: "\"issuer\":\"i\""),
                     Document(rest: "\"url\":\"https://ap.acme.com:8443\""),
                     Document(rest: "\"url\":\"https://ap.acme.com:8443\",\"issuer\":\"\""),
                 })
        {
            Assert.Null(PlatformPlane.Parse(Encoding.UTF8.GetBytes(refused)));
        }
    }

    /// <summary>A document refused is refused <c>malformed_response</c>, class <c>unavailable</c>, and no token is asked.</summary>
    [Fact]
    public async Task APlatformDocumentRefusedIsMalformedAndAsksNoToken()
    {
        await using var fake = await FakePermguard.StartAsync(pki, mtls: false);
        fake.DocumentAuthority = "permguard://cluster.local/global/local-region/platform/audit-plane/default";
        var (certificate, key) = pki.CertificateFor("developer", [Developer]);
        await using var client = ClientOf(fake, "https", Credential.FromFiles(certificate, key));
        var refusal = await Assert.ThrowsAsync<Refusal>(() => client.EvaluateAsync(Ask()));
        Assert.Equal((Refusal.Unavailable, Codes.MalformedResponse), (refusal.ErrorClass, refusal.Code));
        Assert.Empty(fake.Asks);
        Assert.Empty(fake.Calls);
    }

    /// <summary>A certificate with its chain in a file of its own: the intermediates follow the certificate on the wire.</summary>
    [Fact]
    public async Task AChainFileFollowsTheCertificate()
    {
        var (certificate, key) = pki.CertificateFor("developer", [Developer]);
        var both = File.ReadAllText(certificate);
        var split = both.IndexOf("-----BEGIN CERTIFICATE-----", 1, StringComparison.Ordinal);
        File.WriteAllText(certificate, both[..split]);
        var chain = Path.Combine(pki.Directory, "chain.pem");
        File.WriteAllText(chain, both[split..]);
        var credential = Credential.FromFiles(certificate, key, chain);
        var shown = await credential.CertificateAsync(CancellationToken.None);
        Assert.Equal(pki.Ca.RawData, Assert.Single(shown!.Chain).RawData);
        await using var fake = await FakePermguard.StartAsync(pki, mtls: true);
        await using var client = ClientOf(fake, "https", credential);
        Assert.True((await client.EvaluateAsync(Ask())).Decision);
        Assert.Equal(Developer, fake.Asks.Single().ClientId);
    }

    /// <summary>Without a Platform Plane a built-in credential asks no token, and the refusal names where to read it.</summary>
    [Fact]
    public async Task ABuiltInCredentialWithoutAPlatformPlaneIsRefused()
    {
        if (Environment.GetEnvironmentVariable(PlatformPlane.EndpointVariable) is not null) return;
        await using var fake = await FakePermguard.StartAsync(pki, mtls: false);
        await using var client = new PdpClient($"https://127.0.0.1:{fake.Data}", new ClientOptions
        {
            Resource = FakePermguard.Resource,
            Credential = Credential.FromJwtProvider(_ => Task.FromResult(IssuerJwt("p"))),
            CaFile = pki.CaFile,
        });
        var refusal = await Assert.ThrowsAsync<Refusal>(() => client.EvaluateAsync(Ask()));
        Assert.Equal(Codes.Usage, refusal.Code);
        Assert.Equal("a credential that exchanges at the token endpoint needs the Platform Plane, where the Authority Plane " +
            $"is read: ClientOptions.PlatformEndpoint or {PlatformPlane.EndpointVariable}", refusal.Detail);
        Assert.Empty(fake.Calls);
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
            var (certificate, key) = pki.CertificateFor(name, [Developer], curve, rsa);
            var shown = CredentialCertificate.FromPem(File.ReadAllText(certificate), File.ReadAllText(key), certificate);
            const string url = "https://dp-01.billing.acme.internal:7443/permguard.data.v1.PolicyDecisionPoint/Evaluate";
            var proof = shown.ProofKey.Proof("POST", url + "?query", "the.token.x", "n-7", DateTimeOffset.UtcNow);
            Assert.Equal((shown.ProofKey.Jkt, "n-7"), Proofs.Verify(proof, "POST", url, "the.token.x"));
        }
    }

    /// <summary>A credential goes only where it can be used: over TLS, toward the Data Plane the caller names.</summary>
    [Fact]
    public void CredentialsAreRefusedWhereTheyCannotBeUsed()
    {
        var (certificate, key) = pki.CertificateFor("developer", [Developer]);
        var credential = Credential.FromFiles(certificate, key);
        ClientOptions Options(string? resource = FakePermguard.Resource) => new()
        {
            Resource = resource,
            Credential = credential,
            PlatformEndpoint = "https://localhost:11443",
        };
        Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() => new PdpClient("http://127.0.0.1:7443", Options())).Code);
        Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() => new PdpClient("grpc://127.0.0.1:7443", Options())).Code);
        Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() => new PdpClient("https://127.0.0.1:7443", Options(null))).Code);
        Assert.Equal(Codes.InvalidArgument, Assert.Throws<Refusal>(() =>
            new PdpClient("https://127.0.0.1:7443", Options("permguard://cluster.local/global/local-region/platform/control-plane/default"))).Code);
        Assert.Equal(Codes.InvalidArgument, Assert.Throws<Refusal>(() =>
            new PdpClient("https://127.0.0.1:7443", Options("permguard://cluster.local/global/local-region/platform/data-plane/DP"))).Code);
        Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() => new PdpClient("https://127.0.0.1:7443", new ClientOptions
        {
            Headers = new Dictionary<string, string> { ["Authorization"] = "Bearer x" },
        })).Code);
        Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() => new PdpClient("https://127.0.0.1:7443", new ClientOptions
        {
            Resource = FakePermguard.Resource,
            Credential = credential,
            PlatformEndpoint = "http://localhost:11443",
        })).Code);
        // D-G6.s-10: the same words in the six SDKs.
        var path = Assert.Throws<Refusal>(() => new PdpClient("https://127.0.0.1:7443", new ClientOptions
        {
            Resource = FakePermguard.Resource,
            Credential = credential,
            PlatformEndpoint = "https://p.acme.com/platform",
        }));
        Assert.Equal((Codes.Usage, "the Platform Plane's endpoint is an https:// address with no path, query, fragment or user: not \"https://p.acme.com/platform\""),
            (path.Code, path.Detail));
        // The client makes every connection itself: a gRPC handler of the caller's is refused.
        Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() => new PdpClient("grpcs://127.0.0.1:7443", new ClientOptions
        {
            GrpcChannelOptions = new Grpc.Net.Client.GrpcChannelOptions { HttpHandler = new SocketsHttpHandler() },
        })).Code);
    }

    /// <summary>
    /// Platform Plane: its document names the Authority Plane and its issuer; a new address or issuer of the same
    /// Authority Plane on a refresh applies at once; another Authority Plane on a refresh is another installation and
    /// is never followed: the record held stays.
    /// </summary>
    [Fact]
    public async Task ThePlatformPlaneOfAnotherInstallationIsNeverFollowed()
    {
        await using var fake = await FakePermguard.StartAsync(pki, mtls: false);
        var platform = new PlatformPlane(fake.Platform, new TlsTrust(pki.CaFile), TimeSpan.Zero);
        var first = await platform.RecordAsync(CancellationToken.None);
        Assert.Equal((FakePermguard.AuthorityIdentifier, fake.Issuer), (first.Authority.ToString(), first.Issuer));
        fake.DocumentAuthority = "permguard://cluster.local/global/other/platform/authority-plane";
        fake.DocumentUrl = "https://ap.other.example:8443";
        Assert.Same(first, await platform.RecordAsync(CancellationToken.None));
        fake.DocumentAuthority = FakePermguard.AuthorityIdentifier;
        var moved = await platform.RecordAsync(CancellationToken.None);
        Assert.Equal((FakePermguard.AuthorityIdentifier, "https://ap.other.example:8443/"),
            (moved.Authority.ToString(), moved.AuthorityUrl.ToString()));
    }

    /// <summary>
    /// <c>req1-iam-community.md</c> SDKs: a refresh that names another Authority Plane, at an address of its own, is
    /// another installation: no token is asked there, no connection is even opened toward it, and the next token is
    /// asked of the Authority Plane held.
    /// </summary>
    [Fact]
    public async Task ARefreshNamingAnotherAuthorityPlaneSendsNothingTowardIt()
    {
        await using var fake = await FakePermguard.StartAsync(pki, mtls: false);
        var other = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        other.Start();
        var reached = 0;
        var accepting = Task.Run(async () =>
        {
            try
            {
                while (true)
                {
                    using var connection = await other.AcceptTcpClientAsync();
                    Interlocked.Increment(ref reached);
                }
            }
            catch (Exception error) when (error is ObjectDisposedException or System.Net.Sockets.SocketException)
            {
            }
        });
        try
        {
            var trust = new TlsTrust(pki.CaFile);
            var platform = new PlatformPlane(fake.Platform, trust, TimeSpan.Zero);
            var (certificate, key) = pki.CertificateFor("developer", [Developer]);
            var endpoint = new TokenEndpoint(platform, trust, FakePermguard.Resource, TokenBinding.Certificate,
                Credential.FromFiles(certificate, key), new Nonce());
            Assert.NotNull(await endpoint.ExchangeCertificateAsync());
            Assert.Single(fake.Asks);
            fake.DocumentAuthority = "permguard://cluster.local/global/other/platform/authority-plane";
            fake.DocumentUrl = $"https://localhost:{((System.Net.IPEndPoint)other.LocalEndpoint).Port}";
            Assert.NotNull(await endpoint.ExchangeCertificateAsync());
            Assert.NotNull(await endpoint.ExchangeCertificateAsync());
            Assert.Equal(3, fake.Asks.Count);
            Assert.Equal(0, Volatile.Read(ref reached));
        }
        finally
        {
            other.Stop();
            await accepting;
        }
    }

    /// <summary>
    /// <c>req1-iam-community.md</c> SDKs, Architecture (Planes work together only inside one partition): a
    /// <c>resource</c> of another org or partition than the Authority Plane's is refused <c>usage</c> before any token
    /// is asked, so no credential is ever shown to another installation; the Data Plane gets no call.
    /// </summary>
    [Fact]
    public async Task AResourceOfAnotherPartitionIsRefusedBeforeAnyRequest()
    {
        await using var fake = await FakePermguard.StartAsync(pki, mtls: false);
        var (certificate, key) = pki.CertificateFor("developer", [Developer]);
        foreach (var resource in new[]
                 {
                     "permguard://cluster.local/0198f2aa-0000-7000-8000-000000000010/local/platform/data-plane/dp-01",
                     "permguard://acme.com/global/local/platform/data-plane/dp-01",
                 })
        {
            foreach (var scheme in new[] { "https", "grpcs" })
            {
                await using var client = new PdpClient($"{scheme}://127.0.0.1:{fake.Data}", new ClientOptions
                {
                    Resource = resource,
                    Credential = Credential.FromFiles(certificate, key),
                    PlatformEndpoint = fake.Platform,
                    CaFile = pki.CaFile,
                    Timeout = TimeSpan.FromSeconds(20),
                });
                var refusal = await Assert.ThrowsAsync<Refusal>(() => client.EvaluateAsync(Ask()));
                Assert.Equal(("validation", Codes.Usage,
                        $"the resource {resource} is not of the Platform Plane's partition, cluster.local/global: its tokens " +
                        "would be asked of another installation"),
                    (refusal.ErrorClass, refusal.Code, refusal.Detail));
            }
        }
        Assert.Empty(fake.Asks);
        Assert.Empty(fake.Calls);
    }

    /// <summary>
    /// D-G6-4: a token given comes with the SDK's in-memory <see cref="ProofKey"/> or
    /// <see cref="CredentialCertificate"/>; reading a PEM is the caller's, through <see cref="ProofKey.FromPem"/> and
    /// <see cref="CredentialCertificate.FromPem(string, string)"/>, which refuse what is no key.
    /// </summary>
    [Fact]
    public void ATokenGivenTakesItsProofKeyOrItsCertificateInMemory()
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var key = ProofKey.FromPem(ec.ExportPkcs8PrivateKeyPem());
        Assert.Equal(ProofKey.Of(ec).Jkt, key.Jkt);
        using var rsa = RSA.Create(2048);
        Assert.Equal(ProofKey.Of(rsa).Jkt, ProofKey.FromPem(rsa.ExportRSAPrivateKeyPem()).Jkt);
        Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() => ProofKey.FromPem("-----BEGIN PRIVATE KEY-----\nnone\n-----END PRIVATE KEY-----\n")).Code);
        Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() => ProofKey.FromPem(ec.ExportSubjectPublicKeyInfoPem())).Code);
        var given = AccessToken($$"""{"jkt":"{{key.Jkt}}"}""", 600);
        Assert.NotNull(Credential.FromToken(given, key));
        Assert.Throws<ArgumentNullException>(() => Credential.FromToken(given, (ProofKey)null!));
        Assert.Throws<ArgumentNullException>(() => Credential.FromToken(given, (CredentialCertificate)null!));
        var (certificate, privateKey) = pki.CertificateFor("given", [Developer]);
        var read = CredentialCertificate.FromPem(File.ReadAllText(certificate), File.ReadAllText(privateKey));
        Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() => Credential.FromToken(given, read)).Code);
        var (_, otherKey) = pki.CertificateFor("other", [Developer]);
        Assert.Equal(Codes.Usage, Assert.Throws<Refusal>(() =>
            CredentialCertificate.FromPem(File.ReadAllText(certificate), File.ReadAllText(otherKey))).Code);
    }
}
