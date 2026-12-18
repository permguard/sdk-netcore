// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using Xunit;
using PdpAction = Permguard.Action;
using PdpClient = Permguard.Client;

namespace Permguard.Tests;

/// <summary>
/// Against a real Permguard: <c>scripts/e2e-server.sh</c> starts the one PERMGUARD_CONTRACT pins twice, its Planes
/// over TLS and over mutual TLS, each serving a ledger <c>e2e/policies</c> that permits <c>User:alice</c> to
/// <c>read</c> (BUG-0077), and writes <c>e2e.json</c> in the directory it prints. It runs only when E2E_DIR names that
/// directory: <c>dotnet test --filter Category=E2E</c>.
/// </summary>
public sealed class DataPlaneE2ETests
{
    private sealed class E2EFactAttribute : FactAttribute
    {
        public E2EFactAttribute()
        {
            if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("E2E_DIR")))
                Skip = "E2E_DIR names the directory scripts/e2e-server.sh printed";
        }
    }

    private sealed record Server(string Platform, string Data, string Ca, string Certificate, string Key, string SecretKeyFile);

    private static (string Resource, Server Tls, Server Mtls) Servers()
    {
        using var document = JsonDocument.Parse(File.ReadAllText(Path.Combine(Environment.GetEnvironmentVariable("E2E_DIR")!, "e2e.json")));
        Server Of(string name)
        {
            var server = document.RootElement.GetProperty(name);
            string Text(string field) => server.GetProperty(field).GetString()!;
            return new Server(Text("platform"), Text("data"), Text("ca"), Text("certificate"), Text("key"), Text("secret_key_file"));
        }
        return (document.RootElement.GetProperty("resource").GetString()!, Of("tls"), Of("mtls"));
    }

    private static Permguard.EvaluateRequest Ask(string id) => new("e2e", "policies")
    {
        Subject = new Entity("User", id),
        Resource = new Entity("Document", "d"),
        Action = new PdpAction("read"),
    };

    private static PdpClient ClientOf(string scheme, Server server, string resource, Credentials? credentials) =>
        new($"{scheme}://{server.Data}", new ClientOptions
        {
            Resource = credentials is null ? null : resource,
            Credentials = credentials,
            PlatformEndpoint = server.Platform,
            CaFile = server.Ca,
            Timeout = TimeSpan.FromSeconds(30),
        });

    /// <summary>
    /// Without a credential, on a development Data Plane that asks none: a permit with its decision evidence, a deny,
    /// a batch, a refusal, a signed response refused to a caller that presents no token, and the discovery document,
    /// over both transports (BUG-0077, BUG-0274, BUG-0355).
    /// </summary>
    [E2EFact]
    [Trait("Category", "E2E")]
    public async Task AgainstARealDataPlane()
    {
        var (_, tls, _) = Servers();
        foreach (var scheme in new[] { "https", "grpcs" })
        {
            await using var client = ClientOf(scheme, tls, "", null);

            var permit = await client.EvaluateAsync(Ask("alice"));
            Assert.True(permit.Decision, $"{scheme}: alice reads");
            Assert.False(string.IsNullOrEmpty(permit.Context?.Evidence?.Status), $"{scheme}: the decision's evidence");
            Assert.False((await client.EvaluateAsync(Ask("bob"))).Decision, $"{scheme}: bob reads");

            var many = await client.EvaluateManyAsync(Ask("alice") with
            {
                Evaluations =
                [
                    new Evaluation { Subject = new Entity("User", "alice") },
                    new Evaluation { Subject = new Entity("User", "bob") },
                ],
            });
            Assert.Equal(new[] { true, false }, many.Evaluations!.Select(item => item.Decision));

            var unknown = await Assert.ThrowsAsync<Refusal>(
                () => client.EvaluateAsync(Ask("alice") with { Ledger = "nope" }));
            Assert.Equal(Codes.LedgerNotServed, unknown.Code);

            // The tenant beside the zone: `application`, the zone's own, decides as when left out; another tenant
            // holds no such zone, and this plane does not serve it.
            Assert.True((await client.EvaluateAsync(Ask("alice") with { Tenant = "application" })).Decision,
                $"{scheme}: alice reads, the tenant named");
            var elsewhere = await Assert.ThrowsAsync<Refusal>(
                () => client.EvaluateAsync(Ask("alice") with { Tenant = "0198f2aa-0000-7000-8000-000000000077" }));
            Assert.Equal(Codes.LedgerNotServed, elsewhere.Code);

            // A signed response is addressed to an authenticated caller, and this one presents no token, so the
            // plane refuses rather than answer unsigned; an empty nonce is a nonce too (BUG-0355).
            foreach (var nonce in new[] { "ZTJlLW5vbmNlLTE2LWJ5dGVz", "" })
            {
                var unsigned = await Assert.ThrowsAsync<Refusal>(
                    () => client.EvaluateAsync(Ask("alice") with { RequestNonce = nonce }));
                Assert.Equal(Codes.Unauthenticated, unsigned.Code);
            }

            var configuration = await client.GetConfigurationAsync();
            Assert.False(string.IsNullOrEmpty(configuration.Version), $"{scheme}: the version");
            Assert.False(string.IsNullOrEmpty(configuration.Stage), $"{scheme}: the stage");
            Assert.True(configuration.Limits.GetValueOrDefault("max_evaluations") > 0, $"{scheme}: the limits");
            Assert.False(string.IsNullOrEmpty(configuration.ResponseSigning.State), $"{scheme}: the response signing");
        }
    }

    /// <summary>
    /// With a credential, the token got at the Authority Plane the Platform Plane names, for the Data Plane named, and
    /// proved on the wire: a certificate on a TLS listener takes a DPoP token, on an mTLS listener a certificate-bound
    /// one; an access key takes a bearer on TLS and never reaches an mTLS listener. Each caller is authenticated: its
    /// signed response is answered.
    /// </summary>
    [E2EFact]
    [Trait("Category", "E2E")]
    public async Task EveryCredentialGetsItsTokenAndProvesIt()
    {
        var (resource, tls, mtls) = Servers();
        var cases = new (string Name, Server Server, Credentials Credentials)[]
        {
            ("a certificate on TLS", tls, Credentials.FromFiles(tls.Certificate, tls.Key)),
            ("a certificate on mTLS", mtls, Credentials.FromFiles(mtls.Certificate, mtls.Key)),
            ("an access key on TLS", tls, Credentials.FromSecretKeyFile(tls.SecretKeyFile)),
        };
        foreach (var (name, server, credentials) in cases)
        {
            foreach (var scheme in new[] { "https", "grpcs" })
            {
                await using var client = ClientOf(scheme, server, resource, credentials);
                Assert.True((await client.EvaluateAsync(Ask("alice"))).Decision, $"{name}, {scheme}: alice reads");
                var signed = await client.EvaluateAsync(Ask("alice") with { RequestNonce = "ZTJlLW5vbmNlLTE2LWJ5dGVz" });
                Assert.NotNull(signed.Attestation);
                Assert.False((await client.EvaluateAsync(Ask("bob"))).Decision, $"{name}, {scheme}: bob reads");
            }
        }

        foreach (var scheme in new[] { "https", "grpcs" })
        {
            await using var keyOnMtls = ClientOf(scheme, mtls, resource, Credentials.FromSecretKeyFile(mtls.SecretKeyFile));
            var refusal = await Assert.ThrowsAsync<Refusal>(() => keyOnMtls.EvaluateAsync(Ask("alice")));
            Assert.Equal(("validation", Codes.TlsClientCertificateRequired), (refusal.ErrorClass, refusal.Code));
        }
    }
}
