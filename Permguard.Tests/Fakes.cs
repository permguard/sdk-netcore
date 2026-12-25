// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Grpc.Core;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Proto = Permguard.Internal.Grpc.V1;
using Spiffe = Permguard.Internal.Spiffe;

namespace Permguard.Tests;

/// <summary>A CA of its own, and the certificates and key files a test needs, in a directory removed afterwards.</summary>
internal sealed class TestPki : IDisposable
{
    private readonly ECDsa caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    /// <summary>A test CA; <paramref name="nameConstraints"/>, the DER of a NameConstraints, is its critical name constraints when given.</summary>
    internal TestPki(byte[]? nameConstraints = null)
    {
        Directory = System.IO.Directory.CreateTempSubdirectory("pg-sdk-").FullName;
        var request = new CertificateRequest("CN=test credential CA", caKey, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        if (nameConstraints is not null) request.CertificateExtensions.Add(new X509Extension("2.5.29.30", nameConstraints, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        Ca = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        CaFile = Path.Combine(Directory, "ca.pem");
        File.WriteAllText(CaFile, Ca.ExportCertificatePem());
    }

    internal string Directory { get; }
    internal X509Certificate2 Ca { get; }
    internal string CaFile { get; }

    /// <summary>A server certificate for localhost and 127.0.0.1, with <paramref name="uri"/> beside them when given.</summary>
    internal X509Certificate2 Server(string? uri = null)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("localhost");
        names.AddIpAddress(IPAddress.Loopback);
        if (uri is not null) names.AddUri(new Uri(uri));
        var certificate = Issue("CN=localhost", key, names, new OidCollection
        {
            new("1.3.6.1.5.5.7.3.1"), new("1.3.6.1.5.5.7.3.2"),
        }, DateTimeOffset.UtcNow.AddDays(30)).CopyWithPrivateKey(key);
#pragma warning disable SYSLIB0057 // A server's key is used by every platform's TLS once loaded from PKCS#12.
        return new X509Certificate2(certificate.Export(X509ContentType.Pkcs12));
#pragma warning restore SYSLIB0057
    }

    /// <summary>
    /// A credential's certificate of <paramref name="uris"/>, its certificate and PKCS#8 key written to <paramref name="name"/>.pem and
    /// <paramref name="name"/>.key, the key readable by its owner only; RSA when <paramref name="rsa"/>, else EC
    /// <paramref name="curve"/>.
    /// </summary>
    internal (string Certificate, string Key) CertificateFor(string name, string[] uris, ECCurve? curve = null,
        bool rsa = false, DateTimeOffset? notAfter = null, string[]? dns = null)
    {
        var names = new SubjectAlternativeNameBuilder();
        foreach (var uri in uris) names.AddUri(new Uri(uri));
        foreach (var host in dns ?? []) names.AddDnsName(host);
        AsymmetricAlgorithm key = rsa ? RSA.Create(2048) : ECDsa.Create(curve ?? ECCurve.NamedCurves.nistP256);
        var certificate = Issue($"CN={name}", key, names, new OidCollection { new("1.3.6.1.5.5.7.3.2") },
            notAfter ?? DateTimeOffset.UtcNow.AddDays(30));
        var certificateFile = Path.Combine(Directory, $"{name}.pem");
        var keyFile = Path.Combine(Directory, $"{name}.key");
        File.WriteAllText(certificateFile, certificate.ExportCertificatePem() + "\n" + Ca.ExportCertificatePem() + "\n");
        File.WriteAllText(keyFile, key switch
        {
            RSA r => r.ExportPkcs8PrivateKeyPem(),
            ECDsa e => e.ExportPkcs8PrivateKeyPem(),
            _ => throw new InvalidOperationException(),
        });
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(keyFile, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        return (certificateFile, keyFile);
    }

    /// <summary>An X.509-SVID of <paramref name="spiffeId"/>: its certificate and the CA in DER, and its PKCS#8 key.</summary>
    internal (byte[] Chain, byte[] Key) Svid(string spiffeId)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddUri(new Uri(spiffeId));
        var certificate = Issue("CN=svid", key, names, new OidCollection { new("1.3.6.1.5.5.7.3.2") },
            DateTimeOffset.UtcNow.AddHours(1));
        return (certificate.RawData.Concat(Ca.RawData).ToArray(), key.ExportPkcs8PrivateKey());
    }

    private X509Certificate2 Issue(string subject, AsymmetricAlgorithm key, SubjectAlternativeNameBuilder names,
        OidCollection usages, DateTimeOffset notAfter)
    {
        var request = key switch
        {
            RSA rsa => new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
            ECDsa ec => new CertificateRequest(subject, ec, HashAlgorithmName.SHA256),
            _ => throw new InvalidOperationException(),
        };
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(usages, false));
        request.CertificateExtensions.Add(names.Build());
        return request.Create(Ca.SubjectName, X509SignatureGenerator.CreateForECDsa(caKey), DateTimeOffset.UtcNow.AddMinutes(-5),
            notAfter, RandomNumberGenerator.GetBytes(8));
    }

    public void Dispose() => System.IO.Directory.Delete(Directory, true);
}

/// <summary>What a fake Authority Plane was asked.</summary>
internal sealed record TokenAsk(string? ClientId, string? Resource, string? Assertion, string? ProofJkt, string? ProofNonce,
    string? CertificateX5t);

/// <summary>What a fake Data Plane was sent.</summary>
internal sealed record DataCall(string Transport, string? Scheme, JsonObject? Claims, string? ProofJkt, string? ProofNonce,
    string? CertificateX5t);

/// <summary>
/// A Platform Plane, an Authority Plane and a Data Plane on loopback, over TLS under a CA of the test's own, enough to
/// prove what the client shows and sends: the Platform Plane's document, a token endpoint that checks what it is given
/// and issues a token of the shape <c>/token</c> issues, and a Data Plane whose listener runs TLS, where a DPoP proof
/// is checked with its nonce, or mTLS.
/// </summary>
internal sealed class FakePermguard : IAsyncDisposable
{
    internal const string Resource = "permguard://cluster.local/global/local-region/platform/data-plane/dp-01";
    internal const string AuthorityIdentifier = "permguard://cluster.local/global/local-region/platform/authority-plane";
    /// <summary>What the lab's source maps an external PKI's certificate to, named by the PKI's own names alone.</summary>
    internal const string Mapped = "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/orders";
    internal const string Workload = "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/billing";
    private const string JwtBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
    private readonly WebApplication application;
    private string nonce = "n-1";

    private FakePermguard(WebApplication application, int authorityPort, int dataPort)
    {
        this.application = application;
        Platform = $"https://localhost:{authorityPort}";
        Data = dataPort;
    }

    internal string Platform { get; }
    internal int Data { get; }
    internal string Issuer => Platform;
    internal ConcurrentQueue<TokenAsk> Asks { get; } = new();
    internal ConcurrentQueue<DataCall> Calls { get; } = new();

    /// <summary>Seconds a token lives.</summary>
    internal long Lifetime { get; set; } = 600;
    /// <summary>Whether `/token` asks a nonce of a proof.</summary>
    internal bool TokenNeedsNonce { get; set; }
    /// <summary>The client assertions admitted: one presented again is refused, as a spent JWT is.</summary>
    internal ConcurrentDictionary<string, bool> Spent { get; } = new();
    /// <summary>Whether the Data Plane refuses every proof for its nonce.</summary>
    internal bool AlwaysNewNonce { get; set; }
    /// <summary>Whether `/token` answers at all.</summary>
    internal bool AuthorityDown { get; set; }
    /// <summary>Whether `/token` refuses every credential, <c>invalid_client</c>, as for a suspended identity.</summary>
    internal bool AuthorityRefuses { get; set; }
    /// <summary>A change to the token's claims, to issue what was not asked.</summary>
    internal Action<JsonObject>? Tamper { get; set; }
    /// <summary>Overrides of the token answer's `token_type`.</summary>
    internal string? TokenType { get; set; }
    /// <summary>The Authority Plane the Platform Plane's document names.</summary>
    internal string DocumentAuthority { get; set; } = AuthorityIdentifier;
    /// <summary>The address of the Authority Plane the Platform Plane's document names, when not this one's.</summary>
    internal string? DocumentUrl { get; set; }

    internal static async Task<FakePermguard> StartAsync(TestPki pki, bool mtls, string? serverUri = null)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        var server = pki.Server(serverUri);
        var authorityPort = FreePort();
        var dataPort = FreePort();
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.Listen(IPAddress.Loopback, authorityPort, listen => listen.UseHttps(https =>
            {
                https.ServerCertificate = server;
                // The Authority Plane asks for a client certificate without requiring it.
                https.ClientCertificateMode = ClientCertificateMode.AllowCertificate;
                https.AllowAnyClientCertificate();
            }));
            kestrel.Listen(IPAddress.Loopback, dataPort, listen =>
            {
                listen.Protocols = HttpProtocols.Http1AndHttp2;
                listen.UseHttps(https =>
                {
                    https.ServerCertificate = server;
                    https.ClientCertificateMode = mtls ? ClientCertificateMode.RequireCertificate : ClientCertificateMode.NoCertificate;
                    https.AllowAnyClientCertificate();
                });
            });
        });
        builder.Services.AddGrpc();
        var application = builder.Build();
        var fake = new FakePermguard(application, authorityPort, dataPort);
        application.MapGet("/.well-known/permguard-platform", fake.Document);
        application.MapPost("/authority/v1/token", (Func<HttpContext, Task<IResult>>)fake.TokenAsync);
        application.MapPost("/access/v1/evaluation", (Func<HttpContext, Task<IResult>>)fake.Evaluate);
        application.MapGrpcService<Pdp>();
        await application.StartAsync();
        Holder.Current = fake;
        return fake;
    }

    internal static int FreePort()
    {
        var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private IResult Document() => Results.Json(new
    {
        version = 1,
        platform = "permguard://cluster.local/global/local-region/platform/platform-plane",
        org = "cluster.local",
        partition = "global",
        infrastructure = new { sources = new[] { new { name = "local", kind = "x509" } } },
        authority = new { identifier = DocumentAuthority, url = DocumentUrl ?? Platform, issuer = Issuer },
        audit = new { identifier = "permguard://cluster.local/global/local-region/platform/audit-plane/default", peer = Platform, url = Platform, history = Array.Empty<object>() },
        inventory = new { identifier = "permguard://cluster.local/global/local-region/platform/inventory-plane/default", peer = Platform, url = Platform, history = Array.Empty<object>() },
        digest = "sha256:" + new string('0', 64),
    });

    private async Task<IResult> TokenAsync(HttpContext context)
    {
        if (AuthorityDown) return Results.StatusCode(503);
        if (AuthorityRefuses) return Results.Json(new { error = "invalid_client" }, statusCode: 401);
        var form = await context.Request.ReadFormAsync();
        var certificate = await context.Connection.GetClientCertificateAsync();
        if (context.Request.Headers.Authorization.Count != 0)
            return Results.Json(new { error = "invalid_request", error_description = "no secret in a header" }, statusCode: 400);
        var assertion = form["client_assertion"].FirstOrDefault();
        if (assertion is not null && (form["client_assertion_type"].FirstOrDefault() != JwtBearer || certificate is not null ||
                                      form["client_id"].Count != 0))
        {
            return Results.Json(new { error = "invalid_request", error_description = "a client authenticates once" }, statusCode: 400);
        }
        string? jkt = null, proofNonce = null;
        if (context.Request.Headers["DPoP"].ToString() is { Length: > 0 } proof)
        {
            (jkt, proofNonce) = Proofs.Verify(proof, "POST", $"{Platform}/authority/v1/token", null);
            if (TokenNeedsNonce && proofNonce != nonce)
            {
                context.Response.Headers["DPoP-Nonce"] = nonce;
                return Results.Json(new { error = "use_dpop_nonce", error_description = "a nonce" }, statusCode: 400);
            }
        }
        var x5t = certificate is null ? null : Base64Url.Encode(SHA256.HashData(certificate.RawData));
        Asks.Enqueue(new TokenAsk(form["client_id"].FirstOrDefault(), form["resource"].FirstOrDefault(), assertion, jkt,
            proofNonce, x5t));
        if (assertion is not null && jkt is null)
            return Results.Json(new { error = "invalid_dpop_proof", error_description = "a JWT's token is bound to the caller's key" }, statusCode: 400);
        if (assertion is not null && !Spent.TryAdd(assertion, true))
            return Results.Json(new { error = "invalid_client" }, statusCode: 401);
        if (assertion is null && certificate is null)
            return Results.Json(new { error = "invalid_client" }, statusCode: 401);
        // A client_id, when sent, is a URI SAN of the certificate; without one, an external PKI's certificate, the
        // lab's source maps the PKI's own names to Mapped.
        var clientId = form["client_id"].FirstOrDefault();
        if (assertion is null && clientId is not null && !CredentialCertificate.UriNames(certificate!).Contains(clientId))
            return Results.Json(new { error = "invalid_client" }, statusCode: 401);
        var claims = new JsonObject
        {
            ["iss"] = Issuer,
            ["sub"] = assertion is null ? clientId ?? Mapped : Workload,
            ["aud"] = form["resource"].FirstOrDefault(),
            ["exp"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + Lifetime,
            ["jti"] = Guid.NewGuid().ToString(),
        };
        if (jkt is not null) claims["cnf"] = new JsonObject { ["jkt"] = jkt };
        else if (x5t is not null) claims["cnf"] = new JsonObject { ["x5t#S256"] = x5t };
        Tamper?.Invoke(claims);
        var token = $"{Base64Url.Encode("""{"alg":"EdDSA","typ":"at+jwt","kid":"t"}"""u8)}.{Base64Url.Encode(Encoding.UTF8.GetBytes(claims.ToJsonString()))}.c2ln";
        return Results.Json(new
        {
            access_token = token,
            token_type = TokenType ?? (jkt is not null ? "DPoP" : "Bearer"),
            expires_in = Lifetime,
        });
    }

    /// <summary>What the Data Plane checks of a call, as What a Plane checks says: the proof, its nonce, the token's key.</summary>
    private (int Status, string? Code) Check(string transport, string? authorization, string? proof, string url,
        X509Certificate2? certificate)
    {
        string? scheme = null, token = null;
        if (authorization is { Length: > 0 } && authorization.IndexOf(' ') is > 0 and var space)
            (scheme, token) = (authorization[..space], authorization[(space + 1)..]);
        var claims = token is null ? null : JsonNode.Parse(Base64Url.Decode(token.Split('.')[1]))!.AsObject();
        string? jkt = null, proofNonce = null;
        if (scheme == "DPoP")
        {
            if (proof is null) return (401, "invalid_dpop_proof");
            (jkt, proofNonce) = Proofs.Verify(proof, "POST", url, token);
            if (AlwaysNewNonce || proofNonce != nonce)
            {
                if (AlwaysNewNonce) nonce = $"n-{Guid.NewGuid():N}";
                return (401, "use_dpop_nonce");
            }
            if (claims?["cnf"]?["jkt"]?.GetValue<string>() != jkt) return (401, "invalid_dpop_proof");
        }
        var x5t = certificate is null ? null : Base64Url.Encode(SHA256.HashData(certificate.RawData));
        Calls.Enqueue(new DataCall(transport, scheme, claims, jkt, proofNonce, x5t));
        // A bearer travels beside the certificate it is bound to: there is no other.
        if (scheme == "Bearer" && (x5t is null || claims?["cnf"]?["x5t#S256"]?.GetValue<string>() != x5t))
            return (401, "unauthenticated");
        return (200, null);
    }

    private async Task<IResult> Evaluate(HttpContext context)
    {
        var certificate = await context.Connection.GetClientCertificateAsync();
        var (status, code) = Check("http", context.Request.Headers.Authorization.ToString(),
            context.Request.Headers["DPoP"].FirstOrDefault(), $"https://{context.Request.Host}/access/v1/evaluation", certificate);
        context.Response.Headers["DPoP-Nonce"] = nonce;
        if (status != 200)
        {
            context.Response.Headers.WWWAuthenticate = $"DPoP error=\"{code}\"";
            return Results.Json(new { code = "unauthenticated", message = code }, statusCode: status);
        }
        return Results.Json(new { decision = true });
    }

    /// <summary>The fake's Data Plane over gRPC.</summary>
    private sealed class Pdp : Proto.PolicyDecisionPoint.PolicyDecisionPointBase
    {
        public override async Task<Proto.EvaluateResponse> Evaluate(Proto.EvaluateRequest request, ServerCallContext context)
        {
            var fake = Holder.Current!;
            var http = context.GetHttpContext();
            var (status, code) = fake.Check("grpc", context.RequestHeaders.GetValue("authorization"),
                context.RequestHeaders.GetValue("dpop"),
                $"https://127.0.0.1:{fake.Data}/permguard.data.v1.PolicyDecisionPoint/Evaluate",
                await http.Connection.GetClientCertificateAsync());
            if (status != 200)
            {
                throw new RpcException(new Status(StatusCode.Unauthenticated, code!), new Metadata
                {
                    { "permguard-error-class", "authorization" },
                    { "permguard-error-code", code! },
                    { "dpop-nonce", fake.nonce },
                });
            }
            await context.WriteResponseHeadersAsync(new Metadata { { "dpop-nonce", fake.nonce } });
            return new Proto.EvaluateResponse { Decision = true };
        }
    }

    /// <summary>The fake the gRPC service answers for: one at a time, as the tests that use it run in one collection.</summary>
    private sealed class Holder
    {
        internal static FakePermguard? Current;
    }

    internal void Rotate(string fresh) => nonce = fresh;

    public async ValueTask DisposeAsync() => await application.DisposeAsync();
}

/// <summary>A DPoP proof checked as a Plane checks it (RFC 9449; What a Plane checks).</summary>
internal static class Proofs
{
    /// <summary>The proof's key thumbprint and nonce, once its header, signature, method, URL and token hash are checked.</summary>
    internal static (string Jkt, string? Nonce) Verify(string proof, string method, string url, string? token)
    {
        var parts = proof.Split('.');
        var header = JsonNode.Parse(Base64Url.Decode(parts[0]))!.AsObject();
        var claims = JsonNode.Parse(Base64Url.Decode(parts[1]))!.AsObject();
        Assert("dpop+jwt", header["typ"]?.GetValue<string>());
        var jwk = header["jwk"]!.AsObject();
        Xunit.Assert.False(jwk.ContainsKey("d"), "a proof's jwk carries no private member");
        var data = Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}");
        var signature = Base64Url.Decode(parts[2]);
        var alg = header["alg"]!.GetValue<string>();
        bool verified;
        string thumbprint;
        if (jwk["kty"]!.GetValue<string>() == "EC")
        {
            var (x, y, crv) = (jwk["x"]!.GetValue<string>(), jwk["y"]!.GetValue<string>(), jwk["crv"]!.GetValue<string>());
            using var key = ECDsa.Create(new ECParameters
            {
                Curve = crv == "P-256" ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP384,
                Q = new ECPoint { X = Base64Url.Decode(x), Y = Base64Url.Decode(y) },
            });
            Assert(crv == "P-256" ? "ES256" : "ES384", alg);
            verified = key.VerifyData(data, signature, crv == "P-256" ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA384);
            thumbprint = $$"""{"crv":"{{crv}}","kty":"EC","x":"{{x}}","y":"{{y}}"}""";
        }
        else
        {
            var (n, e) = (jwk["n"]!.GetValue<string>(), jwk["e"]!.GetValue<string>());
            using var key = RSA.Create(new RSAParameters { Modulus = Base64Url.Decode(n), Exponent = Base64Url.Decode(e) });
            Assert("PS256", alg);
            verified = key.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            thumbprint = $$"""{"e":"{{e}}","kty":"RSA","n":"{{n}}"}""";
        }
        Xunit.Assert.True(verified, "the proof's signature verifies with its jwk");
        Assert(method, claims["htm"]?.GetValue<string>());
        Assert(url, claims["htu"]?.GetValue<string>());
        Xunit.Assert.InRange(claims["iat"]!.GetValue<long>(), DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 60,
            DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 60);
        Xunit.Assert.Equal(22, claims["jti"]!.GetValue<string>().Length);
        Assert(token is null ? null : Base64Url.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(token))),
            claims["ath"]?.GetValue<string>());
        return (Base64Url.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(thumbprint))), claims["nonce"]?.GetValue<string>());
    }

    private static void Assert(string? expected, string? actual) => Xunit.Assert.Equal(expected, actual);
}

/// <summary>
/// A SPIFFE Workload API giving the SVIDs it is handed: on a Unix socket, or on Windows on loopback TCP. A path there
/// starts with a drive, and <c>unix://</c> takes a path from <c>/</c>: <c>tcp://</c>, which the client takes on every
/// system, is the address a test can name.
/// </summary>
internal sealed class FakeWorkloadApi : IAsyncDisposable
{
    private readonly WebApplication application;

    private FakeWorkloadApi(WebApplication application, string socket)
    {
        this.application = application;
        Socket = socket;
    }

    internal string Socket { get; }
    internal static List<(string Id, byte[] Chain, byte[] Key)> Svids { get; } = [];

    internal static async Task<FakeWorkloadApi> StartAsync()
    {
        var path = Path.Combine(Path.GetTempPath(), $"pg-{Guid.NewGuid():N}"[..12] + ".sock");
        var port = OperatingSystem.IsWindows() ? FakePermguard.FreePort() : 0;
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            if (port != 0) kestrel.Listen(IPAddress.Loopback, port, listen => listen.Protocols = HttpProtocols.Http2);
            else kestrel.ListenUnixSocket(path, listen => listen.Protocols = HttpProtocols.Http2);
        });
        builder.Services.AddGrpc();
        var application = builder.Build();
        application.MapGrpcService<Agent>();
        await application.StartAsync();
        return new FakeWorkloadApi(application, port != 0 ? $"tcp://127.0.0.1:{port}" : $"unix://{path}");
    }

    private sealed class Agent : Spiffe.SpiffeWorkloadAPI.SpiffeWorkloadAPIBase
    {
        public override async Task FetchX509SVID(Spiffe.X509SVIDRequest request,
            IServerStreamWriter<Spiffe.X509SVIDResponse> responseStream, ServerCallContext context)
        {
            if (context.RequestHeaders.GetValue("workload.spiffe.io") != "true")
                throw new RpcException(new Status(StatusCode.InvalidArgument, "security header missing"));
            var answer = new Spiffe.X509SVIDResponse();
            foreach (var (id, chain, key) in Svids)
            {
                answer.Svids.Add(new Spiffe.X509SVID
                {
                    SpiffeId = id,
                    X509Svid = Google.Protobuf.ByteString.CopyFrom(chain),
                    X509SvidKey = Google.Protobuf.ByteString.CopyFrom(key),
                });
            }
            await responseStream.WriteAsync(answer);
            await Task.Delay(Timeout.Infinite, context.CancellationToken).ContinueWith(_ => { });
        }
    }

    public async ValueTask DisposeAsync()
    {
        await application.DisposeAsync();
        File.Delete(Socket["unix://".Length..]);
    }
}
