// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;

namespace Permguard;

/// <summary>
/// The built-in credentials (<c>req1-iam-community.md</c> SDKs), each named by what it is, and the one the environment
/// names. Files are read again when they change. Nothing here prints a key, a JWT or a token.
/// </summary>
/// <remarks>
/// | Credential                     | In code                                                   | Environment                                              |
/// | ------------------------------ | --------------------------------------------------------- | -------------------------------------------------------- |
/// | Certificate                    | <see cref="FromFiles"/>                                   | <c>PERMGUARD_CREDENTIAL_CERT</c>, <c>_KEY</c>, <c>_CHAIN</c> |
/// | SPIFFE                         | <see cref="FromSpiffe"/>                                  | <c>PERMGUARD_CREDENTIAL_SPIFFE_SOCKET</c>, <c>_SPIFFE_ID</c> |
/// | JWT of an <c>oidc</c> source   | <see cref="FromJwtFile"/>, <see cref="FromJwtProvider"/>  | <c>PERMGUARD_CREDENTIAL_JWT_FILE</c>                     |
/// | Token given, never renewed     | <see cref="FromToken(string, AsymmetricAlgorithm)"/>, <see cref="FromToken(string, CredentialCertificate)"/> | none: given by the caller |
/// </remarks>
public static class Credential
{
    /// <summary>The credential's certificate, PEM, its chain after it or not.</summary>
    public const string CertificateVariable = "PERMGUARD_CREDENTIAL_CERT";
    /// <summary>The certificate's private key, PEM, readable by its owner alone.</summary>
    public const string KeyVariable = "PERMGUARD_CREDENTIAL_KEY";
    /// <summary>The intermediates between the certificate and its source's CA, PEM, when it chains through some.</summary>
    public const string ChainVariable = "PERMGUARD_CREDENTIAL_CHAIN";
    /// <summary>The SPIFFE Workload API the SVID is read from.</summary>
    public const string SpiffeSocketVariable = "PERMGUARD_CREDENTIAL_SPIFFE_SOCKET";
    /// <summary>The SPIFFE ID of the SVID to take, when the Workload API gives more than one.</summary>
    public const string SpiffeIdVariable = "PERMGUARD_CREDENTIAL_SPIFFE_ID";
    /// <summary>A file holding one JWT of an <c>oidc</c> source, read again for each token, readable by its owner alone.</summary>
    public const string JwtFileVariable = "PERMGUARD_CREDENTIAL_JWT_FILE";
    /// <summary>
    /// Where every SPIFFE library finds the Workload API: <see cref="FromSpiffe"/> reads it when it is given no socket;
    /// alone it is no credential, and <see cref="FromEnv"/> never reads it.
    /// </summary>
    public const string SpiffeEndpointSocketVariable = "SPIFFE_ENDPOINT_SOCKET";

    /// <summary>
    /// The one credential the environment names: <c>PERMGUARD_CREDENTIAL_CERT</c> with <c>PERMGUARD_CREDENTIAL_KEY</c>,
    /// and <c>PERMGUARD_CREDENTIAL_CHAIN</c> when there are intermediates; <c>PERMGUARD_CREDENTIAL_SPIFFE_SOCKET</c>, and
    /// <c>PERMGUARD_CREDENTIAL_SPIFFE_ID</c> when it gives more than one SVID; or <c>PERMGUARD_CREDENTIAL_JWT_FILE</c>.
    /// None, or more than one, is refused <c>usage</c>, naming the variables; <c>SPIFFE_ENDPOINT_SOCKET</c> alone is no
    /// credential.
    /// </summary>
    public static ICredential FromEnv() => FromVariables(Environment.GetEnvironmentVariable);

    internal static ICredential FromVariables(Func<string, string?> variable)
    {
        string? Named(string name) => variable(name) is { Length: > 0 } value && !string.IsNullOrWhiteSpace(value) ? value : null;
        var (certificate, key, chain) = (Named(CertificateVariable), Named(KeyVariable), Named(ChainVariable));
        var (socket, spiffeId) = (Named(SpiffeSocketVariable), Named(SpiffeIdVariable));
        var jwt = Named(JwtFileVariable);
        var groups = 0;
        if (certificate is not null || key is not null || chain is not null) groups++;
        if (socket is not null || spiffeId is not null) groups++;
        if (jwt is not null) groups++;
        switch (groups)
        {
            case 0:
                throw Refusal.Usage(
                    $"the environment names no credential: a certificate, {CertificateVariable} and {KeyVariable} " +
                    $"({ChainVariable} for its intermediates); an SVID, {SpiffeSocketVariable} ({SpiffeIdVariable} when it " +
                    $"gives several); or a JWT, {JwtFileVariable}. {SpiffeEndpointSocketVariable} alone names none");
            case > 1:
                var set = new[] { CertificateVariable, KeyVariable, ChainVariable, SpiffeSocketVariable, SpiffeIdVariable, JwtFileVariable }
                    .Where(name => Named(name) is not null);
                throw Refusal.Usage(
                    $"the environment names more than one credential ({string.Join(", ", set)}): a client has one");
        }
        if (jwt is not null) return FromJwtFile(jwt);
        if (socket is not null || spiffeId is not null)
        {
            return socket is not null
                ? FromSpiffe(socket, spiffeId)
                : throw Refusal.Usage(
                    $"an SVID is read from the Workload API {SpiffeSocketVariable} names: {SpiffeIdVariable} alone names none");
        }
        if (certificate is null || key is null)
            throw Refusal.Usage($"a certificate is named by both {CertificateVariable} and {KeyVariable}");
        return FromFiles(certificate, key, chain);
    }

    /// <summary>
    /// A certificate, its key and, when it chains to its source's CA through intermediates, the chain, PEM, read now, so
    /// a missing or unreadable file is refused <c>usage</c> here, and again whenever any changes; while what is read
    /// holds no certificate and its key, as halfway through a replacement, the certificate held serves until it expires.
    /// The certificate's one URI SAN is the identifier it proves, the key the certificate's (PKCS#8, SEC1 or PKCS#1),
    /// readable by its owner only.
    /// </summary>
    public static ICredential FromFiles(string certificateFile, string keyFile, string? chainFile = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(certificateFile);
        ArgumentException.ThrowIfNullOrWhiteSpace(keyFile);
        if (chainFile is not null) ArgumentException.ThrowIfNullOrWhiteSpace(chainFile);
        var files = new CertificateFiles(certificateFile, keyFile, chainFile);
        files.Current();
        return files;
    }

    /// <summary>
    /// The X.509-SVID the SPIFFE Workload API at <paramref name="socket"/> gives, <c>SPIFFE_ENDPOINT_SOCKET</c> when it
    /// is null: the caller chose SPIFFE, and the standard variable says where the Workload API is. Neither is refused
    /// <c>usage</c>, naming both. The one of <paramref name="spiffeId"/> when it gives several; fetched again at half its
    /// validity.
    /// </summary>
    public static ICredential FromSpiffe(string? socket = null, string? spiffeId = null) =>
        new WorkloadApi(WorkloadApi.Socket(socket, Environment.GetEnvironmentVariable), spiffeId);

    /// <summary>
    /// A file holding one JWT of an <c>oidc</c> source, read now, so a missing file, one others may read or one that
    /// holds no JWT is refused <c>usage</c> here, and again for each token, as the agent of its issuer keeps it fresh,
    /// and only when nobody but its owner reads it: presented at the token endpoint as a client assertion with a
    /// DPoP proof of a key the credential makes in memory. It has no certificate: it reaches TLS listeners only.
    /// </summary>
    public static ICredential FromJwtFile(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        if (!Jwt.Compact(CredentialFiles.ReadPrivate(path, "the JWT file").Trim()))
            throw Refusal.Usage($"the JWT file {path} holds no JWT: one compact JWS, three base64url parts");
        return new JwtAssertion(_ => Task.FromResult(CredentialFiles.ReadPrivate(path, "the JWT file")), $"the JWT file {path}");
    }

    /// <summary><see cref="FromJwtFile"/> with the JWT <paramref name="provider"/> returns, asked for each token.</summary>
    public static ICredential FromJwtProvider(Func<CancellationToken, Task<string>> provider)
    {
        ArgumentNullException.ThrowIfNull(provider);
        return new JwtAssertion(provider, "a JWT provider");
    }

    /// <summary>
    /// A <c>DPoP</c> token obtained elsewhere, with the private key, EC or RSA, its <c>cnf.jkt</c> names: sent with a
    /// proof of that key, toward TLS listeners, until it expires, never renewed.
    /// </summary>
    public static ICredential FromToken(string token, AsymmetricAlgorithm key) => key switch
    {
        ECDsa ec => new GivenToken(token, TokenType.DPoP, ProofKey.Of(ec), null),
        RSA rsa => new GivenToken(token, TokenType.DPoP, ProofKey.Of(rsa), null),
        null => throw new ArgumentNullException(nameof(key)),
        _ => throw Refusal.Usage("a token given comes with the EC or RSA key its cnf.jkt names"),
    };

    /// <summary>
    /// A token obtained elsewhere bound to <paramref name="certificate"/> by <c>cnf.x5t#S256</c>: sent beside the
    /// certificate, toward listeners that ask for it (mTLS), until it expires, never renewed.
    /// </summary>
    public static ICredential FromToken(string token, CredentialCertificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return new GivenToken(token, TokenType.Bearer, certificate.ProofKey, certificate);
    }
}

/// <summary>
/// The built-in certificate credential: a certificate, its key and its chain in files, read when it is made and again
/// when any changes, the certificate held serving while what is read is unusable and it has not expired;
/// its token exchanged at the token endpoint by the certificate itself (<c>tls_client_auth</c>).
/// </summary>
internal sealed class CertificateFiles(string certificate, string key, string? chain) : ICredential
{
    private readonly object gate = new();
    private ((DateTime, long), (DateTime, long), (DateTime, long))? stamp;
    private CredentialCertificate? held;

    public ValueTask<CredentialCertificate?> CertificateAsync(CancellationToken cancellationToken) =>
        ValueTask.FromResult<CredentialCertificate?>(Current());

    public ValueTask<ProofKey> ProofKeyAsync(CancellationToken cancellationToken) => ValueTask.FromResult(Current().ProofKey);

    public async ValueTask<Token> TokenAsync(TokenRequest request, CancellationToken cancellationToken) =>
        await request.Endpoint.ExchangeCertificateAsync(cancellationToken).ConfigureAwait(false);

    internal CredentialCertificate Current()
    {
        var now = (CredentialFiles.Stamp(certificate), CredentialFiles.Stamp(key),
            chain is null ? (DateTime.MinValue, 0) : CredentialFiles.Stamp(chain));
        lock (gate)
        {
            if (held is not null && stamp == now) return held;
        }
        CredentialCertificate read;
        try
        {
            var certificates = CredentialFiles.ReadPublic(certificate, "the certificate file");
            if (chain is not null) certificates += "\n" + CredentialFiles.ReadPublic(chain, "the chain file");
            var keyPem = CredentialFiles.ReadPrivate(key, "the private key");
            read = CredentialCertificate.FromPem(certificates, keyPem, certificate);
        }
        catch (Refusal)
        {
            // Files halfway through their replacement: the certificate held serves until it expires, and they are
            // read again on the next ask.
            lock (gate)
            {
                if (held is not null && held.NotAfter > DateTimeOffset.UtcNow) return held;
            }
            throw;
        }
        lock (gate)
        {
            if (held is null || held.Digest != read.Digest) held = read;
            stamp = now;
            return held;
        }
    }

    public override string ToString() => chain is null
        ? $"the certificate {certificate} and its key {key}"
        : $"the certificate {certificate}, its key {key} and its chain {chain}";
}

/// <summary>
/// The built-in JWT credential: a JWT of an <c>oidc</c> Identity Source, read from a file or asked of a provider for
/// each token, presented at the token endpoint as an RFC 7523 client assertion with a DPoP proof
/// (<c>private_key_jwt</c>). Its tokens are bound to a key it makes once, in memory: it has no certificate, so it
/// reaches TLS listeners only. A JWT is spent at the token endpoint, so each token takes a new one.
/// </summary>
internal sealed class JwtAssertion(Func<CancellationToken, Task<string>> jwt, string described) : ICredential
{
    private readonly ProofKey proofKey = ProofKey.Generate();

    public ValueTask<CredentialCertificate?> CertificateAsync(CancellationToken cancellationToken) =>
        ValueTask.FromResult<CredentialCertificate?>(null);

    public ValueTask<ProofKey> ProofKeyAsync(CancellationToken cancellationToken) => ValueTask.FromResult(proofKey);

    public async ValueTask<Token> TokenAsync(TokenRequest request, CancellationToken cancellationToken)
    {
        var given = await jwt(cancellationToken).ConfigureAwait(false) ??
            throw Refusal.Usage($"{described} returned no JWT");
        return await request.Endpoint.ExchangeAssertionAsync(given.Trim(), cancellationToken).ConfigureAwait(false);
    }

    public override string ToString() => described;
}

/// <summary>
/// The built-in token given: an access token obtained elsewhere, with the key it is bound to, never renewed. A
/// <c>DPoP</c> one comes with the key its <c>cnf.jkt</c> names and reaches TLS listeners, with a proof of that key; a
/// certificate-bound one comes with the certificate its <c>cnf.x5t#S256</c> names and reaches the listeners that ask for
/// it. It is checked when it is given, an access token (<c>typ</c> <c>at+jwt</c>) bound to that key, with an
/// <c>exp</c> and an <c>aud</c>, a string or an array of one; and before it is sent, in this order: for the resource
/// asked (<c>usage</c>), bound as the listener asks (<c>usage</c>), not expired (<c>unauthenticated</c>).
/// </summary>
internal sealed class GivenToken : ICredential
{
    private readonly string token;
    private readonly TokenType type;
    private readonly ProofKey proofKey;
    private readonly CredentialCertificate? certificate;
    private readonly string audience;
    private readonly DateTimeOffset expiresAt;
    private readonly string bound;

    internal GivenToken(string token, TokenType type, ProofKey proofKey, CredentialCertificate? certificate)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(token);
        if (token.Any(c => c <= 0x20 || c >= 0x7f) || Jwt.Header(token) is not { } header || Jwt.Claims(token) is not { } read ||
            !header.TryGetProperty("typ", out var typ) || typ.ValueKind != JsonValueKind.String || typ.GetString() != "at+jwt")
        {
            throw Refusal.Usage("the token given is not an access token, a JWT of `typ` at+jwt");
        }
        var (member, expected) = type == TokenType.DPoP ? ("jkt", proofKey.Jkt) : ("x5t#S256", certificate!.X5t);
        if (!read.TryGetProperty("cnf", out var cnf) || !TokenEndpoint.Only(cnf, member, expected))
        {
            throw Refusal.Usage(
                $"the token given is not bound to the key given with it: its `cnf` names no `{member}` of " +
                (type == TokenType.DPoP ? "that key" : "that certificate"));
        }
        audience = Jwt.GivenAudience(read) ??
            throw Refusal.Usage("the token given names no `aud`, the one Plane it is for: a string, or an array of one");
        if (!read.TryGetProperty("exp", out var exp) || !exp.TryGetInt64(out var seconds))
            throw Refusal.Usage("the token given has no `exp`: a token given is never renewed, and ends when it expires");
        this.token = token;
        this.type = type;
        this.proofKey = proofKey;
        this.certificate = certificate;
        expiresAt = DateTimeOffset.FromUnixTimeSeconds(seconds);
        bound = expected;
    }

    public ValueTask<CredentialCertificate?> CertificateAsync(CancellationToken cancellationToken) =>
        ValueTask.FromResult(certificate);

    public ValueTask<ProofKey> ProofKeyAsync(CancellationToken cancellationToken) => ValueTask.FromResult(proofKey);

    public ValueTask<Token> TokenAsync(TokenRequest request, CancellationToken cancellationToken)
    {
        if (audience != request.Resource)
            throw Refusal.Usage($"the token given is not for {request.Resource}: its `aud` names another destination");
        if (type == TokenType.Bearer && request.Binding == TokenBinding.Dpop)
        {
            throw Refusal.Usage(
                "the token given is bound to its certificate (cnf.x5t#S256) and is sent beside it to listeners with " +
                "mutual TLS only: this listener asks for no client certificate");
        }
        if (expiresAt <= DateTimeOffset.UtcNow)
            throw Refusal.NotAuthenticated($"the token given expired at {Refusal.Utc(expiresAt)}: a token given is never renewed");
        return ValueTask.FromResult(new Token(token, type, expiresAt, bound));
    }

    public override string ToString() => $"a token given, {(type == TokenType.DPoP ? "DPoP" : "Bearer")}";
}
