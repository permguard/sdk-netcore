// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Text.Json;

namespace Permguard;

/// <summary>
/// The token endpoint of the Authority Plane the Platform Plane names, <c>POST /authority/v1/token</c>, as the SDK
/// gives it to an <see cref="ICredential"/> in each <see cref="TokenRequest"/>: the two ways a credential exchanges
/// itself there for a token for the request's resource, bound as the request asks (<c>req1-iam-community.md</c>
/// Exchange a credential for a token).
/// </summary>
/// <remarks>
/// | Exchange                       | Client authentication                                                       | Token                                       |
/// | ------------------------------ | --------------------------------------------------------------------------- | ------------------------------------------- |
/// | <see cref="ExchangeCertificateAsync"/> | <c>tls_client_auth</c> (RFC 8705): the connection shows the credential's certificate, <c>client_id</c> its Permguard ID or SPIFFE ID when it names one | <c>cnf.x5t#S256</c>, or <c>cnf.jkt</c> with a DPoP proof |
/// | <see cref="ExchangeAssertionAsync"/> | <c>private_key_jwt</c> (RFC 7523): the JWT as a client assertion, with a DPoP proof of the credential's proof key | <c>cnf.jkt</c> of that key |
/// A token is given back only when it is the one asked (D-231): an access token of the scheme asked, bound to the key
/// or the certificate asked and nothing else, for the resource, from the issuer the Platform Plane publishes; any other
/// is refused <c>unauthenticated</c>. A <c>use_dpop_nonce</c> refusal is signed again with the nonce given, once.
/// Nothing here prints a JWT or a token.
/// </remarks>
public sealed class TokenEndpoint
{
    private const string TokenPath = "/authority/v1/token";
    private const string JwtBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
    private const int MaximumBytes = 64 * 1024;

    private readonly PlatformPlane? platform;
    private readonly TlsTrust trust;
    private readonly string resource;
    private readonly TokenBinding binding;
    private readonly ICredential credential;
    private readonly Nonce nonce;

    internal TokenEndpoint(PlatformPlane? platform, TlsTrust trust, string resource, TokenBinding binding,
        ICredential credential, Nonce nonce)
    {
        this.platform = platform;
        this.trust = trust;
        this.resource = resource;
        this.binding = binding;
        this.credential = credential;
        this.nonce = nonce;
    }

    /// <summary>The Authority Plane's token endpoint at <paramref name="authority"/>: the URL a token request's DPoP proof names.</summary>
    internal static string TokenUrl(Uri authority) => authority.GetLeftPart(UriPartial.Path).TrimEnd('/') + TokenPath;

    /// <summary>
    /// A token for the certificate the credential shows, over a connection that shows it: bound to the certificate
    /// toward an mTLS listener, to the credential's proof key with a DPoP proof toward a TLS one.
    /// </summary>
    public async Task<Token> ExchangeCertificateAsync(CancellationToken cancellationToken = default)
    {
        var shown = await credential.CertificateAsync(cancellationToken).ConfigureAwait(false) ??
            throw Refusal.Usage("a certificate is exchanged for a token by showing it, and the credential has none");
        // A certificate an external PKI names by its own names sends no client_id: its source's rules map it.
        var clientId = shown.ClientId;
        var form = new List<KeyValuePair<string, string>>
        {
            new("grant_type", "client_credentials"),
            new("resource", resource),
        };
        if (clientId is not null) form.Add(new("client_id", clientId));
        return await ExchangeAsync(form, shown,
            $"the certificate of {clientId ?? shown.Certificate.Subject}: it chains to no active Identity Source its identity admits, is outside " +
            "its dates, or is revoked", cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// A token for <paramref name="jwt"/>, a JWT of an <c>oidc</c> Identity Source, presented as a client assertion
    /// with a DPoP proof of the credential's proof key, to which the token is bound: toward TLS listeners only. A JWT
    /// is spent here: the next token takes a new one.
    /// </summary>
    public async Task<Token> ExchangeAssertionAsync(string jwt, CancellationToken cancellationToken = default)
    {
        if (binding == TokenBinding.Certificate)
        {
            throw new Refusal("validation", Codes.TlsClientCertificateRequired,
                "a JWT's token is bound with DPoP and reaches TLS listeners only: this listener asks for a certificate");
        }
        if (!Jwt.Compact(jwt))
            throw Refusal.Usage("the JWT is not a compact JWS, three base64url parts");
        var form = new List<KeyValuePair<string, string>>
        {
            new("grant_type", "client_credentials"),
            new("resource", resource),
            new("client_assertion_type", JwtBearer),
            new("client_assertion", jwt),
        };
        return await ExchangeAsync(form, null,
            "the JWT: its issuer is no active `oidc` Identity Source its identity admits, or it is outside its audience " +
            "or dates, already used, or not signed by a key of its issuer; a JWT is spent at the token endpoint, so replace it",
            cancellationToken).ConfigureAwait(false);
    }

    private async Task<Token> ExchangeAsync(List<KeyValuePair<string, string>> form, CredentialCertificate? shown,
        string refused, CancellationToken cancellationToken)
    {
        if (platform is null)
        {
            throw Refusal.Usage(
                "a credential that exchanges at the token endpoint needs the Platform Plane, where the Authority Plane is " +
                $"read: ClientOptions.PlatformEndpoint or {PlatformPlane.EndpointVariable}");
        }
        var record = await platform.RecordAsync(cancellationToken).ConfigureAwait(false);
        var destination = PermguardId.Parse(resource);
        if (destination.Org != record.Org || destination.Partition != record.Partition)
        {
            // Planes work together only inside one partition: no token is asked toward another.
            throw Refusal.Usage(
                $"the resource {resource} is not of the Platform Plane's partition, {record.Org}/{record.Partition}: " +
                "its tokens would be asked of another installation");
        }
        var url = TokenUrl(record.AuthorityUrl);
        var proofKey = binding == TokenBinding.Dpop
            ? await credential.ProofKeyAsync(cancellationToken).ConfigureAwait(false)
            : null;
        using var client = new HttpClient(trust.Handler(record.AuthorityUrl.Host, shown, null));
        var given = nonce.Value;
        for (var attempt = 0; ; attempt++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = new FormUrlEncodedContent(form) };
            request.Headers.Accept.ParseAdd("application/json");
            if (proofKey is not null)
                request.Headers.TryAddWithoutValidation("DPoP", proofKey.Proof("POST", url, null, given, DateTimeOffset.UtcNow));
            HttpResponseMessage answered;
            try
            {
                answered = await client.SendAsync(request, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception error) when (error is HttpRequestException or IOException)
            {
                throw new Refusal(Refusal.Unavailable, Codes.ConnectFailed,
                    $"the Authority Plane at {record.AuthorityUrl.GetLeftPart(UriPartial.Authority)} could not be reached: {error.Message}",
                    innerException: error);
            }
            using var response = answered;
            string? fresh = null;
            if (response.Headers.TryGetValues("DPoP-Nonce", out var nonces)) nonce.Value = fresh = nonces.First();
            var body = await Bounded.ReadAsync(response, MaximumBytes, cancellationToken).ConfigureAwait(false);
            if (response.StatusCode == HttpStatusCode.OK)
                return Checked(body, proofKey, shown, record);
            var refusal = Failure(response.StatusCode, body, refused);
            // RFC 9449, section 8: sign again with the nonce the Authority Plane gave, once; a second refusal is the answer.
            if (proofKey is not null && attempt == 0 && refusal.Code == Codes.UseDpopNonce && fresh is { } next)
            {
                given = next;
                continue;
            }
            throw refusal;
        }
    }

    /// <summary>The token answered, checked to be the one asked; a refusal otherwise.</summary>
    private Token Checked(byte[] body, ProofKey? proofKey, CredentialCertificate? shown, PlatformRecord record)
    {
        string token, type;
        long lifetime;
        try
        {
            using var document = JsonDocument.Parse(body);
            var root = document.RootElement;
            token = root.GetProperty("access_token").GetString() ?? "";
            type = root.GetProperty("token_type").GetString() ?? "";
            lifetime = root.GetProperty("expires_in").GetInt64();
        }
        catch (Exception error) when (error is JsonException or KeyNotFoundException or InvalidOperationException
                                          or FormatException)
        {
            throw new Refusal(Refusal.Unavailable, Codes.MalformedResponse,
                "the Authority Plane answered something that is not a token answer", innerException: error);
        }
        if (lifetime <= 0 || Jwt.Header(token) is not { } header || Jwt.Claims(token) is not { } claims ||
            !header.TryGetProperty("typ", out var typ) || !string.Equals(typ.GetString(), "at+jwt", StringComparison.OrdinalIgnoreCase))
        {
            throw Refusal.NotAuthenticated("the token endpoint issued something other than an access token");
        }
        var expected = binding == TokenBinding.Dpop ? TokenType.DPoP : TokenType.Bearer;
        if (!string.Equals(type, expected.ToString(), StringComparison.OrdinalIgnoreCase))
        {
            throw Refusal.NotAuthenticated(
                $"the token endpoint issued a {Grammar.Shown(type)} token where a {expected} one was asked");
        }
        var (member, bound) = binding == TokenBinding.Dpop ? ("jkt", proofKey!.Jkt) : ("x5t#S256", shown!.X5t);
        if (!claims.TryGetProperty("cnf", out var cnf) || !Only(cnf, member, bound))
            throw Refusal.NotAuthenticated("the token endpoint bound the token to another confirmation than the one asked");
        if (!claims.TryGetProperty("iss", out var iss) || iss.GetString() != record.Issuer)
            throw Refusal.NotAuthenticated($"the token was issued by another issuer than {record.Issuer}");
        if (!Jwt.ForAudience(claims, resource))
            throw Refusal.NotAuthenticated($"the token is not for {resource}");
        return new Token(token, expected, DateTimeOffset.UtcNow.AddSeconds(lifetime), bound);
    }

    /// <summary>Whether <paramref name="cnf"/> holds exactly <paramref name="member"/>, of <paramref name="value"/>.</summary>
    internal static bool Only(JsonElement cnf, string member, string value) =>
        cnf.ValueKind == JsonValueKind.Object && cnf.EnumerateObject().Count() == 1 &&
        cnf.TryGetProperty(member, out var given) && given.ValueKind == JsonValueKind.String && given.GetString() == value;

    /// <summary>
    /// RFC 6749's refusal as a <see cref="Refusal"/>: its <c>error</c> and <c>error_description</c>, or the
    /// <c>code</c> and <c>message</c> of Permguard's envelope a Plane not ready answers with (D-464); never anything
    /// sent. <c>invalid_client</c> never says which of its causes holds, so <paramref name="refused"/> names them all.
    /// </summary>
    private static Refusal Failure(HttpStatusCode status, byte[] body, string refused)
    {
        string? error = null, description = null;
        try
        {
            using var document = JsonDocument.Parse(body);
            var root = document.RootElement;
            string? Text(string name) => root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
                ? Grammar.Shown(value.GetString()!)
                : null;
            error = Text("error") ?? Text("code");
            description = Text("error_description") ?? Text("message");
        }
        catch (JsonException)
        {
            // A proxy may answer something else: the status says enough.
        }
        var code = error ?? "http_status";
        var message = code == "invalid_client"
            ? $"the Authority Plane did not accept {refused}"
            : description is { Length: > 0 }
                ? $"the Authority Plane issued no token: {description}"
                : "the Authority Plane issued no token";
        var errorClass = (int)status switch
        {
            400 => "validation",
            401 or 403 => "authorization",
            _ => Refusal.Unavailable,
        };
        return new Refusal(errorClass, code, message, (int)status);
    }

    /// <summary>Never a JWT or a token: the resource and the binding asked.</summary>
    public override string ToString() => $"the token endpoint, for {resource}, {binding}";
}

/// <summary>The last <c>DPoP-Nonce</c> the Authority Plane gave a client, signed into its next proof there.</summary>
internal sealed class Nonce
{
    private string? value;

    internal string? Value
    {
        get => Volatile.Read(ref value);
        set => Volatile.Write(ref this.value, value);
    }
}
