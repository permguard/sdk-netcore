// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace Permguard;

/// <summary>A token's profile (<c>req1-iam-community.md</c> Token profiles): exactly one, never combined.</summary>
internal enum TokenProfile
{
    /// <summary>An access key's token, without <c>cnf</c>, sent as <c>Bearer</c> on TLS.</summary>
    Bearer,
    /// <summary>Bound to a key by <c>cnf.jkt</c>, sent as <c>DPoP</c> with a proof, on TLS.</summary>
    Dpop,
    /// <summary>Bound to the certificate by <c>cnf.x5t#S256</c>, sent as <c>Bearer</c> beside it, on mTLS.</summary>
    Certificate,
}

/// <summary>A token, its profile, the key its proofs are signed with, and when it stops serving.</summary>
internal sealed record Issued(string Token, TokenProfile Profile, ProofKey? Key, DateTimeOffset ExpiresAt, TimeSpan Ahead)
{
    /// <summary>Whether it still serves at <paramref name="now"/>, ahead of its end: a third of its lifetime left.</summary>
    internal bool Serves(DateTimeOffset now) => ExpiresAt > now + Ahead;

    /// <summary>Whether it has not expired at <paramref name="now"/>.</summary>
    internal bool Valid(DateTimeOffset now) => ExpiresAt > now;
}

/// <summary>
/// A client's tokens (<c>req1-iam-community.md</c> SDKs, Exchange it for a token, After the token): obtained at the
/// Authority Plane the Platform Plane names, <c>POST /authority/v1/token</c>, with the client's credential, for the
/// one <c>resource</c> the caller names; held while they serve and obtained again when a third of their lifetime is
/// left, always by presenting the credential again; never past the attestation's <c>notAfter</c>.
/// </summary>
/// <remarks>
/// | Credential  | Listener | Token                                                                |
/// | ----------- | -------- | -------------------------------------------------------------------- |
/// | Access key  | TLS      | A bearer, no <c>cnf</c>; bound to a key of the client's own when the Authority Plane requires it |
/// | Access key  | mTLS     | None: it has no certificate to show, and the handshake fails          |
/// | Attestation | TLS      | <c>DPoP</c>, <c>cnf.jkt</c> of the attestation's key, a proof at <c>/token</c> |
/// | Attestation | mTLS     | <c>Bearer</c>, <c>cnf.x5t#S256</c> of the certificate it showed at <c>/token</c> |
/// A token is held only once checked to be what was asked (D-231): an access token of the profile asked, bound as
/// asked, for the destination asked, from the issuer the Platform Plane publishes.
/// </remarks>
internal sealed class TokenSource
{
    private const string TokenPath = "/authority/v1/token";
    private const int MaximumBytes = 64 * 1024;

    /// <summary>The Authority Plane's token endpoint at <paramref name="authority"/>: the URL a token request's DPoP proof names.</summary>
    internal static string TokenUrl(Uri authority) => authority.GetLeftPart(UriPartial.Path).TrimEnd('/') + TokenPath;

    private readonly Credentials credentials;
    private readonly string resource;
    private readonly PlatformPlane platform;
    private readonly TlsTrust trust;
    private readonly SemaphoreSlim gate = new(1, 1);
    private readonly Dictionary<string, Issued> held = new(StringComparer.Ordinal);
    private ProofKey? bound;

    internal TokenSource(Credentials credentials, string resource, PlatformPlane platform, TlsTrust trust)
    {
        this.credentials = credentials;
        this.resource = resource;
        this.platform = platform;
        this.trust = trust;
    }

    /// <summary>
    /// The token toward the resource for a connection to <paramref name="listener"/> showing
    /// <paramref name="attested"/>: the one held while it serves, otherwise a new one. While the Authority Plane
    /// cannot give another, the one held serves until it ends.
    /// </summary>
    internal async Task<Issued> TokenAsync(Listener listener, Attested? attested, CancellationToken cancellationToken)
    {
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var profile = ProfileFor(listener);
            var key = Key(profile, attested);
            var now = DateTimeOffset.UtcNow;
            Issued? kept;
            lock (held) held.TryGetValue(key, out kept);
            if (kept is not null && kept.Serves(now)) return kept;
            try
            {
                if (attested is not null && attested.NotAfter <= now)
                {
                    throw Refusal.Usage(
                        $"the attestation of {attested.Identifier} expired at {attested.NotAfter:O}: no new token is " +
                        "asked with it; renew the certificate");
                }
                Issued issued;
                try
                {
                    issued = await ObtainAsync(profile, attested, cancellationToken).ConfigureAwait(false);
                }
                catch (Refusal refusal) when (profile == TokenProfile.Bearer && refusal.Code == Codes.InvalidDpopProof)
                {
                    // The Authority Plane binds every token, as under `regulated`: the access key binds a key of its
                    // own, kept in memory for the client's life, and asks once more (D-269).
                    bound ??= ProofKey.Generate();
                    profile = TokenProfile.Dpop;
                    key = Key(profile, attested);
                    issued = await ObtainAsync(profile, attested, cancellationToken).ConfigureAwait(false);
                }
                lock (held) held[key] = issued;
                return issued;
            }
            catch (Exception) when (kept is not null && kept.Valid(now))
            {
                return kept;
            }
        }
        finally
        {
            gate.Release();
        }
    }

    /// <summary>Drops every token held: a listener refused one, and the next call obtains another.</summary>
    internal void Forget()
    {
        lock (held) held.Clear();
    }

    private TokenProfile ProfileFor(Listener listener) => (credentials, listener) switch
    {
        // An access key shows no certificate, so it only ever reaches a TLS listener.
        (AccessKeyCredentials, _) => bound is null ? TokenProfile.Bearer : TokenProfile.Dpop,
        (_, Listener.Tls) => TokenProfile.Dpop,
        _ => TokenProfile.Certificate,
    };

    private string Key(TokenProfile profile, Attested? attested) => profile switch
    {
        TokenProfile.Bearer => $"bearer {((AccessKeyCredentials)credentials).File.Current().AccessKey}",
        TokenProfile.Dpop when attested is null =>
            $"dpop {((AccessKeyCredentials)credentials).File.Current().AccessKey} {bound!.Jkt}",
        TokenProfile.Dpop => $"dpop {attested!.Identifier} {attested.ProofKey.Jkt}",
        _ => $"certificate {attested!.Identifier} {attested.X5t}",
    };

    private async Task<Issued> ObtainAsync(TokenProfile profile, Attested? attested, CancellationToken cancellationToken)
    {
        var record = await platform.RecordAsync(cancellationToken).ConfigureAwait(false);
        var destination = Identifier.Parse(resource);
        if (destination.Org != record.Platform.Org || destination.Partition != record.Platform.Partition)
        {
            // Planes work together only inside one partition: no token is asked toward another.
            throw Refusal.Usage(
                $"{resource} is not of the org and partition of {record.Platform}: its Authority Plane gives it no token");
        }
        var url = TokenUrl(record.AuthorityUrl);
        var proofKey = profile == TokenProfile.Dpop ? attested?.ProofKey ?? bound : null;
        var form = new List<KeyValuePair<string, string>>
        {
            new("grant_type", "client_credentials"),
            new("resource", resource),
        };
        AuthenticationHeaderValue? basic = null;
        if (attested is not null)
        {
            form.Add(new("client_id", attested.Identifier));
        }
        else
        {
            var (accessKey, secretKey) = ((AccessKeyCredentials)credentials).File.Current();
            // RFC 6749, section 2.3.1: each part form-encoded before Basic joins them.
            var pair = $"{WebUtility.UrlEncode(accessKey)}:{WebUtility.UrlEncode(secretKey)}";
            basic = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes(pair)));
        }

        using var client = new HttpClient(trust.Handler(record.AuthorityUrl.Host, attested, null));
        string? nonce = null;
        for (var attempt = 0; ; attempt++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = new FormUrlEncodedContent(form) };
            request.Headers.Authorization = basic;
            request.Headers.Accept.ParseAdd("application/json");
            if (proofKey is not null)
                request.Headers.TryAddWithoutValidation("DPoP", proofKey.Proof("POST", url, null, nonce, DateTimeOffset.UtcNow));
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
            var body = await Bounded.ReadAsync(response, MaximumBytes, cancellationToken).ConfigureAwait(false);
            if (response.StatusCode == HttpStatusCode.OK)
                return Checked(body, profile, attested, proofKey, record);
            var refusal = Failure(response.StatusCode, body, attested);
            // RFC 9449, section 8: sign again with the nonce the Authority Plane gave, once; a second refusal is the answer.
            if (proofKey is not null && attempt == 0 && refusal.Code == Codes.UseDpopNonce &&
                response.Headers.TryGetValues("DPoP-Nonce", out var given))
            {
                nonce = given.First();
                continue;
            }
            throw refusal;
        }
    }

    /// <summary>The token answered, checked to be the one asked; a refusal and nothing held otherwise.</summary>
    private Issued Checked(byte[] body, TokenProfile profile, Attested? attested, ProofKey? proofKey,
        PlatformRecord record)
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
        var expected = profile == TokenProfile.Dpop ? "DPoP" : "Bearer";
        if (!string.Equals(type, expected, StringComparison.OrdinalIgnoreCase))
        {
            throw Refusal.NotAuthenticated(
                $"the token endpoint issued a {Grammar.Shown(type)} token where a {expected} one was asked");
        }
        var confirmation = claims.TryGetProperty("cnf", out var cnf) ? cnf : (JsonElement?)null;
        var asAsked = (profile, confirmation) switch
        {
            (TokenProfile.Bearer, null) => true,
            (TokenProfile.Dpop, { } given) => Only(given, "jkt", proofKey!.Jkt),
            (TokenProfile.Certificate, { } given) => Only(given, "x5t#S256", attested!.X5t),
            _ => false,
        };
        if (!asAsked)
            throw Refusal.NotAuthenticated("the token endpoint bound the token to another confirmation than the one asked");
        if (!claims.TryGetProperty("iss", out var iss) || iss.GetString() != record.Issuer)
            throw Refusal.NotAuthenticated($"the token was issued by another issuer than {record.Issuer}");
        if (!claims.TryGetProperty("aud", out var aud) || aud.ValueKind != JsonValueKind.String || aud.GetString() != resource)
            throw Refusal.NotAuthenticated($"the token is not for {resource}");
        var now = DateTimeOffset.UtcNow;
        var ends = now.AddSeconds(lifetime);
        if (attested is not null && attested.NotAfter < ends) ends = attested.NotAfter;
        return new Issued(token, profile, proofKey, ends, TimeSpan.FromSeconds(lifetime / 3.0));
    }

    /// <summary>Whether <paramref name="cnf"/> holds exactly <paramref name="member"/>, of <paramref name="value"/>.</summary>
    private static bool Only(JsonElement cnf, string member, string value) =>
        cnf.ValueKind == JsonValueKind.Object && cnf.EnumerateObject().Count() == 1 &&
        cnf.TryGetProperty(member, out var given) && given.GetString() == value;

    /// <summary>
    /// RFC 6749's refusal as a <see cref="Refusal"/>: its <c>error</c> and <c>error_description</c>, or the
    /// <c>code</c> and <c>message</c> of Permguard's envelope a Plane not ready answers with (D-464); never anything
    /// sent. <c>invalid_client</c> never says which of its causes holds, so all are named.
    /// </summary>
    private Refusal Failure(HttpStatusCode status, byte[] body, Attested? attested)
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
            ? attested is not null
                ? $"the Authority Plane did not accept the attestation of {attested.Identifier}: the certificate does " +
                  "not chain to the one active authority of its identifier's longest prefix, is outside its dates, or is revoked"
                : $"the Authority Plane did not accept {credentials}: its secret key does not match, " +
                  "the key is unknown, expired or deleted, or its account is suspended"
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
}
