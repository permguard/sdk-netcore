// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Permguard;

internal sealed class HttpTransport : ITransport
{
    private const int MaximumResponseBytes = 16 * 1024 * 1024;
    private static readonly Regex ChallengeError = new("error=\"([a-z_]+)\"", RegexOptions.CultureInvariant);

    private readonly string baseAddress;
    private readonly Caller caller;
    private readonly IReadOnlyDictionary<string, string> headers;
    private readonly Rotating<HttpClient> connections;
    private string? nonce;

    internal HttpTransport(Uri endpoint, ClientOptions options, Caller caller)
    {
        baseAddress = BaseAddress(endpoint);
        this.caller = caller;
        headers = options.Headers;
        // HTTP/2 over TLS: one connection to the Data Plane that every call and its nonce retry share, so the nonce
        // held is that connection's as far as .NET lets a client tell (D-WP27-3).
        var test = options.TestHttpClient;
        if (test is not null) test.BaseAddress = new Uri(baseAddress);
        connections = new Rotating<HttpClient>(shown => test ?? new HttpClient(caller.Handler(shown))
        {
            BaseAddress = new Uri(baseAddress),
            DefaultRequestVersion = HttpVersion.Version20,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionOrLower,
        }, options.Timeout);
    }

    /// <summary>
    /// Where an HTTP endpoint's calls go: its scheme, host and port, and the path a gateway serves the Data Plane under,
    /// written without its trailing <c>/</c>. Credentials, a query and a fragment are refused.
    /// </summary>
    internal static string BaseAddress(Uri endpoint)
    {
        if (endpoint.Query.Length != 0 || endpoint.Fragment.Length != 0 || endpoint.UserInfo.Length != 0)
        {
            throw new ArgumentException(
                "HTTP Permguard endpoint must not contain credentials, a query, or a fragment.");
        }
        return endpoint.GetLeftPart(UriPartial.Authority) + endpoint.AbsolutePath.TrimEnd('/');
    }

    /// <summary>The URL of the call of <paramref name="path"/>, the one its DPoP proof's <c>htu</c> names.</summary>
    internal static string UrlOf(string baseAddress, string path) => baseAddress + path;

    public Task<EvaluateResponse> EvaluateAsync(
        EvaluateRequest request, bool many, DateTime deadline, CancellationToken cancellationToken) =>
        CallAsync<EvaluateResponse>(HttpMethod.Post,
            many ? "/access/v1/evaluations" : "/access/v1/evaluation", request, cancellationToken);

    public Task<Configuration> GetConfigurationAsync(DateTime deadline, CancellationToken cancellationToken) =>
        CallAsync<Configuration>(HttpMethod.Get,
            "/.well-known/permguard-pdp-v1-configuration", null, cancellationToken);

    private async Task<T> CallAsync<T>(
        HttpMethod method, string path, object? body, CancellationToken cancellationToken)
    {
        var showing = await caller.ShowingAsync(cancellationToken).ConfigureAwait(false);
        var (client, renewed) = connections.For(showing.Shown);
        if (renewed) nonce = null;
        for (var attempt = 0; ; attempt++)
        {
            var url = UrlOf(baseAddress, path);
            using var request = new HttpRequestMessage(method, url);
            request.Headers.Accept.ParseAdd("application/json");
            foreach (var header in headers) request.Headers.TryAddWithoutValidation(header.Key, header.Value);
            var proved = false;
            foreach (var (name, value) in await caller.HeadersAsync(showing, method.Method, url, nonce,
                         cancellationToken).ConfigureAwait(false))
            {
                request.Headers.TryAddWithoutValidation(name, value);
                proved |= name == "dpop";
            }
            if (body is not null) request.Content = JsonContent.Create(body, options: Json.Options);

            using var response = await client.SendAsync(
                request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            // Every answer to a DPoP request carries the replica's nonce (RFC 9449, section 8): the next proof takes it.
            var answeredNonce = response.Headers.TryGetValues("DPoP-Nonce", out var nonces) ? nonces.First() : null;
            if (answeredNonce is not null) nonce = answeredNonce;
            var challenge = response.Headers.WwwAuthenticate.ToString();
            if (proved && attempt == 0 && answeredNonce is not null && response.StatusCode == HttpStatusCode.Unauthorized &&
                ChallengeError.Match(challenge) is { Success: true } error && error.Groups[1].Value == Codes.UseDpopNonce)
            {
                // Signed again with the nonce, once: a second refusal is the answer, never a loop.
                continue;
            }

            await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            await using var limited = new LimitedReadStream(stream, MaximumResponseBytes);
            if (!response.IsSuccessStatusCode)
            {
                if (response.StatusCode == HttpStatusCode.Unauthorized) caller.Refused();
                HttpError? payload = null;
                try
                {
                    payload = await JsonSerializer.DeserializeAsync<HttpError>(
                        limited, Json.Options, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception decoding) when (decoding is JsonException or InvalidDataException)
                {
                    // A proxy may return a non-JSON error, or a long one; the status remains useful.
                }
                var challenged = ChallengeError.Match(challenge) is { Success: true } named ? named.Groups[1].Value : null;
                throw new Refusal(
                    payload?.Class ?? ClassFor(response.StatusCode),
                    challenged is Codes.UseDpopNonce or Codes.InvalidDpopProof or Codes.DpopProofReplayed
                        ? challenged
                        : payload?.Code ?? challenged ?? "http_status",
                    payload?.Message ?? response.ReasonPhrase ?? "Permguard HTTP request failed",
                    (int)response.StatusCode);
            }

            try
            {
                return await JsonSerializer.DeserializeAsync<T>(limited, Json.Options, cancellationToken)
                           .ConfigureAwait(false)
                       ?? throw new InvalidDataException("the answer is empty");
            }
            catch (Exception decoding) when (decoding is JsonException or InvalidDataException)
            {
                // An answer that does not read as the contract's: never a server not reached.
                throw new Refusal(Refusal.Unavailable, Codes.MalformedResponse,
                    $"the data plane's answer does not read: {decoding.Message}", (int)response.StatusCode,
                    innerException: decoding);
            }
        }
    }

    private static string ClassFor(HttpStatusCode status) => status switch
    {
        HttpStatusCode.BadRequest or HttpStatusCode.UnprocessableEntity => "validation",
        HttpStatusCode.Conflict => "conflict",
        HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden => "authorization",
        HttpStatusCode.NotFound => "not_found",
        HttpStatusCode.ServiceUnavailable or HttpStatusCode.GatewayTimeout => "unavailable",
        _ => "internal",
    };

    public ValueTask DisposeAsync()
    {
        connections.Dispose();
        return ValueTask.CompletedTask;
    }

    private sealed record HttpError(string? Class, string? Code, string? Message);

    private sealed class LimitedReadStream(Stream inner, long maximumBytes) : Stream
    {
        private long read;
        public override bool CanRead => inner.CanRead;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => read; set => throw new NotSupportedException(); }
        public override void Flush() => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) => Count(inner.Read(buffer, offset, count));
        public override async ValueTask<int> ReadAsync(
            Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            Count(await inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false));
        private int Count(int count)
        {
            read += count;
            if (read > maximumBytes)
                throw new InvalidDataException($"Permguard response exceeds {maximumBytes} bytes.");
            return count;
        }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        protected override void Dispose(bool disposing) { if (disposing) inner.Dispose(); base.Dispose(disposing); }
        public override async ValueTask DisposeAsync() { await inner.DisposeAsync().ConfigureAwait(false); GC.SuppressFinalize(this); }
    }
}

/// <summary>
/// The connections of one certificate: a new certificate is a new client, so no connection shows a certificate its
/// token does not name (SEC-020); the one before it is disposed once the calls on it are past their timeout.
/// Without a certificate, one client serves for the transport's life.
/// </summary>
internal sealed class Rotating<T>(Func<CredentialCertificate?, T> create, TimeSpan timeout) : IDisposable where T : IDisposable
{
    private readonly object gate = new();
    private (string? Digest, T Value)? current;

    /// <summary>The value for <paramref name="shown"/>, and whether it is new beside one before it.</summary>
    internal (T Value, bool Renewed) For(CredentialCertificate? shown)
    {
        lock (gate)
        {
            if (current is { } held && held.Digest == shown?.Digest) return (held.Value, false);
            var renewed = current is not null;
            if (current is { } retired)
                _ = Task.Delay(timeout + TimeSpan.FromSeconds(30)).ContinueWith(_ => retired.Value.Dispose(), TaskScheduler.Default);
            current = (shown?.Digest, create(shown));
            return (current.Value.Value, renewed);
        }
    }

    public void Dispose()
    {
        lock (gate)
        {
            current?.Value.Dispose();
            current = null;
        }
    }
}
