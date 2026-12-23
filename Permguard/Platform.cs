// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;

namespace Permguard;

/// <summary>What the client takes from the Platform Plane's document: the Authority Plane, its address and its issuer.</summary>
internal sealed record PlatformRecord(Identifier Platform, Identifier Authority, Uri AuthorityUrl, string Issuer);

/// <summary>
/// The Platform Plane, where every client starts (<c>req1-iam-community.md</c> SDKs, Platform Plane): its document,
/// <c>GET /.well-known/permguard-platform</c>, names the partition's Authority Plane, where tokens are asked, and the
/// issuer they carry. It is read at the first token and again every <c>platform.refresh</c>, five minutes; a new
/// address or issuer of the same Authority Plane applies at once, another Authority Plane is another installation and
/// is never followed. While the Platform Plane cannot be read, the document held serves.
/// </summary>
internal sealed class PlatformPlane
{
    internal const string EndpointVariable = "PERMGUARD_PLATFORM_ENDPOINT";
    private const string Path = "/.well-known/permguard-platform";
    private const int MaximumBytes = 1024 * 1024;
    private static readonly TimeSpan Every = TimeSpan.FromMinutes(5);

    private readonly Uri endpoint;
    private readonly TlsTrust trust;
    private readonly TimeSpan refresh;
    private readonly SemaphoreSlim gate = new(1, 1);
    private PlatformRecord? held;
    private DateTimeOffset readAt;

    internal PlatformPlane(string endpoint, TlsTrust trust, TimeSpan? refresh = null)
    {
        if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps ||
            uri.Host.Length == 0 || uri.AbsolutePath != "/" || uri.Query.Length != 0 || uri.Fragment.Length != 0 ||
            uri.UserInfo.Length != 0)
        {
            throw Refusal.Usage(
                $"the Platform Plane's endpoint is an https:// address with no path, query, fragment or user: not \"{Grammar.Shown(endpoint)}\"");
        }
        this.endpoint = uri;
        this.trust = trust;
        this.refresh = refresh ?? Every;
    }

    public override string ToString() => $"the Platform Plane at {endpoint.GetLeftPart(UriPartial.Authority)}";

    /// <summary>The record held while it is fresh, else the document read now.</summary>
    internal async Task<PlatformRecord> RecordAsync(CancellationToken cancellationToken)
    {
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (held is not null && DateTimeOffset.UtcNow < readAt + refresh) return held;
            PlatformRecord read;
            try
            {
                read = await ReadAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception error) when (held is not null && error is not OperationCanceledException)
            {
                // Unreachable or unreadable: the record held serves, and is read again at the next refresh.
                readAt = DateTimeOffset.UtcNow;
                return held;
            }
            // Another Authority Plane, or another Platform Plane, is another installation: never followed.
            if (held is null || (read.Platform.Equals(held.Platform) && read.Authority.Equals(held.Authority)))
                held = read;
            readAt = DateTimeOffset.UtcNow;
            return held;
        }
        finally
        {
            gate.Release();
        }
    }

    private async Task<PlatformRecord> ReadAsync(CancellationToken cancellationToken)
    {
        using var client = new HttpClient(trust.Handler(endpoint.Host, null, null));
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(endpoint, Path));
        request.Headers.Accept.ParseAdd("application/json");
        HttpResponseMessage answered;
        try
        {
            answered = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception error) when (error is HttpRequestException or IOException)
        {
            throw new Refusal(Refusal.Unavailable, Codes.ConnectFailed, $"{this} could not be reached: {error.Message}",
                innerException: error);
        }
        using var response = answered;
        if (!response.IsSuccessStatusCode)
        {
            throw new Refusal(Refusal.Unavailable, Codes.MalformedResponse,
                $"{this} answered {(int)response.StatusCode} to its document", (int)response.StatusCode);
        }
        var body = await Bounded.ReadAsync(response, MaximumBytes, cancellationToken).ConfigureAwait(false);
        return Parse(body) ?? throw new Refusal(Refusal.Unavailable, Codes.MalformedResponse,
            $"{this} answered a document that is not version 1 of the Platform Plane's, or names an Authority Plane " +
            "of another org or partition");
    }

    /// <summary>
    /// The record of a document: its version 1; the Platform Plane's identifier, of its kind, and the org and partition
    /// it gives; the Authority Plane's identifier, of its kind, without a name, of that org and partition; an https
    /// address; an issuer.
    /// </summary>
    internal static PlatformRecord? Parse(byte[] body)
    {
        try
        {
            using var document = JsonDocument.Parse(body);
            var root = document.RootElement;
            if (!root.TryGetProperty("version", out var version) || version.ValueKind != JsonValueKind.Number ||
                version.GetInt32() != 1)
                return null;
            var authority = root.GetProperty("authority");
            if (!Identifier.TryParse(root.GetProperty("platform").GetString(), out var platform) ||
                platform.Kind != "platform-plane" ||
                root.GetProperty("org").GetString() != platform.Org ||
                root.GetProperty("partition").GetString() != platform.Partition ||
                !Identifier.TryParse(authority.GetProperty("identifier").GetString(), out var plane) ||
                plane.Kind != "authority-plane" || plane.Name is not null || plane.Org != platform.Org ||
                plane.Partition != platform.Partition ||
                !Uri.TryCreate(authority.GetProperty("url").GetString(), UriKind.Absolute, out var url) ||
                url.Scheme != Uri.UriSchemeHttps || url.Host.Length == 0 ||
                authority.GetProperty("issuer").GetString() is not { Length: > 0 } issuer)
                return null;
            return new PlatformRecord(platform, plane, url, issuer);
        }
        catch (Exception error) when (error is JsonException or KeyNotFoundException or InvalidOperationException
                                          or FormatException)
        {
            return null;
        }
    }
}

/// <summary>An answer's body, read up to a bound.</summary>
internal static class Bounded
{
    internal static async Task<byte[]> ReadAsync(HttpResponseMessage response, int maximumBytes,
        CancellationToken cancellationToken)
    {
        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        var chunk = new byte[16 * 1024];
        int read;
        while ((read = await stream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false)) > 0)
        {
            if (buffer.Length + read > maximumBytes)
            {
                throw new Refusal(Refusal.Unavailable, Codes.MalformedResponse,
                    $"the answer exceeds {maximumBytes} bytes");
            }
            buffer.Write(chunk, 0, read);
        }
        return buffer.ToArray();
    }
}
