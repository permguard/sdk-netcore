// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Asn1;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Grpc.Core;
using Grpc.Net.Client;
using Spiffe = Permguard.Internal.Spiffe;

namespace Permguard;

/// <summary>
/// The built-in SPIFFE credential: the SPIFFE Workload API, read for an X.509-SVID: the local socket a workload reads its SVIDs from,
/// <c>unix://</c> and an absolute path, or <c>tcp://</c> and an IP address with its port. It asks
/// <c>SpiffeWorkloadAPI/FetchX509SVID</c> with the <c>workload.spiffe.io: true</c> metadata every request carries,
/// takes the SVID its SPIFFE ID names, or the only one, and holds it until half its validity has passed, as SPIRE
/// rotates it: a new SVID is a new certificate, so a new token and a new connection. Its token is exchanged at the
/// token endpoint by the SVID itself (<c>tls_client_auth</c>).
/// </summary>
internal sealed class WorkloadApi : ICredential
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);
    private readonly string socket;
    private readonly string? id;
    private readonly object gate = new();
    private CredentialCertificate? held;
    private DateTimeOffset renewAt;

    internal WorkloadApi(string socket, string? id)
    {
        CheckSocket(socket);
        if (id is not null) CheckSpiffeId(id);
        this.socket = socket;
        this.id = id;
    }

    public override string ToString() => id is null
        ? $"the SVID of the Workload API at {socket}"
        : $"the SVID {id} of the Workload API at {socket}";

    public async ValueTask<CredentialCertificate?> CertificateAsync(CancellationToken cancellationToken) =>
        await CurrentAsync(cancellationToken).ConfigureAwait(false);

    public async ValueTask<ProofKey> ProofKeyAsync(CancellationToken cancellationToken) =>
        (await CurrentAsync(cancellationToken).ConfigureAwait(false)).ProofKey;

    public async ValueTask<Token> TokenAsync(TokenRequest request, CancellationToken cancellationToken) =>
        await request.Endpoint.ExchangeCertificateAsync(cancellationToken).ConfigureAwait(false);

    /// <summary>The SVID held until half its validity has passed, else read from the socket now.</summary>
    internal async ValueTask<CredentialCertificate> CurrentAsync(CancellationToken cancellationToken)
    {
        lock (gate)
        {
            if (held is not null && DateTimeOffset.UtcNow < renewAt) return held;
        }
        var read = await FetchAsync(cancellationToken).ConfigureAwait(false);
        lock (gate)
        {
            if (held is null || held.Digest != read.Digest) held = read;
            var notBefore = new DateTimeOffset(held.Certificate.NotBefore.ToUniversalTime());
            renewAt = notBefore + (held.NotAfter - notBefore) / 2;
            return held;
        }
    }

    private async Task<CredentialCertificate> FetchAsync(CancellationToken cancellationToken)
    {
        using var channel = Channel();
        var client = new Spiffe.SpiffeWorkloadAPI.SpiffeWorkloadAPIClient(channel);
        var headers = new Metadata { { "workload.spiffe.io", "true" } };
        Spiffe.X509SVIDResponse answer;
        try
        {
            using var call = client.FetchX509SVID(new Spiffe.X509SVIDRequest(), headers, DateTime.UtcNow.Add(Timeout),
                cancellationToken);
            answer = await call.ResponseStream.MoveNext(cancellationToken).ConfigureAwait(false)
                ? call.ResponseStream.Current
                : throw Refusal.Usage($"{this}: the Workload API answered no SVID");
        }
        catch (RpcException error)
        {
            throw new Refusal(Refusal.Unavailable, Codes.ConnectFailed,
                $"{this}: the Workload API did not answer: {error.Status.Detail}", grpcStatus: error.StatusCode,
                innerException: error);
        }
        var chosen = id is null
            ? answer.Svids.Count == 1
                ? answer.Svids[0]
                : throw Refusal.Usage(
                    $"{this}: it gives {answer.Svids.Count} SVIDs: name the one to take with {Credential.SpiffeIdVariable} or Credential.FromSpiffe(socket, spiffeId)")
            : answer.Svids.FirstOrDefault(svid => svid.SpiffeId == id)
              ?? throw Refusal.Usage($"{this}: it gives no SVID of that SPIFFE ID");
        var shown = CredentialCertificate.FromSvid(Certificates(chosen.X509Svid.ToByteArray()), chosen.X509SvidKey.ToByteArray(),
            ToString());
        return shown.Identifier == chosen.SpiffeId
            ? shown
            : throw Refusal.Usage($"{this}: the SVID's URI SAN is not the SPIFFE ID the Workload API names it by");
    }

    private GrpcChannel Channel()
    {
        if (socket.StartsWith("tcp://", StringComparison.Ordinal))
            return GrpcChannel.ForAddress($"http://{socket["tcp://".Length..]}",
                new GrpcChannelOptions { HttpHandler = new SocketsHttpHandler { UseProxy = false } });
        var path = socket["unix://".Length..];
        var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            ConnectCallback = async (_, cancellationToken) =>
            {
                var unix = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                try
                {
                    await unix.ConnectAsync(new UnixDomainSocketEndPoint(path), cancellationToken).ConfigureAwait(false);
                    return new NetworkStream(unix, ownsSocket: true);
                }
                catch
                {
                    unix.Dispose();
                    throw;
                }
            },
        };
        return GrpcChannel.ForAddress("http://localhost", new GrpcChannelOptions { HttpHandler = handler });
    }

    /// <summary>The certificates of an SVID: ASN.1 DER, one after the other.</summary>
    private List<byte[]> Certificates(byte[] concatenated)
    {
        var certificates = new List<byte[]>();
        var rest = new ReadOnlyMemory<byte>(concatenated);
        try
        {
            while (!rest.IsEmpty)
            {
                AsnDecoder.ReadEncodedValue(rest.Span, AsnEncodingRules.DER, out _, out _, out var consumed);
                certificates.Add(rest[..consumed].ToArray());
                rest = rest[consumed..];
            }
        }
        catch (AsnContentException error)
        {
            throw Refusal.Usage($"{this}: the SVID's certificates do not read: {error.Message}", error);
        }
        return certificates;
    }

    /// <summary>
    /// The Workload API's socket: <paramref name="given"/>, else <c>SPIFFE_ENDPOINT_SOCKET</c> as
    /// <paramref name="variable"/> reads it; refused <c>usage</c> when neither names one.
    /// </summary>
    internal static string Socket(string? given, Func<string, string?> variable)
    {
        var socket = string.IsNullOrWhiteSpace(given) ? variable(Credential.SpiffeEndpointSocketVariable) : given;
        return string.IsNullOrWhiteSpace(socket)
            ? throw Refusal.Usage(
                $"an SVID is read from the Workload API: its socket, or {Credential.SpiffeEndpointSocketVariable}")
            : socket;
    }

    /// <summary>A Workload API address: <c>unix://</c> and an absolute path, or <c>tcp://</c> and an IP address with its port.</summary>
    internal static void CheckSocket(string socket)
    {
        if (socket.StartsWith("unix://", StringComparison.Ordinal))
        {
            var path = socket["unix://".Length..];
            if (path.StartsWith('/') && path.Length > 1) return;
            throw Refusal.Usage($"'{socket}' names no absolute path: unix:///run/spire/sockets/agent.sock");
        }
        if (socket.StartsWith("tcp://", StringComparison.Ordinal) &&
            IPEndPoint.TryParse(socket["tcp://".Length..], out var endpoint) && endpoint.Port != 0)
            return;
        throw Refusal.Usage(
            $"'{socket}' is not the address of a Workload API: unix:// and an absolute path, or tcp:// and an IP address with its port");
    }

    /// <summary>
    /// A SPIFFE ID with the path a workload's always has: <c>spiffe://</c>, a trust domain of <c>[a-z0-9._-]</c>, then
    /// segments of <c>[A-Za-z0-9._-]</c>, none empty, <c>.</c> or <c>..</c>, at most 2048 bytes.
    /// </summary>
    internal static void CheckSpiffeId(string id)
    {
        const string scheme = "spiffe://";
        var rest = id.StartsWith(scheme, StringComparison.Ordinal) ? id[scheme.Length..] : null;
        var slash = rest?.IndexOf('/') ?? -1;
        var valid = rest is not null && Encoding.UTF8.GetByteCount(id) <= 2048 && slash > 0 && slash <= 255 &&
                    rest[..slash].All(c => c is >= 'a' and <= 'z' or >= '0' and <= '9' or '.' or '-' or '_') &&
                    rest[(slash + 1)..].Split('/').All(segment =>
                        segment.Length > 0 && segment is not ("." or "..") &&
                        segment.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_'));
        if (!valid)
            throw Refusal.Usage($"'{Grammar.Shown(id)}' is not a workload's SPIFFE ID: spiffe://<trust domain>/<path>");
    }
}
