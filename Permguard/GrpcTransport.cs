// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

using Grpc.Core;
using Grpc.Net.Client;
using Proto = Permguard.Internal.Grpc.V1;

namespace Permguard;

internal sealed class GrpcTransport : ITransport
{
    private const string Service = "/permguard.data.v1.PolicyDecisionPoint/";
    private readonly string proofAddress;
    private readonly Caller caller;
    private readonly IReadOnlyDictionary<string, string> headers;
    private readonly Rotating<GrpcChannel> channels;
    private string? nonce;

    internal GrpcTransport(Uri endpoint, ClientOptions options, Caller caller)
    {
        if (endpoint.AbsolutePath != "/" || endpoint.Query.Length != 0 || endpoint.Fragment.Length != 0 ||
            endpoint.UserInfo.Length != 0)
            throw new ArgumentException(
                "gRPC Permguard endpoint must not contain credentials, a path, query, or fragment.");
        var given = options.GrpcChannelOptions;
        if (given is not null && (given.HttpHandler is not null || given.HttpClient is not null) && caller.OwnsHandshake)
        {
            throw Refusal.Usage(
                "the client makes the TLS handshake itself to show an attestation or check the server: give no HttpHandler or HttpClient in GrpcChannelOptions");
        }

        var scheme = endpoint.Scheme.Equals("grpcs", StringComparison.OrdinalIgnoreCase) ? "https" : "http";
        var address = new Uri($"{scheme}://{endpoint.Authority}");
        // A proof's `htu` on gRPC: `https://<host>:<port>/<service>/<method>` (What a Plane checks).
        proofAddress = $"https://{endpoint.Authority}";
        this.caller = caller;
        headers = options.Headers;
        channels = new Rotating<GrpcChannel>(attested =>
        {
            var channelOptions = given ?? new GrpcChannelOptions();
            if (scheme == "https" && caller.OwnsHandshake) channelOptions.HttpHandler = caller.Handler(attested);
            return GrpcChannel.ForAddress(address, channelOptions);
        }, options.Timeout);
    }

    public Task<EvaluateResponse> EvaluateAsync(
        EvaluateRequest request, bool many, DateTime deadline, CancellationToken cancellationToken)
    {
        var proto = GrpcMapper.ToProto(request);
        return CallAsync(many ? "EvaluateMany" : "Evaluate", async (client, metadata) =>
        {
            var call = many
                ? client.EvaluateManyAsync(proto, metadata, deadline, cancellationToken)
                : client.EvaluateAsync(proto, metadata, deadline, cancellationToken);
            return (GrpcMapper.FromProto(await call.ResponseAsync.ConfigureAwait(false)),
                await call.ResponseHeadersAsync.ConfigureAwait(false));
        }, cancellationToken);
    }

    public Task<Configuration> GetConfigurationAsync(DateTime deadline, CancellationToken cancellationToken) =>
        CallAsync("GetConfiguration", async (client, metadata) =>
        {
            var call = client.GetConfigurationAsync(new Proto.GetConfigurationRequest(), metadata, deadline,
                cancellationToken);
            return (GrpcMapper.FromProto(await call.ResponseAsync.ConfigureAwait(false)),
                await call.ResponseHeadersAsync.ConfigureAwait(false));
        }, cancellationToken);

    private async Task<T> CallAsync<T>(string method,
        Func<Proto.PolicyDecisionPoint.PolicyDecisionPointClient, Metadata, Task<(T, Metadata)>> call,
        CancellationToken cancellationToken)
    {
        var showing = await caller.ShowingAsync(cancellationToken).ConfigureAwait(false);
        var (channel, renewed) = channels.For(showing.Attested);
        if (renewed) nonce = null;
        var client = new Proto.PolicyDecisionPoint.PolicyDecisionPointClient(channel);
        for (var attempt = 0; ; attempt++)
        {
            var metadata = new Metadata();
            foreach (var header in headers) metadata.Add(header.Key.ToLowerInvariant(), header.Value);
            var proved = false;
            foreach (var (name, value) in await caller.HeadersAsync(showing, "POST", proofAddress + Service + method,
                         nonce, cancellationToken).ConfigureAwait(false))
            {
                metadata.Add(name, value);
                proved |= name == "dpop";
            }
            try
            {
                var (answer, answeredHeaders) = await call(client, metadata).ConfigureAwait(false);
                // Every answer to a DPoP request carries the replica's nonce: the next proof takes it.
                if (answeredHeaders.GetValue("dpop-nonce") is { } fresh) nonce = fresh;
                return answer;
            }
            catch (RpcException error) when (!ClientSide(error))
            {
                if (error.Trailers.GetValue("dpop-nonce") is { } given) nonce = given;
                if (proved && attempt == 0 && error.Trailers.GetValue("permguard-error-code") == Codes.UseDpopNonce &&
                    error.Trailers.GetValue("dpop-nonce") is not null)
                {
                    // Signed again with the nonce, once, on the same channel: a second refusal is the answer.
                    continue;
                }
                if (error.StatusCode == StatusCode.Unauthenticated) caller.Refused();
                throw ToRefusal(error);
            }
        }
    }

    /// <summary>
    /// What the client's own gRPC library reported, not the data plane: a deadline, a cancellation, a
    /// data plane it could not reach. <see cref="Client"/> reports them as the HTTP transport's
    /// (BUG-0284); a status the data plane sent carries its own code.
    /// </summary>
    internal static bool ClientSide(RpcException error) =>
        error.Trailers.GetValue("permguard-error-code") is null &&
        (error.StatusCode is StatusCode.Cancelled or StatusCode.DeadlineExceeded or StatusCode.Unavailable ||
         NeverAnswered(error));

    /// <summary>
    /// A status the client's own HTTP/2 connection failed into, whatever its code: a TLS handshake that
    /// fails is <c>internal</c> in Grpc.Net.Client, where it is the data plane not reached (BUG-0284).
    /// </summary>
    internal static bool NeverAnswered(RpcException error) =>
        error.Status.DebugException is HttpRequestException or IOException;

    private static Refusal ToRefusal(RpcException error) => new(
        error.Trailers.GetValue("permguard-error-class") ?? ClassFor(error.StatusCode),
        error.Trailers.GetValue("permguard-error-code") ?? error.StatusCode.ToString().ToLowerInvariant(),
        error.Status.Detail,
        grpcStatus: error.StatusCode,
        innerException: error);

    private static string ClassFor(StatusCode status) => status switch
    {
        StatusCode.InvalidArgument or StatusCode.OutOfRange => "validation",
        StatusCode.FailedPrecondition or StatusCode.AlreadyExists or StatusCode.Aborted => "conflict",
        StatusCode.Unauthenticated or StatusCode.PermissionDenied => "authorization",
        StatusCode.NotFound => "not_found",
        StatusCode.Unavailable or StatusCode.DeadlineExceeded => "unavailable",
        _ => "internal",
    };

    public ValueTask DisposeAsync()
    {
        channels.Dispose();
        return ValueTask.CompletedTask;
    }
}
