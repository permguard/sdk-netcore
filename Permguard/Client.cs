// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

using Grpc.Core;

namespace Permguard;

/// <summary>
/// A client for the native, stateless Permguard PDP v1 interface of one Data Plane. With
/// <see cref="ClientOptions.Credential"/> it asks the credential for a token for <see cref="ClientOptions.Resource"/>,
/// bound as the listener asks; a built-in credential gets it at the Authority Plane the Platform Plane names. The client
/// renews it before it expires.
/// </summary>
public sealed class Client : IAsyncDisposable
{
    private readonly ITransport transport;
    private readonly TimeSpan timeout;

    public Client(string endpoint, ClientOptions? options = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(endpoint);
        options ??= new ClientOptions();
        if (options.Timeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Timeout must be greater than zero.");
        }
        if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var uri) || uri.Host.Length == 0)
        {
            throw new ArgumentException("Permguard endpoint must be an absolute URI with a host.", nameof(endpoint));
        }
        var scheme = uri.Scheme.ToLowerInvariant();
        if (scheme is not ("http" or "https" or "grpc" or "grpcs"))
        {
            throw new ArgumentException($"Unsupported Permguard endpoint scheme '{uri.Scheme}'.", nameof(endpoint));
        }
        if (options.Headers.Keys.FirstOrDefault(name => name.Equals("authorization", StringComparison.OrdinalIgnoreCase) ||
                                                        name.Equals("dpop", StringComparison.OrdinalIgnoreCase)) is { } header)
        {
            throw Refusal.Usage(
                $"the header {header} is the credential's: name the credential with ClientOptions.Credential");
        }

        timeout = options.Timeout;
        var caller = CallerOf(uri, scheme is "https" or "grpcs", options);
        transport = scheme is "http" or "https"
            ? new HttpTransport(uri, options, caller)
            : new GrpcTransport(uri, options, caller);
    }

    /// <summary>
    /// What the client shows and sends: one credential, presented only over TLS, and the tokens it gives for the Data
    /// Plane the caller names.
    /// </summary>
    private static Caller CallerOf(Uri endpoint, bool tls, ClientOptions options)
    {
        if (options.GrpcChannelOptions?.HttpHandler is not null || options.GrpcChannelOptions?.HttpClient is not null)
        {
            throw Refusal.Usage(
                "the client makes every connection itself, to show its certificate and check the server: give no HttpHandler or HttpClient in GrpcChannelOptions");
        }
        var trust = new TlsTrust(options.CaFile);
        string? resource = null;
        if (options.Resource is not null)
        {
            var identifier = PermguardId.Parse(options.Resource);
            if (identifier.Kind != Kind.DataPlane)
            {
                throw Refusal.Malformed(Codes.InvalidArgument,
                    $"the resource {identifier} is not a Data Plane's identifier: the client asks a Data Plane");
            }
            resource = identifier.ToString();
        }
        var credential = options.Credential;
        if (credential is not null && !tls)
        {
            throw Refusal.Usage("a credential is presented only over TLS: the endpoint is https:// or grpcs://");
        }
        if (options.ExpectIdentifier && (resource is null || !tls))
        {
            throw Refusal.Usage(
                "the Data Plane's identifier is checked on its TLS certificate: name ClientOptions.Resource and an https:// or grpcs:// endpoint");
        }
        TokenSource? tokens = null;
        if (credential is not null)
        {
            if (resource is null)
            {
                throw Refusal.Usage(
                    "a token is asked for the Data Plane the caller names: set ClientOptions.Resource to its identifier");
            }
            var platform = options.PlatformEndpoint ?? Variable(PlatformPlane.EndpointVariable);
            tokens = new TokenSource(credential, resource, platform is null ? null : new PlatformPlane(platform, trust), trust);
        }
        return new Caller(endpoint, credential, tokens, trust, options.ExpectIdentifier ? resource : null);
    }

    private static string? Variable(string name) =>
        Environment.GetEnvironmentVariable(name) is { Length: > 0 } value ? value : null;

    public Task<EvaluateResponse> EvaluateAsync(
        EvaluateRequest request, CancellationToken cancellationToken = default) =>
        EvaluateAsync(request, false, cancellationToken);

    public Task<EvaluateResponse> EvaluateManyAsync(
        EvaluateRequest request, CancellationToken cancellationToken = default) =>
        EvaluateAsync(request, true, cancellationToken);

    private Task<EvaluateResponse> EvaluateAsync(
        EvaluateRequest request, bool many, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        Values.Check(request);
        return Bounded((deadline, token) => transport.EvaluateAsync(request, many, deadline, token), cancellationToken);
    }

    public Task<Configuration> GetConfigurationAsync(CancellationToken cancellationToken = default) =>
        Bounded((deadline, token) => transport.GetConfigurationAsync(deadline, token), cancellationToken);

    /// <summary>
    /// Runs a call within the client's timeout, the token it may need included. A call that fails in the client is
    /// one refusal on both transports (BUG-0284): its timeout passed, <c>unavailable</c>/<c>timeout</c>; its data
    /// plane not reached, <c>unavailable</c>/<c>connect_failed</c>; a server reached that is not the Data Plane
    /// expected, <c>conflict</c>/<c>identity_mismatch</c>. The caller's own cancellation stays an
    /// <see cref="OperationCanceledException"/>.
    /// </summary>
    private async Task<T> Bounded<T>(
        Func<DateTime, CancellationToken, Task<T>> call, CancellationToken cancellationToken)
    {
        using var timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutSource.CancelAfter(timeout);
        try
        {
            return await call(DateTime.UtcNow.Add(timeout), timeoutSource.Token).ConfigureAwait(false);
        }
        catch (Exception error) when (Refusal.Mismatched(error) is not null)
        {
            throw Refusal.Mismatched(error)!;
        }
        catch (Exception error) when (cancellationToken.IsCancellationRequested &&
                                      error is OperationCanceledException or RpcException)
        {
            throw new OperationCanceledException("The Permguard call was cancelled by its caller.", error,
                cancellationToken);
        }
        catch (Exception error) when (error is OperationCanceledException ||
                                      error is RpcException rpc && GrpcTransport.ClientSide(rpc) &&
                                      rpc.StatusCode is StatusCode.Cancelled or StatusCode.DeadlineExceeded)
        {
            throw Refusal.TimedOut(error);
        }
        catch (RpcException error) when (GrpcTransport.ClientSide(error) &&
                                         (error.StatusCode == StatusCode.Unavailable || GrpcTransport.NeverAnswered(error)))
        {
            throw Refusal.NotReached(error);
        }
        catch (Exception error) when (error is HttpRequestException or IOException or System.Net.Sockets.SocketException)
        {
            // An answer the data plane never gave: a refused, reset or closed connection, a name that
            // does not resolve, a TLS handshake that fails, as gRPC reports them.
            throw Refusal.NotReached(error);
        }
    }

    public ValueTask DisposeAsync() => transport.DisposeAsync();
}
