// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

using Grpc.Net.Client;

namespace Permguard;

public sealed class ClientOptions
{
    /// <summary>The timeout of every call, the token it may need included; five seconds by default.</summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>
    /// The identifier of the Data Plane the client asks, such as
    /// <c>permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01</c>: the <c>resource</c> every token is
    /// asked for. Given by the caller, never taken from what the server says; required with
    /// <see cref="Credential"/>.
    /// </summary>
    public string? Resource { get; init; }

    /// <summary>
    /// What the client proves itself with: <see cref="Permguard.Credential.FromEnv"/>, another built-in, or an
    /// <see cref="ICredential"/> of its own. None: the client sends no credential, as to a development Data Plane that
    /// asks none.
    /// </summary>
    public ICredential? Credential { get; init; }

    /// <summary>
    /// The Platform Plane's address, <c>https://platform.acme.com:11443</c>, where a credential's token endpoint reads
    /// the Authority Plane its tokens are asked of; <c>PERMGUARD_PLATFORM_ENDPOINT</c> when not set.
    /// </summary>
    public string? PlatformEndpoint { get; init; }

    /// <summary>
    /// A PEM file of the authorities the servers' certificates are checked against, the Platform Plane's, the
    /// Authority Plane's and the Data Plane's, in place of the system's; read when the client is built.
    /// </summary>
    public string? CaFile { get; init; }

    /// <summary>
    /// Whether the Data Plane must also show <see cref="Resource"/> as its certificate's URI SAN, so a decision is
    /// proved to come from that Plane (<c>expect_identifier</c>).
    /// </summary>
    public bool ExpectIdentifier { get; init; }

    /// <summary>Static headers, also sent as gRPC metadata: never <c>authorization</c> or <c>dpop</c>, the credential's.</summary>
    public IReadOnlyDictionary<string, string> Headers { get; init; } =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

    /// <summary>A test's HTTP client, in place of the connections the client makes: tests only.</summary>
    internal HttpClient? TestHttpClient { get; init; }

    /// <summary>
    /// The channel options used for gRPC, such as its message sizes; never a handler or an <c>HttpClient</c>: the
    /// client makes every connection itself.
    /// </summary>
    public GrpcChannelOptions? GrpcChannelOptions { get; init; }
}
