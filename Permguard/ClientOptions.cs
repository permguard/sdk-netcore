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
    /// <c>permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01</c>: the <c>resource</c> every token is
    /// asked for. Given by the caller, never taken from what the server says; required with
    /// <see cref="Credentials"/>.
    /// </summary>
    public string? Resource { get; init; }

    /// <summary>
    /// What the client proves who it is with: <see cref="Permguard.Credentials.FromEnv"/> and the other ways it is
    /// named. None: the client sends no credential, as to a development Data Plane that asks none.
    /// </summary>
    public Credentials? Credentials { get; init; }

    /// <summary>
    /// The Platform Plane's address, <c>https://platform.acme.com:11443</c>, where the client reads the Authority
    /// Plane its tokens are asked of; <c>PERMGUARD_PLATFORM_ENDPOINT</c> when not set.
    /// </summary>
    public string? PlatformEndpoint { get; init; }

    /// <summary>
    /// A PEM file of the authorities the servers' certificates are checked against, the Platform Plane's, the
    /// Authority Plane's and the Data Plane's, in place of the system's; <c>PERMGUARD_TLS_CA_FILE</c> when not set.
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

    /// <summary>The <c>HttpClient</c> used for HTTP, when the client makes no TLS handshake of its own.</summary>
    public HttpClient? HttpClient { get; init; }

    /// <summary>The channel options used for gRPC; the client sets their handler when it makes the TLS handshake itself.</summary>
    public GrpcChannelOptions? GrpcChannelOptions { get; init; }
}
