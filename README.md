<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Permguard .NET SDK

[![NuGet](https://img.shields.io/nuget/v/Permguard)](https://www.nuget.org/packages/Permguard)
[![ci](https://github.com/permguard/sdk-netcore/actions/workflows/sdk-netcore-ci.yml/badge.svg)](https://github.com/permguard/sdk-netcore/actions/workflows/sdk-netcore-ci.yml)
[![licence](https://img.shields.io/badge/licence-Apache--2.0-blue)](https://www.apache.org/licenses/LICENSE-2.0)

<p align="center">
  <img src="https://raw.githubusercontent.com/permguard/sdk-netcore/main/assets/readme/hero.png?v=2" alt="Permguard SDK for .NET. Ask Permguard, from .NET: the official .NET client of the Permguard Policy Decision Point, .NET 8 or newer, over HTTP or gRPC, Apache-2.0. Beside it, a C# window creates a client for grpc://localhost:7443 and evaluates whether the User alice may read in the ledger main-ledger of the zone acme; the answer is permit." width="820">
</p>

<p align="center">
  <a href="https://github.com/permguard/permguard"><b>Permguard</b></a> ·
  <a href="https://docs.permguard.com/"><b>Documentation</b></a> ·
  <a href="#install"><b>Install</b></a> ·
  <a href="#quick-start"><b>Quick start</b></a> ·
  <a href="#develop"><b>Develop</b></a>
</p>

**The official .NET client of the Permguard Policy Decision Point.**

Before your code acts, it asks Permguard whether a subject may perform an action on a resource, and Permguard answers from the policies of a ledger.
This SDK is how .NET code asks: one asynchronous client for the native, stateless PDP interface `permguard.api.pdp.native.v1`, over HTTP/JSON or gRPC, with the same request and the same answer on both.

<p align="center">
  <img src="https://raw.githubusercontent.com/permguard/sdk-netcore/main/assets/readme/flow.png?v=2" alt="How a decision is asked. Your .NET code asks before it acts: who, User alice; does what, read; on what, Document budget-2026. The Permguard .NET SDK, one client with EvaluateAsync and EvaluateManyAsync, sends it as JSON to an http or https endpoint or over gRPC to a grpc or grpcs endpoint. The Permguard data plane, the PDP of the native v1 interface, decides with the policies of the ledger main-ledger in the zone acme, under the profile gateway, on Cedar, Rego or Dogwood. The answer is a permit, a deny, which is a normal answer, or a Refusal with its class and code." width="820">
</p>

<p align="center"><sub>Your code asks, the SDK carries the question, the data plane decides with the ledger's policies.</sub></p>

## Install

The SDK targets .NET 8 and is published on NuGet.

```console
dotnet add package Permguard
```

It needs a Permguard data plane to ask: by default it listens on port `7443`, for HTTP and gRPC alike.
See the [Permguard repository](https://github.com/permguard/permguard) to run one.

## Quick start

```csharp
using Permguard;
using PdpAction = Permguard.Action;

// grpc:// or grpcs:// speaks gRPC; http:// or https:// speaks JSON.
await using var client = new Client("grpc://localhost:7443");

try
{
    var response = await client.EvaluateAsync(new EvaluateRequest("acme", "main-ledger")
    {
        Subject = new Entity("User", "alice"),
        Resource = new Entity("Document", "budget-2026"),
        Action = new PdpAction("read"),
        RequestId = Guid.NewGuid().ToString(),
    });
    Console.WriteLine(response.Decision ? "PERMIT" : "DENY");
}
catch (Refusal refusal)
{
    Console.Error.WriteLine($"refused: class={refusal.ErrorClass} code={refusal.Code} message={refusal.Message}");
}
```

`Action` is also a name in `System`: the `PdpAction` alias keeps the two apart.
The same program is in [SampleJsonPermguard](SampleJsonPermguard/Program.cs); pass an endpoint or set `PERMGUARD_PDP_URL` to point it at another data plane.

A request that names no `profile` is decided by the ledger's `default` profile: the manifest `permguard init` writes declares it, with one partition, `cedar`.
A ledger whose manifest declares other profiles is asked with the profile's name, and its partition inputs are keyed by that profile's partitions.

### The request

| Property                        | What it says                                                            |
| ------------------------------- | ----------------------------------------------------------------------- |
| `EvaluateRequest(zone, ledger)` | the ledger whose policies decide, in its zone                           |
| `Tenant`                        | the tenant the zone belongs to; `application` when left out             |
| `Profile`                       | the profile of the ledger's manifest that selects the partitions to run |
| `Subject`                       | who asks: a type and an id, with optional `Properties`                  |
| `Resource`                      | what is acted on: a type and an id, with optional `Properties`          |
| `Action`                        | what is done: a name, with optional `Properties`                        |
| `Context`                       | any other fact the policies read                                        |
| `PartitionInputs`               | runtime data for the partitions of the profile, see below               |
| `RequestId`                     | your id for the call, given back in the answer                          |
| `RequestNonce`                  | asks for a signed response, see below                                   |

### The answer

A deny is not an exception: it is a successful `EvaluateResponse` with `Decision == false`.
Validation, authorization, availability and server failures throw `Refusal`, with their stable `ErrorClass` and `Code`, and the `HttpStatus` or `GrpcStatus` they came with.
A call that fails in the client is a `Refusal` too, the same on HTTP and gRPC and in every Permguard SDK: class `unavailable` (`Refusal.Unavailable`) with code `timeout` (`Codes.Timeout`) when the call's timeout passed, code `connect_failed` (`Codes.ConnectFailed`) when the server could not be reached.
Every code the SDK answers with is one of Permguard's stable codes (`contracts/codes.json`); `Codes` names those the SDK answers itself and those of the Authority Plane and the Data Plane a caller acts on.
Could not be reached means it never answered: a refused, reset or closed connection, a name that does not resolve, or a TLS handshake that fails.
A cancellation of your own `CancellationToken` is not a refusal: it throws `OperationCanceledException`.

Each decision's `Context.Evidence` says how the plane recorded it: its `Mode`, its `Status` and, once recorded, its `RecordId` and `Position`.
A request that sets `RequestNonce` (base64url without padding, 16 to 64 bytes) asks for a signed response, and the answer carries the plane's `Attestation`: the plane signs only for an authenticated caller, and refuses with `unauthenticated` rather than answer unsigned.
A set nonce is sent as it is on both transports, even an empty one, which the plane refuses rather than take for none; so are an empty `Profile` and an empty evaluation `RequestId`.

## Partition inputs

Runtime data is addressed to the partition name the ledger's profile declares:

```csharp
var request = new EvaluateRequest("acme", "main-ledger")
{
    PartitionInputs = new Dictionary<string, PartitionInput>
    {
        ["cedar"] = new PartitionInput("permguard.cedar.entities.v1", new[]
        {
            new Dictionary<string, object?>
            {
                ["uid"] = new Dictionary<string, object?> { ["type"] = "Team", ["id"] = "engineering" },
                ["attrs"] = new Dictionary<string, object?> { ["active"] = true },
                ["parents"] = Array.Empty<object>(),
            },
        }),
    },
};
```

The key is a partition name from the selected profile.
The input type asserts the partition's input contract; it does not select a policy runtime.

## Many evaluations at once

Set the defaults on the request, list the `Evaluations`, and call `EvaluateManyAsync`:

```csharp
var response = await client.EvaluateManyAsync(new EvaluateRequest("acme", "main-ledger")
{
    Subject = new Entity("User", "alice"),
    Evaluations = new[]
    {
        new Evaluation
        {
            Resource = new Entity("Document", "budget-2026"),
            Action = new PdpAction("read"),
            RequestId = "read",
        },
        new Evaluation
        {
            Resource = new Entity("Document", "budget-2026"),
            Action = new PdpAction("update"),
            RequestId = "update",
        },
    },
    Options = new EvaluationOptions { EvaluationsSemantic = EvaluationsSemantic.ExecuteAll },
});

foreach (var result in response.Evaluations ?? [])
{
    Console.WriteLine($"{result.RequestId}: {(result.Decision ? "PERMIT" : "DENY")}");
}
```

Each evaluation inherits what it does not set from the request.

## Endpoints and options

| Endpoint   | Transport                                      |
| ---------- | ---------------------------------------------- |
| `http://`  | JSON over HTTP                                 |
| `https://` | JSON over HTTPS                                |
| `grpc://`  | `permguard.data.v1.PolicyDecisionPoint`        |
| `grpcs://` | `permguard.data.v1.PolicyDecisionPoint` on TLS |

```csharp
await using var client = new Client("grpcs://dp-01.billing.acme.internal:7443", new ClientOptions
{
    Resource = "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01",
    Credentials = Credentials.FromEnv(),
    Timeout = TimeSpan.FromSeconds(5),
});

var configuration = await client.GetConfigurationAsync();
```

| Option               | Sets                                                                                                                     |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `Resource`           | the data plane's identifier, the destination of every token; required with a credential, never taken from the server     |
| `Credentials`        | the one credential the client signs in with, see Credentials                                                             |
| `PlatformEndpoint`   | the Platform Plane's address; `PERMGUARD_PLATFORM_ENDPOINT` when not set                                                 |
| `CaFile`             | a PEM file of the authorities every server is checked against, read when the client is built; the system's otherwise     |
| `ExpectIdentifier`   | the data plane's certificate must name `Resource` as its one URI SAN, else `identity_mismatch` before anything is sent   |
| `Timeout`            | the timeout of every call, the token it may need included, five seconds by default                                       |
| `Headers`            | static headers, also sent as gRPC metadata; never `authorization` or `dpop`                                              |
| `GrpcChannelOptions` | the gRPC channel's options, such as its message sizes; never a handler: the client makes every connection                |

An `http://` or `https://` endpoint may also name a path, where a gateway serves the data plane: `https://gateway.acme.example/billing` sends every call below `/billing`, and its DPoP proofs name that URL; a `grpc://` or `grpcs://` endpoint names none.

Every call also takes a `CancellationToken`.
`GetConfigurationAsync` reads the data plane's discovery document.

## Credentials

The client reads its credential from files, gets its token itself and renews it before it expires.
It asks the token for the one Data Plane the caller names, `Resource`, at the Authority Plane the Platform Plane names, read at `PlatformEndpoint` once and again every five minutes, and kept while the Platform Plane cannot be reached.

| Credential  | Environment                                                             | In code                                     |
| ----------- | ----------------------------------------------------------------------- | ------------------------------------------- |
| Access key  | `PERMGUARD_SECRET_KEY_FILE`: the key file `authority keys create` wrote | `Credentials.FromSecretKeyFile(path)`       |
| Certificate | `PERMGUARD_TLS_CERT_FILE`, `PERMGUARD_TLS_KEY_FILE`                     | `Credentials.FromFiles(cert, key)`          |
| SPIFFE      | `SPIFFE_ENDPOINT_SOCKET`: the Workload API                              | `Credentials.FromSpiffe(socket, spiffeId)`  |
| Token       | none: a token given by the caller, never renewed                        | `Credentials.FromToken(token)`              |

`Credentials.FromEnv()` takes the one credential the environment names, and refuses none or more than one with `usage`.
The key file is the one `permguard authority keys create` wrote.
These are the only variables the SDK reads, the same in every Permguard SDK: a SPIFFE ID is named in code, `Credentials.FromSpiffe(socket, spiffeId)`, when the socket gives more than one SVID.
A secret key file or a private key is read only as the Permguard CLI reads its secret key file: the reader's own file, named, not linked to, that nobody else may read (`chmod 600`), or a file root owns that its group may only read (`chmod 440`), as an orchestrator mounts a secret; any other is refused, and the refusal says which `chmod` to run.
On Windows the owner-only rule is the file's access list: the Java and .NET SDKs refuse a file whose access list lets anybody but its owner, SYSTEM and the Administrators read it; the Go, Node, Python and Rust SDKs, whose standard libraries read no access list, do not check it there, and the deployment keeps the file its owner's.
A given token is an access key's bearer for one data plane: it must be an access token (`typ` `at+jwt`) without `cnf`, whose `aud` is the `resource`, which is required with it; any other is refused before anything is sent.

```csharp
// PERMGUARD_PLATFORM_ENDPOINT=https://platform.acme.com:11443
// PERMGUARD_TLS_CERT_FILE=/etc/orders/permguard/orders.pem
// PERMGUARD_TLS_KEY_FILE=/etc/orders/permguard/orders.key
await using var client = new Client("grpcs://dp-01.billing.acme.internal:7443", new ClientOptions
{
    Resource = "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01",
    Credentials = Credentials.FromEnv(),
});
```

| Credential               | TLS listener                                                 | mTLS listener                                            |
| ------------------------ | ------------------------------------------------------------ | -------------------------------------------------------- |
| Certificate or SVID      | a `DPoP` token bound to its key, with a proof on every call  | a `Bearer` token bound to the certificate, shown with it |
| Access key               | a `Bearer` token                                             | refused, `tls_client_certificate_required`               |
| Token obtained elsewhere | sent as `Bearer`, never renewed                              | refused, `tls_client_certificate_required`               |

A certificate or an SVID is always offered on the wire, and the client learns the listener's profile from a handshake of its own: a listener that asks for a client certificate runs mTLS.
That handshake shows no certificate and resumes no session, and reads the server's request for one from the certificate selection the request calls for: an access key or a given token learns the profile as a certificate does, and is refused before anything is sent.
A token is renewed when a third of its lifetime is left, never past the certificate's end; while the Authority Plane cannot give another, the one held serves until it expires.
A token is held only when it is the one asked: of the profile asked, bound to the key or certificate asked, for `Resource`, from the issuer the Platform Plane publishes.
A DPoP proof carries the nonce its connection's replica gave: refused `use_dpop_nonce`, the call is signed again with the new nonce and sent once more on the same connection, and a second refusal is the answer.
Its proofs follow Permguard's DPoP vectors, `contracts/vectors/dpop.json`: an EC P-256 or P-384 key signs `ES256` or `ES384`, an RSA key `PS256`, and nothing else: the vectors' `RS256` proof and `EdDSA` proofs are asserted not produced, an Ed25519 attestation refused since .NET signs no Ed25519 key.
Over HTTPS the client speaks HTTP/2, one connection to the data plane that every call shares; .NET tells no client which connection a request took, so a connection it replaced costs one retry.
When the Authority Plane binds every token, as under `regulated`, an access key binds a key the client generates and keeps in memory.
When the certificate or the SVID rotates, the client asks a new token and opens new connections with it.
A credential is presented only over TLS: an `http://` or `grpc://` endpoint with a credential is refused.

The servers are trusted by their DNS name, under the system's authorities or those of `CaFile`.
`CaFile` refuses, with `usage` before any connection, an authority whose name constraints state a URI subtree, permitted or excluded.
TLS clients cannot verify a certificate under a URI subtree, so limit the CA with a DNS subtree instead, `nameConstraints=critical,permitted;DNS:<domain>`, as the server asks of an attestation CA.
With `ExpectIdentifier` the Data Plane must also show `Resource` as its certificate's URI SAN, on every connection, HTTP and gRPC, so a decision is proved to come from that Plane: any other server is refused in the handshake, class `conflict`, code `identity_mismatch`, before a token is asked or a request sent.
The client connects to every Plane itself and reads no proxy from the environment (`HTTPS_PROXY`, `HTTP_PROXY`): a connection is what its listener's profile, its attestation and its DPoP nonce belong to.

## Identifiers, references and selectors

`Identifier`, `IdentifierPrefix` and `Reference` read and write Permguard's workload identifiers, their prefixes and the references to what a Plane holds, in their one canonical form; `PlaneResource` and `Selector` the resources and selectors of a token's `authorization_details`.
A Control or Data Plane's zone and ledger are always in the native resource profile, `profile/native`: another profile, `profile/*`, or none where a zone follows is refused, `invalid_argument` for a reference or a resource and `invalid_selector` for a selector.

```csharp
var billing = Identifier.Parse("permguard://acme.com/global/eu-west-1/control-plane/billing");
var ledger = Reference.Of(billing, "application", "delivery", "release-pipeline", "main");
// permguard://acme.com/global/eu-west-1/control-plane/billing/tenants/application/profile/native/zones/delivery/ledgers/release-pipeline@main
var selector = Selector.Native("data", "application");
// plane/data/tenant/application/profile/native/*
var covered = selector.Covers(PlaneResource.OfZone("data", "application", "0198f2aa-0000-7000-8000-000000000010"));
```

They read Permguard's shared vectors, `contracts/vectors/identifiers.json` and `selectors.json`, as every Permguard SDK does.

## Compatibility

This major version implements `permguard.api.pdp.native.v1`.
Compatibility is tied to that versioned interface, not to a server minor version.

The contract this release carries is the one of the Permguard [PERMGUARD_CONTRACT](PERMGUARD_CONTRACT) names, a release tag or, until the iteration's release, a commit: its `pdp.proto`, in `Permguard/Grpc`, and its shared vectors of identifiers, selectors and DPoP proofs and its registry of stable codes, in [contracts](contracts).
CI fails when a copy differs from it, and runs the end-to-end tests against that Permguard's data plane over HTTP and gRPC, on TLS and mutual TLS, with a certificate and with an access key.
An answer that does not read as the contract's, the data plane's, the Platform Plane's document or the Authority Plane's token answer, is refused `malformed_response`, class `unavailable`.
It covers the decision interface: a request may ask for a signed response with `RequestNonce`, and the answer carries the plane's `Attestation` and each decision's `Context.Evidence`; the discovery document carries the version, lifecycle, limits and response signing.
The temporal interface, `permguard.api.pdp.temporal.v1alpha1`, is not covered by this SDK.

Permguard's listeners speak TLS 1.3.
On macOS, .NET 8's TLS stops at TLS 1.2: run on .NET 10 or newer with `DOTNET_SYSTEM_NET_SECURITY_USENETWORKFRAMEWORK=1`, which gives .NET Apple's Network framework and TLS 1.3.
An attestation key is EC P-256, P-384 or RSA: .NET signs no Ed25519 key, so an Ed25519 attestation is refused.

## Develop

```console
dotnet restore SamplePermguard.sln
dotnet test SamplePermguard.sln --configuration Release -m:1
dotnet pack Permguard/Permguard.csproj --configuration Release
```

The tests host in-process gRPC and HTTPS servers, a fake Platform, Authority and Data Plane among them, so they need the ASP.NET Core 8 runtime (`Microsoft.AspNetCore.App` 8.x) beside the .NET 8 SDK; on a machine with only a newer runtime, `DOTNET_ROLL_FORWARD=Major` runs them on it.
`Permguard/Grpc/pdp.proto` is the canonical contract of the Permguard `PERMGUARD_CONTRACT` names, with the C# namespace option added, and `contracts/` holds its stable codes and shared vectors; `bash scripts/check-contract.sh Permguard/Grpc/pdp.proto` checks them, from GitHub or, with `PERMGUARD_SOURCE` naming a Permguard checkout, from its history.
`bash scripts/e2e-server.sh` starts that Permguard twice, over TLS and over mutual TLS, each serving a ledger the end-to-end tests ask, and prints the directory it works in (`E2E_DIR=<directory> dotnet test Permguard.Tests/Permguard.Tests.csproj --filter Category=E2E`); without `E2E_DIR` the tests are skipped, and `E2E_PORT_OFFSET` moves the servers' ports when another server holds them.
A pin that is a commit has no release to download: `PERMGUARD_BIN` names the directory of `permguard-all-in-one` and `permguard` built from it, as CI builds them.
The project's version is a placeholder, `0.0.0`: a release takes its version from its tag, so the version to install is the latest on NuGet.

The NuGet package includes `LICENSE`, `NOTICE.md`, `THIRD_PARTY_NOTICES.md` and this README.

## License

Apache License 2.0: see [LICENSE](LICENSE), [NOTICE.md](NOTICE.md) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Permguard is a trademark of Nitro Agility S.r.l., see [TRADEMARKS.md](TRADEMARKS.md).
.NET and the .NET logo are trademarks of Microsoft Corporation, shown only to name the platform this SDK is for.
