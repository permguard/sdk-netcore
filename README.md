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
| `Tenant`                        | the zone's tenant, `platform` or an Account ID; `platform` if left out  |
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
    Resource = "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01",
    Credential = Credential.FromEnv(),
    Timeout = TimeSpan.FromSeconds(5),
});

var configuration = await client.GetConfigurationAsync();
```

| Option               | Sets                                                                                                                            |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| `Resource`           | the data plane's identifier, the destination of every token; required with a credential, never taken from the server            |
| `Credential`         | the one credential the client proves itself with, see Credential                                                                |
| `PlatformEndpoint`   | the Platform Plane's address, where a built-in credential reads the Authority Plane; `PERMGUARD_PLATFORM_ENDPOINT` when not set |
| `CaFile`             | a PEM file of the authorities every server is checked against, read when the client is built; the system's otherwise            |
| `ExpectIdentifier`   | the data plane's certificate must name `Resource` as its one URI SAN, else `identity_mismatch` before anything is sent          |
| `Timeout`            | the timeout of every call, the token it may need included, five seconds by default                                              |
| `Headers`            | static headers, also sent as gRPC metadata; never `authorization` or `dpop`                                                     |
| `GrpcChannelOptions` | the gRPC channel's options, such as its message sizes; never a handler: the client makes every connection                       |

An `http://` or `https://` endpoint may also name a path, where a gateway serves the data plane: `https://gateway.acme.example/billing` sends every call below `/billing`, and its DPoP proofs name that URL; a `grpc://` or `grpcs://` endpoint names none.

Every call also takes a `CancellationToken`.
`GetConfigurationAsync` reads the data plane's discovery document.

## Credential

The client reads its credential, gets its token itself and renews it before it expires.
A built-in credential asks the token for the one Data Plane the caller names, `Resource`, at the Authority Plane the Platform Plane names, read at `PlatformEndpoint` once and again every five minutes, and kept while the Platform Plane cannot be reached.
Of the Platform Plane's document the SDK checks what the specification asks a client, the same in every Permguard SDK: its `version`, 1, its `org` and `partition`, and the Authority Plane's `identifier`, of that org and partition, `url`, an `https://` address, and `issuer`; it ignores every other member.
It holds the Authority Plane it read first: a later document that names another is another installation, never followed, and nothing is sent toward it; a new address or issuer of the one held applies at once.
Before it asks a token, the SDK refuses with `usage` a `resource` outside the Authority Plane's org and partition, so no credential is ever shown to another installation.

| Credential                 | Environment                                                                               | In code                                                                        |
| -------------------------- | ----------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------ |
| Certificate                | `PERMGUARD_CREDENTIAL_CERT`, `PERMGUARD_CREDENTIAL_KEY`, and `PERMGUARD_CREDENTIAL_CHAIN` | `Credential.FromFiles(cert, key, chain)`                                       |
| SPIFFE                     | `PERMGUARD_CREDENTIAL_SPIFFE_SOCKET`, and `PERMGUARD_CREDENTIAL_SPIFFE_ID`                | `Credential.FromSpiffe()`, `Credential.FromSpiffe(socket, spiffeId)`           |
| JWT of an `oidc` source    | `PERMGUARD_CREDENTIAL_JWT_FILE`                                                           | `Credential.FromJwtFile(path)`, `Credential.FromJwtProvider(provider)`         |
| Token given, never renewed | none: given by the caller with the key it is bound to                                     | `Credential.FromToken(token, proofKey)`, `FromToken(token, certificate)`       |

`Credential.FromEnv()` takes the one credential the environment names, and refuses none, or more than one, with `usage`, naming the variables.
These are the variables a Host and the Permguard CLI read for theirs, the same in every Permguard SDK; `SPIFFE_ENDPOINT_SOCKET` alone is no credential.
`PERMGUARD_CREDENTIAL_CHAIN` names the intermediates when the certificate chains to its Identity Source's CA through some, and `PERMGUARD_CREDENTIAL_SPIFFE_ID` the SVID to take when the Workload API gives more than one.
`Credential.FromSpiffe()`, or a null socket, reads the Workload API's address from `SPIFFE_ENDPOINT_SOCKET`, as every SPIFFE library does: the code chose SPIFFE, the variable only says where it is.
Neither is refused `usage`, naming both.
A certificate, its key and its chain are read when the credential is made, so a missing or unreadable file is refused `usage` then, and again when any changes; while what is read holds no certificate and its key, as halfway through a replacement, the certificate held serves until it expires.
At the token endpoint a certificate's `client_id` is the Permguard ID its one `permguard://` URI SAN names, in canonical form, and an SVID's its SPIFFE ID.
A certificate an external PKI names by its own names alone, DNS names or a URI of its own, carries no Permguard ID: it is sent without a `client_id`, and its Identity Source's mapping rules name it at the Authority Plane.
A certificate naming two Permguard IDs is refused `usage` when the credential is made: a credential proves one.
A JWT file holds one JWT of an `oidc` Identity Source, read when the credential is made, so a missing file or one that holds no JWT is refused then, and again for each token, as its issuer's agent keeps it fresh; a provider is a function of the application, `Func<CancellationToken, Task<string>>`, asked for each token.
The JWT is presented at the token endpoint as a client assertion (RFC 7523) with a DPoP proof of a key the credential makes once, in memory; a JWT is spent there, and one already used is refused `invalid_client`, to be replaced.
A given token is an access token (`typ` `at+jwt`) with an `exp` and an `aud`, a string or an array of one: a `DPoP` one with the `ProofKey` of its `cnf.jkt`, or a certificate-bound one with the `CredentialCertificate` of its `cnf.x5t#S256`; any other is refused `usage` when it is given.
Both are objects in memory, never a file's path: where the key comes from, a file, a vault or a hardware module, is yours; `ProofKey.FromPem(pem)` and `CredentialCertificate.FromPem(chainPem, keyPem)` read a PEM you hold, and `ProofKey.Of(ecdsa)` or `ProofKey.Of(rsa)` takes a key in memory:

```csharp
var byKey = Credential.FromToken(token, ProofKey.FromPem(File.ReadAllText("given.key")));
var byCertificate = Credential.FromToken(token,
    CredentialCertificate.FromPem(File.ReadAllText("orders.pem"), File.ReadAllText("orders.key")));
```

Before anything is sent it is refused `usage` when its `aud` is not `Resource`, `usage` when it is certificate-bound and the listener runs TLS, and `unauthenticated` once it has expired.
A private key or a JWT file is read only as the Permguard CLI reads its credential's files: the reader's own file, named, not linked to, that nobody else may read (`chmod 600`), or a file root owns that its group may only read (`chmod 440`), as an orchestrator mounts a secret; any other is refused, and the refusal says which `chmod` to run.
On Windows the owner-only rule is the file's access list: the Java and .NET SDKs refuse a file whose access list lets anybody but its owner, SYSTEM and the Administrators read it; the Go, Node, Python and Rust SDKs, whose standard libraries read no access list, do not check it there, and the deployment keeps the file its owner's.

```csharp
// PERMGUARD_PLATFORM_ENDPOINT=https://platform.acme.com:11443
// PERMGUARD_CREDENTIAL_CERT=/etc/orders/permguard/orders.pem
// PERMGUARD_CREDENTIAL_KEY=/etc/orders/permguard/orders.key
await using var client = new Client("grpcs://dp-01.billing.acme.internal:7443", new ClientOptions
{
    Resource = "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01",
    Credential = Credential.FromEnv(),
});
```

| Credential                      | TLS listener                                                      | mTLS listener                                            |
| ------------------------------- | ----------------------------------------------------------------- | -------------------------------------------------------- |
| Certificate or SVID             | a `DPoP` token bound to its key, with a proof on every call       | a `Bearer` token bound to the certificate, shown with it |
| JWT, a `DPoP` token given       | a `DPoP` token bound to its proof key, with a proof on every call | refused, `tls_client_certificate_required`               |
| A certificate-bound token given | refused, `usage`: a TLS listener cannot check the certificate     | sent as `Bearer`, beside its certificate                 |

A certificate or an SVID is always offered on the wire, and the client learns the listener's profile from a handshake of its own: a listener that asks for a client certificate runs mTLS.
That handshake shows no certificate and resumes no session, and reads the server's request for one from the certificate selection the request calls for: a credential without a certificate learns the profile as a certificate does, and is refused toward an mTLS listener before anything is sent.
A token is held by its binding, the digest of the certificate shown and the thumbprint it is bound to, so a new certificate, SVID or proof key is a new token.
It is renewed when a third of its lifetime is left, never past the certificate's end, and a certificate past its end gets no new token, refused `usage`.
While the Authority Plane cannot answer, a refusal of class `unavailable`, the token held serves until it expires; any other refusal, such as `invalid_client` for an identity suspended, drops it.
A token is held only when it is the one asked: of the scheme asked, bound to the proof key or certificate asked, not expired; from the Authority Plane, also for `Resource` and from the issuer the Platform Plane publishes.
A DPoP proof carries the nonce its connection's replica gave: refused `use_dpop_nonce`, the call is signed again with the new nonce and sent once more on the same connection, and a second refusal is the answer.
Its proofs follow Permguard's DPoP vectors, `contracts/vectors/dpop.json`: an EC P-256 or P-384 key signs `ES256` or `ES384`, an RSA key `PS256`, and nothing else: the vectors' `RS256` proof and `EdDSA` proofs are asserted not produced, an Ed25519 certificate refused since .NET signs no Ed25519 key.
Over HTTPS the client speaks HTTP/2, one connection to the data plane that every call shares; .NET tells no client which connection a request took, so a connection it replaced costs one retry.
When the certificate or the SVID rotates, the client asks a new token and opens new connections with it.
A credential is presented only over TLS: an `http://` or `grpc://` endpoint with a credential is refused.

The servers are trusted by their DNS name, under the system's authorities or those of `CaFile`.
`CaFile` refuses, with `usage` before any connection, an authority whose name constraints state a URI subtree, permitted or excluded.
TLS clients cannot verify a certificate under a URI subtree, so limit the CA with a DNS subtree instead, `nameConstraints=critical,permitted;DNS:<domain>`, as the server asks of an Identity Source's CA.
With `ExpectIdentifier` the Data Plane must also show `Resource` as its certificate's URI SAN, on every connection, HTTP and gRPC, so a decision is proved to come from that Plane: any other server is refused in the handshake, class `conflict`, code `identity_mismatch`, before a token is asked or a request sent.
The client connects to every Plane itself and reads no proxy from the environment (`HTTPS_PROXY`, `HTTP_PROXY`): a connection is what its listener's profile, its certificate and its DPoP nonce belong to.

### A credential of your own

`ICredential` is an interface: a package outside the SDK implements it for a credential of its own, such as a cloud's identity or an Authority Plane of another product, with no change to the SDK.
The client asks it three questions:

| Method             | Answers                                                                                                                   |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------- |
| `CertificateAsync` | the `CredentialCertificate`, its key and chain, to show on every handshake, asked before each connection; `null` for none |
| `ProofKeyAsync`    | the `ProofKey` DPoP proofs are signed with: `ProofKey.Of(ecdsa)`, `ProofKey.Of(rsa)`, or `ProofKey.Generate()`            |
| `TokenAsync`       | a `Token` for `request.Resource`, bound as `request.Binding` asks: `Certificate`, `cnf.x5t#S256`; `Dpop`, `cnf.jkt`       |

`request.Endpoint` is the Permguard Authority Plane's token endpoint, which the SDK gives: `ExchangeCertificateAsync` presents the certificate (`tls_client_auth`), and `ExchangeAssertionAsync(jwt)` presents a JWT as a client assertion with a proof of the proof key.
An extension that gets its JWT its own way reuses it, and one whose tokens come from elsewhere ignores it.
An example, written here only: a workload whose platform hands it a JWT of an `oidc` Identity Source over a local endpoint.

```csharp
using Permguard;

/// <summary>A JWT the platform hands this workload at a local endpoint, exchanged at the Authority Plane for a token bound to a key it makes once.</summary>
public sealed class HandedJwt(Uri url) : ICredential
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(5) };
    private readonly ProofKey key = ProofKey.Generate();

    // No certificate: TLS listeners only.
    public ValueTask<CredentialCertificate?> CertificateAsync(CancellationToken cancellationToken) =>
        ValueTask.FromResult<CredentialCertificate?>(null);

    public ValueTask<ProofKey> ProofKeyAsync(CancellationToken cancellationToken) => ValueTask.FromResult(key);

    // A JWT is spent at the token endpoint: one asked of the platform for each token.
    public async ValueTask<Token> TokenAsync(TokenRequest request, CancellationToken cancellationToken)
    {
        var jwt = await Http.GetStringAsync(url, cancellationToken);
        return await request.Endpoint.ExchangeAssertionAsync(jwt.Trim(), cancellationToken);
    }
}
```

`new ClientOptions { Credential = new HandedJwt(new Uri("http://127.0.0.1:8080/jwt")) }` takes it as it takes a built-in; with no certificate to show, it reaches TLS listeners only, as a built-in JWT does.
The client sends what `TokenAsync` returns only when it is bound as asked: a `Token` of type `DPoP` whose `Bound` is the proof key's `Jkt`, or of type `Bearer` whose `Bound` is the certificate's `x5t#S256`.

## Identifiers, references and selectors

`PermguardId`, `PermguardIdPrefix` and `Reference` read and write Permguard IDs, their prefixes and the references to what a Plane holds, in their one canonical form; `PlaneResource` and `Selector` the resources and selectors of a token's `authorization_details`.
A Permguard ID is `permguard://{org}/{partition}/{region}/{tenant}/{kind}[/{name}[/{object-kind}/{id}]]`: the tenant, always the fourth segment, is `platform` or an Account ID of 16 digits, and the kind the fifth.
Any other spelling is refused `invalid_argument`, and the refusal says why, `refusal.PermguardIdReason`, by the token Permguard names it by, such as `no_tenant` for a text of the form before Permguard IDs.
A Control or Data Plane's zone and ledger are always in the native resource profile, `profile/native`: another profile, `profile/*`, or none where a zone follows is refused, `invalid_argument` for a reference or a resource and `invalid_selector` for a selector.

```csharp
var billing = PermguardId.Parse("permguard://acme.com/global/eu-west-1/platform/control-plane/billing");
var ledger = Reference.Of(billing, Tenant.Platform, "delivery", "release-pipeline", "main");
// permguard://acme.com/global/eu-west-1/platform/control-plane/billing/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline@main
var selector = Selector.Native("data", "platform");
// plane/data/tenant/platform/profile/native/*
var covered = selector.Covers(PlaneResource.OfZone("data", "platform", "0198f2aa-0000-7000-8000-000000000010"));
```

The parts of an identifier are typed: its `Scope`, `{org}/{partition}/{region}`, its `Tenant`, its `Kind`, its `Name`, and below an identity pool its `ObjectKind` and its id.
A name is a UUID v7 or a chosen name, `[a-z0-9]`, then `[a-z0-9-]`, 1 to 63 characters, ending with a letter or a digit; a server generates a resource's name, so the SDK reads names and makes none.
A singleton, the Platform, Authority or Tenant Plane, has no name; every other kind always has one, `default` in the configurations Permguard ships.
The constructors check what the parser checks, and an identifier maps to its SPIFFE ID and back:

```csharp
var scope = new Scope("acme.com", "global", "eu-west-1");
var workload = PermguardId.PoolObject(scope, Tenant.Platform, Name.Parse("default"), ObjectKind.Workload, Name.Parse("billing"));
// permguard://acme.com/global/eu-west-1/platform/identity-pool/default/workload/billing
var spiffe = PermguardId.Instance(scope, Tenant.Platform, Kind.ControlPlane, Name.Parse("default")).ToSpiffe();
// spiffe://acme.com/global/eu-west-1/platform/control-plane/default
```

A prefix is built from the same typed parts, never written by hand.
`PermguardIdPrefix.ForScope`, `ForTenant`, `ForInstances`, `ForPool` and `ForPoolObjects` write its canonical text, and `ForInstances` refuses a singleton, below which nothing lies, and a kind only `platform` has under an Account ID.
A prefix reads back as its parts, `Region`, `Tenant`, `Kind`, `Pool` and `ObjectKind`, each `null` where the prefix stops before it.
`Reference.Of` refuses what `Reference.Parse` refuses of the text it writes, and a zone, ledger or ref that would read back as another part:

```csharp
var everyControlPlane = PermguardIdPrefix.ForInstances(scope, Tenant.Platform, Kind.ControlPlane);
// permguard://acme.com/global/eu-west-1/platform/control-plane/
var covers = everyControlPlane.Covers(billing);
```

An identity pool holds identities, workloads, applications and Identity Sources, and the object kinds of Permguard Enterprise, which the parser reads too.
They read Permguard's shared vectors, `contracts/vectors/identifiers.json` and `selectors.json`, as every Permguard SDK does: every identifier, prefix, reference, name and SPIFFE ID they accept or refuse, with its reason, every construction of an identifier and of a prefix, and every name a server generates, read as written.

## Compatibility

This major version implements `permguard.api.pdp.native.v1`.
Compatibility is tied to that versioned interface, not to a server minor version.

The contract this release carries is the one of the Permguard [PERMGUARD_CONTRACT](PERMGUARD_CONTRACT) names, a release tag or, until the iteration's release, a commit: its `pdp.proto`, in `Permguard/Grpc`, and its shared vectors of identifiers, selectors and DPoP proofs and its registry of stable codes, in [contracts](contracts).
CI fails when a copy differs from it, and runs the end-to-end tests against that Permguard's data plane over HTTP and gRPC, on TLS and mutual TLS, with a person's and a workload's certificate.
An answer that does not read as the contract's, the data plane's, the Platform Plane's document or the Authority Plane's token answer, is refused `malformed_response`, class `unavailable`.
It covers the decision interface: a request may ask for a signed response with `RequestNonce`, and the answer carries the plane's `Attestation` and each decision's `Context.Evidence`; the discovery document carries the version, lifecycle, limits and response signing.
The temporal interface, `permguard.api.pdp.temporal.v1alpha1`, is not covered by this SDK.

Permguard's listeners speak TLS 1.3.
On macOS, .NET 8's TLS stops at TLS 1.2: run on .NET 10 or newer with `DOTNET_SYSTEM_NET_SECURITY_USENETWORKFRAMEWORK=1`, which gives .NET Apple's Network framework and TLS 1.3.
A credential's key is EC P-256, P-384 or RSA: .NET signs no Ed25519 key, so an Ed25519 certificate is refused.

## Develop

```console
dotnet restore SamplePermguard.sln
dotnet test SamplePermguard.sln --configuration Release -m:1
dotnet pack Permguard/Permguard.csproj --configuration Release
```

The tests host in-process gRPC and HTTPS servers, a fake Platform, Authority and Data Plane among them, so they need the ASP.NET Core 8 runtime (`Microsoft.AspNetCore.App` 8.x) beside the .NET 8 SDK; on a machine with only a newer runtime, `DOTNET_ROLL_FORWARD=Major` runs them on it.
`Permguard/Grpc/pdp.proto` is the canonical contract of the Permguard `PERMGUARD_CONTRACT` names, with the C# namespace option added, and `contracts/` holds its stable codes and shared vectors; `bash scripts/check-contract.sh Permguard/Grpc/pdp.proto` checks them, from GitHub or, with `PERMGUARD_SOURCE` naming a Permguard checkout, from its history.
`bash scripts/e2e-server.sh` starts that Permguard twice, over TLS and over mutual TLS, each serving a ledger the end-to-end tests ask and a workload, `…/platform/identity-pool/default/workload/sdk`, its certificate signed by the development CA, made with the CLI's `permguard authority identities` commands, and prints the directory it works in (`E2E_DIR=<directory> dotnet test Permguard.Tests/Permguard.Tests.csproj --filter Category=E2E`); without `E2E_DIR` the tests are skipped, and `E2E_PORT_OFFSET` moves the servers' ports when another server holds them.
A pin that is a commit has no release to download: `PERMGUARD_BIN` names the directory of `permguard-all-in-one` and `permguard` built from it, as CI builds them.
The project's version is a placeholder, `0.0.0`: a release takes its version from its tag, so the version to install is the latest on NuGet.

The NuGet package includes `LICENSE`, `NOTICE.md`, `THIRD_PARTY_NOTICES.md` and this README.

## License

Apache License 2.0: see [LICENSE](LICENSE), [NOTICE.md](NOTICE.md) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Permguard is a trademark of Nitro Agility S.r.l., see [TRADEMARKS.md](TRADEMARKS.md).
.NET and the .NET logo are trademarks of Microsoft Corporation, shown only to name the platform this SDK is for.
