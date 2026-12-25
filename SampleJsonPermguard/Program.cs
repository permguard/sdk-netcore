// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

using Permguard;
using PdpAction = Permguard.Action;

var endpoint = args.FirstOrDefault()
    ?? Environment.GetEnvironmentVariable("PERMGUARD_PDP_URL")
    ?? "grpc://localhost:7443";
// With the Data Plane's identifier, the client proves itself with the one credential the environment names, and
// gets its token at the Authority Plane PERMGUARD_PLATFORM_ENDPOINT's Platform Plane names; without it, it
// asks a development Data Plane that asks no credential.
var dataPlane = Environment.GetEnvironmentVariable("PERMGUARD_DATA_PLANE");

try
{
    await using var client = new Client(endpoint, dataPlane is null
        ? new ClientOptions()
        : new ClientOptions { Resource = dataPlane, Credential = Credential.FromEnv() });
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
    // A refusal is an answer too: said, not an unhandled exception (BUG-0315).
    Console.Error.WriteLine($"refused: class={refusal.ErrorClass} code={refusal.Code} message={refusal.Detail}");
    return 1;
}
return 0;
