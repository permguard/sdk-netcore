// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;

namespace Permguard;

/// <summary>
/// Why a text is not the canonical form it was read as: a Permguard ID, a prefix, a reference, a name or a SPIFFE
/// ID. Every such refusal is <c>invalid_argument</c>; <see cref="Token"/> is the stable token the shared vectors write
/// beside it, the one Permguard's crate <c>permguard-id</c> names it by.
/// </summary>
public sealed class PermguardIdReason
{
    private PermguardIdReason(string token, string sentence)
    {
        Token = token;
        Sentence = sentence;
    }

    /// <summary>The stable token, such as <c>no_tenant</c>.</summary>
    public string Token { get; }
    /// <summary>What the canonical form asks, in a sentence.</summary>
    public string Sentence { get; }

    /// <summary>The token.</summary>
    public override string ToString() => Token;

    public static readonly PermguardIdReason TooLong = new("too_long", "it is longer than 2048 bytes");
    public static readonly PermguardIdReason Scheme = new("scheme", "it starts with `permguard://`, in lower case");
    public static readonly PermguardIdReason SpiffeScheme = new("spiffe_scheme", "it starts with `spiffe://`, in lower case");
    public static readonly PermguardIdReason Encoded = new("encoded", "percent-encoding is refused, never decoded");
    public static readonly PermguardIdReason Wildcard = new("wildcard", "`*` is refused everywhere: nothing holds a wildcard");
    public static readonly PermguardIdReason QueryOrFragment = new("query_or_fragment", "a query or a fragment is refused");
    public static readonly PermguardIdReason Org = new("org",
        "the org is a DNS name in lower-case ASCII, with no port, no user and no trailing dot");
    public static readonly PermguardIdReason EmptySegment = new("empty_segment", "an empty segment is refused");
    public static readonly PermguardIdReason TrailingSlash = new("trailing_slash", "it never ends with `/`: a prefix does");
    public static readonly PermguardIdReason MissingSlash = new("missing_slash",
        "a prefix ends with `/`: without it an entry is one identifier");
    public static readonly PermguardIdReason Segment = new("segment",
        "a region is `[a-z0-9-]`, 1 to 63 characters, not starting with `-`");
    public static readonly PermguardIdReason Partition = new("partition",
        "the partition is `global` or a UUID in lower case with hyphens");
    public static readonly PermguardIdReason Tenant = new("tenant",
        "a tenant, the fourth segment and the one after `tenants/`, is `platform` or an Account ID, exactly 16 " +
        "decimal digits, the first not `0`");
    public static readonly PermguardIdReason NoTenant = new("no_tenant",
        "the fourth segment is the tenant, `platform` or an Account ID, and the kind the fifth: `…/{region}/{kind}` is " +
        "the form before Permguard IDs, now `…/{region}/platform/{kind}`, and an application or a principal is an " +
        "object of an identity pool, `…/{region}/platform/identity-pool/default/{object-kind}/{id}`");
    public static readonly PermguardIdReason Kind = new("kind",
        "the fifth segment is a kind: platform-plane, authority-plane, audit-plane, inventory-plane, control-plane, " +
        "data-plane, host, infrastructure-host, identity-pool or tenant-plane");
    public static readonly PermguardIdReason PlatformKind = new("platform_kind",
        "the Platform, Authority, Audit, Inventory and Tenant Plane and the Hosts are the tenant `platform`'s: only a " +
        "Control Plane, a Data Plane and an identity pool are of an Account ID");
    public static readonly PermguardIdReason PoolRequired = new("pool_required",
        "an identity pool always has its pool, `default` in Community");
    public static readonly PermguardIdReason ObjectKind = new("object_kind",
        "an object kind is identity, workload, application, identity-source, group, role, permission, " +
        "service-catalog, ai-gateway, model, mcp-gateway, mcp-server or tool");
    public static readonly PermguardIdReason ObjectIdRequired = new("object_id_required",
        "an object kind is always followed by its id");
    public static readonly PermguardIdReason ObjectOutsidePool = new("object_outside_pool",
        "an object kind follows only `identity-pool/{pool}`");
    public static readonly PermguardIdReason HostName = new("host_name",
        "a Host's name is its host_id, a UUID v7 in lower case");
    public static readonly PermguardIdReason NameRequired = new("name_required",
        "a Control, Data, Audit or Inventory Plane and a Host, federated or not, always have a name");
    public static readonly PermguardIdReason NameRefused = new("name_refused",
        "the Platform, Authority and Tenant Plane are one per partition and take no name");
    public static readonly PermguardIdReason Name = new("name",
        "a name, a pool or an id is a UUID v7, or a chosen name: `[a-z0-9]`, then `[a-z0-9-]`, 1 to 63 characters, " +
        "ending with a letter or a digit");
    public static readonly PermguardIdReason NameUuid = new("name_uuid",
        "a name shaped as a UUID is a UUID v7 in lower case: version 7, the RFC variant");
    public static readonly PermguardIdReason TenantsName = new("tenants_name",
        "`tenants` is never a name: it opens what a Plane holds of a tenant");
    public static readonly PermguardIdReason CoversNothing = new("covers_nothing", "no identifier lies below it");
    public static readonly PermguardIdReason NotAPlane = new("not_a_plane",
        "a reference starts with the identifier of an Authority, Audit, Inventory, Control or Data Plane");
    public static readonly PermguardIdReason ProfileRequired = new("profile_required",
        "a zone follows the resource profile, `profile/native`");
    public static readonly PermguardIdReason ProfileOther = new("profile_other",
        "the resource profile is `native`, and nothing else");
    public static readonly PermguardIdReason ProfileNotHere = new("profile_not_here",
        "only a Control or Data Plane takes a resource profile");
    public static readonly PermguardIdReason CatalogName = new("catalog_name",
        "a zone or a ledger is a catalog name or an id, a UUID in lower case with hyphens");
    public static readonly PermguardIdReason RefName = new("ref_name",
        "a ref is `/`-separated segments of `a-z 0-9 - _`, each starting with a letter and ending with a letter or a " +
        "digit");
    public static readonly PermguardIdReason Shape = new("shape", "its segments are not one of the forms it takes");
}

/// <summary>Whether the identifiers of a kind take a name: there is no third rule.</summary>
public enum KindNaming
{
    /// <summary>An instance: any number in each region, each named.</summary>
    Always,
    /// <summary>A singleton: one per partition, never named.</summary>
    Never,
}

/// <summary>
/// What a resource is: always the fifth segment of its Permguard ID, after the tenant. A kind is a singleton, one per
/// partition and never named, or an instance, always named.
/// </summary>
public sealed class Kind
{
    private Kind(string text, KindNaming naming, int? port)
    {
        Text = text;
        Naming = naming;
        Port = port;
    }

    public static readonly Kind PlatformPlane = new("platform-plane", KindNaming.Never, 11443);
    public static readonly Kind AuthorityPlane = new("authority-plane", KindNaming.Never, 8443);
    public static readonly Kind AuditPlane = new("audit-plane", KindNaming.Always, 9443);
    public static readonly Kind InventoryPlane = new("inventory-plane", KindNaming.Always, 10443);
    public static readonly Kind ControlPlane = new("control-plane", KindNaming.Always, 6443);
    public static readonly Kind DataPlane = new("data-plane", KindNaming.Always, 7443);
    public static readonly Kind Host = new("host", KindNaming.Always, null);
    /// <summary>A tenant's identity pool: its name is the pool, and below it its objects.</summary>
    public static readonly Kind IdentityPool = new("identity-pool", KindNaming.Always, null);
    /// <summary>Enterprise's Tenant Plane: parsed, and run by no Community Plane.</summary>
    public static readonly Kind TenantPlane = new("tenant-plane", KindNaming.Never, null);
    /// <summary>An unfederated Host: named by its host_id, as a Host is, and admitted nowhere a Host is.</summary>
    public static readonly Kind InfrastructureHost = new("infrastructure-host", KindNaming.Always, null);

    /// <summary>Every kind of the grammar, in its order.</summary>
    public static IReadOnlyList<Kind> All { get; } =
        [PlatformPlane, AuthorityPlane, AuditPlane, InventoryPlane, ControlPlane, DataPlane, Host, IdentityPool,
            TenantPlane, InfrastructureHost];

    /// <summary>Its one spelling, such as <c>control-plane</c>.</summary>
    public string Text { get; }
    /// <summary>Whether its identifier takes a name.</summary>
    public KindNaming Naming { get; }
    /// <summary>The port the kind owns, where an address resolved for one of its identifiers names none.</summary>
    public int? Port { get; }

    /// <summary>
    /// Whether the kind is only ever the tenant <c>platform</c>'s: the Planes of the platform and the Hosts. A Control
    /// Plane, a Data Plane and an identity pool are of their tenant.
    /// </summary>
    public bool PlatformOnly => this != ControlPlane && this != DataPlane && this != IdentityPool;

    /// <summary>Whether its name is a <c>host_id</c>, a UUID v7: a Host's, federated or not.</summary>
    public bool NamedByHostId => this == Host || this == InfrastructureHost;

    /// <summary>The kind <paramref name="text"/> spells, or null.</summary>
    internal static Kind? Of(string text) => All.FirstOrDefault(kind => kind.Text == text);

    /// <summary>The text.</summary>
    public override string ToString() => Text;
}

/// <summary>
/// What an identity pool holds: the seventh segment of a Permguard ID, only after <c>identity-pool/{pool}/</c>. Every
/// object kind of the grammar is read, Enterprise's included; Permguard Community serves four of them
/// (<see cref="ServedByCommunity"/>).
/// </summary>
public sealed class ObjectKind
{
    private ObjectKind(string text) => Text = text;

    /// <summary>A person.</summary>
    public static readonly ObjectKind Identity = new("identity");
    /// <summary>Automation that no person runs: a script, a pipeline, an SDK unattended.</summary>
    public static readonly ObjectKind Workload = new("workload");
    /// <summary>An application calling Planes through an SDK.</summary>
    public static readonly ObjectKind Application = new("application");
    /// <summary>An Identity Source: what authenticates, never a caller.</summary>
    public static readonly ObjectKind IdentitySource = new("identity-source");
    public static readonly ObjectKind Group = new("group");
    public static readonly ObjectKind Role = new("role");
    public static readonly ObjectKind Permission = new("permission");
    public static readonly ObjectKind ServiceCatalog = new("service-catalog");
    public static readonly ObjectKind AiGateway = new("ai-gateway");
    public static readonly ObjectKind Model = new("model");
    public static readonly ObjectKind McpGateway = new("mcp-gateway");
    public static readonly ObjectKind McpServer = new("mcp-server");
    public static readonly ObjectKind Tool = new("tool");

    /// <summary>Every object kind of the grammar, Community's first.</summary>
    public static IReadOnlyList<ObjectKind> All { get; } =
        [Identity, Workload, Application, IdentitySource, Group, Role, Permission, ServiceCatalog, AiGateway, Model,
            McpGateway, McpServer, Tool];

    /// <summary>Its one spelling, such as <c>identity-source</c>.</summary>
    public string Text { get; }

    /// <summary>Whether Permguard Community serves objects of this kind: an identity, a workload, an application or an Identity Source.</summary>
    public bool ServedByCommunity => this == Identity || this == Workload || this == Application || this == IdentitySource;

    /// <summary>Whether an object of this kind is a principal: a person or a workload.</summary>
    public bool IsPrincipal => this == Identity || this == Workload;

    /// <summary>The object kind <paramref name="text"/> spells, or null.</summary>
    internal static ObjectKind? Of(string text) => All.FirstOrDefault(kind => kind.Text == text);

    /// <summary>The text.</summary>
    public override string ToString() => Text;
}

/// <summary>
/// Who a resource is of: always the fourth segment of a Permguard ID, the value after <c>tenants/</c> in a reference and
/// after <c>tenant/</c> in a selector. <see cref="Platform"/> is the installation's own tenant; any other is an Account
/// ID, exactly 16 decimal digits, the first not <c>0</c>. Which tenants exist is the Authority Plane's, never the
/// parser's.
/// </summary>
public sealed class Tenant : IEquatable<Tenant>
{
    private readonly string text;

    private Tenant(string text) => this.text = text;

    /// <summary>The installation's own tenant, <c>platform</c>.</summary>
    public static Tenant Platform { get; } = new("platform");

    /// <summary>Whether this is <c>platform</c>.</summary>
    public bool IsPlatform => text == Platform.text;

    /// <summary>The Account ID; none for <c>platform</c>.</summary>
    public string? AccountId => IsPlatform ? null : text;

    /// <summary>The tenant <paramref name="text"/> names, or a refusal <c>validation</c>/<c>invalid_argument</c>.</summary>
    public static Tenant Parse(string text) =>
        Of(text) ?? throw Grammar.Refused("a tenant", text, PermguardIdReason.Tenant);

    /// <summary>Whether <paramref name="text"/> is <c>platform</c> or an Account ID.</summary>
    public static bool TryParse([NotNullWhen(true)] string? text, [NotNullWhen(true)] out Tenant? tenant)
    {
        tenant = text is null ? null : Of(text);
        return tenant is not null;
    }

    /// <summary>The tenant <paramref name="text"/> names, or null.</summary>
    internal static Tenant? Of(string text) =>
        text == Platform.text ? Platform
        : text.Length == 16 && text[0] != '0' && text.All(char.IsAsciiDigit) ? new Tenant(text)
        : null;

    /// <summary>The text.</summary>
    public override string ToString() => text;

    public bool Equals(Tenant? other) => other is not null && other.text == text;
    public override bool Equals(object? obj) => Equals(obj as Tenant);
    public override int GetHashCode() => text.GetHashCode(StringComparison.Ordinal);
}

/// <summary>
/// The <c>{name}</c> of an instance, the <c>{pool}</c> of an identity pool or the <c>{id}</c> of a pool's object, in
/// one of two forms, read the same in every edition: a UUID v7 in its one spelling, lower-case hexadecimal,
/// 8-4-4-4-12, version 7, the RFC variant; or a chosen name, <c>[a-z0-9]</c>, then <c>[a-z0-9-]</c>, 1 to 63
/// characters, ending with a letter or a digit, never shaped as a UUID. <c>tenants</c> is never a name. A name is made
/// by the server that creates its resource, never by a client: this SDK reads names and generates none.
/// </summary>
public sealed class Name : IEquatable<Name>
{
    private readonly string text;

    private Name(string text) => this.text = text;

    /// <summary>Whether the name is a UUID v7, rather than a chosen name.</summary>
    public bool IsUuid => Grammar.UuidShaped(text);

    /// <summary>The name <paramref name="text"/> is, or a refusal <c>validation</c>/<c>invalid_argument</c>.</summary>
    public static Name Parse(string text)
    {
        try
        {
            return Read(text);
        }
        catch (Grammar.Invalid invalid)
        {
            throw Grammar.Refused("a name", text, invalid.Reason);
        }
    }

    /// <summary>The name <paramref name="text"/> is, or <see cref="Grammar.Invalid"/> with why it is none.</summary>
    internal static Name Read(string text)
    {
        Grammar.Check(Grammar.Bytes(text) <= PermguardId.MaxBytes, PermguardIdReason.TooLong);
        Grammar.Check(text != Grammar.Tenants, PermguardIdReason.TenantsName);
        if (Grammar.UuidShaped(text))
        {
            Grammar.Check(Grammar.IsUuidV7(text), PermguardIdReason.NameUuid);
            return new Name(text);
        }
        var chosen = text.Length is >= 1 and <= 63 && text.All(c => c is >= 'a' and <= 'z' or >= '0' and <= '9' or '-') &&
                     text[0] != '-' && text[^1] != '-';
        Grammar.Check(chosen, PermguardIdReason.Name);
        return new Name(text);
    }

    /// <summary>The text.</summary>
    public override string ToString() => text;

    public bool Equals(Name? other) => other is not null && other.text == text;
    public override bool Equals(object? obj) => Equals(obj as Name);
    public override int GetHashCode() => text.GetHashCode(StringComparison.Ordinal);
}

/// <summary>
/// Where a resource was created, the first three segments of its Permguard ID: the trust domain <c>Org</c>, the
/// <c>Partition</c> the Planes cooperate within, <c>global</c> or a UUID, and the <c>Region</c>. Each part is checked
/// as the parser checks it, refused <c>invalid_argument</c>.
/// </summary>
public sealed record Scope
{
    public Scope(string org, string partition, string region)
    {
        Org = Grammar.IsOrg(org) ? org : throw Grammar.Refused("an org", org, PermguardIdReason.Org);
        Partition = Grammar.IsPartition(partition)
            ? partition
            : throw Grammar.Refused("a partition", partition, PermguardIdReason.Partition);
        Region = Grammar.IsSegment(region) ? region : throw Grammar.Refused("a region", region, PermguardIdReason.Segment);
    }

    /// <summary>The trust domain.</summary>
    public string Org { get; }
    /// <summary><c>global</c>, or the UUID of a dedicated partition.</summary>
    public string Partition { get; }
    /// <summary>Where the resource was created.</summary>
    public string Region { get; }

    /// <summary><c>{org}/{partition}/{region}</c>.</summary>
    public override string ToString() => $"{Org}/{Partition}/{Region}";
}
