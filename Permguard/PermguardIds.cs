// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Text;
using System.Text.RegularExpressions;

namespace Permguard;

/// <summary>
/// A Permguard ID in its one canonical form: a Plane, a Host, an identity pool, or an object of a pool.
/// <code>
/// permguard://{org}/{partition}/{region}/{tenant}/{kind}                                  a singleton
/// permguard://{org}/{partition}/{region}/{tenant}/{kind}/{name}                           an instance
/// permguard://{org}/{partition}/{region}/{tenant}/identity-pool/{pool}/{object-kind}/{id} a pool's object
/// </code>
/// The tenant is always the fourth segment, <c>platform</c> or an Account ID, and the kind the fifth. Any other
/// spelling is refused, never normalised: <c>invalid_argument</c>, with its <see cref="Refusal.PermguardIdReason"/>. The
/// constructors check what the parser checks, so every <see cref="PermguardId"/> is valid. The parser is the one the
/// shared vectors (<c>contracts/vectors/identifiers.json</c>) check, as every SDK's is.
/// </summary>
public sealed class PermguardId : IEquatable<PermguardId>
{
    /// <summary>The scheme of every Permguard ID, prefix and reference.</summary>
    public const string Scheme = "permguard://";
    /// <summary>The scheme of the SPIFFE ID a Permguard ID maps to.</summary>
    public const string SpiffeScheme = "spiffe://";
    /// <summary>The longest identifier, prefix or reference, in bytes, as a SPIFFE ID.</summary>
    public const int MaxBytes = 2048;

    private readonly string text;

    private PermguardId(Scope scope, Tenant tenant, Kind kind, Name? name, ObjectKind? objectKind, Name? objectId)
    {
        Scope = scope;
        Tenant = tenant;
        Kind = kind;
        Name = name;
        ObjectKind = objectKind;
        ObjectId = objectId;
        text = Canonical(scope, tenant, kind, name, objectKind, objectId);
    }

    /// <summary><c>{org}/{partition}/{region}</c>: where the resource was created.</summary>
    public Scope Scope { get; }
    /// <summary>The trust domain.</summary>
    public string Org => Scope.Org;
    /// <summary><c>global</c>, or the UUID of a dedicated partition.</summary>
    public string Partition => Scope.Partition;
    /// <summary>Where the resource was created.</summary>
    public string Region => Scope.Region;
    /// <summary>Who the resource is of: always present, the fourth segment.</summary>
    public Tenant Tenant { get; }
    /// <summary>What the resource is: the fifth segment.</summary>
    public Kind Kind { get; }
    /// <summary>The sixth segment: an instance's name, or the pool of an <c>identity-pool</c>; none for a singleton.</summary>
    public Name? Name { get; }
    /// <summary>The pool, only under <c>identity-pool</c>.</summary>
    public Name? Pool => Kind == Kind.IdentityPool ? Name : null;
    /// <summary>The object kind, only below <c>identity-pool/{pool}</c>.</summary>
    public ObjectKind? ObjectKind { get; }
    /// <summary>The object's id, only below <c>identity-pool/{pool}</c>.</summary>
    public Name? ObjectId { get; }
    /// <summary>The identifier this one lies below: a pool object's pool; none for any other.</summary>
    public PermguardId? Parent => ObjectKind is null ? null : new PermguardId(Scope, Tenant, Kind, Name, null, null);

    /// <summary>The identifier <paramref name="text"/> names, or a refusal <c>validation</c>/<c>invalid_argument</c>.</summary>
    public static PermguardId Parse(string text)
    {
        try
        {
            var (org, path) = Grammar.Split(text, Scheme, PermguardIdReason.Scheme);
            Grammar.Check(path is not null, PermguardIdReason.Shape);
            Grammar.Check(!path!.EndsWith('/'), PermguardIdReason.TrailingSlash);
            return Of(org, Grammar.Segments(path));
        }
        catch (Grammar.Invalid invalid)
        {
            throw Grammar.Refused("an identifier", text, invalid.Reason);
        }
    }

    /// <summary>Whether <paramref name="text"/> is an identifier in canonical form.</summary>
    public static bool TryParse([NotNullWhen(true)] string? text, [NotNullWhen(true)] out PermguardId? identifier)
    {
        identifier = null;
        if (text is null) return false;
        try
        {
            identifier = Parse(text);
            return true;
        }
        catch (Refusal)
        {
            return false;
        }
    }

    /// <summary>
    /// The Permguard ID a SPIFFE ID maps to: <c>spiffe://{org}/{partition}/{region}/{tenant}/…</c>, the Permguard ID's
    /// path under the trust domain <c>{org}</c>. Any other SPIFFE ID is refused: it maps to a Permguard ID only through
    /// an Identity Source's rules.
    /// </summary>
    public static PermguardId FromSpiffe(string text)
    {
        const string noun = "the SPIFFE ID of a Permguard ID";
        if (Grammar.Bytes(text) > MaxBytes) throw Grammar.Refused(noun, text, PermguardIdReason.TooLong);
        if (!text.StartsWith(SpiffeScheme, StringComparison.Ordinal))
            throw Grammar.Refused(noun, text, PermguardIdReason.SpiffeScheme);
        try
        {
            return Parse(Scheme + text[SpiffeScheme.Length..]);
        }
        catch (Refusal refusal)
        {
            throw Grammar.Refused(noun, text, refusal.PermguardIdReason!);
        }
    }

    /// <summary>The SPIFFE ID of this Permguard ID: its path under the trust domain <c>{org}</c>.</summary>
    public string ToSpiffe() => SpiffeScheme + text[Scheme.Length..];

    /// <summary>A singleton of <paramref name="scope"/>, the tenant <c>platform</c>'s: the Platform, Authority or Tenant Plane.</summary>
    public static PermguardId Singleton(Scope scope, Kind kind) => Assemble(scope, Tenant.Platform, kind, null, null, null);

    /// <summary>
    /// An instance of <paramref name="tenant"/>, named <paramref name="name"/>: a Control, Data, Audit or Inventory
    /// Plane, a Host or an identity pool. Refused for a singleton, for a kind only <c>platform</c> has under an Account
    /// ID, and for a Host's name that is not a UUID v7.
    /// </summary>
    public static PermguardId Instance(Scope scope, Tenant tenant, Kind kind, Name name) =>
        Assemble(scope, tenant, kind, name, null, null);

    /// <summary>The identity pool <paramref name="pool"/> of <paramref name="tenant"/>: every tenant has pools.</summary>
    public static PermguardId IdentityPool(Scope scope, Tenant tenant, Name pool) =>
        Assemble(scope, tenant, Kind.IdentityPool, pool, null, null);

    /// <summary>The object <paramref name="id"/> of kind <paramref name="objectKind"/> in the pool <paramref name="pool"/> of <paramref name="tenant"/>.</summary>
    public static PermguardId PoolObject(Scope scope, Tenant tenant, Name pool, ObjectKind objectKind, Name id) =>
        Assemble(scope, tenant, Kind.IdentityPool, pool, objectKind, id);

    /// <summary>The canonical text.</summary>
    public override string ToString() => text;

    public bool Equals(PermguardId? other) => other is not null && other.text == text;
    public override bool Equals(object? obj) => Equals(obj as PermguardId);
    public override int GetHashCode() => text.GetHashCode(StringComparison.Ordinal);

    /// <summary>The identifier of <paramref name="org"/> whose segments after it are <paramref name="segments"/>, or <see cref="Grammar.Invalid"/>.</summary>
    internal static PermguardId Of(string org, string[] segments)
    {
        Grammar.Check(segments.Length >= 3, PermguardIdReason.Shape);
        Grammar.Check(Grammar.IsPartition(segments[0]), PermguardIdReason.Partition);
        Grammar.Check(Grammar.IsSegment(segments[1]), PermguardIdReason.Segment);
        var tenant = Grammar.TenantSegment(segments[2]);
        Grammar.Check(segments.Length >= 4, PermguardIdReason.Shape);
        var kind = Grammar.KindOf(segments[3], tenant);
        var tail = segments[4..];
        Name? name = null;
        ObjectKind? objectKind = null;
        Name? objectId = null;
        if (kind == Kind.IdentityPool)
        {
            switch (tail.Length)
            {
                case 0:
                    throw new Grammar.Invalid(PermguardIdReason.PoolRequired);
                case 1:
                    name = Permguard.Name.Read(tail[0]);
                    break;
                case 2:
                    throw new Grammar.Invalid(Permguard.ObjectKind.Of(tail[1]) is not null
                        ? PermguardIdReason.ObjectIdRequired
                        : PermguardIdReason.ObjectKind);
                case 3:
                    name = Permguard.Name.Read(tail[0]);
                    objectKind = Permguard.ObjectKind.Of(tail[1]) ?? throw new Grammar.Invalid(PermguardIdReason.ObjectKind);
                    objectId = Permguard.Name.Read(tail[2]);
                    break;
                default:
                    throw new Grammar.Invalid(PermguardIdReason.Shape);
            }
        }
        else if (tail.Length == 0)
        {
            Grammar.Check(kind.Naming == KindNaming.Never, PermguardIdReason.NameRequired);
        }
        else
        {
            Grammar.Check(kind.Naming == KindNaming.Always, PermguardIdReason.NameRefused);
            if (tail.Length != 1)
            {
                throw new Grammar.Invalid(Permguard.ObjectKind.Of(tail[1]) is not null
                    ? PermguardIdReason.ObjectOutsidePool
                    : PermguardIdReason.Shape);
            }
            name = kind.NamedByHostId ? HostId(tail[0]) : Permguard.Name.Read(tail[0]);
        }
        return Checked(new Scope(org, segments[0], segments[1]), tenant, kind, name, objectKind, objectId);
    }

    /// <summary>A Host's name, its <c>host_id</c>: refused as that, whatever else is wrong with it.</summary>
    private static Name HostId(string text)
    {
        try
        {
            return Permguard.Name.Read(text);
        }
        catch (Grammar.Invalid)
        {
            throw new Grammar.Invalid(PermguardIdReason.HostName);
        }
    }

    /// <summary>The identifier of these parts, refused as an identifier when the grammar's rules do not hold for them.</summary>
    private static PermguardId Assemble(Scope scope, Tenant tenant, Kind kind, Name? name, ObjectKind? objectKind,
        Name? objectId)
    {
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentNullException.ThrowIfNull(tenant);
        ArgumentNullException.ThrowIfNull(kind);
        try
        {
            return Checked(scope, tenant, kind, name, objectKind, objectId);
        }
        catch (Grammar.Invalid invalid)
        {
            throw Grammar.Refused("an identifier", Canonical(scope, tenant, kind, name, objectKind, objectId),
                invalid.Reason);
        }
    }

    /// <summary>The one place that checks the rules of the grammar on parts, for the parser and the constructors alike.</summary>
    private static PermguardId Checked(Scope scope, Tenant tenant, Kind kind, Name? name, ObjectKind? objectKind,
        Name? objectId)
    {
        Grammar.Check(!kind.PlatformOnly || tenant.IsPlatform, PermguardIdReason.PlatformKind);
        if (kind.Naming == KindNaming.Never)
            Grammar.Check(name is null, PermguardIdReason.NameRefused);
        else
            Grammar.Check(name is not null,
                kind == Kind.IdentityPool ? PermguardIdReason.PoolRequired : PermguardIdReason.NameRequired);
        Grammar.Check(!kind.NamedByHostId || name!.IsUuid, PermguardIdReason.HostName);
        Grammar.Check(objectKind is null || kind == Kind.IdentityPool, PermguardIdReason.ObjectOutsidePool);
        Grammar.Check(objectKind is null == objectId is null, PermguardIdReason.ObjectIdRequired);
        return new PermguardId(scope, tenant, kind, name, objectKind, objectId);
    }

    private static string Canonical(Scope scope, Tenant tenant, Kind kind, Name? name, ObjectKind? objectKind,
        Name? objectId)
    {
        var text = new StringBuilder(Scheme).Append(scope).Append('/').Append(tenant).Append('/').Append(kind);
        if (name is not null) text.Append('/').Append(name);
        if (objectKind is not null) text.Append('/').Append(objectKind).Append('/').Append(objectId);
        return text.ToString();
    }
}

/// <summary>
/// A prefix of Permguard IDs: whole segments ending with <c>/</c>, from <c>permguard://{org}/{partition}/</c> down,
/// such as <c>permguard://acme.com/global/eu-west-1/platform/control-plane/</c>, which covers every Control Plane of
/// <c>platform</c>. It covers the identifiers strictly below it, segment by segment, never part of a name; its fourth
/// segment, when present, is a tenant, its fifth a kind, and it covers at least one identifier. <c>*</c> is refused.
/// A prefix is built from typed parts, never written by hand: <see cref="ForScope"/>, <see cref="ForTenant"/>,
/// <see cref="ForInstances"/>, <see cref="ForPool"/> and <see cref="ForPoolObjects"/> write its canonical text, so that
/// <c>PermguardIdPrefix.ForInstances(scope, Tenant.Platform, Kind.ControlPlane)</c> is
/// <c>permguard://acme.com/global/eu-west-1/platform/control-plane/</c>.
/// </summary>
public sealed class PermguardIdPrefix : IEquatable<PermguardIdPrefix>
{
    private readonly string text;

    private PermguardIdPrefix(string text, string org, string partition, IReadOnlyList<string> segments)
    {
        this.text = text;
        Org = org;
        Partition = partition;
        Segments = segments;
    }

    /// <summary>The trust domain.</summary>
    public string Org { get; }
    /// <summary>The partition.</summary>
    public string Partition { get; }
    /// <summary>The segments after the partition: the region, the tenant, the kind, the pool and the object kind, as far as it reaches.</summary>
    public IReadOnlyList<string> Segments { get; }
    /// <summary>The region, the first segment after the partition; <c>null</c> when the prefix stops before it.</summary>
    public string? Region => Segments.Count > 0 ? Segments[0] : null;
    /// <summary>The tenant, the fourth segment; <c>null</c> when the prefix stops before it, and so covers every tenant.</summary>
    public Tenant? Tenant => Segments.Count > 1 ? Permguard.Tenant.Of(Segments[1]) : null;
    /// <summary>The kind every identifier it covers is of, the fifth segment; <c>null</c> when the prefix stops before it.</summary>
    public Kind? Kind => Segments.Count > 2 ? Permguard.Kind.Of(Segments[2]) : null;
    /// <summary>The pool every identifier it covers lies in; <c>null</c> unless the prefix reaches below <c>identity-pool/</c>.</summary>
    public Name? Pool => Kind == Permguard.Kind.IdentityPool && Segments.Count > 3 ? Name.Read(Segments[3]) : null;
    /// <summary>
    /// The object kind every identifier it covers is of; <c>null</c> unless the prefix reaches below
    /// <c>identity-pool/{pool}/</c>.
    /// </summary>
    public ObjectKind? ObjectKind =>
        Kind == Permguard.Kind.IdentityPool && Segments.Count > 4 ? Permguard.ObjectKind.Of(Segments[4]) : null;

    /// <summary>Every identifier created in <paramref name="scope"/>: <c>…/{region}/</c>.</summary>
    public static PermguardIdPrefix ForScope(Scope scope)
    {
        ArgumentNullException.ThrowIfNull(scope);
        return Write(scope);
    }

    /// <summary>Every identifier of <paramref name="tenant"/> in <paramref name="scope"/>: <c>…/{region}/{tenant}/</c>.</summary>
    public static PermguardIdPrefix ForTenant(Scope scope, Tenant tenant)
    {
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentNullException.ThrowIfNull(tenant);
        return Write(scope, tenant.ToString());
    }

    /// <summary>
    /// Every instance of <paramref name="kind"/> of <paramref name="tenant"/>: <c>…/{tenant}/{kind}/</c>, such as every
    /// Control Plane. Refused <c>invalid_argument</c> for a singleton, below which nothing lies
    /// (<see cref="PermguardIdReason.CoversNothing"/>), and for a kind only <c>platform</c> has under an Account ID
    /// (<see cref="PermguardIdReason.PlatformKind"/>).
    /// </summary>
    public static PermguardIdPrefix ForInstances(Scope scope, Tenant tenant, Kind kind)
    {
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentNullException.ThrowIfNull(tenant);
        ArgumentNullException.ThrowIfNull(kind);
        var prefix = Write(scope, tenant.ToString(), kind.Text);
        try
        {
            Grammar.KindOf(kind.Text, tenant);
            Grammar.Check(kind.Naming == KindNaming.Always, PermguardIdReason.CoversNothing);
            return prefix;
        }
        catch (Grammar.Invalid invalid)
        {
            throw Grammar.Refused("a prefix", prefix.text, invalid.Reason);
        }
    }

    /// <summary>Every object of the pool <paramref name="pool"/> of <paramref name="tenant"/>: <c>…/identity-pool/{pool}/</c>.</summary>
    public static PermguardIdPrefix ForPool(Scope scope, Tenant tenant, Name pool)
    {
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentNullException.ThrowIfNull(tenant);
        ArgumentNullException.ThrowIfNull(pool);
        return Write(scope, tenant.ToString(), Permguard.Kind.IdentityPool.Text, pool.ToString());
    }

    /// <summary>
    /// Every object of kind <paramref name="objectKind"/> of the pool <paramref name="pool"/>:
    /// <c>…/identity-pool/{pool}/{object-kind}/</c>.
    /// </summary>
    public static PermguardIdPrefix ForPoolObjects(Scope scope, Tenant tenant, Name pool, ObjectKind objectKind)
    {
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentNullException.ThrowIfNull(tenant);
        ArgumentNullException.ThrowIfNull(pool);
        ArgumentNullException.ThrowIfNull(objectKind);
        return Write(scope, tenant.ToString(), Permguard.Kind.IdentityPool.Text, pool.ToString(), objectKind.Text);
    }

    /// <summary>The prefix of <paramref name="scope"/> and the segments after its region, each already checked.</summary>
    private static PermguardIdPrefix Write(Scope scope, params string[] after)
    {
        string[] segments = [scope.Region, .. after];
        var text = new StringBuilder(PermguardId.Scheme).Append(scope.Org).Append('/').Append(scope.Partition).Append('/');
        foreach (var segment in segments) text.Append(segment).Append('/');
        return new PermguardIdPrefix(text.ToString(), scope.Org, scope.Partition, segments);
    }

    /// <summary>The prefix <paramref name="text"/> names, or a refusal <c>validation</c>/<c>invalid_argument</c>.</summary>
    public static PermguardIdPrefix Parse(string text)
    {
        try
        {
            var (org, path) = Grammar.Split(text, PermguardId.Scheme, PermguardIdReason.Scheme);
            Grammar.Check(text.EndsWith('/'), PermguardIdReason.MissingSlash);
            var below = path is { Length: > 0 } ? path[..^1] : "";
            // `permguard://{org}/` names the trust domain: a prefix reaches at least the partition.
            Grammar.Check(below.Length > 0, PermguardIdReason.Shape);
            var segments = Grammar.Segments(below);
            Grammar.Check(Grammar.IsPartition(segments[0]), PermguardIdReason.Partition);
            CoversSome(segments[1..]);
            return new PermguardIdPrefix(text, org, segments[0], segments[1..]);
        }
        catch (Grammar.Invalid invalid)
        {
            throw Grammar.Refused("a prefix", text, invalid.Reason);
        }
    }

    /// <summary>Whether <paramref name="text"/> is a prefix in canonical form.</summary>
    public static bool TryParse([NotNullWhen(true)] string? text, [NotNullWhen(true)] out PermguardIdPrefix? prefix)
    {
        prefix = null;
        if (text is null) return false;
        try
        {
            prefix = Parse(text);
            return true;
        }
        catch (Refusal)
        {
            return false;
        }
    }

    /// <summary>Whether the segments after a prefix's partition can be followed by more of some identifier.</summary>
    private static void CoversSome(string[] below)
    {
        if (below.Length == 0) return;
        Grammar.Check(Grammar.IsSegment(below[0]), PermguardIdReason.Segment);
        if (below.Length == 1) return;
        var tenant = Grammar.TenantSegment(below[1]);
        if (below.Length == 2) return;
        var kind = Grammar.KindOf(below[2], tenant);
        var tail = below[3..];
        if (tail.Length == 0)
        {
            // A singleton is one per partition: nothing lies below its kind.
            Grammar.Check(kind.Naming == KindNaming.Always, PermguardIdReason.CoversNothing);
            return;
        }
        // Below an instance's name nothing lies; below a pool, its objects, of one kind.
        Grammar.Check(kind == Kind.IdentityPool && tail.Length <= 2, PermguardIdReason.CoversNothing);
        Name.Read(tail[0]);
        if (tail.Length == 2) Grammar.Check(ObjectKind.Of(tail[1]) is not null, PermguardIdReason.ObjectKind);
    }

    /// <summary>
    /// Whether the prefix covers <paramref name="identifier"/>: the same org and partition, then each of the prefix's
    /// segments equal to the identifier's, which has more. Both texts are canonical and the prefix's ends with
    /// <c>/</c>, so this is the identifier's text starting with the prefix's.
    /// </summary>
    public bool Covers(PermguardId identifier) => identifier.ToString().StartsWith(text, StringComparison.Ordinal);

    /// <summary>The canonical text.</summary>
    public override string ToString() => text;

    public bool Equals(PermguardIdPrefix? other) => other is not null && other.text == text;
    public override bool Equals(object? obj) => Equals(obj as PermguardIdPrefix);
    public override int GetHashCode() => text.GetHashCode(StringComparison.Ordinal);
}

/// <summary>
/// A reference to what a Plane holds: the Plane's identifier, then <c>tenants/{tenant}</c>, and on a Control or Data
/// Plane <c>profile/native/zones/{zone}</c>, on a Control Plane <c>ledgers/{ledger}</c> after it, and <c>@{ref}</c>
/// after a ledger. The resource profile is <c>native</c> and nothing else: another, <c>profile/*</c>, or none where a
/// zone follows is refused (SEC-048). A reference is no identifier: it is refused wherever one is expected.
/// </summary>
public sealed class Reference
{
    private static readonly Regex CatalogName = new(@"^[a-z][a-z0-9_-]{1,61}[a-z0-9]\z", RegexOptions.CultureInvariant);
    private static readonly Regex RefSegment = new(@"^[a-z]([a-z0-9_-]{0,61}[a-z0-9])?\z", RegexOptions.CultureInvariant);
    private const string Native = "native";

    private Reference(PermguardId plane, Tenant tenant, string? zone, string? ledger, string? @ref)
    {
        Plane = plane;
        Tenant = tenant;
        Zone = zone;
        Ledger = ledger;
        Ref = @ref;
    }

    /// <summary>The Plane that holds it: the token's <c>resource</c>.</summary>
    public PermguardId Plane { get; }
    /// <summary>The tenant.</summary>
    public Tenant Tenant { get; }
    /// <summary>The zone, by name or id, on a Control or Data Plane.</summary>
    public string? Zone { get; }
    /// <summary>The ledger, by name or id, on a Control Plane.</summary>
    public string? Ledger { get; }
    /// <summary>The ref of a ledger, such as <c>main</c>.</summary>
    public string? Ref { get; }

    /// <summary>The reference <paramref name="text"/> names, or a refusal <c>validation</c>/<c>invalid_argument</c>.</summary>
    public static Reference Parse(string text)
    {
        try
        {
            var (org, path) = Grammar.Split(text, PermguardId.Scheme, PermguardIdReason.Scheme);
            Grammar.Check(path is not null, PermguardIdReason.Shape);
            var all = path!.Split('/');
            Grammar.Check(all.Length >= 4, PermguardIdReason.Shape);
            // The tenant is read first, so that a text of the form before Permguard IDs is refused for its missing
            // tenant; the Plane's identifier ends where its kind says.
            Grammar.TenantSegment(all[2]);
            var kind = Kind.Of(all[3]) ?? throw new Grammar.Invalid(PermguardIdReason.Kind);
            var own = all[..Math.Min(kind.Naming == KindNaming.Never ? 4 : 5, all.Length)];
            Grammar.Check(!own.Contains(""), PermguardIdReason.EmptySegment);
            var plane = PermguardId.Of(org, own);
            return Below(plane, path[string.Join('/', own).Length..]);
        }
        catch (Grammar.Invalid invalid)
        {
            throw Grammar.Refused("a reference", text, invalid.Reason);
        }
    }

    /// <summary>Whether <paramref name="text"/> is a reference in canonical form.</summary>
    public static bool TryParse([NotNullWhen(true)] string? text, [NotNullWhen(true)] out Reference? reference)
    {
        reference = null;
        if (text is null) return false;
        try
        {
            reference = Parse(text);
            return true;
        }
        catch (Refusal)
        {
            return false;
        }
    }

    /// <summary>
    /// The reference to <paramref name="tenant"/> on <paramref name="plane"/>, and below it, in the native form, its
    /// <paramref name="zone"/>, the zone's <paramref name="ledger"/> and the ledger's <paramref name="ref"/>: refused
    /// as <see cref="Parse"/> refuses the text it writes, and <see cref="PermguardIdReason.CatalogName"/> or
    /// <see cref="PermguardIdReason.RefName"/> for a part that would read back as another part.
    /// </summary>
    public static Reference Of(PermguardId plane, Tenant tenant, string? zone = null, string? ledger = null,
        string? @ref = null)
    {
        ArgumentNullException.ThrowIfNull(plane);
        ArgumentNullException.ThrowIfNull(tenant);
        var text = Write(plane, tenant, zone, ledger, @ref);
        var reference = Parse(text);
        // A part holding `/` or `@` could be read as another part: each part is read back as given.
        var catalog = reference.Zone == zone && reference.Ledger == ledger;
        if (!catalog || reference.Ref != @ref)
            throw Grammar.Refused("a reference", text, catalog ? PermguardIdReason.RefName : PermguardIdReason.CatalogName);
        return reference;
    }

    /// <summary>The reference whose Plane is <paramref name="plane"/> and whose text after it is <paramref name="below"/>, <c>/</c> first.</summary>
    private static Reference Below(PermguardId plane, string below)
    {
        var at = below.IndexOf('@');
        var path = at < 0 ? below : below[..at];
        var @ref = at < 0 ? null : below[(at + 1)..];
        Grammar.Check(!path.EndsWith('/'), PermguardIdReason.TrailingSlash);
        Grammar.Check(plane.Kind == Kind.AuthorityPlane || plane.Kind == Kind.AuditPlane ||
                      plane.Kind == Kind.InventoryPlane || plane.Kind == Kind.ControlPlane ||
                      plane.Kind == Kind.DataPlane, PermguardIdReason.NotAPlane);
        Grammar.Check(path.StartsWith('/'), PermguardIdReason.Shape);
        var parts = Grammar.Segments(path[1..]);
        Grammar.Check(parts.Length >= 2 && parts[0] == Grammar.Tenants, PermguardIdReason.Shape);
        var tenant = Tenant.Of(parts[1]) ?? throw new Grammar.Invalid(PermguardIdReason.Tenant);
        var holdsZones = plane.Kind == Kind.ControlPlane || plane.Kind == Kind.DataPlane;
        var holdsLedgers = plane.Kind == Kind.ControlPlane;
        string? zone = null, ledger = null;
        // Only a Control or Data Plane holds zones, each under `profile/native`, and only a Control Plane a zone's
        // ledgers.
        switch (parts[2..])
        {
            case []:
                break;
            case ["profile", ..] when !holdsZones:
                throw new Grammar.Invalid(PermguardIdReason.ProfileNotHere);
            case ["zones", ..] when holdsZones:
                throw new Grammar.Invalid(PermguardIdReason.ProfileRequired);
            case ["profile", var profile, ..] when profile != Native:
                throw new Grammar.Invalid(PermguardIdReason.ProfileOther);
            case ["profile", Native, "zones", var named] when holdsZones:
                zone = Catalog(named);
                break;
            case ["profile", Native, "zones", var named, "ledgers", var held] when holdsLedgers:
                zone = Catalog(named);
                ledger = Catalog(held);
                break;
            default:
                throw new Grammar.Invalid(PermguardIdReason.Shape);
        }
        if (@ref is not null)
        {
            Grammar.Check(ledger is not null, PermguardIdReason.Shape);
            Grammar.Check(@ref.Length > 0 && Grammar.Bytes(@ref) <= 255 && @ref.Split('/').All(RefSegment.IsMatch),
                PermguardIdReason.RefName);
        }
        return new Reference(plane, tenant, zone, ledger, @ref);
    }

    /// <summary>A zone or a ledger: its id, a UUID in lower case, or a name the catalog accepts.</summary>
    private static string Catalog(string text) =>
        Grammar.IsUuid(text) || CatalogName.IsMatch(text) ? text : throw new Grammar.Invalid(PermguardIdReason.CatalogName);

    private static string Write(PermguardId plane, Tenant tenant, string? zone, string? ledger, string? @ref)
    {
        var text = new StringBuilder().Append(plane).Append('/').Append(Grammar.Tenants).Append('/').Append(tenant);
        if (zone is not null) text.Append("/profile/native/zones/").Append(zone);
        if (ledger is not null) text.Append("/ledgers/").Append(ledger);
        if (@ref is not null) text.Append('@').Append(@ref);
        return text.ToString();
    }

    /// <summary>The canonical text.</summary>
    public override string ToString() => Write(Plane, Tenant, Zone, Ledger, Ref);
}

/// <summary>
/// The steps every form of a Permguard ID shares, as Permguard's crate <c>permguard-id</c> takes them, in its order,
/// so that each refusal names the same <see cref="PermguardIdReason"/>: the checks on the whole text, the org, the
/// segments, and the tenant and the kind at their fixed positions.
/// </summary>
internal static class Grammar
{
    /// <summary>The segment that opens what a Plane holds of a tenant, in a reference: never a name.</summary>
    internal const string Tenants = "tenants";
    /// <summary>The kind of the form before Permguard IDs that is no kind any more: an application.</summary>
    private const string KindBefore = "application";

    /// <summary>A text that is not the form it was read as, for its reason; made a <see cref="Refusal"/> where the text is known.</summary>
    internal sealed class Invalid(PermguardIdReason reason) : Exception(reason.Token)
    {
        internal PermguardIdReason Reason { get; } = reason;
    }

    internal static void Check([DoesNotReturnIf(false)] bool condition, PermguardIdReason reason)
    {
        if (!condition) throw new Invalid(reason);
    }

    /// <summary><paramref name="text"/> refused as <paramref name="noun"/>, for <paramref name="reason"/>: <c>validation</c>/<c>invalid_argument</c>.</summary>
    internal static Refusal Refused(string noun, string text, PermguardIdReason reason) =>
        Refusal.Invalid(reason == PermguardIdReason.TooLong
            // Never quoted back whole: the bound is what keeps a log line short.
            ? $"{noun} of {Bytes(text)} bytes is refused: {reason.Sentence}"
            : $"'{Shown(text)}' is not {noun}: {reason.Sentence}", reason);

    /// <summary>At most 256 characters of a text a refusal names, without a control character.</summary>
    internal static string Shown(string text) =>
        new(text.Where(character => !char.IsControl(character)).Take(256).ToArray());

    internal static int Bytes(string text) => Encoding.UTF8.GetByteCount(text);

    /// <summary>The org and the path after it, none when there is no <c>/</c>.</summary>
    internal static (string Org, string? Path) Split(string text, string scheme, PermguardIdReason wrongScheme)
    {
        ArgumentNullException.ThrowIfNull(text);
        Check(Bytes(text) <= PermguardId.MaxBytes, PermguardIdReason.TooLong);
        Check(text.StartsWith(scheme, StringComparison.Ordinal), wrongScheme);
        var rest = text[scheme.Length..];
        Check(!rest.Contains('%'), PermguardIdReason.Encoded);
        Check(!rest.Contains('*'), PermguardIdReason.Wildcard);
        Check(rest.IndexOfAny(['?', '#']) < 0, PermguardIdReason.QueryOrFragment);
        var slash = rest.IndexOf('/');
        var org = slash < 0 ? rest : rest[..slash];
        Check(IsOrg(org), PermguardIdReason.Org);
        return (org, slash < 0 ? null : rest[(slash + 1)..]);
    }

    /// <summary>The <c>/</c>-separated segments of <paramref name="path"/>, none empty.</summary>
    internal static string[] Segments(string path)
    {
        var segments = path.Split('/');
        Check(!segments.Contains(""), PermguardIdReason.EmptySegment);
        return segments;
    }

    /// <summary>The fourth segment: a tenant. A kind there, or the kind <c>application</c> of before, is the form before Permguard IDs.</summary>
    internal static Tenant TenantSegment(string text) =>
        Tenant.Of(text) ?? throw new Invalid(Kind.Of(text) is not null || text == KindBefore
            ? PermguardIdReason.NoTenant
            : PermguardIdReason.Tenant);

    /// <summary>Whether <paramref name="text"/> is a tenant: <c>platform</c> or an Account ID.</summary>
    internal static bool IsTenant(string text) => Tenant.Of(text) is not null;

    /// <summary>The fifth segment: a kind, of <paramref name="tenant"/> when the kind is only ever <c>platform</c>'s.</summary>
    internal static Kind KindOf(string text, Tenant tenant)
    {
        var kind = Kind.Of(text) ?? throw new Invalid(PermguardIdReason.Kind);
        Check(!kind.PlatformOnly || tenant.IsPlatform, PermguardIdReason.PlatformKind);
        return kind;
    }

    /// <summary>A DNS name in lower-case ASCII, with no port, no user and no trailing dot, whose last label is not all digits.</summary>
    internal static bool IsOrg(string text)
    {
        var labels = text.Split('.');
        return text.Length <= 253 && labels.All(label => IsSegment(label) && !label.EndsWith('-')) &&
               !labels[^1].All(char.IsAsciiDigit);
    }

    /// <summary>A plain segment, such as a region: <c>[a-z0-9-]</c>, 1 to 63 characters, not starting with <c>-</c>.</summary>
    internal static bool IsSegment(string text) =>
        text.Length is >= 1 and <= 63 && text[0] != '-' && text.All(c => c is >= 'a' and <= 'z' or >= '0' and <= '9' or '-');

    /// <summary><c>global</c>, or a UUID in lower case: a dedicated partition.</summary>
    internal static bool IsPartition(string text) => text == "global" || IsUuid(text);

    /// <summary>Whether <paramref name="text"/> has a UUID's shape, read as bytes: 36 of them, hyphens at 8, 13, 18 and 23.</summary>
    internal static bool UuidShaped(string text)
    {
        var bytes = Encoding.UTF8.GetBytes(text);
        return bytes.Length == 36 && bytes[8] == '-' && bytes[13] == '-' && bytes[18] == '-' && bytes[23] == '-';
    }

    /// <summary>A UUID of any version in its one spelling: lower-case hexadecimal, 8-4-4-4-12.</summary>
    internal static bool IsUuid(string text) =>
        text.Length == 36 && UuidShaped(text) &&
        text.Select((c, at) => at is 8 or 13 or 18 or 23 || c is >= '0' and <= '9' or >= 'a' and <= 'f').All(ok => ok);

    /// <summary>A UUID v7 of the RFC variant, in its one spelling.</summary>
    internal static bool IsUuidV7(string text) => IsUuid(text) && text[14] == '7' && text[19] is '8' or '9' or 'a' or 'b';
}
