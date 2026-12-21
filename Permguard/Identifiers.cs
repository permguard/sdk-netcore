// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Text;
using System.Text.RegularExpressions;

namespace Permguard;

/// <summary>Whether the identifiers of a kind take a name.</summary>
public enum KindNaming
{
    /// <summary>Always: a Control or Data Plane, a Host, an application.</summary>
    Always,
    /// <summary>Never: the Planes one per partition.</summary>
    Never,
    /// <summary>Only a successor: an Audit or Inventory Plane that replaces the one before it.</summary>
    Successor,
}

/// <summary>A workload kind: the fourth segment of every identifier, its naming, and the port it owns.</summary>
public sealed record WorkloadKind(string Name, KindNaming Naming, int? Port);

/// <summary>
/// A workload identifier in its canonical form, <c>permguard://{org}/{partition}/{region}/{kind}[/{name}]</c>, a
/// principal's under <c>authority-plane/tenants/{tenant}/{principal}/{name}</c>, or a tenant's application under
/// <c>application/tenants/{tenant}/{name}</c>. One spelling: any other is refused, never normalised
/// (<c>invalid_argument</c>). The parser is the one the specification's shared vectors
/// (<c>contracts/vectors/identifiers.json</c>) check, as every SDK's is.
/// </summary>
public sealed class Identifier : IEquatable<Identifier>
{
    /// <summary>The scheme of every identifier, prefix and reference.</summary>
    public const string Scheme = "permguard://";
    /// <summary>The bound of an identifier, a prefix and a reference, as a SPIFFE ID's.</summary>
    public const int MaxBytes = 2048;

    /// <summary>The kinds, in the specification's order.</summary>
    public static IReadOnlyList<WorkloadKind> Kinds { get; } =
    [
        new("platform-plane", KindNaming.Never, 11443),
        new("authority-plane", KindNaming.Never, 8443),
        new("audit-plane", KindNaming.Successor, 9443),
        new("inventory-plane", KindNaming.Successor, 10443),
        new("control-plane", KindNaming.Always, 6443),
        new("data-plane", KindNaming.Always, 7443),
        new("host", KindNaming.Always, null),
        new("application", KindNaming.Always, null),
        new("tenant-plane", KindNaming.Never, null),
        // An unfederated Host: named by its host_id, as a Host is, and admitted nowhere a Host is.
        new("infrastructure-host", KindNaming.Always, null),
    ];

    private Identifier(string org, string partition, string region, string kind, string? tenant, string? principal,
        string? name)
    {
        Org = org;
        Partition = partition;
        Region = region;
        Kind = kind;
        Tenant = tenant;
        Principal = principal;
        Name = name;
    }

    /// <summary>The trust domain.</summary>
    public string Org { get; }
    /// <summary><c>global</c>, or the UUID of a dedicated partition.</summary>
    public string Partition { get; }
    /// <summary>Where the workload was created.</summary>
    public string Region { get; }
    /// <summary>What the workload is: one of <see cref="Kinds"/>.</summary>
    public string Kind { get; }
    /// <summary>The tenant of a principal or of a tenant's application; none for any other workload.</summary>
    public string? Tenant { get; }
    /// <summary><c>identity</c> or <c>service-account</c>, for a principal only.</summary>
    public string? Principal { get; }
    /// <summary>The name; none for the kinds one per partition.</summary>
    public string? Name { get; }

    /// <summary>The identifier <paramref name="text"/> names, or a refusal <c>validation</c>/<c>invalid_argument</c>.</summary>
    public static Identifier Parse(string text) =>
        Grammar.ParseIdentifier(text) ?? throw Grammar.Refused(text, "a workload identifier",
            "permguard://{org}/{partition}/{region}/{kind}[/{name}]");

    /// <summary>Whether <paramref name="text"/> is an identifier in canonical form.</summary>
    public static bool TryParse([NotNullWhen(true)] string? text, [NotNullWhen(true)] out Identifier? identifier)
    {
        identifier = text is null ? null : Grammar.ParseIdentifier(text);
        return identifier is not null;
    }

    internal static Identifier Of(string org, string partition, string region, string kind, string? tenant,
        string? principal, string? name) => new(org, partition, region, kind, tenant, principal, name);

    /// <summary>The segments after the partition, as a prefix compares them.</summary>
    internal IReadOnlyList<string> Path
    {
        get
        {
            var path = new List<string> { Region, Kind };
            if (Tenant is not null) path.AddRange(["tenants", Tenant]);
            if (Principal is not null) path.Add(Principal);
            if (Name is not null) path.Add(Name);
            return path;
        }
    }

    /// <summary>The canonical text.</summary>
    public override string ToString() => $"{Scheme}{Org}/{Partition}/{string.Join('/', Path)}";

    public bool Equals(Identifier? other) => other is not null && ToString() == other.ToString();
    public override bool Equals(object? obj) => Equals(obj as Identifier);
    public override int GetHashCode() => ToString().GetHashCode(StringComparison.Ordinal);
}

/// <summary>
/// A prefix of identifiers, <c>permguard://{org}/{partition}/…/</c>: whole segments ending with <c>/</c>, covering
/// every identifier below it and never part of a name. <c>*</c> is refused.
/// </summary>
public sealed class IdentifierPrefix
{
    private IdentifierPrefix(string org, string partition, IReadOnlyList<string> segments)
    {
        Org = org;
        Partition = partition;
        Segments = segments;
    }

    /// <summary>The trust domain.</summary>
    public string Org { get; }
    /// <summary>The partition.</summary>
    public string Partition { get; }
    /// <summary>The segments after the partition.</summary>
    public IReadOnlyList<string> Segments { get; }

    /// <summary>The prefix <paramref name="text"/> names, or a refusal <c>validation</c>/<c>invalid_argument</c>.</summary>
    public static IdentifierPrefix Parse(string text) =>
        Grammar.ParsePrefix(text) ?? throw Grammar.Refused(text, "a prefix of identifiers",
            "permguard://{org}/{partition}/[{segment}/…]");

    /// <summary>Whether <paramref name="text"/> is a prefix in canonical form.</summary>
    public static bool TryParse([NotNullWhen(true)] string? text, [NotNullWhen(true)] out IdentifierPrefix? prefix)
    {
        prefix = text is null ? null : Grammar.ParsePrefix(text);
        return prefix is not null;
    }

    internal static IdentifierPrefix Of(string org, string partition, IReadOnlyList<string> segments) =>
        new(org, partition, segments);

    /// <summary>Whether the prefix covers <paramref name="identifier"/>, compared segment by segment.</summary>
    public bool Covers(Identifier identifier)
    {
        var path = identifier.Path;
        return Org == identifier.Org && Partition == identifier.Partition && path.Count > Segments.Count &&
               path.Take(Segments.Count).SequenceEqual(Segments, StringComparer.Ordinal);
    }

    /// <summary>The canonical text.</summary>
    public override string ToString() =>
        $"{Identifier.Scheme}{Org}/{Partition}/" + string.Concat(Segments.Select(segment => segment + "/"));
}

/// <summary>
/// A reference to what a Plane holds: the Plane's identifier, then <c>tenants/{tenant}</c>, and on a Control or Data
/// Plane <c>profile/native/zones/{zone}</c>, on a Control Plane <c>ledgers/{ledger}</c> after it, and <c>@{ref}</c>
/// after a ledger. The resource profile is <c>native</c> and nothing else: another, <c>profile/*</c>, or none where a
/// zone follows is refused (SEC-048). A reference is no identifier: it is refused wherever one is expected.
/// </summary>
public sealed class Reference
{
    private Reference(Identifier plane, string tenant, string? zone, string? ledger, string? @ref)
    {
        Plane = plane;
        Tenant = tenant;
        Zone = zone;
        Ledger = ledger;
        Ref = @ref;
    }

    /// <summary>The Plane that holds it: the token's <c>resource</c>.</summary>
    public Identifier Plane { get; }
    /// <summary>The tenant.</summary>
    public string Tenant { get; }
    /// <summary>The zone, by name or id, on a Control or Data Plane.</summary>
    public string? Zone { get; }
    /// <summary>The ledger, by name or id, on a Control Plane.</summary>
    public string? Ledger { get; }
    /// <summary>The ref of a ledger, such as <c>main</c>.</summary>
    public string? Ref { get; }

    /// <summary>The reference <paramref name="text"/> names, or a refusal <c>validation</c>/<c>invalid_argument</c>.</summary>
    public static Reference Parse(string text) =>
        Grammar.ParseReference(text) ?? throw Grammar.Refused(text, "a reference",
            "{identifier}/tenants/{tenant}[/profile/native/zones/{zone}[/ledgers/{ledger}[@{ref}]]]");

    /// <summary>Whether <paramref name="text"/> is a reference in canonical form.</summary>
    public static bool TryParse([NotNullWhen(true)] string? text, [NotNullWhen(true)] out Reference? reference)
    {
        reference = text is null ? null : Grammar.ParseReference(text);
        return reference is not null;
    }

    /// <summary>
    /// The reference to <paramref name="tenant"/> on <paramref name="plane"/>, and below it, in the native form, its
    /// <paramref name="zone"/>, the zone's <paramref name="ledger"/> and the ledger's <paramref name="ref"/>: refused
    /// as <see cref="Parse"/> refuses the text it writes.
    /// </summary>
    public static Reference Of(Identifier plane, string tenant, string? zone = null, string? ledger = null,
        string? @ref = null)
    {
        ArgumentNullException.ThrowIfNull(plane);
        ArgumentNullException.ThrowIfNull(tenant);
        return Parse(Write(plane, tenant, zone, ledger, @ref));
    }

    internal static Reference Create(Identifier plane, string tenant, string? zone, string? ledger, string? @ref) =>
        new(plane, tenant, zone, ledger, @ref);

    private static string Write(Identifier plane, string tenant, string? zone, string? ledger, string? @ref)
    {
        var text = new StringBuilder().Append(plane).Append("/tenants/").Append(tenant);
        if (zone is not null) text.Append("/profile/native/zones/").Append(zone);
        if (ledger is not null) text.Append("/ledgers/").Append(ledger);
        if (@ref is not null) text.Append('@').Append(@ref);
        return text.ToString();
    }

    /// <summary>The canonical text.</summary>
    public override string ToString() => Write(Plane, Tenant, Zone, Ledger, Ref);
}

/// <summary>The grammar of identifiers, prefixes and references, as Canonical form and Workspace remotes write it.</summary>
internal static class Grammar
{
    private static readonly Regex Uuid = new(@"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z",
        RegexOptions.CultureInvariant);
    private static readonly Regex Segment = new(@"^[a-z0-9][a-z0-9-]{0,62}\z", RegexOptions.CultureInvariant);
    private static readonly Regex Label = new(@"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\z", RegexOptions.CultureInvariant);
    private static readonly Regex CatalogName = new(@"^[a-z][a-z0-9_-]{1,61}[a-z0-9]\z", RegexOptions.CultureInvariant);
    private static readonly Regex RefSegment = new(@"^[a-z]([a-z0-9_-]{0,61}[a-z0-9])?\z", RegexOptions.CultureInvariant);
    private static readonly string[] Principals = ["identity", "service-account"];
    private static readonly string[] Holders =
        ["authority-plane", "audit-plane", "inventory-plane", "control-plane", "data-plane"];

    internal static Refusal Refused(string text, string what, string form) =>
        Refusal.Malformed(Codes.InvalidArgument,
            $"'{Shown(text)}' is not {what} in canonical form: {form}, lower case, no '%', '*', query, fragment, " +
            "empty or '.' segment");

    /// <summary>At most 256 characters of a text a refusal names, without a control character.</summary>
    internal static string Shown(string text) =>
        new(text.Where(character => !char.IsControl(character)).Take(256).ToArray());

    internal static bool IsUuid(string text) => Uuid.IsMatch(text);

    internal static bool IsTenant(string text) => text is "administration" or "application" || IsUuid(text);

    private static bool IsPartition(string text) => text == "global" || IsUuid(text);

    private static bool IsName(string text) => text != "tenants" && Segment.IsMatch(text);

    private static bool IsOrg(string text)
    {
        var labels = text.Split('.');
        return text.Length <= 253 && labels.All(Label.IsMatch) && !labels[^1].All(char.IsAsciiDigit);
    }

    private static KindNaming? NamingOf(string kind) =>
        Identifier.Kinds.FirstOrDefault(known => known.Name == kind)?.Naming;

    /// <summary>The org and the path after it, the checks every form shares; null when refused.</summary>
    private static (string Org, string? Path)? Front(string text)
    {
        if (Encoding.UTF8.GetByteCount(text) > Identifier.MaxBytes || !text.StartsWith(Identifier.Scheme, StringComparison.Ordinal))
            return null;
        var rest = text[Identifier.Scheme.Length..];
        if (rest.IndexOfAny(['%', '*', '?', '#']) >= 0) return null;
        var slash = rest.IndexOf('/');
        var org = slash < 0 ? rest : rest[..slash];
        if (!IsOrg(org)) return null;
        return (org, slash < 0 ? null : rest[(slash + 1)..]);
    }

    /// <summary>(tenant, principal, name) of an identifier of <paramref name="kind"/> whose segments after it are <paramref name="tail"/>.</summary>
    private static (string? Tenant, string? Principal, string? Name)? Tail(string kind, string[] tail)
    {
        var naming = NamingOf(kind)!.Value;
        if (kind == "authority-plane" && tail.Length == 4)
        {
            return tail[0] == "tenants" && IsTenant(tail[1]) && Principals.Contains(tail[2]) && IsName(tail[3])
                ? (tail[1], tail[2], tail[3])
                : null;
        }
        if (kind == "application" && tail.Length == 3)
        {
            return tail[0] == "tenants" && IsTenant(tail[1]) && tail[1] != "administration" && IsName(tail[2])
                ? (tail[1], null, tail[2])
                : null;
        }
        if (tail.Length == 0) return naming != KindNaming.Always ? (null, null, null) : null;
        if (tail.Length != 1 || naming == KindNaming.Never || !IsName(tail[0])) return null;
        if ((kind is "host" or "infrastructure-host") && !IsUuid(tail[0])) return null;
        return (null, null, tail[0]);
    }

    private static Identifier? IdentifierOf(string org, string[] segments)
    {
        if (segments.Length < 3 || segments.Contains("")) return null;
        var (partition, region, kind) = (segments[0], segments[1], segments[2]);
        if (!IsPartition(partition) || !Segment.IsMatch(region) || NamingOf(kind) is null) return null;
        if (Tail(kind, segments[3..]) is not { } tail) return null;
        return Identifier.Of(org, partition, region, kind, tail.Tenant, tail.Principal, tail.Name);
    }

    internal static Identifier? ParseIdentifier(string text)
    {
        if (Front(text) is not { Path: { } path } front || path.EndsWith('/')) return null;
        return IdentifierOf(front.Org, path.Split('/'));
    }

    internal static IdentifierPrefix? ParsePrefix(string text)
    {
        if (Front(text) is not { Path: { } path } front || !path.EndsWith('/') || path == "/") return null;
        var segments = path[..^1].Split('/');
        if (segments.Contains("") || !IsPartition(segments[0]) || !segments[1..].All(Segment.IsMatch)) return null;
        if (segments.Length >= 3)
        {
            var (kind, tail) = (segments[2], segments[3..]);
            // Some identifier of the kind has more segments than the prefix, starting with them.
            if (NamingOf(kind) is null || kind is "platform-plane" or "tenant-plane") return null;
            if (tail.Length > 0)
            {
                if (kind is not ("application" or "authority-plane") || tail[0] != "tenants") return null;
                if (tail.Length >= 2)
                {
                    if (!IsTenant(tail[1])) return null;
                    var ends = kind == "application"
                        ? tail.Length == 2 && tail[1] != "administration"
                        : tail.Length == 2 || (tail.Length == 3 && Principals.Contains(tail[2]));
                    if (!ends) return null;
                }
            }
        }
        return IdentifierPrefix.Of(front.Org, segments[0], segments[1..]);
    }

    /// <summary>A zone's or a ledger's name or id: a UUID in lower case, or a name the catalog accepts.</summary>
    private static bool IsCatalog(string text) => IsUuid(text) || CatalogName.IsMatch(text);

    internal static Reference? ParseReference(string text)
    {
        if (Front(text) is not { Path: { } whole } front) return null;
        var at = whole.IndexOf('@');
        var path = at < 0 ? whole : whole[..at];
        var @ref = at < 0 ? null : whole[(at + 1)..];
        if (path.EndsWith('/')) return null;
        var segments = path.Split('/');
        if (segments.Length < 3 || !Holders.Contains(segments[2])) return null;
        var kind = segments[2];
        var named = kind switch
        {
            "control-plane" or "data-plane" => 1,
            "authority-plane" => 0,
            _ => segments.Length > 3 && segments[3] != "tenants" ? 1 : 0,
        };
        if (segments.Length < 3 + named) return null;
        var plane = IdentifierOf(front.Org, segments[..(3 + named)]);
        var below = segments[(3 + named)..];
        if (plane is null || below.Length < 2 || below[0] != "tenants" || !IsTenant(below[1])) return null;
        var after = below[2..];
        string? zone = null, ledger = null;
        if (after.Length > 0)
        {
            // Only a Control or Data Plane holds zones, each under `profile/native`, and only a Control Plane a
            // zone's ledgers.
            if (kind is not ("control-plane" or "data-plane") || after.Length is not (4 or 6) ||
                after[0] != "profile" || after[1] != "native" || after[2] != "zones" || !IsCatalog(after[3]))
                return null;
            zone = after[3];
            if (after.Length == 6)
            {
                if (kind != "control-plane" || after[4] != "ledgers" || !IsCatalog(after[5])) return null;
                ledger = after[5];
            }
        }
        if (@ref is not null &&
            (ledger is null || @ref.Length is 0 or > 255 || !@ref.Split('/').All(RefSegment.IsMatch)))
            return null;
        return Reference.Create(plane, below[1], zone, ledger, @ref);
    }
}
