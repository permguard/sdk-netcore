// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Text.RegularExpressions;

namespace Permguard;

/// <summary>
/// A resource of a Plane, what a selector covers: <c>host</c>, <c>plane/{plane}</c>, a tenant on it,
/// <c>plane/{plane}/tenant/{tenant}</c>, and on a Control or Data Plane a zone and a ledger in the native resource
/// profile, <c>…/profile/native/zone/{zone}[/ledger/{ledger}]</c>. Another profile, <c>profile/*</c>, or none where a
/// zone follows is refused and never read as native (SEC-048, <c>invalid_argument</c>). The parser is the one the
/// shared vectors (<c>contracts/vectors/selectors.json</c>) check.
/// </summary>
public sealed class PlaneResource : IEquatable<PlaneResource>
{
    private readonly string[] parts;

    private PlaneResource(string[] parts) => this.parts = parts;

    /// <summary>The Host's own resource.</summary>
    public static PlaneResource Host { get; } = new(["host"]);

    /// <summary><c>host</c>, <c>plane</c>, <c>tenant</c>, <c>zone</c> or <c>ledger</c>: what it names.</summary>
    public string Type => IsHost ? "host" : parts.Length switch
    {
        1 => "plane",
        2 => "tenant",
        3 => "zone",
        _ => "ledger",
    };

    /// <summary>Whether it is the Host's own resource.</summary>
    public bool IsHost => parts is ["host"];
    /// <summary>The Plane: <c>authority</c>, <c>control</c>, <c>data</c>, <c>audit</c> or <c>inventory</c>.</summary>
    public string? Plane => IsHost ? null : parts[0];
    /// <summary>The tenant.</summary>
    public string? Tenant => !IsHost && parts.Length > 1 ? parts[1] : null;
    /// <summary>The zone, by id, on a Control or Data Plane.</summary>
    public string? Zone => !IsHost && parts.Length > 2 ? parts[2] : null;
    /// <summary>The ledger, by id, on a Control or Data Plane.</summary>
    public string? Ledger => !IsHost && parts.Length > 3 ? parts[3] : null;

    internal IReadOnlyList<string> Parts => parts;

    /// <summary>The resource <paramref name="text"/> names, or a refusal <c>validation</c>/<c>invalid_argument</c>.</summary>
    public static PlaneResource Parse(string text) =>
        Parsed(text) ?? throw Refusal.Malformed(Codes.InvalidArgument,
            $"'{Grammar.Shown(text)}' is not a resource in canonical form: host, plane/{{plane}}[/tenant/{{tenant}}" +
            "[/profile/native/zone/{zone}[/ledger/{ledger}]]]");

    /// <summary>Whether <paramref name="text"/> is a resource in canonical form.</summary>
    public static bool TryParse([NotNullWhen(true)] string? text, [NotNullWhen(true)] out PlaneResource? resource)
    {
        resource = text is null ? null : Parsed(text);
        return resource is not null;
    }

    /// <summary>The whole of <paramref name="plane"/>: <c>plane/{plane}</c>.</summary>
    public static PlaneResource OfPlane(string plane) => Parse($"plane/{plane}");

    /// <summary><paramref name="tenant"/> on <paramref name="plane"/>: <c>plane/{plane}/tenant/{tenant}</c>.</summary>
    public static PlaneResource OfTenant(string plane, string tenant) => Parse($"plane/{plane}/tenant/{tenant}");

    /// <summary>A zone of <paramref name="tenant"/> on a Control or Data Plane, in the native form.</summary>
    public static PlaneResource OfZone(string plane, string tenant, string zone) =>
        Parse($"plane/{plane}/tenant/{tenant}/profile/native/zone/{zone}");

    /// <summary>A ledger of a zone of <paramref name="tenant"/> on a Control or Data Plane, in the native form.</summary>
    public static PlaneResource OfLedger(string plane, string tenant, string zone, string ledger) =>
        Parse($"plane/{plane}/tenant/{tenant}/profile/native/zone/{zone}/ledger/{ledger}");

    internal static PlaneResource? Parsed(string text) =>
        SelectorGrammar.Resource(text) is { } parts ? new PlaneResource(parts) : null;

    /// <summary>The canonical text, in the native form.</summary>
    public override string ToString() => SelectorGrammar.Text(parts);

    public bool Equals(PlaneResource? other) => other is not null && parts.SequenceEqual(other.parts, StringComparer.Ordinal);
    public override bool Equals(object? obj) => Equals(obj as PlaneResource);
    public override int GetHashCode() => ToString().GetHashCode(StringComparison.Ordinal);
}

/// <summary>How a selector covers resources.</summary>
public enum SelectorForm
{
    /// <summary>One resource; <c>plane/authority</c> covers its tenants too.</summary>
    Exactly,
    /// <summary>A resource and everything below it: <c>…/*</c>.</summary>
    Under,
    /// <summary>A tenant's native resources on a Control or Data Plane: <c>…/tenant/{tenant}/profile/native/*</c>.</summary>
    Native,
    /// <summary>Every tenant of a Plane but <c>administration</c>: <c>plane/{plane}/tenant/*</c>.</summary>
    EveryTenant,
}

/// <summary>
/// A selector of what a token's <c>authorization_details</c> element allows, compared segment by segment: names a
/// Plane, then a tenant, then on the Control and Data Planes the resource profile <c>profile/native</c>, a zone and a
/// ledger. A selector that names a zone always names the profile first; another profile, <c>profile/*</c>, or none is
/// refused (SEC-048, <c>invalid_selector</c>). The parser is the one the shared vectors check.
/// </summary>
public sealed class Selector
{
    private readonly string[] at;

    private Selector(SelectorForm form, string[] at)
    {
        Form = form;
        this.at = at;
    }

    /// <summary>How it covers resources.</summary>
    public SelectorForm Form { get; }
    /// <summary>The Plane it names.</summary>
    public string? Plane => at is ["host"] ? null : at[0];
    /// <summary>The tenant it names, when it names one.</summary>
    public string? Tenant => Form != SelectorForm.EveryTenant && at.Length > 1 ? at[1] : null;
    /// <summary>The zone it names, when it names one.</summary>
    public string? Zone => Form is SelectorForm.Exactly or SelectorForm.Under && at.Length > 2 ? at[2] : null;
    /// <summary>The ledger it names, when it names one.</summary>
    public string? Ledger => Form is SelectorForm.Exactly or SelectorForm.Under && at.Length > 3 ? at[3] : null;

    /// <summary>The selector <paramref name="text"/> names, or a refusal <c>validation</c>/<c>invalid_selector</c>.</summary>
    public static Selector Parse(string text) =>
        Parsed(text) ?? throw Refusal.Malformed(Codes.InvalidSelector,
            $"'{Grammar.Shown(text)}' is not a selector in canonical form: a resource, a resource and '/*', " +
            "plane/{plane}/tenant/{tenant}/profile/native/*, or plane/{plane}/tenant/*");

    /// <summary>Whether <paramref name="text"/> is a selector in canonical form.</summary>
    public static bool TryParse([NotNullWhen(true)] string? text, [NotNullWhen(true)] out Selector? selector)
    {
        selector = text is null ? null : Parsed(text);
        return selector is not null;
    }

    /// <summary>Exactly <paramref name="resource"/>.</summary>
    public static Selector Exactly(PlaneResource resource) => Parse(resource.ToString());

    /// <summary><paramref name="resource"/> and everything below it.</summary>
    public static Selector Under(PlaneResource resource) => Parse($"{resource}/*");

    /// <summary>Every native resource of <paramref name="tenant"/> on a Control or Data Plane.</summary>
    public static Selector Native(string plane, string tenant) => Parse($"plane/{plane}/tenant/{tenant}/profile/native/*");

    /// <summary>Every tenant of <paramref name="plane"/> but <c>administration</c>.</summary>
    public static Selector EveryTenant(string plane) => Parse($"plane/{plane}/tenant/*");

    private static Selector? Parsed(string text)
    {
        if (!text.EndsWith("/*", StringComparison.Ordinal))
            return SelectorGrammar.Resource(text) is { } resource ? new Selector(SelectorForm.Exactly, resource) : null;
        var parts = text[..^2].Split('/');
        if (!parts.All(SelectorGrammar.IsComponent)) return null;
        if (parts is ["plane", var plane, "tenant"]) return new Selector(SelectorForm.EveryTenant, [plane]);
        if (parts is ["plane", var zonePlane, "tenant", var tenant, "profile", var profile])
        {
            return SelectorGrammar.HoldsZones(zonePlane) && profile == "native" && Grammar.IsTenant(tenant)
                ? new Selector(SelectorForm.Native, [zonePlane, tenant])
                : null;
        }
        // `plane/authority/tenant/<tenant>` never takes `/*`.
        return SelectorGrammar.Resource(string.Join('/', parts)) is { } under && under is not ["authority", _]
            ? new Selector(SelectorForm.Under, under)
            : null;
    }

    /// <summary>Whether the selector covers <paramref name="resource"/>, segment by segment.</summary>
    public bool Covers(PlaneResource resource)
    {
        var parts = resource.Parts;
        return Form switch
        {
            // `plane/authority` alone is the whole Authority Plane, every tenant of it included.
            SelectorForm.Exactly => at is ["authority"] ? AtOrAbove(at, parts) : at.SequenceEqual(parts),
            SelectorForm.Under => AtOrAbove(at, parts),
            SelectorForm.Native => parts.Count >= 3 && parts.Take(2).SequenceEqual(at),
            _ => !resource.IsHost && parts[0] == at[0] && parts.Count >= 2 && parts[1] != "administration",
        };
    }

    private static bool AtOrAbove(IReadOnlyList<string> upper, IReadOnlyList<string> lower)
    {
        if (upper is ["host"] || lower is ["host"]) return upper.SequenceEqual(lower);
        return upper.Count <= lower.Count && lower.Take(upper.Count).SequenceEqual(upper);
    }

    /// <summary>The canonical text.</summary>
    public override string ToString() => Form switch
    {
        SelectorForm.Exactly => SelectorGrammar.Text(at),
        SelectorForm.Under => SelectorGrammar.Text(at) + "/*",
        SelectorForm.Native => $"plane/{at[0]}/tenant/{at[1]}/profile/native/*",
        _ => $"plane/{at[0]}/tenant/*",
    };
}

/// <summary>The grammar of resources and selectors, as Partitions and tenants and Resource profile write it.</summary>
internal static class SelectorGrammar
{
    private static readonly Regex Component = new(@"^[A-Za-z0-9._:-]{1,128}\z", RegexOptions.CultureInvariant);

    internal static bool IsComponent(string text) => Component.IsMatch(text);

    /// <summary>Only a Control or Data Plane takes a profile, a zone and a ledger.</summary>
    internal static bool HoldsZones(string plane) => plane is "control" or "data";

    /// <summary>
    /// A resource as its parts, the Plane first: <c>["host"]</c>, <c>[plane]</c>, <c>[plane, tenant]</c>,
    /// <c>[plane, tenant, zone]</c> or <c>[plane, tenant, zone, ledger]</c>; null when refused. The profile is
    /// checked and kept in none: <c>native</c> is the only one.
    /// </summary>
    internal static string[]? Resource(string text)
    {
        var parts = text.Split('/');
        if (!parts.All(IsComponent)) return null;
        if (parts is ["host"]) return parts;
        if (parts.Length < 2 || parts[0] != "plane") return null;
        var (plane, rest) = (parts[1], parts[2..]);
        if (rest.Length == 0) return [plane];
        if (rest.Length < 2 || rest[0] != "tenant" || !Grammar.IsTenant(rest[1])) return null;
        var (tenant, below) = (rest[1], rest[2..]);
        if (below.Length == 0) return [plane, tenant];
        if (!HoldsZones(plane) || below.Length is not (4 or 6) || below[0] != "profile" || below[1] != "native" ||
            below[2] != "zone")
            return null;
        if (below.Length == 4) return [plane, tenant, below[3]];
        return below[4] == "ledger" ? [plane, tenant, below[3], below[5]] : null;
    }

    internal static string Text(IReadOnlyList<string> parts)
    {
        if (parts is ["host"]) return "host";
        string[] names = ["plane/{0}", "tenant/{0}", "profile/native/zone/{0}", "ledger/{0}"];
        return string.Join('/', parts.Select((part, index) => string.Format(names[index], part)));
    }
}
