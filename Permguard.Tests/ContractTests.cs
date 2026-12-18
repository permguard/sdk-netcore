// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

using System.Reflection;
using System.Text.Json;
using Xunit;

namespace Permguard.Tests;

/// <summary>
/// The SDK against Permguard's shared contract, the copies under <c>contracts/</c> that
/// <c>scripts/check-contract.sh</c> proves to be those of the Permguard commit PERMGUARD_CONTRACT pins: the
/// identifiers, prefixes and references of <c>identifiers.json</c>, the resources and selectors of
/// <c>selectors.json</c>, and the stable codes of <c>codes.json</c>.
/// </summary>
public sealed class ContractTests
{
    private static JsonElement Contract(string path)
    {
        using var document = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "contracts", path)));
        return document.RootElement.Clone();
    }

    private static string? Text(JsonElement item, string name) =>
        item.GetProperty(name).ValueKind == JsonValueKind.Null ? null : item.GetProperty(name).GetString();

    private static IEnumerable<JsonElement> Items(JsonElement vectors, string section, string outcome) =>
        vectors.GetProperty(section).GetProperty(outcome).EnumerateArray();

    [Fact]
    public void EveryKindHasItsNamingAndPort()
    {
        var kinds = Contract("vectors/identifiers.json").GetProperty("kinds").EnumerateArray()
            .Select(kind => (kind.GetProperty("kind").GetString(), kind.GetProperty("naming").GetString(),
                kind.GetProperty("port").ValueKind == JsonValueKind.Null ? (int?)null : kind.GetProperty("port").GetInt32()));
        Assert.Equal(kinds, Identifier.Kinds.Select(kind => ((string?)kind.Name, (string?)kind.Naming.ToString().ToLowerInvariant(), kind.Port)));
        Assert.Equal(Identifier.MaxBytes, Contract("vectors/identifiers.json").GetProperty("max_bytes").GetInt32());
    }

    [Fact]
    public void IdentifiersReadAsTheVectorsSayAndWriteBackUnchanged()
    {
        var vectors = Contract("vectors/identifiers.json");
        foreach (var item in Items(vectors, "identifiers", "accepted"))
        {
            var text = item.GetProperty("text").GetString()!;
            var identifier = Identifier.Parse(text);
            Assert.Equal(
                (Text(item, "org"), Text(item, "partition"), Text(item, "region"), Text(item, "kind"), Text(item, "tenant"),
                    Text(item, "principal"), Text(item, "name")),
                (identifier.Org, identifier.Partition, identifier.Region, identifier.Kind, identifier.Tenant,
                    identifier.Principal, identifier.Name));
            Assert.Equal(text, identifier.ToString());
            Assert.False(IdentifierPrefix.TryParse(text, out _), text);
            Assert.False(Reference.TryParse(text, out _), text);
        }
        foreach (var item in Items(vectors, "identifiers", "refused"))
        {
            var refusal = Assert.Throws<Refusal>(() => Identifier.Parse(item.GetProperty("text").GetString()!));
            Assert.Equal(("validation", item.GetProperty("code").GetString()), (refusal.ErrorClass, refusal.Code));
        }
    }

    [Fact]
    public void PrefixesCoverSegmentBySegment()
    {
        var vectors = Contract("vectors/identifiers.json");
        foreach (var item in Items(vectors, "prefixes", "accepted"))
        {
            var text = item.GetProperty("text").GetString()!;
            var prefix = IdentifierPrefix.Parse(text);
            Assert.Equal((Text(item, "org"), Text(item, "partition")), (prefix.Org, prefix.Partition));
            Assert.Equal(item.GetProperty("segments").EnumerateArray().Select(segment => segment.GetString()), prefix.Segments);
            Assert.Equal(text, prefix.ToString());
            foreach (var covered in item.GetProperty("covers").EnumerateArray())
                Assert.True(prefix.Covers(Identifier.Parse(covered.GetString()!)), $"{text} covers {covered}");
            foreach (var other in item.GetProperty("covers_not").EnumerateArray())
                Assert.False(prefix.Covers(Identifier.Parse(other.GetString()!)), $"{text} does not cover {other}");
            Assert.False(Identifier.TryParse(text, out _), text);
            Assert.False(Reference.TryParse(text, out _), text);
        }
        foreach (var item in Items(vectors, "prefixes", "refused"))
        {
            var refusal = Assert.Throws<Refusal>(() => IdentifierPrefix.Parse(item.GetProperty("text").GetString()!));
            Assert.Equal(item.GetProperty("code").GetString(), refusal.Code);
        }
    }

    /// <summary>SEC-048: a reference reads and writes the native profile only; another, `profile/*` or none is refused.</summary>
    [Fact]
    public void Sec048ReferencesAreReadAndWrittenInTheNativeFormOnly()
    {
        var vectors = Contract("vectors/identifiers.json");
        foreach (var item in Items(vectors, "references", "accepted"))
        {
            var text = item.GetProperty("text").GetString()!;
            var reference = Reference.Parse(text);
            Assert.Equal(
                (Text(item, "identifier"), Text(item, "tenant"), Text(item, "zone"), Text(item, "ledger"), Text(item, "ref")),
                (reference.Plane.ToString(), reference.Tenant, reference.Zone, reference.Ledger, reference.Ref));
            Assert.Equal(text, reference.ToString());
            Assert.Equal(text, Reference.Of(reference.Plane, reference.Tenant, reference.Zone, reference.Ledger, reference.Ref).ToString());
            Assert.False(Identifier.TryParse(text, out _), text);
            Assert.False(IdentifierPrefix.TryParse(text, out _), text);
        }
        foreach (var item in Items(vectors, "references", "refused"))
        {
            var refusal = Assert.Throws<Refusal>(() => Reference.Parse(item.GetProperty("text").GetString()!));
            Assert.Equal(item.GetProperty("code").GetString(), refusal.Code);
        }
        var billing = Identifier.Parse("permguard://acme.com/global/eu-west-1/control-plane/billing");
        Assert.Equal(
            "permguard://acme.com/global/eu-west-1/control-plane/billing/tenants/application/profile/native/zones/delivery/ledgers/release-pipeline@main",
            Reference.Of(billing, "application", "delivery", "release-pipeline", "main").ToString());
        Assert.Equal(Codes.InvalidArgument, Assert.Throws<Refusal>(() => Reference.Of(billing, "application", null, "orphan")).Code);
    }

    /// <summary>SEC-048: a resource names a zone and a ledger only under `profile/native`, never read as native otherwise.</summary>
    [Fact]
    public void Sec048ResourcesAreReadAndWrittenInTheNativeFormOnly()
    {
        var vectors = Contract("vectors/selectors.json");
        foreach (var item in Items(vectors, "resources", "accepted"))
        {
            var text = item.GetProperty("text").GetString()!;
            var resource = PlaneResource.Parse(text);
            Assert.Equal(
                (Text(item, "type"), Text(item, "plane"), Text(item, "tenant"), Text(item, "zone"), Text(item, "ledger")),
                (resource.Type, resource.Plane, resource.Tenant, resource.Zone, resource.Ledger));
            Assert.Equal(text, resource.ToString());
        }
        foreach (var item in Items(vectors, "resources", "refused"))
        {
            var refusal = Assert.Throws<Refusal>(() => PlaneResource.Parse(item.GetProperty("text").GetString()!));
            Assert.Equal(item.GetProperty("code").GetString(), refusal.Code);
        }
        Assert.Equal("plane/data/tenant/application/profile/native/zone/z1/ledger/l1",
            PlaneResource.OfLedger("data", "application", "z1", "l1").ToString());
        Assert.Equal(Codes.InvalidArgument, Assert.Throws<Refusal>(() => PlaneResource.OfZone("audit", "application", "z1")).Code);
    }

    /// <summary>
    /// SEC-048: a selector that names a zone names the profile first, another profile or `profile/*` is refused
    /// `invalid_selector`, and an accepted one covers exactly the resources its vector lists, segment by segment.
    /// </summary>
    [Fact]
    public void Sec048SelectorsCoverOnlyTheNativeResourcesTheyName()
    {
        var vectors = Contract("vectors/selectors.json");
        foreach (var item in Items(vectors, "selectors", "accepted"))
        {
            var text = item.GetProperty("text").GetString()!;
            var selector = Selector.Parse(text);
            Assert.Equal(
                (Text(item, "form"), Text(item, "plane"), Text(item, "tenant"), Text(item, "zone"), Text(item, "ledger")),
                (Form(selector.Form), selector.Plane, selector.Tenant, selector.Zone, selector.Ledger));
            Assert.Equal(text, selector.ToString());
            foreach (var covered in item.GetProperty("covers").EnumerateArray())
                Assert.True(selector.Covers(PlaneResource.Parse(covered.GetString()!)), $"{text} covers {covered}");
            foreach (var other in item.GetProperty("covers_not").EnumerateArray())
                Assert.False(selector.Covers(PlaneResource.Parse(other.GetString()!)), $"{text} does not cover {other}");
        }
        foreach (var item in Items(vectors, "selectors", "refused"))
        {
            var refusal = Assert.Throws<Refusal>(() => Selector.Parse(item.GetProperty("text").GetString()!));
            Assert.Equal(("validation", item.GetProperty("code").GetString()), (refusal.ErrorClass, refusal.Code));
        }
        Assert.Equal("plane/data/tenant/application/profile/native/*", Selector.Native("data", "application").ToString());
        Assert.Equal(Codes.InvalidSelector, Assert.Throws<Refusal>(() => Selector.Native("audit", "application")).Code);
    }

    private static string Form(SelectorForm form) => form switch
    {
        SelectorForm.Exactly => "exactly",
        SelectorForm.Under => "under",
        SelectorForm.Native => "native",
        _ => "every_tenant",
    };

    /// <summary>Every code the SDK names is one of Permguard's stable codes.</summary>
    [Fact]
    public void EveryCodeTheSdkNamesIsAStableCode()
    {
        var stable = Contract("codes.json").GetProperty("codes").EnumerateObject()
            .Select(code => code.Value.GetProperty("code").GetString())
            .ToHashSet();
        var named = typeof(Codes).GetFields(BindingFlags.Public | BindingFlags.Static)
            .Select(field => (string)field.GetValue(null)!)
            .ToList();
        Assert.NotEmpty(named);
        Assert.All(named, code => Assert.Contains(code, stable));
    }
}
