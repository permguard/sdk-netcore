// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

using System.Reflection;
using System.Text.Json;
using Xunit;

namespace Permguard.Tests;

/// <summary>
/// The SDK against Permguard's shared contract, the copies under <c>contracts/</c> that
/// <c>scripts/check-contract.sh</c> proves to be those of the Permguard commit PERMGUARD_CONTRACT pins: the names,
/// identifiers, prefixes, references, SPIFFE IDs, constructions, prefix constructions and generated names of
/// <c>identifiers.json</c>, each refusal with its reason, the resources and selectors of <c>selectors.json</c>, and the
/// stable codes of <c>codes.json</c>.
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

    /// <summary>Every refused text of <paramref name="section"/> is refused <c>invalid_argument</c> for the reason its vector names.</summary>
    private static void RefusedForTheirReason(JsonElement vectors, string section, Func<string, object> parse)
    {
        var refused = Items(vectors, section, "refused").ToList();
        Assert.NotEmpty(refused);
        foreach (var item in refused)
        {
            var text = item.GetProperty("text").GetString()!;
            var refusal = Assert.Throws<Refusal>(() => parse(text));
            Assert.Equal(("validation", item.GetProperty("code").GetString()), (refusal.ErrorClass, refusal.Code));
            Assert.Equal((text, item.GetProperty("reason").GetString()), (text, refusal.PermguardIdReason?.Token));
        }
    }

    private static IEnumerable<string?> Strings(JsonElement list) => list.EnumerateArray().Select(item => item.GetString());

    [Fact]
    public void EveryKindAndObjectKindIsTheVectorsOwn()
    {
        var vectors = Contract("vectors/identifiers.json");
        var kinds = vectors.GetProperty("kinds").EnumerateArray()
            .Select(kind => (kind.GetProperty("kind").GetString(), kind.GetProperty("naming").GetString(),
                kind.GetProperty("port").ValueKind == JsonValueKind.Null ? (int?)null : kind.GetProperty("port").GetInt32(),
                kind.GetProperty("platform_only").GetBoolean()));
        Assert.Equal(kinds, Kind.All.Select(kind =>
            ((string?)kind.Text, (string?)kind.Naming.ToString().ToLowerInvariant(), kind.Port, kind.PlatformOnly)));
        Assert.Equal(Strings(vectors.GetProperty("object_kinds")), ObjectKind.All.Select(kind => kind.Text));
        Assert.Equal(Strings(vectors.GetProperty("community_object_kinds")),
            ObjectKind.All.Where(kind => kind.ServedByCommunity).Select(kind => kind.Text));
        Assert.Equal(PermguardId.MaxBytes, vectors.GetProperty("max_bytes").GetInt32());
    }

    [Fact]
    public void NamesReadInTheirFormAndWriteBackUnchanged()
    {
        var vectors = Contract("vectors/identifiers.json");
        foreach (var item in Items(vectors, "names", "accepted"))
        {
            var text = item.GetProperty("text").GetString()!;
            var name = Name.Parse(text);
            Assert.Equal((text, item.GetProperty("uuid").GetBoolean()), (name.ToString(), name.IsUuid));
        }
        RefusedForTheirReason(vectors, "names", Name.Parse);
    }

    [Fact]
    public void IdentifiersReadAsTheVectorsSayAndWriteBackUnchanged()
    {
        var vectors = Contract("vectors/identifiers.json");
        foreach (var item in Items(vectors, "identifiers", "accepted"))
        {
            var text = item.GetProperty("text").GetString()!;
            var identifier = PermguardId.Parse(text);
            Assert.Equal(
                (text, Text(item, "org"), Text(item, "partition"), Text(item, "region"), Text(item, "tenant"),
                    Text(item, "kind"), Text(item, "name"), Text(item, "pool"), Text(item, "object_kind"),
                    Text(item, "object_id"), Text(item, "parent")),
                (text, identifier.Org, identifier.Partition, identifier.Region, identifier.Tenant.ToString(),
                    identifier.Kind.ToString(), identifier.Name?.ToString(), identifier.Pool?.ToString(),
                    identifier.ObjectKind?.ToString(), identifier.ObjectId?.ToString(), identifier.Parent?.ToString()));
            Assert.Equal(text, identifier.ToString());
            Assert.Equal(identifier, PermguardId.Parse(text));
            // The SPIFFE ID, both ways.
            Assert.Equal(Text(item, "spiffe"), identifier.ToSpiffe());
            Assert.Equal(identifier, PermguardId.FromSpiffe(Text(item, "spiffe")!));
            Assert.False(PermguardIdPrefix.TryParse(text, out _), text);
            Assert.False(Reference.TryParse(text, out _), text);
        }
        RefusedForTheirReason(vectors, "identifiers", PermguardId.Parse);
    }

    [Fact]
    public void SpiffeIdsOfNoPermguardIdAreRefusedForTheirReason() =>
        RefusedForTheirReason(Contract("vectors/identifiers.json"), "spiffe", PermguardId.FromSpiffe);

    [Fact]
    public void PrefixesCoverSegmentBySegment()
    {
        var vectors = Contract("vectors/identifiers.json");
        foreach (var item in Items(vectors, "prefixes", "accepted"))
        {
            var text = item.GetProperty("text").GetString()!;
            var prefix = PermguardIdPrefix.Parse(text);
            Assert.Equal((Text(item, "org"), Text(item, "partition")), (prefix.Org, prefix.Partition));
            Assert.Equal(Strings(item.GetProperty("segments")), prefix.Segments);
            Assert.Equal(text, prefix.ToString());
            // The accessors read the segments at their fixed positions, absent where the prefix stops before them.
            var segments = Strings(item.GetProperty("segments")).ToList();
            string? At(int index) => segments.Count > index ? segments[index] : null;
            var pool = At(2) == "identity-pool";
            Assert.Equal(
                (text, At(0), At(1), At(2), pool ? At(3) : null, pool ? At(4) : null),
                (text, prefix.Region, prefix.Tenant?.ToString(), prefix.Kind?.ToString(), prefix.Pool?.ToString(),
                    prefix.ObjectKind?.ToString()));
            foreach (var covered in item.GetProperty("covers").EnumerateArray())
                Assert.True(prefix.Covers(PermguardId.Parse(covered.GetString()!)), $"{text} covers {covered}");
            foreach (var other in item.GetProperty("covers_not").EnumerateArray())
                Assert.False(prefix.Covers(PermguardId.Parse(other.GetString()!)), $"{text} does not cover {other}");
            Assert.False(PermguardId.TryParse(text, out _), text);
            Assert.False(Reference.TryParse(text, out _), text);
        }
        RefusedForTheirReason(vectors, "prefixes", PermguardIdPrefix.Parse);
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
                (reference.Plane.ToString(), reference.Tenant.ToString(), reference.Zone, reference.Ledger, reference.Ref));
            Assert.Equal(text, reference.ToString());
            Assert.Equal(text, Reference.Of(reference.Plane, reference.Tenant, reference.Zone, reference.Ledger, reference.Ref).ToString());
            Assert.False(PermguardId.TryParse(text, out _), text);
            Assert.False(PermguardIdPrefix.TryParse(text, out _), text);
        }
        RefusedForTheirReason(vectors, "references", Reference.Parse);
        var billing = PermguardId.Parse("permguard://acme.com/global/eu-west-1/platform/control-plane/billing");
        Assert.Equal(
            "permguard://acme.com/global/eu-west-1/platform/control-plane/billing/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline@main",
            Reference.Of(billing, Tenant.Platform, "delivery", "release-pipeline", "main").ToString());
        Assert.Equal(Codes.InvalidArgument, Assert.Throws<Refusal>(() => Reference.Of(billing, Tenant.Platform, null, "orphan")).Code);
        Assert.Equal(Codes.InvalidArgument,
            Assert.Throws<Refusal>(() => Reference.Of(billing, Tenant.Platform, "delivery", null, "main")).Code);
        // A part that would read back as another part is refused, never read as the part it names. Each part is a
        // valid name, so the text written from them is a valid reference: only reading each part back refuses it.
        var zoneWithLedger = Assert.Throws<Refusal>(
            () => Reference.Of(billing, Tenant.Platform, "delivery/ledgers/release-pipeline"));
        Assert.Equal((Codes.InvalidArgument, PermguardIdReason.CatalogName), (zoneWithLedger.Code, zoneWithLedger.PermguardIdReason));
        var ledgerWithRef = Assert.Throws<Refusal>(
            () => Reference.Of(billing, Tenant.Platform, "delivery", "release-pipeline@main"));
        Assert.Equal((Codes.InvalidArgument, PermguardIdReason.CatalogName), (ledgerWithRef.Code, ledgerWithRef.PermguardIdReason));
    }

    /// <summary>What a prefix constructor makes of its parts is exactly the vectors' text, and it refuses what the crate refuses.</summary>
    [Fact]
    public void PrefixConstructorsWriteTheVectorsText()
    {
        var construction = Contract("vectors/identifiers.json").GetProperty("prefix_construction");
        var at = construction.GetProperty("scope");
        var scope = new Scope(Text(at, "org")!, Text(at, "partition")!, Text(at, "region")!);
        var accepted = Items(construction.GetProperty("accepted"));
        Assert.NotEmpty(accepted);
        foreach (var item in accepted)
        {
            var made = ConstructPrefix(scope, item);
            Assert.Equal(Text(item, "text"), made.ToString());
            Assert.Equal(PermguardIdPrefix.Parse(Text(item, "text")!), made);
            string? Field(string name) => item.TryGetProperty(name, out var value) ? value.GetString() : null;
            Assert.Equal(
                (item.ToString(), scope.Region, Field("tenant"), Field("kind") ?? (Field("pool") is null ? null : "identity-pool"),
                    Field("pool"), Field("object_kind")),
                (item.ToString(), made.Region, made.Tenant?.ToString(), made.Kind?.ToString(), made.Pool?.ToString(),
                    made.ObjectKind?.ToString()));
        }
        var refused = Items(construction.GetProperty("refused"));
        Assert.NotEmpty(refused);
        foreach (var item in refused)
        {
            var refusal = Assert.Throws<Refusal>(() => ConstructPrefix(scope, item));
            Assert.Equal((item.ToString(), "validation", Text(item, "code"), Text(item, "reason")),
                (item.ToString(), refusal.ErrorClass, refusal.Code, refusal.PermguardIdReason?.Token));
        }
    }

    /// <summary>What the prefix constructor a vector names makes of its parts, each read by its own parser.</summary>
    private static PermguardIdPrefix ConstructPrefix(Scope scope, JsonElement item)
    {
        Tenant TenantOf() => Tenant.Parse(Text(item, "tenant")!);
        Name PoolOf() => Name.Parse(Text(item, "pool")!);
        return Text(item, "constructor") switch
        {
            "for_scope" => PermguardIdPrefix.ForScope(scope),
            "for_tenant" => PermguardIdPrefix.ForTenant(scope, TenantOf()),
            "for_instances" => PermguardIdPrefix.ForInstances(scope, TenantOf(),
                Kind.All.Single(kind => kind.Text == Text(item, "kind"))),
            "for_pool" => PermguardIdPrefix.ForPool(scope, TenantOf(), PoolOf()),
            "for_pool_objects" => PermguardIdPrefix.ForPoolObjects(scope, TenantOf(), PoolOf(),
                ObjectKind.All.Single(kind => kind.Text == Text(item, "object_kind"))),
            var other => throw new InvalidOperationException($"{other} is no prefix constructor"),
        };
    }

    /// <summary>
    /// The SDK generates no name, a server does (D-020): every name <c>Name::generate_v7</c> makes is read as a UUID v7
    /// and written back as it is.
    /// </summary>
    [Fact]
    public void GeneratedNamesAreReadAsWritten()
    {
        var generated = Items(Contract("vectors/identifiers.json").GetProperty("uuid_v7"));
        Assert.NotEmpty(generated);
        foreach (var item in generated)
        {
            var text = Text(item, "text")!;
            var name = Name.Parse(text);
            Assert.Equal((text, true), (name.ToString(), name.IsUuid));
        }
    }

    /// <summary>What a constructor makes of its parts is what the parser reads, and it refuses what the parser refuses.</summary>
    [Fact]
    public void ConstructorsMakeWhatTheParserReads()
    {
        var construction = Contract("vectors/identifiers.json").GetProperty("construction");
        var at = construction.GetProperty("scope");
        var scope = new Scope(Text(at, "org")!, Text(at, "partition")!, Text(at, "region")!);
        var accepted = Items(construction.GetProperty("accepted"));
        Assert.NotEmpty(accepted);
        foreach (var item in accepted)
        {
            var made = Construct(scope, item);
            Assert.Equal(Text(item, "text"), made.ToString());
            Assert.Equal(PermguardId.Parse(Text(item, "text")!), made);
        }
        var refused = Items(construction.GetProperty("refused"));
        Assert.NotEmpty(refused);
        foreach (var item in refused)
        {
            var refusal = Assert.Throws<Refusal>(() => Construct(scope, item));
            Assert.Equal((item.ToString(), Text(item, "code"), Text(item, "reason")),
                (item.ToString(), refusal.Code, refusal.PermguardIdReason?.Token));
        }
    }

    private static List<JsonElement> Items(JsonElement list) => list.EnumerateArray().ToList();

    /// <summary>What the constructor a construction vector names makes of its parts, each read by its own parser.</summary>
    private static PermguardId Construct(Scope scope, JsonElement item)
    {
        var tenant = Tenant.Parse(item.TryGetProperty("tenant", out var named) ? named.GetString()! : "platform");
        Kind KindOf() => Kind.All.Single(kind => kind.Text == Text(item, "kind"));
        Name NameOf(string field) => Name.Parse(Text(item, field)!);
        return Text(item, "constructor") switch
        {
            "singleton" => PermguardId.Singleton(scope, KindOf()),
            "instance" => PermguardId.Instance(scope, tenant, KindOf(), NameOf("name")),
            "identity_pool" => PermguardId.IdentityPool(scope, tenant, NameOf("pool")),
            "pool_object" => PermguardId.PoolObject(scope, tenant, NameOf("pool"),
                ObjectKind.All.Single(kind => kind.Text == Text(item, "object_kind")), NameOf("id")),
            var other => throw new InvalidOperationException($"{other} is no constructor"),
        };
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
        Assert.Equal("plane/data/tenant/platform/profile/native/zone/z1/ledger/l1",
            PlaneResource.OfLedger("data", "platform", "z1", "l1").ToString());
        Assert.Equal(Codes.InvalidArgument, Assert.Throws<Refusal>(() => PlaneResource.OfZone("audit", "platform", "z1")).Code);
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
        Assert.Equal("plane/data/tenant/platform/profile/native/*", Selector.Native("data", "platform").ToString());
        Assert.Equal(Codes.InvalidSelector, Assert.Throws<Refusal>(() => Selector.Native("audit", "platform")).Code);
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
