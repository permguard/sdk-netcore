// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;

namespace Permguard;

/// <summary>
/// The parts of a JWT the client reads: never its signature, which only a Plane verifies with the Authority Plane's
/// keys. The client reads a token to tell it is the one it asked (D-231): its type, its audience, its issuer and its
/// confirmation.
/// </summary>
internal static class Jwt
{
    /// <summary>The header of <paramref name="token"/>, or null when it is no JWT.</summary>
    internal static JsonElement? Header(string token) => Part(token, 0);

    /// <summary>The claims of <paramref name="token"/>, or null when it is no JWT.</summary>
    internal static JsonElement? Claims(string token) => Part(token, 1);

    /// <summary>Whether <paramref name="claims"/> name <paramref name="resource"/> as their one <c>aud</c>.</summary>
    internal static bool ForAudience(JsonElement claims, string resource) =>
        claims.TryGetProperty("aud", out var aud) && aud.ValueKind == JsonValueKind.String && aud.GetString() == resource;

    /// <summary>
    /// The one audience a token given names, its <c>aud</c> a string or an array of one string (RFC 7519); null
    /// otherwise.
    /// </summary>
    internal static string? GivenAudience(JsonElement claims)
    {
        if (!claims.TryGetProperty("aud", out var aud)) return null;
        var one = aud.ValueKind switch
        {
            JsonValueKind.String => aud.GetString(),
            JsonValueKind.Array when aud.GetArrayLength() == 1 && aud[0].ValueKind == JsonValueKind.String => aud[0].GetString(),
            _ => null,
        };
        return string.IsNullOrEmpty(one) ? null : one;
    }

    /// <summary>Whether <paramref name="jwt"/> reads as one compact JWS: one printable word of three parts.</summary>
    internal static bool Compact(string? jwt) =>
        jwt is not null && jwt.Split('.').Length == 3 && jwt.All(c => c > 0x20 && c < 0x7f);

    private static JsonElement? Part(string token, int index)
    {
        var parts = token.Split('.');
        if (parts.Length != 3) return null;
        try
        {
            using var document = JsonDocument.Parse(Base64Url.Decode(parts[index]));
            return document.RootElement.ValueKind == JsonValueKind.Object ? document.RootElement.Clone() : null;
        }
        catch (Exception error) when (error is FormatException or JsonException)
        {
            return null;
        }
    }
}
