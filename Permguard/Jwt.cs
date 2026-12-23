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
