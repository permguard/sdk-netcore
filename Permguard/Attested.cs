// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Asn1;
using System.Net.Security;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;

namespace Permguard;

/// <summary>
/// An attestation as read now: the certificate with the key it was issued for, the chain after it, and what a token is
/// bound to: <c>cnf.x5t#S256</c>, the SHA-256 of the certificate in DER, or <c>cnf.jkt</c>, its key's thumbprint. The
/// identifier is its one URI SAN, the <c>client_id</c> at the token endpoint. Never printed: it holds a private key.
/// </summary>
internal sealed class Attested
{
    private Attested(string identifier, X509Certificate2 certificate, X509Certificate2Collection chain, string digest)
    {
        Identifier = identifier;
        Certificate = certificate;
        Chain = chain;
        Digest = digest;
        X5t = Base64Url.Encode(SHA256.HashData(certificate.RawData));
        ProofKey = ProofKey.Of(certificate);
        NotAfter = new DateTimeOffset(certificate.NotAfter.ToUniversalTime());
        Context = SslStreamCertificateContext.Create(certificate, chain, offline: true);
    }

    /// <summary>The identifier its one URI SAN names: the <c>client_id</c> at the token endpoint.</summary>
    internal string Identifier { get; }
    /// <summary>The certificate, with its private key.</summary>
    internal X509Certificate2 Certificate { get; }
    /// <summary>The certificates after it, as the file or the SVID holds them.</summary>
    internal X509Certificate2Collection Chain { get; }
    /// <summary>What a TLS handshake shows.</summary>
    internal SslStreamCertificateContext Context { get; }
    /// <summary>The SHA-256 of the certificate in DER, base64url: what <c>cnf.x5t#S256</c> names.</summary>
    internal string X5t { get; }
    /// <summary>The key DPoP proofs are signed with: its thumbprint is what <c>cnf.jkt</c> names.</summary>
    internal ProofKey ProofKey { get; }
    /// <summary>When the certificate stops being valid: no token outlives it.</summary>
    internal DateTimeOffset NotAfter { get; }
    /// <summary>The SHA-256 of what it was read from: another digest is another attestation.</summary>
    internal string Digest { get; }

    /// <summary>
    /// The attestation of the PEM texts of a certificate, the chain after it, and its key (PKCS#8, SEC1 or PKCS#1):
    /// its one URI SAN an identifier in canonical form, the key the certificate's.
    /// </summary>
    internal static Attested FromPem(string chainPem, string keyPem, string source)
    {
        var digest = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(chainPem + "\n" + keyPem)));
        var certificates = new X509Certificate2Collection();
        try
        {
            certificates.ImportFromPem(chainPem);
        }
        catch (CryptographicException error)
        {
            throw Refusal.Usage($"{source}: the certificate's PEM does not read: {error.Message}", error);
        }
        if (certificates.Count == 0) throw Refusal.Usage($"{source}: the file holds no certificate");
        X509Certificate2 leaf;
        try
        {
            leaf = X509Certificate2.CreateFromPem(certificates[0].ExportCertificatePem(), keyPem);
        }
        catch (Exception error) when (error is CryptographicException or ArgumentException)
        {
            throw Refusal.Usage($"{source}: the key does not read, or is not the certificate's: {error.Message}", error);
        }
        var identifier = OneUri(leaf, source);
        if (!Permguard.Identifier.TryParse(identifier, out _))
        {
            throw Refusal.Usage(
                $"{source}: the certificate's URI SAN '{Grammar.Shown(identifier)}' is no workload identifier in canonical form");
        }
        return new Attested(identifier, Usable(leaf), Rest(certificates), digest);
    }

    /// <summary>
    /// The attestation of an X.509-SVID: its certificates in DER, the SVID first, and its key in PKCS#8 DER. Its
    /// identifier is its one URI SAN, the SPIFFE ID the Authority Plane maps.
    /// </summary>
    internal static Attested FromSvid(IReadOnlyList<byte[]> chain, byte[] pkcs8, string source)
    {
        var digest = Convert.ToHexString(SHA256.HashData(chain.SelectMany(der => der).Concat(pkcs8).ToArray()));
        X509Certificate2 leaf;
        var certificates = new X509Certificate2Collection();
        try
        {
            foreach (var der in chain) certificates.Add(new X509Certificate2(der));
            if (certificates.Count == 0) throw Refusal.Usage($"{source}: the SVID holds no certificate");
            if (certificates[0].GetECDsaPublicKey() is not null)
            {
                var key = ECDsa.Create();
                key.ImportPkcs8PrivateKey(pkcs8, out _);
                leaf = certificates[0].CopyWithPrivateKey(key);
            }
            else
            {
                var key = RSA.Create();
                key.ImportPkcs8PrivateKey(pkcs8, out _);
                leaf = certificates[0].CopyWithPrivateKey(key);
            }
        }
        catch (CryptographicException error)
        {
            throw Refusal.Usage($"{source}: the SVID or its key does not read: {error.Message}", error);
        }
        return new Attested(OneUri(leaf, source), Usable(leaf), Rest(certificates), digest);
    }

    private static X509Certificate2Collection Rest(X509Certificate2Collection certificates)
    {
        var rest = new X509Certificate2Collection();
        for (var index = 1; index < certificates.Count; index++) rest.Add(certificates[index]);
        return rest;
    }

    /// <summary>
    /// The certificate with its key in a form every platform's TLS signs with: Windows' SChannel takes no key read
    /// from PEM, so the pair is imported again, once, from PKCS#12 in memory.
    /// </summary>
    private static X509Certificate2 Usable(X509Certificate2 withKey)
    {
        if (!OperatingSystem.IsWindows()) return withKey;
#pragma warning disable SYSLIB0057 // The loader of .NET 9 is not in .NET 8.
        return new X509Certificate2(withKey.Export(X509ContentType.Pkcs12));
#pragma warning restore SYSLIB0057
    }

    private static string OneUri(X509Certificate2 certificate, string source)
    {
        var uris = UriNames(certificate);
        return uris.Count == 1
            ? uris[0]
            : throw Refusal.Usage(
                $"{source}: the certificate holds {uris.Count} URI SANs: an attestation holds exactly one, the workload's identifier");
    }

    /// <summary>The URI entries of a certificate's Subject Alternative Name (RFC 5280, section 4.2.1.6).</summary>
    internal static IReadOnlyList<string> UriNames(X509Certificate2 certificate)
    {
        var uris = new List<string>();
        if (certificate.Extensions["2.5.29.17"] is not { } extension) return uris;
        var uri = new Asn1Tag(TagClass.ContextSpecific, 6);
        try
        {
            var names = new AsnReader(extension.RawData, AsnEncodingRules.DER).ReadSequence();
            while (names.HasData)
            {
                if (names.PeekTag().HasSameClassAndValue(uri))
                    uris.Add(names.ReadCharacterString(UniversalTagNumber.IA5String, uri));
                else
                    names.ReadEncodedValue();
            }
        }
        catch (AsnContentException)
        {
            return [];
        }
        return uris;
    }
}

/// <summary>
/// The files a credential is read from: at most 1 MiB, read whole. A private key or a secret key file is its owner's
/// (<c>req1-iam-community.md</c> The key is the identity): a file anybody else may read is refused, on Unix by its
/// mode, on Windows by its access list.
/// </summary>
internal static class CredentialFiles
{
    private const long MaximumBytes = 1024 * 1024;

    /// <summary>The text of <paramref name="path"/>, which anyone may read: a certificate.</summary>
    internal static string ReadPublic(string path, string what) => Read(path, what);

    /// <summary>The text of <paramref name="path"/>, refused when anyone but its owner and its group may read it.</summary>
    internal static string ReadPrivate(string path, string what)
    {
        if (OpenToOthers(path) is { } why) throw Refusal.Usage($"{what} {path} {why}");
        return Read(path, what);
    }

    /// <summary>When the file at <paramref name="path"/> last changed, and how long it is: a change is a new read.</summary>
    internal static (DateTime, long) Stamp(string path)
    {
        var file = new FileInfo(path);
        return file.Exists ? (file.LastWriteTimeUtc, file.Length) : (DateTime.MinValue, -1);
    }

    private static string Read(string path, string what)
    {
        try
        {
            var file = new FileInfo(path);
            if (!file.Exists) throw Refusal.Usage($"{what} {path} does not exist");
            if (file.Length > MaximumBytes) throw Refusal.Usage($"{what} {path} is longer than {MaximumBytes} bytes");
            return File.ReadAllText(path);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            throw Refusal.Usage($"{what} {path} cannot be read: {error.Message}", error);
        }
    }

    private static string? OpenToOthers(string path)
    {
        try
        {
            if (OperatingSystem.IsWindows()) return OpenToOthersOnWindows(path);
            const UnixFileMode others = UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
            return (File.GetUnixFileMode(path) & others) != 0
                ? "may be read by others than its owner: chmod 600 it"
                : null;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return $"cannot be checked: {error.Message}";
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static string? OpenToOthersOnWindows(string path)
    {
        SecurityIdentifier[] everybody =
        [
            new(WellKnownSidType.WorldSid, null),
            new(WellKnownSidType.AuthenticatedUserSid, null),
            new(WellKnownSidType.BuiltinUsersSid, null),
        ];
        var rules = new FileInfo(path).GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier));
        foreach (FileSystemAccessRule rule in rules)
        {
            if (rule.AccessControlType == AccessControlType.Allow &&
                (rule.FileSystemRights & FileSystemRights.ReadData) != 0 &&
                everybody.Contains(rule.IdentityReference))
            {
                return $"may be read by {rule.IdentityReference.Translate(typeof(NTAccount))}: grant its owner alone";
            }
        }
        return null;
    }
}
