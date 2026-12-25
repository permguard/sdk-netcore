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
/// A credential's certificate as it holds now (<c>req1-iam-community.md</c> SDKs): the certificate with its private key,
/// the intermediates up to its Identity Source's CA after it, and what a token is bound to: <c>cnf.x5t#S256</c>, the
/// SHA-256 of the certificate in DER, or <c>cnf.jkt</c>, its key's thumbprint. Its <c>client_id</c> at the token
/// endpoint is the Permguard ID its one <c>permguard://</c> URI SAN names, or an X.509-SVID's SPIFFE ID; a certificate
/// an external PKI names by its own names, a URI or a DNS name its Identity Source's rules map, names none and is sent
/// without one (<c>req1-iam-community.md</c> An external PKI, 5. Exchange it for a token, step 4); one naming two
/// Permguard IDs is refused <c>usage</c>. Never printed: it holds a private key.
/// </summary>
public sealed class CredentialCertificate
{
    /// <summary>
    /// The certificate <paramref name="certificate"/>, with its private key (EC P-256, P-384 or RSA), and the
    /// intermediates <paramref name="chain"/> sent after it.
    /// </summary>
    public CredentialCertificate(X509Certificate2 certificate, X509Certificate2Collection? chain = null)
        : this(ClientIdOf(WithKey(certificate), "the certificate"), Usable(certificate), chain ?? [], DigestOf(certificate, chain))
    {
    }

    private CredentialCertificate(string? clientId, X509Certificate2 certificate, X509Certificate2Collection chain, string digest)
    {
        ClientId = clientId;
        Certificate = certificate;
        Chain = chain;
        Digest = digest;
        X5t = Base64Url.Encode(SHA256.HashData(certificate.RawData));
        ProofKey = ProofKey.Of(certificate);
        NotAfter = new DateTimeOffset(certificate.NotAfter.ToUniversalTime());
        Context = SslStreamCertificateContext.Create(certificate, chain, offline: true);
    }

    /// <summary>The certificate, with its private key.</summary>
    public X509Certificate2 Certificate { get; }
    /// <summary>The certificates after it, up to its Identity Source's CA.</summary>
    public X509Certificate2Collection Chain { get; }
    /// <summary>
    /// The <c>client_id</c> at the token endpoint: the Permguard ID its one <c>permguard://</c> URI SAN names, or an
    /// X.509-SVID's SPIFFE ID; none for a certificate an external PKI names by its own names, which its Identity
    /// Source's rules map.
    /// </summary>
    internal string? ClientId { get; }
    /// <summary>What a TLS handshake shows.</summary>
    internal SslStreamCertificateContext Context { get; }
    /// <summary>The SHA-256 of the certificate in DER, base64url: what <c>cnf.x5t#S256</c> names.</summary>
    internal string X5t { get; }
    /// <summary>The key DPoP proofs are signed with: its thumbprint is what <c>cnf.jkt</c> names.</summary>
    internal ProofKey ProofKey { get; }
    /// <summary>When the certificate stops being valid: no token outlives it.</summary>
    internal DateTimeOffset NotAfter { get; }
    /// <summary>The SHA-256 of what it was read from: another digest is another certificate.</summary>
    internal string Digest { get; }

    /// <summary>Never the key: the certificate's subject.</summary>
    public override string ToString() => $"the certificate {Certificate.Subject}";

    private static X509Certificate2 WithKey(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return certificate.HasPrivateKey
            ? certificate
            : throw Refusal.Usage("a credential's certificate comes with its private key");
    }

    private static string DigestOf(X509Certificate2 certificate, X509Certificate2Collection? chain) =>
        Convert.ToHexString(SHA256.HashData(
            certificate.RawData.Concat((chain ?? []).Cast<X509Certificate2>().SelectMany(next => next.RawData)).ToArray()));

    /// <summary>
    /// The <c>client_id</c> a certificate is asked a token with: its one <c>permguard://</c> URI SAN, the Permguard ID
    /// it names, in canonical form; an X.509-SVID's SPIFFE ID, its one URI SAN; none for a certificate an external PKI
    /// names by its own names, a URI or a DNS name the rules of its Identity Source map. Two Permguard IDs are refused
    /// <c>usage</c>: a credential proves one.
    /// </summary>
    private static string? ClientIdOf(X509Certificate2 certificate, string source)
    {
        var uris = UriNames(certificate);
        var named = uris.Where(uri => uri.StartsWith(Permguard.PermguardId.Scheme, StringComparison.Ordinal)).ToList();
        if (named.Count > 1)
            throw Refusal.Usage($"{source}: the certificate names {named.Count} Permguard IDs as URI SANs: a credential proves one");
        if (named.Count == 1)
        {
            return Permguard.PermguardId.TryParse(named[0], out _)
                ? named[0]
                : throw Refusal.Usage(
                    $"{source}: the certificate's URI SAN '{Grammar.Shown(named[0])}' is no workload identifier in canonical form");
        }
        return uris.Count == 1 && uris[0].StartsWith("spiffe://", StringComparison.Ordinal) ? uris[0] : null;
    }

    /// <summary>
    /// The certificate of <paramref name="chainPem"/>, the certificate first and its intermediates after it, and
    /// <paramref name="keyPem"/>, its unencrypted private key: at most one Permguard ID as a URI SAN, a workload
    /// identifier, and its own key; anything else is refused <c>usage</c>. Where the PEM comes from is the caller's.
    /// </summary>
    public static CredentialCertificate FromPem(string chainPem, string keyPem)
    {
        ArgumentNullException.ThrowIfNull(chainPem);
        ArgumentNullException.ThrowIfNull(keyPem);
        return FromPem(chainPem, keyPem, "the certificate");
    }

    /// <summary>
    /// The certificate of the PEM texts of a certificate, the chain after it, and its key (PKCS#8, SEC1 or PKCS#1):
    /// its Permguard ID, when it names one, an identifier in canonical form, the key the certificate's.
    /// </summary>
    internal static CredentialCertificate FromPem(string chainPem, string keyPem, string source)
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
        // Before its key is read, which .NET cannot do for Ed25519: the reason, not a parse failure.
        if (certificates[0].PublicKey.Oid.Value == ProofKey.Ed25519)
            throw Refusal.Usage($"{source}: {ProofKey.Ed25519Refused}");
        X509Certificate2 leaf;
        try
        {
            leaf = X509Certificate2.CreateFromPem(certificates[0].ExportCertificatePem(), keyPem);
        }
        catch (Exception error) when (error is CryptographicException or ArgumentException)
        {
            throw Refusal.Usage($"{source}: the key does not read, or is not the certificate's: {error.Message}", error);
        }
        return new CredentialCertificate(ClientIdOf(leaf, source), Usable(leaf), Rest(certificates), digest);
    }

    /// <summary>
    /// The certificate of an X.509-SVID: its certificates in DER, the SVID first, and its key in PKCS#8 DER. Its
    /// identifier is its one URI SAN, the SPIFFE ID the Authority Plane maps.
    /// </summary>
    internal static CredentialCertificate FromSvid(IReadOnlyList<byte[]> chain, byte[] pkcs8, string source)
    {
        var digest = Convert.ToHexString(SHA256.HashData(chain.SelectMany(der => der).Concat(pkcs8).ToArray()));
        X509Certificate2 leaf;
        var certificates = new X509Certificate2Collection();
        try
        {
            foreach (var der in chain) certificates.Add(new X509Certificate2(der));
            if (certificates.Count == 0) throw Refusal.Usage($"{source}: the SVID holds no certificate");
            if (certificates[0].PublicKey.Oid.Value == ProofKey.Ed25519)
                throw Refusal.Usage($"{source}: {ProofKey.Ed25519Refused}");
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
        return new CredentialCertificate(OneUri(leaf, source), Usable(leaf), Rest(certificates), digest);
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
                $"{source}: the certificate holds {uris.Count} URI SANs: a credential's holds exactly one, the identifier it proves");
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
/// The files a credential is read from: at most 1 MiB, read whole. A private key or a JWT file is its owner's
/// (<c>req1-iam-community.md</c> The key is the identity): a file anybody else may read is refused, on Unix by its
/// mode, on Windows by its access list.
/// </summary>
internal static class CredentialFiles
{
    private const long MaximumBytes = 1024 * 1024;

    /// <summary>The text of <paramref name="path"/>, which anyone may read: a certificate.</summary>
    internal static string ReadPublic(string path, string what) => Read(path, what);

    /// <summary>
    /// The text of <paramref name="path"/>, a private key or a JWT file, read as the Permguard CLI reads its
    /// credential's files, in its words (The key is the identity, SEC-015): the reader's own file, named, not linked to,
    /// that nobody else may read (<c>chmod 600</c>); or a file root owns that its group may only read
    /// (<c>chmod 440</c>), as an orchestrator mounts a secret for a process that is not root. On Windows, a file named,
    /// not linked to, whose access list grants nothing to anybody but the reader's user, SYSTEM and the Administrators,
    /// as Permguard judges it: the reader's user, not the file's owner, which is the Administrators group for a file
    /// an administrator creates.
    /// </summary>
    internal static string ReadPrivate(string path, string what)
    {
        if (Refused(path) is { } why) throw Refusal.Usage($"{what} {path}: {why}");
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

    private static string? Refused(string path)
    {
        try
        {
            var linked = new FileInfo(path).LinkTarget is not null;
            if (OperatingSystem.IsWindows()) return linked ? "is a link: name the file itself" : OpenToOthersOnWindows(path);
            var (owner, mode) = Owner.Of(path);
            return SecretFileRefusal(owner, mode, Owner.Reader(), linked);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return $"cannot be checked: {error.Message}";
        }
    }

    /// <summary>
    /// Why a secret's file is refused, by its owner, its mode, the reader's user and whether the path named a link;
    /// <c>null</c> when it is read. The Permguard CLI's rule and words.
    /// </summary>
    internal static string? SecretFileRefusal(uint owner, int mode, uint reader, bool linked)
    {
        if (owner == reader)
        {
            if (linked) return "is a link: name the file itself";
            return (mode & 0x3F) != 0 /* group or others: 0o077 */ ? "may be read by others than its owner: chmod 600 it" : null;
        }
        if (owner == 0)
        {
            return (mode & 0x1F) != 0
                ? "is root's and may be written by its group or read by others: chmod 440 it"
                : null;
        }
        return "belongs to another user";
    }

    /// <summary>
    /// Why a secret's file is open to others on Windows, in the Permguard CLI's words: every principal its access list
    /// allows anything to besides the reader's user, SYSTEM and the Administrators, who can take any file whatever its
    /// list says; a file with no list at all is open to everyone. <c>null</c> when it is the reader's alone.
    /// </summary>
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static string? OpenToOthersOnWindows(string path)
    {
        var security = new FileInfo(path).GetAccessControl();
        using var reader = WindowsIdentity.GetCurrent();
        SecurityIdentifier?[] allowed =
        [
            reader.User,
            new(WellKnownSidType.LocalSystemSid, null),
            new(WellKnownSidType.BuiltinAdministratorsSid, null),
        ];
        var beyond = new SortedSet<string>(StringComparer.Ordinal);
        foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType == AccessControlType.Allow && !allowed.Contains(rule.IdentityReference))
                beyond.Add(NameOf((SecurityIdentifier)rule.IdentityReference));
        }
        return beyond.Count == 0
            ? null
            : $"may be read by others than its owner ({string.Join(", ", beyond)}): restrict it with " +
              $"`icacls \"{path}\" /inheritance:r /grant:r \"%USERNAME%:F\"`";
    }

    /// <summary>A principal's account name, or its SID when it has none this machine knows.</summary>
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static string NameOf(SecurityIdentifier sid)
    {
        try
        {
            return sid.Translate(typeof(NTAccount)).Value;
        }
        catch (IdentityNotMappedException)
        {
            return sid.Value;
        }
    }
}

/// <summary>
/// The owner and the mode of a file on Unix, which .NET's public API does not give, read through the runtime's own
/// native shim, <c>libSystem.Native</c>, which every .NET runtime ships beside itself on Unix: its stat record begins
/// with the flags, the mode, the owner and the group, in that order. A runtime without it refuses the file.
/// </summary>
internal static class Owner
{
    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential, Size = 512)]
    private struct FileStatus
    {
        internal int Flags;
        internal int Mode;
        internal uint Uid;
        internal uint Gid;
    }

    [System.Runtime.InteropServices.DllImport("libSystem.Native", EntryPoint = "SystemNative_Stat", ExactSpelling = true)]
    private static extern int Stat(
        [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.LPUTF8Str)] string path,
        out FileStatus status);

    [System.Runtime.InteropServices.DllImport("libSystem.Native", EntryPoint = "SystemNative_GetEUid", ExactSpelling = true)]
    private static extern uint GetEUid();

    /// <summary>The owner and the permission bits of the file <paramref name="path"/> names, its links followed.</summary>
    internal static (uint Owner, int Mode) Of(string path)
    {
        try
        {
            if (Stat(path, out var status) != 0) throw new IOException($"{path} cannot be read");
            return (status.Uid, status.Mode & 0xFFF);
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException)
        {
            throw new IOException($"its owner cannot be read on this runtime: {error.Message}", error);
        }
    }

    /// <summary>The user the process reads files as.</summary>
    internal static uint Reader()
    {
        try
        {
            return GetEUid();
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException)
        {
            throw new IOException($"the process's user cannot be read on this runtime: {error.Message}", error);
        }
    }
}
