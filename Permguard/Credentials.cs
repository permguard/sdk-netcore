// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

namespace Permguard;

/// <summary>
/// What a client proves who it is with: one credential, never two. With an access key, a certificate or an SVID the
/// client gets its token at the Authority Plane the Platform Plane names, for the one <see cref="ClientOptions.Resource"/>
/// the caller names, holds it, and renews it before it expires; a token given by the caller is sent as it is, never
/// renewed. Files are read again when they change. Nothing here prints a secret.
/// </summary>
public abstract class Credentials
{
    /// <summary>The key file <c>permguard authority keys create</c> wrote: an access key and its secret key.</summary>
    public const string SecretKeyFileVariable = "PERMGUARD_SECRET_KEY_FILE";
    /// <summary>The attestation's certificate, PEM, the chain after it.</summary>
    public const string CertificateFileVariable = "PERMGUARD_TLS_CERT_FILE";
    /// <summary>The attestation's private key, PEM.</summary>
    public const string KeyFileVariable = "PERMGUARD_TLS_KEY_FILE";
    /// <summary>The SPIFFE Workload API, as every SPIFFE library reads it.</summary>
    public const string SpiffeSocketVariable = "SPIFFE_ENDPOINT_SOCKET";
    /// <summary>The SPIFFE ID of the SVID to take, when the Workload API gives several.</summary>
    public const string SpiffeIdVariable = "PERMGUARD_SPIFFE_ID";

    private protected Credentials()
    {
    }

    /// <summary>
    /// The one credential the environment names: an access key file (<c>PERMGUARD_SECRET_KEY_FILE</c>), a
    /// certificate and its key (<c>PERMGUARD_TLS_CERT_FILE</c>, <c>PERMGUARD_TLS_KEY_FILE</c>), or the SPIFFE Workload
    /// API (<c>SPIFFE_ENDPOINT_SOCKET</c>, and <c>PERMGUARD_SPIFFE_ID</c> when it gives several SVIDs). None, or more
    /// than one, is refused <c>usage</c>.
    /// </summary>
    public static Credentials FromEnv() => FromVariables(Environment.GetEnvironmentVariable);

    internal static Credentials FromVariables(Func<string, string?> variable)
    {
        string? Named(string name) => variable(name) is { Length: > 0 } value ? value : null;
        var (secret, certificate, key, socket) =
            (Named(SecretKeyFileVariable), Named(CertificateFileVariable), Named(KeyFileVariable), Named(SpiffeSocketVariable));
        var named = new List<string>();
        if (secret is not null) named.Add(SecretKeyFileVariable);
        if (certificate is not null || key is not null) named.Add($"{CertificateFileVariable} and {KeyFileVariable}");
        if (socket is not null) named.Add(SpiffeSocketVariable);
        switch (named.Count)
        {
            case 0:
                throw Refusal.Usage(
                    $"the environment names no credential: {SecretKeyFileVariable}, {CertificateFileVariable} with " +
                    $"{KeyFileVariable}, or {SpiffeSocketVariable}");
            case > 1:
                throw Refusal.Usage(
                    $"the environment names more than one credential ({string.Join("; ", named)}): a client signs in with one");
        }
        if (secret is not null) return FromSecretKeyFile(secret);
        if (socket is not null) return FromSpiffe(socket, Named(SpiffeIdVariable));
        if (certificate is null || key is null)
            throw Refusal.Usage($"a certificate is named with its key: {CertificateFileVariable} and {KeyFileVariable}");
        return FromFiles(certificate, key);
    }

    /// <summary>
    /// A certificate and its key, read now and again whenever either file changes: the certificate's one URI SAN is
    /// the workload's identifier, the key the certificate's, readable by its owner only.
    /// </summary>
    public static Credentials FromFiles(string certificateFile, string keyFile)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(certificateFile);
        ArgumentException.ThrowIfNullOrWhiteSpace(keyFile);
        var files = new AttestationFiles(certificateFile, keyFile);
        files.Current();
        return new AttestationCredentials(files);
    }

    /// <summary>
    /// The key file <c>permguard authority keys create</c> wrote, its <c>access_key:</c> and <c>secret_key:</c>
    /// lines, readable by its owner only: read now and again whenever it changes. Its tokens are bearers, for TLS
    /// listeners only.
    /// </summary>
    public static Credentials FromSecretKeyFile(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        var file = new AccessKeyFile(path);
        file.Current();
        return new AccessKeyCredentials(file);
    }

    /// <summary>The X.509-SVID the SPIFFE Workload API at <paramref name="socket"/> gives, the one of <paramref name="spiffeId"/> when it gives several.</summary>
    public static Credentials FromSpiffe(string socket, string? spiffeId = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(socket);
        return new AttestationCredentials(new WorkloadApi(socket, spiffeId));
    }

    /// <summary>
    /// A token obtained elsewhere, sent as it is and never renewed: a bearer, so only an access key's token, on a TLS
    /// listener. A token bound to a key is refused: give the credential instead, so the client proves the key.
    /// </summary>
    public static Credentials FromToken(string token)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(token);
        if (Jwt.Claims(token) is { } claims && claims.TryGetProperty("cnf", out _))
        {
            throw Refusal.Usage(
                "the token is bound to a key the client does not hold: give the credential it was obtained with instead");
        }
        return new TokenCredentials(token.Trim());
    }
}

/// <summary>An access key and its secret key, from the file that holds them.</summary>
internal sealed class AccessKeyCredentials(AccessKeyFile file) : Credentials
{
    internal AccessKeyFile File { get; } = file;
    public override string ToString() => $"the access key of {File.Path}";
}

/// <summary>A certificate and its key, from files or from the Workload API.</summary>
internal sealed class AttestationCredentials : Credentials
{
    private readonly AttestationFiles? files;
    private readonly WorkloadApi? workloadApi;

    internal AttestationCredentials(AttestationFiles files) => this.files = files;
    internal AttestationCredentials(WorkloadApi workloadApi) => this.workloadApi = workloadApi;

    /// <summary>The attestation as its source holds it now: a certificate replaced is the one the next connection shows.</summary>
    internal ValueTask<Attested> CurrentAsync(CancellationToken cancellationToken) =>
        files is not null ? ValueTask.FromResult(files.Current()) : workloadApi!.CurrentAsync(cancellationToken);

    public override string ToString() => files?.ToString() ?? workloadApi!.ToString();
}

/// <summary>A token given by the caller.</summary>
internal sealed class TokenCredentials(string token) : Credentials
{
    internal string Token { get; } = token;
    public override string ToString() => "a token given by the caller";
}

/// <summary>A certificate file and its key file, read again when either changes.</summary>
internal sealed class AttestationFiles(string certificate, string key)
{
    private readonly object gate = new();
    private ((DateTime, long), (DateTime, long))? stamp;
    private Attested? held;

    internal Attested Current()
    {
        var now = (CredentialFiles.Stamp(certificate), CredentialFiles.Stamp(key));
        lock (gate)
        {
            if (held is not null && stamp == now) return held;
        }
        var chain = CredentialFiles.ReadPublic(certificate, "the certificate file");
        var keyPem = CredentialFiles.ReadPrivate(key, "the key file");
        var read = Attested.FromPem(chain, keyPem, certificate);
        lock (gate)
        {
            if (held is null || held.Digest != read.Digest) held = read;
            stamp = now;
            return held;
        }
    }

    public override string ToString() => $"the certificate {certificate} and its key {key}";
}

/// <summary>An access key file, read again when it changes.</summary>
internal sealed class AccessKeyFile(string path)
{
    private readonly object gate = new();
    private (DateTime, long)? stamp;
    private (string AccessKey, string SecretKey)? held;

    internal string Path { get; } = path;

    internal (string AccessKey, string SecretKey) Current()
    {
        var now = CredentialFiles.Stamp(Path);
        lock (gate)
        {
            if (held is not null && stamp == now) return held.Value;
        }
        var text = CredentialFiles.ReadPrivate(Path, "the secret key file");
        string? Line(string name) => text.Split('\n')
            .Select(line => line.Trim())
            .Where(line => line.StartsWith(name, StringComparison.Ordinal))
            .Select(line => line[name.Length..].Trim())
            .FirstOrDefault();
        var accessKey = Line("access_key:");
        var secretKey = Line("secret_key:");
        if (accessKey is null || !accessKey.StartsWith("pgak_", StringComparison.Ordinal) ||
            secretKey is null || !secretKey.StartsWith("pgsk_", StringComparison.Ordinal))
        {
            throw Refusal.Usage(
                $"{Path} holds no access key and secret key: the `access_key: pgak_…` and `secret_key: pgsk_…` lines " +
                "`permguard authority keys create` writes");
        }
        lock (gate)
        {
            held = (accessKey, secretKey);
            stamp = now;
            return held.Value;
        }
    }
}
