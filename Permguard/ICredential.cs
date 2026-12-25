// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

namespace Permguard;

/// <summary>
/// What a client proves itself with (<c>req1-iam-community.md</c> SDKs): one open abstraction the client asks three
/// questions, the same in every Permguard SDK. A package outside the SDK implements it for a credential of its own,
/// an Authority Plane of another product or a cloud, with no change to the SDK; <see cref="Credential"/> builds the
/// built-in ones.
/// </summary>
/// <remarks>
/// | Question                | Answer                                                                                     |
/// | ----------------------- | ------------------------------------------------------------------------------------------ |
/// | <see cref="CertificateAsync"/> | the certificate to show on every TLS handshake, read each time it is asked, or none: a credential without one reaches TLS listeners only |
/// | <see cref="ProofKeyAsync"/> | the key DPoP proofs are signed with: a certificate's own key, or one the credential holds |
/// | <see cref="TokenAsync"/> | a token for <see cref="TokenRequest.Resource"/>, bound as <see cref="TokenRequest.Binding"/> asks, obtained through <see cref="TokenRequest.Endpoint"/> or elsewhere |
/// </remarks>
public interface ICredential
{
    /// <summary>
    /// The certificate to show on the connection, with its key and chain, as it holds now; <c>null</c> when the
    /// credential has none. Asked before every connection: a certificate that changed is a new connection and a new
    /// token.
    /// </summary>
    ValueTask<CredentialCertificate?> CertificateAsync(CancellationToken cancellationToken);

    /// <summary>
    /// The key the client signs DPoP proofs with, on every call toward a TLS listener and at the token endpoint: the
    /// key <c>cnf.jkt</c> of a <see cref="TokenBinding.Dpop"/> token names.
    /// </summary>
    ValueTask<ProofKey> ProofKeyAsync(CancellationToken cancellationToken);

    /// <summary>
    /// A token for <c>request.Resource</c>, bound as <c>request.Binding</c> asks. The client holds it while a third of
    /// its lifetime is left, then asks again; it drops one a listener refused.
    /// </summary>
    ValueTask<Token> TokenAsync(TokenRequest request, CancellationToken cancellationToken);
}
