// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

namespace Permguard;

/// <summary>
/// The stable codes of Permguard's contract (<c>contracts/codes.json</c>) a <see cref="Refusal"/> of this SDK
/// carries in <see cref="Refusal.Code"/>: those the client answers for its own failures, and those of the Authority
/// Plane and the Data Plane a caller acts on. A code the server answers is passed through as it came, whether or not
/// it is named here.
/// </summary>
public static class Codes
{
    /// <summary>The client was given what it cannot use: a credential, an environment, an option.</summary>
    public const string Usage = "usage";
    /// <summary>The server could not be reached: a refused, reset or closed connection, a name that does not resolve, a TLS handshake that fails.</summary>
    public const string ConnectFailed = "connect_failed";
    /// <summary>A server reached that is not the Data Plane named: its certificate does not name the resource as its URI SAN.</summary>
    public const string IdentityMismatch = "identity_mismatch";
    /// <summary>A listener that asks for a client certificate, reached with an access key or a given token, which have none.</summary>
    public const string TlsClientCertificateRequired = "tls_client_certificate_required";
    /// <summary>The call's timeout passed in the client.</summary>
    public const string Timeout = "timeout";
    /// <summary>A server answered something that is not the document or token answer its contract gives.</summary>
    public const string MalformedResponse = "malformed_response";
    /// <summary>An identifier, a reference or a resource that is not in its canonical form.</summary>
    public const string InvalidArgument = "invalid_argument";
    /// <summary>A selector that is not in its canonical form, the native resource profile included.</summary>
    public const string InvalidSelector = "invalid_selector";
    /// <summary>No valid token: none sent, or one the Plane or the client does not accept.</summary>
    public const string Unauthenticated = "unauthenticated";
    /// <summary>The token does not allow the operation on the resource.</summary>
    public const string Forbidden = "forbidden";
    /// <summary>The Plane is not ready to serve.</summary>
    public const string PlaneNotReady = "plane_not_ready";
    /// <summary>A restored Authority Plane serves nothing before its restore is reconciled.</summary>
    public const string RestoreNotReconciled = "restore_not_reconciled";
    /// <summary>The token was asked for a destination the rights do not give the caller (RFC 8707).</summary>
    public const string InvalidTarget = "invalid_target";
    /// <summary>The authorization details asked go beyond what the rights give (RFC 9396).</summary>
    public const string InvalidAuthorizationDetails = "invalid_authorization_details";
    /// <summary>A DPoP proof must carry the replica's nonce: the client signs again with it, once (RFC 9449, section 8).</summary>
    public const string UseDpopNonce = "use_dpop_nonce";
    /// <summary>A DPoP proof that does not verify, or does not name the request or the token's key.</summary>
    public const string InvalidDpopProof = "invalid_dpop_proof";
    /// <summary>A DPoP proof seen before at that replica.</summary>
    public const string DpopProofReplayed = "dpop_proof_replayed";
    /// <summary>A resource outside the tenant of the caller's token.</summary>
    public const string TenantForbidden = "tenant_forbidden";
    /// <summary>A tenant the Authority Plane does not know.</summary>
    public const string TenantUnknown = "tenant_unknown";
    /// <summary>A tenant fenced on the Control Plane and its Data Planes.</summary>
    public const string TenantFenced = "tenant_fenced";
    /// <summary>A ledger the Data Plane does not serve.</summary>
    public const string LedgerNotServed = "ledger_not_served";
    /// <summary>A request value that is not JSON (NaN, an infinity).</summary>
    public const string PayloadMalformed = "payload_malformed";
    /// <summary>An integer past ±2^53, which both transports cannot carry exactly.</summary>
    public const string ValueUnrepresentable = "value_unrepresentable";
}
