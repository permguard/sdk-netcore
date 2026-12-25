// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

using Grpc.Core;

namespace Permguard;

/// <summary>A structured PDP error. A deny is a successful response, not a refusal.</summary>
public sealed class Refusal : Exception
{
    /// <summary>
    /// The class of a call that failed in the client, the same on HTTP and gRPC and in every Permguard
    /// SDK: code <see cref="Codes.Timeout"/> when the call's timeout passed, <see cref="Codes.ConnectFailed"/> when
    /// the server could not be reached. A cancellation of the caller's own token is not a refusal.
    /// </summary>
    public const string Unavailable = "unavailable";

    internal static Refusal TimedOut(Exception cause) => new(Unavailable, Codes.Timeout,
        "the data plane did not answer within the call's timeout",
        grpcStatus: (cause as RpcException)?.StatusCode, innerException: cause);

    internal static Refusal NotReached(Exception cause) => new(Unavailable, Codes.ConnectFailed,
        $"the data plane could not be reached: {cause.Message}",
        grpcStatus: (cause as RpcException)?.StatusCode, innerException: cause);

    /// <summary>
    /// The refusal of a server reached that is not the Data Plane expected, when <paramref name="cause"/> or what
    /// caused it is one: <c>conflict</c>/<c>identity_mismatch</c>.
    /// </summary>
    internal static Refusal? Mismatched(Exception cause)
    {
        for (Exception? reason = cause; reason is not null;
             reason = reason is RpcException rpc ? rpc.Status.DebugException ?? rpc.InnerException : reason.InnerException)
        {
            if (reason is IdentityMismatchException mismatch)
            {
                return new Refusal(Conflict, Codes.IdentityMismatch, mismatch.Message,
                    grpcStatus: (cause as RpcException)?.StatusCode, innerException: cause);
            }
        }
        return null;
    }

    /// <summary>The class of a server reached that is not the Plane the client named.</summary>
    public const string Conflict = "conflict";

    /// <summary>What the client was given and cannot use: <c>validation</c>/<c>usage</c>.</summary>
    internal static Refusal Usage(string message, Exception? cause = null) =>
        new("validation", Codes.Usage, message, innerException: cause);

    /// <summary>A time as a refusal names it, in every Permguard SDK: RFC 3339 in UTC, to the second.</summary>
    internal static string Utc(DateTimeOffset time) =>
        time.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture);

    /// <summary>A text that is not in the canonical form of what it names.</summary>
    internal static Refusal Malformed(string code, string message) => new("validation", code, message);

    /// <summary>
    /// A Permguard ID, a prefix, a reference, a name, a tenant or a SPIFFE ID that is not in its canonical form:
    /// <c>validation</c>/<c>invalid_argument</c>, for <paramref name="reason"/>.
    /// </summary>
    internal static Refusal Invalid(string message, PermguardIdReason reason) =>
        new("validation", Codes.InvalidArgument, message) { PermguardIdReason = reason };

    /// <summary>A token the client does not hold: not the one it asked, or none at all.</summary>
    internal static Refusal NotAuthenticated(string message) => new("authorization", Codes.Unauthenticated, message);

    public Refusal(string errorClass, string code, string message, int? httpStatus = null,
        StatusCode? grpcStatus = null, Exception? innerException = null)
        : base(code.Length == 0 ? message : $"{code}: {message}", innerException)
    {
        ErrorClass = errorClass;
        Code = code;
        Detail = message;
        HttpStatus = httpStatus;
        GrpcStatus = grpcStatus;
    }

    public string ErrorClass { get; }
    public string Code { get; }
    public string Detail { get; }
    public int? HttpStatus { get; }
    public StatusCode? GrpcStatus { get; }

    /// <summary>
    /// Why a text is not the canonical form it was read as, for a refusal of a Permguard ID, a prefix, a reference, a
    /// name, a tenant or a SPIFFE ID; none for any other refusal.
    /// </summary>
    public PermguardIdReason? PermguardIdReason { get; private init; }
}
