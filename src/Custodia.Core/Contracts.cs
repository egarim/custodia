namespace Custodia.Core;

// The vocabulary from custodia#2. Everything here is a value: no secret ever appears in one of these
// types, and `CredentialRef` is an opaque reference rather than a bearer token -- possessing it is not
// authorisation, which is why the policy evaluates it rather than trusting it.

public readonly record struct PrincipalId(string Value);

public readonly record struct CredentialRef(string Value);

public readonly record struct GrantId(Guid Value);

/// <summary>A canonical resource: scheme, host, path and method, already normalised.</summary>
public sealed record ResourceScope(string Scheme, string Host, string Path, string Method)
{
    public override string ToString() => $"{Scheme}://{Host}{Path} [{Method}]";
}

public enum Operation { Read, Write, Execute, Approve }

public sealed record ApprovalRequest(
    Guid Id,
    PrincipalId Principal,
    CredentialRef Credential,
    ResourceScope Resource,
    Operation Operation,
    DateTimeOffset ExpiresAt,
    string Nonce);

public sealed record Grant(
    GrantId Id,
    PrincipalId Principal,
    CredentialRef Credential,
    ResourceScope Resource,
    Operation Operation,
    DateTimeOffset IssuedAt,
    DateTimeOffset ExpiresAt,
    string Audience,
    string Nonce);

public sealed record ExecutionReceipt(
    GrantId Grant,
    PrincipalId Principal,
    ResourceScope Resource,
    Operation Operation,
    int StatusCode,
    DateTimeOffset At,
    bool Redacted);

public sealed record AuditEvent(
    Guid Id,
    DateTimeOffset At,
    string Kind,
    PrincipalId? Principal,
    CredentialRef? Credential,
    ResourceScope? Resource,
    string Outcome,
    string? Detail);

public sealed record PolicyDecision(bool Allowed, string Reason, DateTimeOffset DecidedAt)
{
    public static PolicyDecision Deny(string reason, DateTimeOffset at) => new(false, reason, at);
    public static PolicyDecision Allow(string reason, DateTimeOffset at) => new(true, reason, at);
}

public interface IClock
{
    DateTimeOffset UtcNow { get; }
}

/// <summary>
/// Stores credentials and hands out opaque references. <see cref="ResolveSecret"/> is for the trusted
/// executor only and must never surface through an agent-facing API -- that is the whole point of the
/// reference indirection.
/// </summary>
public interface ICredentialProvider
{
    Task<CredentialRef> EnrollAsync(PrincipalId owner, string displayName, string secret, CancellationToken cancellationToken);

    Task<IReadOnlyList<CredentialMetadata>> ListAsync(PrincipalId owner, CancellationToken cancellationToken);

    Task<string?> ResolveSecretAsync(CredentialRef reference, CancellationToken cancellationToken);

    Task RevokeAsync(CredentialRef reference, CancellationToken cancellationToken);
}

/// <summary>What an agent may see about a credential: a reference and a display name, never a secret.</summary>
public sealed record CredentialMetadata(CredentialRef Reference, string DisplayName);

public interface IPolicyEvaluator
{
    PolicyDecision Evaluate(PrincipalId principal, CredentialRef credential, ResourceScope resource, Operation operation);
}

public interface IGrantStore
{
    Task<Grant> IssueAsync(
        PrincipalId principal,
        CredentialRef credential,
        ResourceScope resource,
        Operation operation,
        string audience,
        string nonce,
        TimeSpan lifetime,
        CancellationToken cancellationToken);

    /// <summary>Redeems a grant exactly once. Returns null when it is unknown, expired, revoked or already used.</summary>
    Task<Grant?> RedeemAsync(GrantId id, PrincipalId principal, string audience, CancellationToken cancellationToken);

    Task RevokeAsync(GrantId id, CancellationToken cancellationToken);
}

public interface IApprovalService
{
    Task<ApprovalRequest> RequestAsync(
        PrincipalId principal,
        CredentialRef credential,
        ResourceScope resource,
        Operation operation,
        string nonce,
        TimeSpan lifetime,
        CancellationToken cancellationToken);

    /// <summary>Approval happens on a separate authenticated channel; the nonce binds it to the request.</summary>
    Task<bool> ApproveAsync(Guid requestId, PrincipalId approver, string nonce, CancellationToken cancellationToken);
}

public interface IProtectedExecutor
{
    Task<ExecutionReceipt> ExecuteAsync(Grant grant, CancellationToken cancellationToken);
}

public interface IAuditSink
{
    Task AppendAsync(AuditEvent auditEvent, CancellationToken cancellationToken);
}
