namespace Custodia.Core;

// The vocabulary from custodia#2. Everything here is a value: no secret ever appears in one of these
// types, and `CredentialRef` is an opaque reference rather than a bearer token -- possessing it is not
// authorisation, which is why the policy evaluates it rather than trusting it.

public readonly record struct PrincipalId(string Value);

public readonly record struct CredentialRef(string Value);

public readonly record struct GrantId(Guid Value);

/// <summary>
/// A canonical resource: scheme, host, path and method.
///
/// Construct it with <see cref="Parse"/> when it comes from a URL. The record constructor stays public
/// because the policy is called with one, but building one by hand is how `//evil.test` got past the
/// first review (F1): `new Uri("https://api.example.test", "//evil.test/v1")` resolves to a different
/// host entirely. <see cref="Parse"/> is the canonicaliser, and the policy re-checks its output anyway --
/// a policy that trusts its input is not a policy.
/// </summary>
public sealed record ResourceScope(string Scheme, string Host, string Path, string Method)
{
    public override string ToString() => $"{Scheme}://{Host}{Path} [{Method}]";

    /// <summary>Parses an absolute HTTPS URL into a canonical scope. Rejects query, fragment and userinfo.</summary>
    public static ResourceScope Parse(string absoluteUrl, string method)
    {
        if (string.IsNullOrWhiteSpace(absoluteUrl))
            throw new ArgumentException("a resource scope requires a URL", nameof(absoluteUrl));
        if (!Uri.TryCreate(absoluteUrl, UriKind.Absolute, out var uri))
            throw new ArgumentException("a resource scope requires an absolute URL", nameof(absoluteUrl));
        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException($"scheme '{uri.Scheme}' is not permitted", nameof(absoluteUrl));
        if (!string.IsNullOrEmpty(uri.Query) || !string.IsNullOrEmpty(uri.Fragment))
            throw new ArgumentException("a resource scope must not carry a query or fragment", nameof(absoluteUrl));
        // R2: a non-default port is a different destination. Dropping it made https://host:8443 look
        // like https://host, and the policy has no port dimension to check.
        if (!uri.IsDefaultPort)
            throw new ArgumentException("a resource scope must use the default https port", nameof(absoluteUrl));
        if (!string.IsNullOrEmpty(uri.UserInfo))
            throw new ArgumentException("a resource scope must not carry userinfo", nameof(absoluteUrl));

        // Uri.AbsolutePath is already normalised: it cannot start with "//", cannot contain "..", and
        // percent-escapes are decoded. The policy checks the shape again rather than trusting whatever a
        // caller passed to the record constructor.
        return new ResourceScope("https", uri.Host.ToLowerInvariant(), uri.AbsolutePath, method.ToUpperInvariant());
    }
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
/// Stores credentials and hands out opaque references. <see cref="ResolveSecretAsync"/> is for the
/// trusted executor only, takes the principal so the provider can refuse a caller that does not own the
/// reference, and must never surface through an agent-facing API.
/// </summary>
public interface ICredentialProvider
{
    Task<CredentialRef> EnrollAsync(PrincipalId owner, string displayName, string secret, CancellationToken cancellationToken);

    Task<IReadOnlyList<CredentialMetadata>> ListAsync(PrincipalId owner, CancellationToken cancellationToken);

    Task<string?> ResolveSecretAsync(CredentialRef reference, PrincipalId principal, CancellationToken cancellationToken);

    Task RevokeAsync(CredentialRef reference, PrincipalId principal, CancellationToken cancellationToken);

    /// <summary>The principal that enrolled a reference, or null. Used by the policy to bind them.</summary>
    PrincipalId? OwnerOf(CredentialRef reference);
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

    /// <summary>
    /// Redeems a grant exactly once. Returns null when it is unknown, expired, revoked, already used, or
    /// when the principal or audience do not match -- and only a matching redemption consumes it (F4).
    /// </summary>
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
