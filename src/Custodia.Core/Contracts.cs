using System.Security.Cryptography;
using System.Text;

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

/// <summary>
/// The policy's allow, as a capability: the exact principal, credential, resource and operation it
/// evaluated, and the provider, effective port and use limit it bound (A4). Only <see cref="PolicyDecision"/>
/// mints one, and only on an allow (A1). The grant store takes this rather than raw fields, so "the policy
/// was not called" does not type-check.
///
/// A5: an unspecified dimension denies. The provider, port and use limit default to unbound values
/// (blank, 0, 0) that <see cref="EnsureBound"/> refuses, so a mint that forgets one fails rather than
/// producing a grant that is good for any provider, any port or any number of uses.
///
/// Internal on purpose. In-process code is trusted: reflection or an assembly that spoofs the
/// `InternalsVisibleTo` name can still reach it. The real boundary is a separate broker process, which
/// is not built yet.
/// </summary>
internal sealed class AllowedGrant
{
    /// <summary>REQ-3: a grant is good once. The policy never mints more uses than this.</summary>
    internal const int MaxUseLimit = 1;

    private AllowedGrant(
        PrincipalId principal, CredentialRef credential, ResourceScope resource, Operation operation,
        string provider, int port, int useLimit)
    {
        Principal = principal;
        Credential = credential;
        Resource = resource;
        Operation = operation;
        Provider = provider;
        Port = port;
        UseLimit = useLimit;
    }

    public PrincipalId Principal { get; }
    public CredentialRef Credential { get; }
    public ResourceScope Resource { get; }
    public Operation Operation { get; }
    public string Provider { get; }
    public int Port { get; }
    public int UseLimit { get; }

    /// <summary>Called only by <see cref="PolicyDecision.Allow"/>. Refuses an unbound dimension.</summary>
    internal static AllowedGrant Mint(
        PrincipalId principal, CredentialRef credential, ResourceScope resource, Operation operation,
        string provider = "", int port = 0, int useLimit = 0)
    {
        var allowed = new AllowedGrant(principal, credential, resource, operation, provider, port, useLimit);
        allowed.EnsureBound();
        return allowed;
    }

    /// <summary>
    /// Throws if any dimension is null, default, blank or out of range. The store calls this again,
    /// because a capability built with <c>RuntimeHelpers.GetUninitializedObject</c> never went through Mint.
    /// </summary>
    internal void EnsureBound()
    {
        if (string.IsNullOrWhiteSpace(Principal.Value)) throw new ArgumentException("a grant requires a principal");
        if (string.IsNullOrWhiteSpace(Credential.Value)) throw new ArgumentException("a grant requires a credential reference");
        if (Resource is null
            || string.IsNullOrWhiteSpace(Resource.Scheme) || string.IsNullOrWhiteSpace(Resource.Host)
            || string.IsNullOrWhiteSpace(Resource.Path) || string.IsNullOrWhiteSpace(Resource.Method))
            throw new ArgumentException("a grant requires a complete resource scope");
        if (!Enum.IsDefined(Operation)) throw new ArgumentException("a grant requires a known operation");
        if (string.IsNullOrWhiteSpace(Provider)) throw new ArgumentException("a grant requires a provider");
        if (Port is < 1 or > 65535) throw new ArgumentException("a grant requires an effective port");
        if (UseLimit is < 1 or > MaxUseLimit) throw new ArgumentException($"a grant requires a use limit between 1 and {MaxUseLimit}");
    }
}

/// <summary>
/// A single-use grant. An internal class, not a record: no public constructor, no <c>with</c>, no
/// setters (A1). The only way to make one is <see cref="Issue"/>, which needs an <see cref="AllowedGrant"/>.
/// </summary>
internal sealed class Grant
{
    private Grant(GrantId id, AllowedGrant allowed, DateTimeOffset issuedAt, DateTimeOffset expiresAt, string audience, string nonce)
    {
        Id = id;
        Principal = allowed.Principal;
        Credential = allowed.Credential;
        Resource = allowed.Resource;
        Operation = allowed.Operation;
        Provider = allowed.Provider;
        Port = allowed.Port;
        UseLimit = allowed.UseLimit;
        // A6: the HTTP method the policy evaluated, copied verbatim from the evaluated scope. A use must
        // name exactly this method (ordinal equality), so a grant issued for GET is refused for POST.
        Method = allowed.Resource.Method;
        IssuedAt = issuedAt;
        ExpiresAt = expiresAt;
        Audience = audience;
        Nonce = nonce;
    }

    public GrantId Id { get; }
    public PrincipalId Principal { get; }
    public CredentialRef Credential { get; }
    public ResourceScope Resource { get; }
    public Operation Operation { get; }

    /// <summary>The credential provider whose secret this grant may release (A4).</summary>
    public string Provider { get; }

    /// <summary>The effective destination port (A4). The policy allows HTTPS on its default port only.</summary>
    public int Port { get; }

    /// <summary>How many times the grant may be used (A4). Always 1 today (REQ-3).</summary>
    public int UseLimit { get; }

    /// <summary>The HTTP method this grant is bound to (A6), e.g. <c>"GET"</c>. Never null or blank.</summary>
    public string Method { get; }

    public DateTimeOffset IssuedAt { get; }
    public DateTimeOffset ExpiresAt { get; }
    public string Audience { get; }
    public string Nonce { get; }

    internal static Grant Issue(AllowedGrant allowed, DateTimeOffset issuedAt, DateTimeOffset expiresAt, string audience, string nonce)
    {
        ArgumentNullException.ThrowIfNull(allowed);
        allowed.EnsureBound();
        return new Grant(new GrantId(Guid.NewGuid()), allowed, issuedAt, expiresAt, audience, nonce);
    }
}

/// <summary>What a use of a grant came to. Only <see cref="Released"/> hands the grant, and so the credential, on.</summary>
internal enum GrantUseResult { Released, Denied }

/// <summary>
/// The request a grant is used for: who asks, for which audience, through which credential provider, to
/// which effective port and with which HTTP method. Every field must equal what the grant bound; there is
/// no wildcard (A4, A5) and the method is compared exactly, without case folding (A6).
/// </summary>
internal sealed record GrantUseRequest(PrincipalId Principal, string Audience, string Provider, int Port, string Method);

/// <summary>The result of a use, and the grant only when it was released.</summary>
internal readonly record struct GrantUseOutcome(GrantUseResult Result, Grant? Grant)
{
    internal static GrantUseOutcome Denied => new(GrantUseResult.Denied, null);
}

/// <summary>Decision 0002. Committed, Revoked and Expired are terminal; only Reserved may go back to Available.</summary>
internal enum GrantState { Available, Reserved, Committed, Revoked, Expired }

/// <summary>
/// The states of one grant's execution record (A10). <see cref="Executing"/> is written before the
/// executor runs; <see cref="Executed"/> means the call completed and a response came back;
/// <see cref="Indeterminate"/> means it may or may not have reached the resource (a timeout, a
/// cancellation or a transport failure). Executed and Indeterminate are terminal and there is no retry.
/// </summary>
internal enum ExecutionState { Executing, Executed, Indeterminate }

/// <summary>
/// One grant's execution record. It is written -- Executing -- before the executor runs, moves once to
/// Executed or Indeterminate, and never moves again: a grant that has a record, in any state, is never
/// executed a second time (A10). It carries no secret: <see cref="Key"/> is a digest of the grant and the
/// canonical request, never a credential value (REQ-1).
/// </summary>
internal sealed record ExecutionRecord(GrantId Grant, string Key, ExecutionState State, DateTimeOffset At)
{
    public override string ToString() => $"execution {Grant.Value}: {State} key={Key} at {At:O}";
}

/// <summary>
/// The idempotency key of one execution: a digest of the grant and the canonical request. It is stable
/// for the same grant and request and differs when the method, scheme, host or path differs (A10). It is
/// a digest, so it carries no credential value, and it is what the executor sends as the
/// <see cref="HeaderName"/> header so the resource can recognise a repeated call.
/// </summary>
internal static class ExecutionKey
{
    /// <summary>The request header carrying the key. It is a routing-neutral request header, not a secret.</summary>
    public const string HeaderName = "Idempotency-Key";

    public static string For(GrantId grant, ResourceScope request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var material = string.Join('\n',
            grant.Value.ToString("N"), request.Scheme, request.Host, request.Method, request.Path);
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(material))).ToLowerInvariant();
    }
}

/// <summary>
/// Internal (A1): the per-grant execution records (A10). <see cref="TryBeginAsync"/> claims a grant
/// atomically -- one winner, and a grant that already has a record is never begun again -- and
/// <see cref="CompleteAsync"/> moves Executing to Executed or Indeterminate. An implementation must fail
/// closed: if the record cannot be written, it throws and no request is sent (REQ-5).
/// </summary>
internal interface IExecutionRecordStore
{
    /// <summary>
    /// Inserts an Executing record for <paramref name="grant"/> and returns it, or returns null when the
    /// grant already has a record. Throws when the record cannot be written; the caller must then send nothing.
    /// </summary>
    Task<ExecutionRecord?> TryBeginAsync(
        GrantId grant, string idempotencyKey, DateTimeOffset at, CancellationToken cancellationToken);

    Task<ExecutionRecord?> FindAsync(GrantId grant);

    /// <summary>
    /// Moves an Executing record to <paramref name="state"/>. A record that is missing or already terminal
    /// is never overwritten and is returned unchanged, so an outcome can never revive a grant.
    /// </summary>
    Task<ExecutionRecord?> CompleteAsync(
        GrantId grant, ExecutionState state, DateTimeOffset at, CancellationToken cancellationToken);
}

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

/// <summary>
/// What the policy decided and why. A sealed class with a private constructor and no public factory
/// (A1): a consumer can read a decision, not forge one. An allow carries the <see cref="AllowedGrant"/>
/// capability the grant store requires; a deny carries none.
/// </summary>
public sealed class PolicyDecision
{
    private PolicyDecision(bool allowed, string reason, DateTimeOffset decidedAt, AllowedGrant? grant)
    {
        Allowed = allowed;
        Reason = reason;
        DecidedAt = decidedAt;
        Grant = grant;
    }

    public bool Allowed { get; }
    public string Reason { get; }
    public DateTimeOffset DecidedAt { get; }

    /// <summary>The capability to issue exactly what was evaluated; null on a deny.</summary>
    internal AllowedGrant? Grant { get; }

    internal static PolicyDecision Deny(string reason, DateTimeOffset at) => new(false, reason, at, null);

    internal static PolicyDecision Allow(
        PrincipalId principal, CredentialRef credential, ResourceScope resource, Operation operation,
        string provider, int port, int useLimit, string reason, DateTimeOffset at)
        => new(true, reason, at, AllowedGrant.Mint(principal, credential, resource, operation, provider, port, useLimit));

    public override string ToString() => $"{(Allowed ? "allow" : "deny")}: {Reason}";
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
    /// <summary>A stable name for this provider. A grant binds it, and a use through another provider is denied (A4).</summary>
    string Name { get; }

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

/// <summary>
/// Internal (A1): the store holds authority, so it is not part of the application surface. Issuing
/// takes the policy's <see cref="AllowedGrant"/>, never raw principal/credential/scope fields.
/// </summary>
internal interface IGrantStore
{
    Task<Grant> IssueAsync(
        AllowedGrant allowed,
        string audience,
        string nonce,
        TimeSpan lifetime,
        CancellationToken cancellationToken);

    /// <summary>
    /// Uses a grant, at most <see cref="Grant.UseLimit"/> times. Returns <see cref="GrantUseResult.Denied"/>
    /// and no grant when it is unknown, expired, revoked, used up, or when the principal, audience, provider,
    /// port or HTTP method do not match -- and only a matching use consumes it (F4, A4, A6). Throws if the audit write
    /// fails or may have happened; the use then counts (A2).
    /// </summary>
    Task<GrantUseOutcome> UseAsync(GrantId id, GrantUseRequest request, CancellationToken cancellationToken);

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

/// <summary>
/// Internal (A1): it takes a <see cref="Grant"/>, which is authority, so it cannot be public.
/// <see cref="HttpProtectedExecutor"/> implements it (A8, T4, T8); the broker calls it once per released
/// grant, with the idempotency key of the grant's execution record, and never calls it again for the
/// same grant (A10). The executor does not retry.
/// </summary>
internal interface IProtectedExecutor
{
    Task<ExecutionReceipt> ExecuteAsync(Grant grant, string idempotencyKey, CancellationToken cancellationToken);
}

public interface IAuditSink
{
    Task AppendAsync(AuditEvent auditEvent, CancellationToken cancellationToken);
}
