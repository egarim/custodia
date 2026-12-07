using System.Security.Cryptography;
using System.Text;

namespace Custodia.Core;

/// <summary>
/// An in-memory approval service (C08). An approval is bound to the principal, credential, resource
/// (scheme, host and path), HTTP method, operation, expiry instant and nonce that it was requested for,
/// is approved only on a separate authenticated channel by an approver that is neither the requester nor
/// already registered, is spent on its first successful consumption, and fails closed when the audit sink
/// cannot record the step.
///
/// Internal on purpose (A1): approval is authority, so it is not part of the application surface. The
/// class is in memory and is not a real approval channel; a real one is not built. Every string binding
/// is compared with <see cref="CryptographicOperations.FixedTimeEquals"/> rather than string equality,
/// so a mismatch does not reveal how much of a field matched.
/// </summary>
internal sealed class InMemoryApprovalService : IApprovalService
{
    private sealed class Entry
    {
        public Entry(ApprovalRequest request) => Request = request;

        public ApprovalRequest Request { get; }
        public bool Approved { get; set; }
        public bool Consumed { get; set; }
    }

    private readonly Dictionary<Guid, Entry> _approvals = new();
    private readonly List<string> _usedNonces = new();
    private readonly List<string> _approvers;
    private readonly object _gate = new();
    private readonly IClock _clock;
    private readonly IAuditSink _audit;

    internal InMemoryApprovalService(IClock clock, IAuditSink audit, IEnumerable<PrincipalId> approvers)
    {
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        _audit = audit ?? throw new ArgumentNullException(nameof(audit));
        ArgumentNullException.ThrowIfNull(approvers);
        _approvers = approvers.Select(a => a.Value).ToList();
    }

    /// <summary>
    /// Records a pending approval request. A missing or empty nonce is refused here, and the request
    /// expires at <see cref="IClock.UtcNow"/> plus <paramref name="lifetime"/>; the system clock is never
    /// read. If the audit write fails, no request is recorded (fail closed).
    /// </summary>
    public async Task<ApprovalRequest> RequestAsync(
        PrincipalId principal,
        CredentialRef credential,
        ResourceScope resource,
        Operation operation,
        string nonce,
        TimeSpan lifetime,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(principal.Value))
            throw new ArgumentException("an approval requires a principal", nameof(principal));
        if (string.IsNullOrWhiteSpace(credential.Value))
            throw new ArgumentException("an approval requires a credential reference", nameof(credential));
        if (resource is null)
            throw new ArgumentNullException(nameof(resource));
        if (string.IsNullOrWhiteSpace(resource.Scheme) || string.IsNullOrWhiteSpace(resource.Host)
            || string.IsNullOrWhiteSpace(resource.Path) || string.IsNullOrWhiteSpace(resource.Method))
            throw new ArgumentException("an approval requires a complete resource scope", nameof(resource));
        if (!Enum.IsDefined(operation))
            throw new ArgumentException("an approval requires a known operation", nameof(operation));
        if (string.IsNullOrWhiteSpace(nonce))
            throw new ArgumentException("an approval requires a nonce", nameof(nonce));
        if (lifetime <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(lifetime), "an approval must expire");
        if (lifetime > TimeSpan.FromHours(8))
            throw new ArgumentOutOfRangeException(nameof(lifetime), "an approval may not outlive eight hours");

        cancellationToken.ThrowIfCancellationRequested();

        var now = _clock.UtcNow;
        var request = new ApprovalRequest(
            Guid.NewGuid(), principal, credential, resource, operation, now.Add(lifetime), nonce);

        // Audit before the request becomes usable: if the sink throws, no approval request exists.
        await _audit.AppendAsync(new AuditEvent(
            Guid.NewGuid(), now, "approval.request", principal, credential, resource, "ok",
            $"approval={request.Id} operation={operation}"),
            cancellationToken).ConfigureAwait(false);

        lock (_gate) _approvals[request.Id] = new Entry(request);
        return request;
    }

    /// <summary>
    /// Approves a pending request on the separate approval channel. The nonce must match the request and
    /// must not have been used; the approver must be configured and must not be the requester; and the
    /// request must not have expired. A refused approval records nothing. If the audit write throws, the
    /// approval is not recorded and the exception propagates (fail closed).
    /// </summary>
    public async Task<bool> ApproveAsync(
        Guid requestId,
        PrincipalId approver,
        string nonce,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        ApprovalRequest? request = null;
        string? refusal;
        lock (_gate)
        {
            if (!_approvals.TryGetValue(requestId, out var entry))
            {
                refusal = "unknown approval request";
            }
            else
            {
                request = entry.Request;
                if (entry.Approved)
                {
                    refusal = "approval already granted";
                }
                else if (entry.Consumed)
                {
                    refusal = "approval already used";
                }
                else if (string.IsNullOrWhiteSpace(nonce) || !FixedEquals(request.Nonce, nonce))
                {
                    refusal = "wrong nonce";
                }
                else if (NonceAlreadyUsed(nonce))
                {
                    refusal = "nonce already used";
                }
                else if (string.IsNullOrWhiteSpace(approver.Value))
                {
                    refusal = "an approver is required";
                }
                else if (FixedEquals(approver.Value, request.Principal.Value))
                {
                    refusal = "an approver may not approve their own request";
                }
                else if (!IsConfiguredApprover(approver.Value))
                {
                    refusal = "approver is not authorised";
                }
                else if (_clock.UtcNow >= request.ExpiresAt)
                {
                    refusal = "approval expired";
                }
                else
                {
                    refusal = null;
                }
            }
        }

        if (refusal is not null)
        {
            await AuditAsync("approval.approve", request, "denied", refusal, cancellationToken).ConfigureAwait(false);
            return false;
        }

        // Audit first, then record. If the sink throws, nothing is approved (fail closed); if it wrote
        // and then threw, the log names an approval that never became usable, which is the safe direction.
        await AuditAsync(
            "approval.approve", request, "ok", $"approval={requestId} approver={approver.Value}",
            cancellationToken).ConfigureAwait(false);

        lock (_gate)
        {
            // A concurrent consumption or approval wins: never overwrite a spent approval.
            if (!_approvals.TryGetValue(requestId, out var entry) || entry.Request != request) return false;
            if (entry.Approved || entry.Consumed) return false;
            // A slow audit can let the request expire while it was being written: never return an
            // approval that is no longer usable (consumption re-checks expiry anyway).
            if (_clock.UtcNow >= entry.Request.ExpiresAt) return false;
            entry.Approved = true;
            return true;
        }
    }

    /// <summary>
    /// True while an approval has been granted, has not been consumed and has not expired. False for an
    /// unknown request, a pending request, a spent approval, or any request at or past its expiry.
    /// </summary>
    internal bool IsApproved(Guid requestId)
    {
        lock (_gate)
        {
            if (!_approvals.TryGetValue(requestId, out var entry)) return false;
            if (!entry.Approved || entry.Consumed) return false;
            return _clock.UtcNow < entry.Request.ExpiresAt;
        }
    }

    /// <summary>
    /// Consumes an approved request exactly once, for exactly the principal, credential, resource, HTTP
    /// method, operation and nonce it was bound to. A mismatch, a used nonce, a pending or spent approval,
    /// or an expired approval returns false and consumes nothing, so the original request still succeeds.
    /// A successful consumption is recorded before the audit write: if that write throws, the approval
    /// stays spent, <see cref="IsApproved"/> returns false, the caller gets the exception and nothing is
    /// released (fail closed).
    /// </summary>
    internal async Task<bool> ConsumeAsync(
        Guid requestId,
        PrincipalId principal,
        CredentialRef credential,
        ResourceScope resource,
        Operation operation,
        string nonce,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        ApprovalRequest? request = null;
        bool spent;
        string? refusal;
        lock (_gate)
        {
            if (!_approvals.TryGetValue(requestId, out var entry))
            {
                refusal = "unknown approval request";
                spent = false;
            }
            else
            {
                request = entry.Request;
                if (entry.Consumed)
                {
                    refusal = "approval already used";
                    spent = false;
                }
                else if (!entry.Approved)
                {
                    refusal = "approval not granted";
                    spent = false;
                }
                else if (_clock.UtcNow >= request.ExpiresAt)
                {
                    refusal = "approval expired";
                    spent = false;
                }
                else if (string.IsNullOrWhiteSpace(nonce))
                {
                    refusal = "a nonce is required";
                    spent = false;
                }
                else if (NonceAlreadyUsed(nonce))
                {
                    refusal = "nonce already used";
                    spent = false;
                }
                else if (resource is null
                    || !FixedEquals(request.Nonce, nonce)
                    || !FixedEquals(request.Principal.Value, principal.Value)
                    || !FixedEquals(request.Credential.Value, credential.Value)
                    || !ResourceMatches(request.Resource, resource)
                    || request.Operation != operation)
                {
                    refusal = "approval binding mismatch";
                    spent = false;
                }
                else
                {
                    // Spend it before the audit: once the write may have happened the approval can never
                    // be released again, and the nonce is burned for every future request.
                    entry.Consumed = true;
                    if (!NonceAlreadyUsed(nonce)) _usedNonces.Add(nonce);
                    refusal = null;
                    spent = true;
                }
            }
        }

        if (!spent)
        {
            await AuditAsync("approval.consume", request, "denied", refusal, cancellationToken).ConfigureAwait(false);
            return false;
        }

        await AuditAsync(
            "approval.consume", request, "ok", $"approval={requestId} consumed",
            cancellationToken).ConfigureAwait(false);
        return true;
    }

    private Task AuditAsync(string kind, ApprovalRequest? request, string outcome, string? detail, CancellationToken cancellationToken)
        => _audit.AppendAsync(new AuditEvent(
            Guid.NewGuid(), _clock.UtcNow, kind, request?.Principal, request?.Credential, request?.Resource,
            outcome, detail), cancellationToken);

    /// <summary>A nonce is spent for every request once any approval that carried it is consumed.</summary>
    private bool NonceAlreadyUsed(string nonce)
        => _usedNonces.Any(used => FixedEquals(used, nonce));

    private bool IsConfiguredApprover(string principal)
        => _approvers.Any(approver => FixedEquals(approver, principal));

    private static bool ResourceMatches(ResourceScope expected, ResourceScope candidate)
        => FixedEquals(expected.Scheme, candidate.Scheme)
            && FixedEquals(expected.Host, candidate.Host)
            && FixedEquals(expected.Path, candidate.Path)
            && FixedEquals(expected.Method, candidate.Method);

    /// <summary>
    /// Constant-time string comparison. Lengths still differ in public, but for equal-length values the
    /// content is compared without an early exit, so a mismatch does not say which byte differed.
    /// </summary>
    private static bool FixedEquals(string? left, string? right)
    {
        if (left is null || right is null) return left is null && right is null;
        return CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(left), Encoding.UTF8.GetBytes(right));
    }
}
