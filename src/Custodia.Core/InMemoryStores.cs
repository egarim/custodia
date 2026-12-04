namespace Custodia.Core;

public sealed class FakeClock : IClock
{
    private DateTimeOffset _now = new(2030, 1, 1, 0, 0, 0, TimeSpan.Zero);

    public DateTimeOffset UtcNow => _now;

    public void Advance(TimeSpan by) => _now = _now.Add(by);
}

public sealed class InMemoryAuditSink : IAuditSink
{
    private readonly List<AuditEvent> _events = new();

    /// <summary>When set, appending throws: a caller must fail closed if it cannot record what it did.</summary>
    public bool FailClosed { get; set; }

    public IReadOnlyList<AuditEvent> Events
    {
        get { lock (_events) return _events.ToArray(); }
    }

    public Task AppendAsync(AuditEvent auditEvent, CancellationToken cancellationToken)
    {
        if (FailClosed) throw new InvalidOperationException("audit sink unavailable");
        lock (_events) _events.Add(auditEvent);
        return Task.CompletedTask;
    }
}

/// <summary>
/// Grants are redeemed exactly once, atomically, and only by a matching redemption (F4), through the
/// states of decision 0002: Available → Reserved → Committed, plus Revoked and Expired. Committed,
/// Revoked and Expired are terminal.
///
/// A2: the previous version consumed, audited, and restored the grant on <em>any</em> audit exception.
/// A sink that writes the record and then throws (an acknowledgement lost) therefore un-spent a grant the
/// audit already called redeemed, and a second redemption succeeded. <see cref="IAuditSink"/> cannot say
/// whether a failed write happened, so once the audit call has started the grant is never released: an
/// audit failure commits it and the caller gets the exception (fail closed). The only rollback is
/// Reserved → Available, before the audit is attempted, and only for the matching reservation id.
///
/// Internal (A1): the store holds authority. It issues only from a policy <see cref="AllowedGrant"/>.
/// </summary>
internal sealed class InMemoryGrantStore : IGrantStore
{
    private sealed class Entry
    {
        public Entry(Grant grant) => Grant = grant;

        public Grant Grant { get; }
        public GrantState State { get; set; } = GrantState.Available;

        /// <summary>Set while Reserved. A Guid never repeats, so a stale holder cannot release a newer reservation.</summary>
        public Guid? ReservationId { get; set; }
    }

    private readonly Dictionary<Guid, Entry> _grants = new();
    private readonly IClock _clock;
    private readonly IAuditSink _audit;

    public InMemoryGrantStore(IClock clock, IAuditSink audit)
    {
        _clock = clock;
        _audit = audit;
    }

    public async Task<Grant> IssueAsync(
        AllowedGrant allowed,
        string audience,
        string nonce,
        TimeSpan lifetime,
        CancellationToken cancellationToken)
    {
        // A1: the capability is checked again here, because one built by reflection never went through Mint.
        ArgumentNullException.ThrowIfNull(allowed);
        allowed.EnsureBound();
        if (lifetime <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(lifetime), "a grant must expire");
        if (lifetime > TimeSpan.FromHours(8)) throw new ArgumentOutOfRangeException(nameof(lifetime), "a grant may not outlive eight hours");
        if (string.IsNullOrWhiteSpace(audience)) throw new ArgumentException("audience is required", nameof(audience));
        if (string.IsNullOrWhiteSpace(nonce)) throw new ArgumentException("nonce is required", nameof(nonce));
        cancellationToken.ThrowIfCancellationRequested();

        var now = _clock.UtcNow;
        var grant = Grant.Issue(allowed, now, now.Add(lifetime), audience, nonce);

        // Audit first, then make the grant redeemable. If the audit throws, no grant exists (R1); if it
        // wrote and then threw, the log names a grant that never became usable -- the safe direction.
        await _audit.AppendAsync(new AuditEvent(
            Guid.NewGuid(), now, "grant.issue", grant.Principal, grant.Credential, grant.Resource, "ok",
            $"grant={grant.Id.Value} audience={audience} method={grant.Method}"),
            cancellationToken).ConfigureAwait(false);

        lock (_grants) _grants[grant.Id.Value] = new Entry(grant);
        return grant;
    }

    public async Task<Grant?> RedeemAsync(GrantId id, PrincipalId principal, string audience, string method, CancellationToken cancellationToken)
    {
        // Cancellation is honoured after the reservation, below, through the one legal rollback.
        Grant? grant = null;
        string? refusal = null;
        var reservation = Guid.Empty;

        // Validate and reserve in one lock section: the window between checking and taking the grant is
        // where double-redemption lives. A wrong principal, audience or method changes nothing (F4).
        lock (_grants)
        {
            if (!_grants.TryGetValue(id.Value, out var entry))
            {
                refusal = "unknown grant";
            }
            else
            {
                grant = entry.Grant;
                if (grant.Principal != principal || !string.Equals(grant.Audience, audience, StringComparison.Ordinal))
                {
                    refusal = "wrong principal or audience";
                }
                else if (!string.Equals(grant.Method, method, StringComparison.Ordinal))
                {
                    // A6: a grant is bound to the HTTP method the policy evaluated. Exact, ordinal equality:
                    // no case folding, no "POST implies GET". A mismatch changes nothing (F4).
                    refusal = "wrong method";
                }
                else if (entry.State == GrantState.Available && grant.ExpiresAt <= _clock.UtcNow)
                {
                    entry.State = GrantState.Expired;
                    refusal = "expired";
                }
                else if (entry.State != GrantState.Available)
                {
                    refusal = entry.State == GrantState.Committed ? "already redeemed" : $"grant is {entry.State}";
                }
                else
                {
                    reservation = Guid.NewGuid();
                    entry.State = GrantState.Reserved;
                    entry.ReservationId = reservation;
                }
            }
        }

        if (refusal is not null)
        {
            cancellationToken.ThrowIfCancellationRequested();
            // Unknown ids are recorded too: a run of them is a probe (F4).
            await _audit.AppendAsync(new AuditEvent(
                Guid.NewGuid(), _clock.UtcNow, "grant.redeem", principal, grant?.Credential, grant?.Resource, "denied", refusal),
                cancellationToken).ConfigureAwait(false);
            return null;
        }

        // Nothing has been written yet, so a cancellation here may still release the reservation
        // (Reserved → Available, matching reservation id). After this point it never can.
        if (cancellationToken.IsCancellationRequested)
        {
            Release(id, reservation);
            cancellationToken.ThrowIfCancellationRequested();
        }

        try
        {
            await _audit.AppendAsync(new AuditEvent(
                Guid.NewGuid(), _clock.UtcNow, "grant.redeem", grant!.Principal, grant.Credential, grant.Resource,
                "ok", $"grant={id.Value} redeemed"),
                cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            // A2 / decision 0002 scenario 2: the record may exist even though the call threw. Never release
            // a grant the audit may already call redeemed. Commit it and fail closed: the caller gets the
            // error and does not get the grant, and the grant stays spent.
            Commit(id, reservation);
            throw;
        }

        // A revocation that landed while the audit was pending wins: the grant is terminal and not returned.
        return Commit(id, reservation) ? grant : null;
    }

    public async Task RevokeAsync(GrantId id, CancellationToken cancellationToken)
    {
        Grant? grant = null;
        string outcome;
        string? detail = null;
        lock (_grants)
        {
            if (!_grants.TryGetValue(id.Value, out var entry))
            {
                outcome = "denied";
                detail = "unknown grant";
            }
            else
            {
                grant = entry.Grant;
                if (entry.State is GrantState.Available or GrantState.Reserved)
                {
                    entry.State = GrantState.Revoked;
                    entry.ReservationId = null;
                    outcome = "ok";
                }
                else
                {
                    // Terminal states have no outgoing transition (0002): revoking a spent grant changes nothing.
                    outcome = "noop";
                    detail = $"grant is {entry.State}";
                }
            }
        }

        // The revocation already took effect; an audit failure propagates but never un-revokes.
        await _audit.AppendAsync(new AuditEvent(
            Guid.NewGuid(), _clock.UtcNow, "grant.revoke", grant?.Principal, grant?.Credential, grant?.Resource, outcome, detail),
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Reserved → Committed, only for the reservation that holds it.</summary>
    private bool Commit(GrantId id, Guid reservation)
    {
        lock (_grants)
        {
            if (!_grants.TryGetValue(id.Value, out var entry)) return false;
            if (entry.State != GrantState.Reserved || entry.ReservationId != reservation) return false;
            entry.State = GrantState.Committed;
            entry.ReservationId = null;
            return true;
        }
    }

    /// <summary>
    /// Reserved → Available: only while still Reserved, only for the matching reservation id, and never
    /// back to life -- a grant that expired meanwhile goes to Expired instead (0002 release rules 1–3).
    /// </summary>
    private void Release(GrantId id, Guid reservation)
    {
        lock (_grants)
        {
            if (!_grants.TryGetValue(id.Value, out var entry)) return;
            if (entry.State != GrantState.Reserved || entry.ReservationId != reservation) return;
            entry.State = entry.Grant.ExpiresAt <= _clock.UtcNow ? GrantState.Expired : GrantState.Available;
            entry.ReservationId = null;
        }
    }

    public int Count
    {
        get { lock (_grants) return _grants.Count; }
    }

    public GrantState? StateOf(GrantId id)
    {
        lock (_grants) return _grants.TryGetValue(id.Value, out var entry) ? entry.State : null;
    }
}
