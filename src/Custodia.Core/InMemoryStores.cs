using System.Collections.Concurrent;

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
/// Grants are redeemed exactly once, atomically, and only by a matching redemption (F4).
///
/// The first version consumed before validating, so a wrong-audience call burned the grant, an audit
/// outage burned it and then threw, and a cancelled call still consumed it. Validation now happens
/// first; the consume is still a single lock section, because the window between checking and consuming
/// is where double-redemption lives.
/// </summary>
public sealed class InMemoryGrantStore : IGrantStore
{
    private sealed record Entry(Grant Grant, bool Redeemed);

    private readonly Dictionary<Guid, Entry> _grants = new();
    private readonly IClock _clock;
    private readonly IAuditSink _audit;

    public InMemoryGrantStore(IClock clock, IAuditSink audit)
    {
        _clock = clock;
        _audit = audit;
    }

    public async Task<Grant> IssueAsync(
        PrincipalId principal,
        CredentialRef credential,
        ResourceScope resource,
        Operation operation,
        string audience,
        string nonce,
        TimeSpan lifetime,
        CancellationToken cancellationToken)
    {
        if (lifetime <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(lifetime), "a grant must expire");
        if (lifetime > TimeSpan.FromHours(8)) throw new ArgumentOutOfRangeException(nameof(lifetime), "a grant may not outlive eight hours");
        if (string.IsNullOrWhiteSpace(audience)) throw new ArgumentException("audience is required", nameof(audience));
        if (string.IsNullOrWhiteSpace(nonce)) throw new ArgumentException("nonce is required", nameof(nonce));
        cancellationToken.ThrowIfCancellationRequested();

        var grant = new Grant(
            new GrantId(Guid.NewGuid()), principal, credential, resource, operation,
            _clock.UtcNow, _clock.UtcNow.Add(lifetime), audience, nonce);

        lock (_grants) _grants[grant.Id.Value] = new Entry(grant, false);

        try
        {
            await _audit.AppendAsync(new AuditEvent(
                Guid.NewGuid(), _clock.UtcNow, "grant.issue", principal, credential, resource, "ok", $"audience={audience}"),
                cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            // R1: no audit record means no grant. Leaving one behind is a live authority nothing recorded.
            lock (_grants) _grants.Remove(grant.Id.Value);
            throw;
        }
        return grant;
    }

    public async Task<Grant?> RedeemAsync(GrantId id, PrincipalId principal, string audience, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        Grant? known;
        lock (_grants) known = _grants.TryGetValue(id.Value, out var entry) ? entry.Grant : null;

        if (known is null)
        {
            // An unknown id is worth recording: a run of them is a probe, and the first version audited
            // nothing at all for them (F4).
            await _audit.AppendAsync(new AuditEvent(
                Guid.NewGuid(), _clock.UtcNow, "grant.redeem", principal, null, null, "denied", "unknown grant"),
                cancellationToken).ConfigureAwait(false);
            return null;
        }

        // Validate before consuming: a wrong audience or a late redemption must not destroy the grant.
        var valid = known.Principal == principal
                    && string.Equals(known.Audience, audience, StringComparison.Ordinal)
                    && known.ExpiresAt > _clock.UtcNow;

        if (!valid)
        {
            await _audit.AppendAsync(new AuditEvent(
                Guid.NewGuid(), _clock.UtcNow, "grant.redeem", principal, known.Credential, known.Resource,
                "denied", "wrong principal, audience or expired"),
                cancellationToken).ConfigureAwait(false);
            return null;
        }

        var consumed = false;
        lock (_grants)
        {
            // Re-read under the lock: another caller may have won between validation and here.
            if (_grants.TryGetValue(id.Value, out var entry) && !entry.Redeemed)
            {
                _grants[id.Value] = entry with { Redeemed = true };
                consumed = true;
            }
        }

        try
        {
            await _audit.AppendAsync(new AuditEvent(
                Guid.NewGuid(), _clock.UtcNow, "grant.redeem", known.Principal, known.Credential, known.Resource,
                consumed ? "ok" : "denied", consumed ? "redeemed" : "already redeemed"),
                cancellationToken).ConfigureAwait(false);
        }
        catch when (consumed)
        {
            // R1: the audit is the record of the redemption. If it cannot be written, the redemption
            // did not happen -- restore the grant so the caller is not left having spent it on an
            // operation that was never recorded, and rethrow so the caller fails closed.
            lock (_grants)
            {
                if (_grants.TryGetValue(id.Value, out var entry)) _grants[id.Value] = entry with { Redeemed = false };
            }
            throw;
        }

        return consumed ? known : null;
    }

    public async Task RevokeAsync(GrantId id, CancellationToken cancellationToken)
    {
        Grant? grant = null;
        lock (_grants)
        {
            if (_grants.TryGetValue(id.Value, out var entry)) grant = entry.Grant;
            _grants.Remove(id.Value);
        }

        await _audit.AppendAsync(new AuditEvent(
            Guid.NewGuid(), _clock.UtcNow, "grant.revoke", grant?.Principal, grant?.Credential, grant?.Resource, "ok", null),
            cancellationToken).ConfigureAwait(false);
    }

    public int Count
    {
        get { lock (_grants) return _grants.Count; }
    }
}
