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
/// Grants are redeemed exactly once, atomically. The concurrency test (C06) is the reason this is a
/// dictionary plus a lock rather than a read-then-write: the window between checking and consuming is
/// where double-redemption lives.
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
        if (string.IsNullOrWhiteSpace(audience)) throw new ArgumentException("audience is required", nameof(audience));
        if (string.IsNullOrWhiteSpace(nonce)) throw new ArgumentException("nonce is required", nameof(nonce));

        var grant = new Grant(
            new GrantId(Guid.NewGuid()), principal, credential, resource, operation,
            _clock.UtcNow, _clock.UtcNow.Add(lifetime), audience, nonce);

        lock (_grants) _grants[grant.Id.Value] = new Entry(grant, false);

        await _audit.AppendAsync(new AuditEvent(
            Guid.NewGuid(), _clock.UtcNow, "grant.issue", principal, credential, resource, "ok", $"audience={audience}"),
            cancellationToken).ConfigureAwait(false);
        return grant;
    }

    public async Task<Grant?> RedeemAsync(GrantId id, PrincipalId principal, string audience, CancellationToken cancellationToken)
    {
        Entry? entry;
        lock (_grants)
        {
            if (!_grants.TryGetValue(id.Value, out entry) || entry.Redeemed) return null;
            // Consume before any await: the lock is the atomicity, and awaiting inside it would make
            // the exclusion imaginary.
            _grants[id.Value] = entry with { Redeemed = true };
        }

        var grant = entry.Grant;
        var ok = grant.Principal == principal
                 && string.Equals(grant.Audience, audience, StringComparison.Ordinal)
                 && grant.ExpiresAt > _clock.UtcNow;

        await _audit.AppendAsync(new AuditEvent(
            Guid.NewGuid(), _clock.UtcNow, "grant.redeem", principal, grant.Credential, grant.Resource,
            ok ? "ok" : "denied",
            ok ? "redeemed" : "wrong principal, audience or expired"),
            cancellationToken).ConfigureAwait(false);

        if (!ok) return null;
        return grant;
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
