using System.Collections.Concurrent;
using Custodia.Core;

namespace Custodia.Providers.Fake;

/// <summary>
/// A vault stand-in for tests: it holds fake secrets marked with a canary so any leak is greppable.
///
/// Resolving a secret now requires the principal as well as the reference (F5): a reference is a name,
/// not a capability, and the previous signature made anyone who held one able to read the secret.
/// </summary>
public sealed class FakeCredentialProvider : ICredentialProvider
{
    public const string CanaryPrefix = "fake-secret-canary-";

    /// <summary>The provider name a grant over one of these credentials binds (A4).</summary>
    public const string ProviderName = "fake";

    public string Name => ProviderName;

    private sealed record Entry(CredentialRef Reference, PrincipalId Owner, string DisplayName, string Secret, bool Revoked);

    private readonly ConcurrentDictionary<string, Entry> _entries = new(StringComparer.Ordinal);
    private readonly object _gate = new();

    public Task<CredentialRef> EnrollAsync(PrincipalId owner, string displayName, string secret, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(owner.Value)) throw new ArgumentException("owner is required", nameof(owner));
        if (string.IsNullOrWhiteSpace(secret)) throw new ArgumentException("a secret is required", nameof(secret));
        if (string.IsNullOrWhiteSpace(displayName)) throw new ArgumentException("a display name is required", nameof(displayName));

        var reference = new CredentialRef($"cred-{Guid.NewGuid():N}");
        _entries[reference.Value] = new Entry(reference, owner, displayName, secret, false);
        return Task.FromResult(reference);
    }

    public Task<IReadOnlyList<CredentialMetadata>> ListAsync(PrincipalId owner, CancellationToken cancellationToken)
    {
        // Scoped by owner before anything is materialised: a caller that is not the owner learns
        // nothing, not even how many credentials exist.
        IReadOnlyList<CredentialMetadata> visible = _entries.Values
            .Where(entry => !entry.Revoked && entry.Owner == owner)
            .Select(entry => new CredentialMetadata(entry.Reference, entry.DisplayName))
            .ToArray();
        return Task.FromResult(visible);
    }

    public Task<string?> ResolveSecretAsync(CredentialRef reference, PrincipalId principal, CancellationToken cancellationToken)
    {
        if (!_entries.TryGetValue(reference.Value, out var entry) || entry.Revoked) return Task.FromResult<string?>(null);
        if (entry.Owner != principal) return Task.FromResult<string?>(null);
        return Task.FromResult<string?>(entry.Secret);
    }

    public Task RevokeAsync(CredentialRef reference, PrincipalId principal, CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            // Revoking someone else's credential is not a no-op with a quiet success: it is refused.
            if (!_entries.TryGetValue(reference.Value, out var entry)) throw new InvalidOperationException("unknown credential");
            if (entry.Owner != principal) throw new UnauthorizedAccessException("credential is not owned by this principal");
            _entries[reference.Value] = entry with { Revoked = true };
        }
        return Task.CompletedTask;
    }

    public PrincipalId? OwnerOf(CredentialRef reference)
    {
        if (_entries.TryGetValue(reference.Value, out var entry) && !entry.Revoked) return entry.Owner;
        return null;
    }

    /// <summary>Test helper: not part of the provider contract, which is why it is internal.</summary>
    internal IReadOnlyCollection<string> AllSecrets() => _entries.Values.Select(entry => entry.Secret).ToArray();
}
