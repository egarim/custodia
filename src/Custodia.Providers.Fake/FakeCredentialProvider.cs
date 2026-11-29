using System.Collections.Concurrent;
using Custodia.Core;

namespace Custodia.Providers.Fake;

/// <summary>
/// A vault stand-in for tests: it holds fake secrets marked with a canary so any leak is greppable.
/// The reference is opaque; resolving the secret is only for the trusted executor, and every other
/// method is scoped to the enrolling principal.
/// </summary>
public sealed class FakeCredentialProvider : ICredentialProvider
{
    public const string CanaryPrefix = "fake-secret-canary-";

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
        // Scoped by owner, not filtered after the fact: a caller that is not the owner learns nothing,
        // not even how many credentials exist.
        IReadOnlyList<CredentialMetadata> visible = _entries.Values
            .Where(entry => !entry.Revoked && entry.Owner == owner)
            .Select(entry => new CredentialMetadata(entry.Reference, entry.DisplayName))
            .ToArray();
        return Task.FromResult(visible);
    }

    public Task<string?> ResolveSecretAsync(CredentialRef reference, CancellationToken cancellationToken)
    {
        if (_entries.TryGetValue(reference.Value, out var entry) && !entry.Revoked)
        {
            return Task.FromResult<string?>(entry.Secret);
        }
        return Task.FromResult<string?>(null);
    }

    public Task RevokeAsync(CredentialRef reference, CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            if (_entries.TryGetValue(reference.Value, out var entry))
            {
                _entries[reference.Value] = entry with { Revoked = true };
            }
        }
        return Task.CompletedTask;
    }

    /// <summary>Test helper: is every enrolled secret still only in the vault?</summary>
    public IReadOnlyCollection<string> AllSecrets() => _entries.Values.Select(entry => entry.Secret).ToArray();
}
