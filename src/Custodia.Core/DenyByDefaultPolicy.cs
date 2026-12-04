namespace Custodia.Core;

/// <summary>
/// Deny by default. A credential is usable only for a resource that is already allowlisted, over HTTPS,
/// with a method the policy knows, **and only by the principal that enrolled the credential** (F2), and
/// the decision names why -- an allow with no reason is as suspicious as a deny with none.
///
/// An allow binds the provider that holds the credential, the effective port (443: only HTTPS on its
/// default port is allowed) and a use limit of one (A4, REQ-3). A grant is good for nothing wider.
/// </summary>
public sealed class DenyByDefaultPolicy : IPolicyEvaluator
{
    private static readonly HashSet<string> AllowedMethods = new(StringComparer.OrdinalIgnoreCase) { "GET", "POST" };

    private readonly HashSet<string> _allowedHosts;
    private readonly IClock _clock;
    private readonly Func<CredentialRef, PrincipalId?> _ownerOf;
    private readonly string _provider;

    /// <summary>The only port the policy allows: HTTPS on its default port (R2). A grant binds it.</summary>
    public const int HttpsPort = 443;

    /// <summary>The credentials come from <paramref name="provider"/>, and every grant binds its name.</summary>
    public DenyByDefaultPolicy(IEnumerable<string> allowedHosts, IClock clock, ICredentialProvider provider)
        : this(allowedHosts, clock, (provider ?? throw new ArgumentNullException(nameof(provider))).OwnerOf, provider.Name)
    {
    }

    /// <summary>
    /// <paramref name="provider"/> names the credential provider behind <paramref name="ownerOf"/>. When it
    /// is omitted, <paramref name="ownerOf"/> must be a provider's own <see cref="ICredentialProvider.OwnerOf"/>
    /// and its name is used; otherwise the constructor throws rather than bind a grant to no provider (A5).
    /// </summary>
    public DenyByDefaultPolicy(
        IEnumerable<string> allowedHosts, IClock clock, Func<CredentialRef, PrincipalId?> ownerOf, string? provider = null)
    {
        ArgumentNullException.ThrowIfNull(allowedHosts);
        ArgumentNullException.ThrowIfNull(clock);
        ArgumentNullException.ThrowIfNull(ownerOf);
        provider ??= (ownerOf.Target as ICredentialProvider)?.Name;
        if (string.IsNullOrWhiteSpace(provider))
            throw new ArgumentException("the policy must know which credential provider a grant binds", nameof(provider));

        _allowedHosts = new HashSet<string>(allowedHosts.Select(host => host.Trim().ToLowerInvariant()), StringComparer.Ordinal);
        _clock = clock;
        _ownerOf = ownerOf;
        _provider = provider;
    }

    public PolicyDecision Evaluate(PrincipalId principal, CredentialRef credential, ResourceScope resource, Operation operation)
    {
        var now = _clock.UtcNow;

        // Every check below is a reason to say no; the allow is the last line, so nothing falls through.
        if (string.IsNullOrWhiteSpace(principal.Value)) return PolicyDecision.Deny("no principal", now);
        if (string.IsNullOrWhiteSpace(credential.Value)) return PolicyDecision.Deny("no credential reference", now);
        if (resource is null) return PolicyDecision.Deny("no resource", now);
        if (string.IsNullOrWhiteSpace(resource.Scheme) || string.IsNullOrWhiteSpace(resource.Host)
            || string.IsNullOrWhiteSpace(resource.Path) || string.IsNullOrWhiteSpace(resource.Method))
            return PolicyDecision.Deny("incomplete resource scope", now);

        if (!string.Equals(resource.Scheme, "https", StringComparison.OrdinalIgnoreCase))
            return PolicyDecision.Deny($"scheme '{resource.Scheme}' is not permitted", now);
        if (!_allowedHosts.Contains(resource.Host.ToLowerInvariant()))
            return PolicyDecision.Deny($"host '{resource.Host}' is not allowlisted", now);
        if (!AllowedMethods.Contains(resource.Method))
            return PolicyDecision.Deny($"method '{resource.Method}' is not permitted", now);

        // A path is a path. `//host` is how a relative reference escapes to another authority (F1), so it
        // is refused here even though Parse already cannot produce one.
        if (!resource.Path.StartsWith('/')) return PolicyDecision.Deny("path must be absolute", now);
        if (resource.Path.StartsWith("//", StringComparison.Ordinal))
            return PolicyDecision.Deny("a path must not begin with two slashes", now);
        if (resource.Path.Contains("..", StringComparison.Ordinal))
            return PolicyDecision.Deny("path traversal is not permitted", now);
        if (resource.Path.Contains('%', StringComparison.Ordinal) || resource.Path.Contains('\\', StringComparison.Ordinal))
            return PolicyDecision.Deny("path must be canonical and unencoded", now);
        if (resource.Path.Contains('?', StringComparison.Ordinal) || resource.Path.Contains('#', StringComparison.Ordinal))
            return PolicyDecision.Deny("a path must not carry a query or fragment", now);

        // The credential must belong to the principal asking for it (F2). Without this, holding any
        // reference is enough to spend someone else's secret.
        var owner = _ownerOf(credential);
        if (owner is null) return PolicyDecision.Deny("unknown credential reference", now);
        if (owner.Value != principal) return PolicyDecision.Deny("credential is not owned by this principal", now);

        return operation switch
        {
            Operation.Read or Operation.Write or Operation.Execute =>
                // The allow carries exactly the dimensions evaluated here; the store issues those, nothing else.
                PolicyDecision.Allow(
                    principal, credential, resource, operation, _provider, HttpsPort, AllowedGrant.MaxUseLimit,
                    $"{operation} on an allowlisted resource", now),
            Operation.Approve => PolicyDecision.Deny("approval is not delegated through this policy", now),
            _ => PolicyDecision.Deny($"unknown operation '{operation}'", now),
        };
    }
}
