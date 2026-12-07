namespace Custodia.Core;

/// <summary>
/// Deny by default. A credential is usable only for a resource that is already allowlisted, over HTTPS,
/// with a method the policy knows, **and only by the principal that enrolled the credential** (F2), and
/// the decision names why -- an allow with no reason is as suspicious as a deny with none.
///
/// An allow binds the provider that holds the credential, the effective port (443: only HTTPS on its
/// default port is allowed) and a use limit of one (A4, REQ-3). A grant is good for nothing wider.
///
/// Every path check goes through <see cref="PathMatcher"/> (A7): the path must be canonical, and when
/// per-credential path allowlists are configured it must match one of the credential's paths exactly.
/// </summary>
public sealed class DenyByDefaultPolicy : IPolicyEvaluator
{
    private static readonly HashSet<string> AllowedMethods = new(StringComparer.OrdinalIgnoreCase) { "GET", "POST" };

    private readonly HashSet<string> _allowedHosts;
    private readonly IClock _clock;
    private readonly Func<CredentialRef, PrincipalId?> _ownerOf;
    private readonly string _provider;
    private readonly Dictionary<CredentialRef, string[]>? _pathAllowlists;

    /// <summary>The only port the policy allows: HTTPS on its default port (R2). A grant binds it.</summary>
    public const int HttpsPort = 443;

    /// <summary>
    /// The credentials come from <paramref name="provider"/>, and every grant binds its name.
    /// <paramref name="pathAllowlists"/>, when given, maps each credential to the exact paths it may reach (A7);
    /// a credential missing from it is denied every path. When it is null, only the canonical-path check applies.
    /// </summary>
    public DenyByDefaultPolicy(
        IEnumerable<string> allowedHosts, IClock clock, ICredentialProvider provider,
        IReadOnlyDictionary<CredentialRef, IReadOnlyCollection<string>>? pathAllowlists = null)
        : this(allowedHosts, clock, (provider ?? throw new ArgumentNullException(nameof(provider))).OwnerOf, provider.Name, pathAllowlists)
    {
    }

    /// <summary>
    /// <paramref name="provider"/> names the credential provider behind <paramref name="ownerOf"/>. When it
    /// is omitted, <paramref name="ownerOf"/> must be a provider's own <see cref="ICredentialProvider.OwnerOf"/>
    /// and its name is used; otherwise the constructor throws rather than bind a grant to no provider (A5).
    /// Every path in <paramref name="pathAllowlists"/> must be canonical (<see cref="PathMatcher.IsCanonical"/>),
    /// or the constructor throws rather than hold an entry that could never match or match too much.
    /// </summary>
    public DenyByDefaultPolicy(
        IEnumerable<string> allowedHosts, IClock clock, Func<CredentialRef, PrincipalId?> ownerOf, string? provider = null,
        IReadOnlyDictionary<CredentialRef, IReadOnlyCollection<string>>? pathAllowlists = null)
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

        if (pathAllowlists is not null)
        {
            _pathAllowlists = new Dictionary<CredentialRef, string[]>();
            foreach (var (credential, paths) in pathAllowlists)
            {
                if (string.IsNullOrWhiteSpace(credential.Value))
                    throw new ArgumentException("a path allowlist must name its credential", nameof(pathAllowlists));
                ArgumentNullException.ThrowIfNull(paths, nameof(pathAllowlists));
                foreach (var path in paths)
                {
                    if (!PathMatcher.IsCanonical(path))
                        throw new ArgumentException($"allowlisted path '{path}' is not canonical", nameof(pathAllowlists));
                }
                // A copy: a caller that keeps the collection cannot widen the policy afterwards.
                _pathAllowlists[credential] = paths.ToArray();
            }
        }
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
        // C13: a host is a DNS name. An IP literal (any form IPAddress accepts, bracketed or not) is denied even
        // if allowlisted: it names an address directly, so it skips the name the allowlist is about.
        if (IsIpLiteral(resource.Host))
            return PolicyDecision.Deny("an IP address is not permitted as a host", now);
        if (!_allowedHosts.Contains(resource.Host.ToLowerInvariant()))
            return PolicyDecision.Deny($"host '{resource.Host}' is not allowlisted", now);
        if (!AllowedMethods.Contains(resource.Method))
            return PolicyDecision.Deny($"method '{resource.Method}' is not permitted", now);

        // A path is a path, and there is one matcher (A7). It refuses `//host` (F1), traversal, encodings,
        // queries and fragments, so the grant binds exactly the canonical path that was evaluated.
        var pathProblem = PathMatcher.Problem(resource.Path);
        if (pathProblem is not null) return PolicyDecision.Deny(pathProblem, now);

        // The credential must belong to the principal asking for it (F2). Without this, holding any
        // reference is enough to spend someone else's secret.
        var owner = _ownerOf(credential);
        if (owner is null) return PolicyDecision.Deny("unknown credential reference", now);
        if (owner.Value != principal) return PolicyDecision.Deny("credential is not owned by this principal", now);

        // A7: with path allowlists configured, a credential reaches only the paths listed for it, and a
        // credential with no list reaches none. Checked after ownership, so a non-owner learns nothing.
        if (_pathAllowlists is not null)
        {
            if (!_pathAllowlists.TryGetValue(credential, out var allowedPaths))
                return PolicyDecision.Deny("credential has no path allowlist", now);
            if (!PathMatcher.IsAllowed(resource.Path, allowedPaths))
                return PolicyDecision.Deny($"path '{resource.Path}' is not allowlisted for this credential", now);
        }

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

    private static bool IsIpLiteral(string host)
    {
        var trimmed = host.Trim();
        if (trimmed.StartsWith('[') || trimmed.EndsWith(']')) return true;
        return System.Net.IPAddress.TryParse(trimmed, out _)
            || Uri.CheckHostName(trimmed) is UriHostNameType.IPv4 or UriHostNameType.IPv6;
    }
}
