namespace Custodia.Core;

/// <summary>
/// Deny by default. A credential is usable only for a resource that is already allowlisted, over HTTPS,
/// with a method the policy knows, and the decision names why -- an allow with no reason is as
/// suspicious as a deny with none.
/// </summary>
public sealed class DenyByDefaultPolicy : IPolicyEvaluator
{
    private static readonly HashSet<string> AllowedMethods = new(StringComparer.OrdinalIgnoreCase) { "GET", "POST" };

    private readonly HashSet<string> _allowedHosts;
    private readonly IClock _clock;

    public DenyByDefaultPolicy(IEnumerable<string> allowedHosts, IClock clock)
    {
        _allowedHosts = new HashSet<string>(allowedHosts.Select(host => host.Trim().ToLowerInvariant()), StringComparer.Ordinal);
        _clock = clock;
    }

    public PolicyDecision Evaluate(PrincipalId principal, CredentialRef credential, ResourceScope resource, Operation operation)
    {
        var now = _clock.UtcNow;

        // Every check below is a reason to say no; the allow is the last line, so nothing falls through.
        if (string.IsNullOrWhiteSpace(principal.Value)) return PolicyDecision.Deny("no principal", now);
        if (string.IsNullOrWhiteSpace(credential.Value)) return PolicyDecision.Deny("no credential reference", now);
        if (!string.Equals(resource.Scheme, "https", StringComparison.OrdinalIgnoreCase))
            return PolicyDecision.Deny($"scheme '{resource.Scheme}' is not permitted", now);
        if (!_allowedHosts.Contains(resource.Host.ToLowerInvariant()))
            return PolicyDecision.Deny($"host '{resource.Host}' is not allowlisted", now);
        if (!AllowedMethods.Contains(resource.Method))
            return PolicyDecision.Deny($"method '{resource.Method}' is not permitted", now);
        if (!resource.Path.StartsWith('/'))
            return PolicyDecision.Deny("path must be absolute", now);
        if (resource.Path.Contains("..", StringComparison.Ordinal))
            return PolicyDecision.Deny("path traversal is not permitted", now);
        if (resource.Path.Contains('%', StringComparison.Ordinal) || resource.Path.Contains('\\', StringComparison.Ordinal))
            return PolicyDecision.Deny("path must be canonical and unencoded", now);

        return operation switch
        {
            Operation.Read or Operation.Write or Operation.Execute =>
                PolicyDecision.Allow($"{operation} on an allowlisted resource", now),
            Operation.Approve => PolicyDecision.Deny("approval is not delegated through this policy", now),
            _ => PolicyDecision.Deny($"unknown operation '{operation}'", now),
        };
    }
}
