using System.Collections.Concurrent;

namespace Custodia.Core;

/// <summary>An agent, as the broker host's authenticated transport names it (threat model: not the caller's claim).</summary>
public readonly record struct AgentId(string Value);

/// <summary>
/// What an agent asks for: one credential reference, for one HTTP method on one URL. The URL must be in
/// canonical form (<c>https://host/path</c>, lower-case host, no dot segments, escapes, query or fragment)
/// and the method upper-case: the broker refuses anything it would have to rewrite.
/// </summary>
public sealed record GrantRequest(CredentialRef Credential, string Method, string Url);

/// <summary>The request an agent wants executed with a grant. Every field must equal what the grant bound.</summary>
public sealed record ExecuteRequest(AgentId Agent, string Method, string Url);

/// <summary>The state of a grant as the public API reports it. <see cref="Used"/> is the store's Committed.</summary>
public enum BrokerGrantState { Available, Used, Revoked, Expired }

/// <summary>
/// What an agent holds after an allowed request: an opaque handle naming a grant the policy issued, plus
/// the non-secret dimensions it is bound to. It carries no secret and no credential reference, and it is
/// not authority: <see cref="PublicBrokerApi.ExecuteAsync"/> uses only <see cref="Id"/> to find the grant
/// the broker itself issued and checks the request against that, never against these copies. A sealed
/// class with a private constructor and no setters, so it cannot be built, copied with <c>with</c> or widened.
/// </summary>
public sealed class BrokerGrant
{
    private BrokerGrant(GrantId id, AgentId agent, string method, string url, DateTimeOffset expiresAt, BrokerGrantState state)
    {
        Id = id;
        Agent = agent;
        Method = method;
        Url = url;
        ExpiresAt = expiresAt;
        State = state;
    }

    public GrantId Id { get; }
    public AgentId Agent { get; }
    public string Method { get; }
    public string Url { get; }
    public DateTimeOffset ExpiresAt { get; }

    /// <summary>The state when the broker returned the handle: always <see cref="BrokerGrantState.Available"/>.</summary>
    public BrokerGrantState State { get; }

    internal static BrokerGrant For(Grant grant, AgentId agent)
        => new(grant.Id, agent, grant.Method, PublicBrokerApi.CanonicalUrl(grant.Resource), grant.ExpiresAt, BrokerGrantState.Available);

    public override string ToString() => $"grant {Id.Value} for {Agent.Value}: {Method} {Url} until {ExpiresAt:O} ({State})";
}

/// <summary>
/// The outcome of an execute. A failure carries a fixed, secret-free reason and no receipt; a success
/// carries the executor's receipt, which holds status and metadata only.
/// </summary>
public sealed class ExecutionResult
{
    private ExecutionResult(bool succeeded, string reason, ExecutionReceipt? receipt)
    {
        Succeeded = succeeded;
        Reason = reason;
        Receipt = receipt;
    }

    public bool Succeeded { get; }
    public string Reason { get; }
    public ExecutionReceipt? Receipt { get; }

    internal static ExecutionResult Success(ExecutionReceipt receipt) => new(true, "executed", receipt);

    internal static ExecutionResult Failure(string reason) => new(false, reason, null);

    public override string ToString() => Succeeded ? $"succeeded: {Receipt}" : $"failed: {Reason}";
}

/// <summary>
/// The public broker API (A12, REQ-9): the only two things an agent can do with a grant are ask for one
/// and execute one, and both go through <see cref="DenyByDefaultPolicy"/> and the grant store's lifecycle.
///
/// <list type="bullet">
/// <item><see cref="RequestAsync"/> evaluates the policy for the agent's principal; only an allow is issued,
/// for a fixed five-minute lifetime, a use limit of one and an audience that names the agent. It returns
/// a <see cref="BrokerGrant"/> handle, never a secret, or null on any deny.</item>
/// <item><see cref="ExecuteAsync"/> first claims a per-grant execution record (Executing) and then uses
/// the grant through the store, which checks agent (audience), principal, provider, port, method, expiry
/// and the single use; the broker checks the URL first, so a request for another resource consumes
/// nothing. Only a released grant reaches the trusted executor, and only once: a grant that already has
/// an execution record is refused without invoking the executor (A10). A completed call records Executed;
/// a timeout, cancellation or failure records Indeterminate and is never retried.</item>
/// </list>
///
/// No member accepts or returns a secret, a store, a policy decision or an internal grant (REQ-1, A1).
/// There is no public constructor: the broker host composes it with the agent registry and the trusted
/// executor, which is internal (A1) -- an agent cannot build a broker with a registry of its own.
/// In-process code is trusted (docs/threat-model.md); the real boundary is the broker process.
/// </summary>
public sealed class PublicBrokerApi
{
    /// <summary>REQ-3: a grant is good for a few minutes. The caller cannot choose a longer one.</summary>
    public static readonly TimeSpan GrantLifetime = TimeSpan.FromMinutes(5);

    private readonly DenyByDefaultPolicy _policy;
    private readonly IGrantStore _grants;
    private readonly IExecutionRecordStore _executions;
    private readonly IProtectedExecutor _executor;
    private readonly IAuditSink _audit;
    private readonly IClock _clock;
    private readonly string _provider;
    private readonly Dictionary<AgentId, PrincipalId> _agents;

    // Only grants this broker issued are executable through it; the handle's id is looked up here.
    private readonly ConcurrentDictionary<Guid, Grant> _issued = new();

    /// <param name="agents">Which principal each agent acts for. Copied: the caller cannot add an agent later.</param>
    /// <param name="provider">The name of the credential provider the policy was built with; a use names it (A4).</param>
    internal PublicBrokerApi(
        DenyByDefaultPolicy policy, IGrantStore grants, IExecutionRecordStore executions, IProtectedExecutor executor,
        IAuditSink audit, IClock clock, string provider, IReadOnlyDictionary<AgentId, PrincipalId> agents)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(grants);
        ArgumentNullException.ThrowIfNull(executions);
        ArgumentNullException.ThrowIfNull(executor);
        ArgumentNullException.ThrowIfNull(audit);
        ArgumentNullException.ThrowIfNull(clock);
        ArgumentNullException.ThrowIfNull(agents);
        if (string.IsNullOrWhiteSpace(provider)) throw new ArgumentException("the broker must name its credential provider", nameof(provider));

        _agents = new Dictionary<AgentId, PrincipalId>();
        foreach (var (agent, principal) in agents)
        {
            if (string.IsNullOrWhiteSpace(agent.Value)) throw new ArgumentException("an agent must have a name", nameof(agents));
            if (string.IsNullOrWhiteSpace(principal.Value)) throw new ArgumentException("an agent must act for a principal", nameof(agents));
            _agents[agent] = principal;
        }

        _policy = policy;
        _grants = grants;
        _executions = executions;
        _executor = executor;
        _audit = audit;
        _clock = clock;
        _provider = provider;
    }

    /// <summary>
    /// Asks the policy for <paramref name="request"/> on behalf of <paramref name="agent"/>. Returns a handle
    /// to an <see cref="BrokerGrantState.Available"/> grant on an allow, and null on any deny -- an unknown
    /// agent, a non-canonical request or a policy deny -- in which case no grant exists.
    /// </summary>
    public async Task<BrokerGrant?> RequestAsync(GrantRequest request, AgentId agent, CancellationToken cancellationToken = default)
    {
        var refusal = await RefuseRequest(request, agent, cancellationToken).ConfigureAwait(false);
        if (refusal is not null) return null;

        var principal = _agents[agent];
        var scope = Canonical(request.Method, request.Url)!;
        var decision = _policy.Evaluate(principal, request.Credential, scope, OperationFor(scope.Method));
        if (!decision.Allowed || decision.Grant is null)
        {
            await Audit("broker.request", principal, request.Credential, scope, "denied", $"agent={agent.Value} {decision.Reason}", cancellationToken)
                .ConfigureAwait(false);
            return null;
        }

        // The store audits the issue first; if that fails it throws and no grant exists (R1).
        var grant = await _grants.IssueAsync(decision.Grant, AudienceFor(agent), Guid.NewGuid().ToString("N"), GrantLifetime, cancellationToken)
            .ConfigureAwait(false);
        _issued[grant.Id.Value] = grant;
        return BrokerGrant.For(grant, agent);
    }

    /// <summary>
    /// Executes <paramref name="request"/> with <paramref name="grant"/>. Succeeds only for the agent, method
    /// and URL the grant was issued for, before it expires, and once. A per-grant execution record is
    /// written before the executor runs and a grant that already has one is refused without invoking the
    /// executor (A10). Any mismatch fails without consuming the grant; a failure never carries a secret or
    /// a receipt.
    /// </summary>
    public async Task<ExecutionResult> ExecuteAsync(BrokerGrant grant, ExecuteRequest request, CancellationToken cancellationToken = default)
    {
        if (grant is null || request is null) return ExecutionResult.Failure("no grant or request");

        // Only the id of the handle is used; everything checked comes from the grant the broker issued.
        if (!_issued.TryGetValue(grant.Id.Value, out var issued))
        {
            await Audit("broker.execute", null, null, null, "denied", "unknown grant", cancellationToken).ConfigureAwait(false);
            return ExecutionResult.Failure("the grant is not usable for this request");
        }

        if (string.IsNullOrWhiteSpace(request.Agent.Value) || !_agents.TryGetValue(request.Agent, out var principal))
        {
            await Audit("broker.execute", null, issued.Credential, issued.Resource, "denied", "unknown agent", cancellationToken).ConfigureAwait(false);
            return ExecutionResult.Failure("the grant is not usable for this request");
        }

        // The store does not see the URL, so the broker checks it before the use: a request for another
        // host or path is refused here and the grant stays Available (F4).
        var scope = Canonical(request.Method, request.Url);
        if (scope is null
            || !string.Equals(scope.Scheme, issued.Resource.Scheme, StringComparison.Ordinal)
            || !string.Equals(scope.Host, issued.Resource.Host, StringComparison.Ordinal)
            || !string.Equals(scope.Path, issued.Resource.Path, StringComparison.Ordinal))
        {
            await Audit("broker.execute", principal, issued.Credential, issued.Resource, "denied",
                $"agent={request.Agent.Value} wrong resource", cancellationToken).ConfigureAwait(false);
            return ExecutionResult.Failure("the grant is not usable for this request");
        }

        // A method the grant was not issued for can never use it, so it is refused here too -- before the
        // execution record is claimed -- and consumes neither the grant nor its one execution (F4, A6).
        if (!string.Equals(request.Method, issued.Method, StringComparison.Ordinal))
        {
            await Audit("broker.execute", principal, issued.Credential, issued.Resource, "denied",
                $"agent={request.Agent.Value} wrong method", cancellationToken).ConfigureAwait(false);
            return ExecutionResult.Failure("the grant is not usable for this request");
        }

        // The grant's audience names the agent it was issued to. Another agent -- even one acting for the
        // same principal -- can never use it, so it is refused before the execution record is claimed
        // and consumes neither the grant nor its one execution (F4).
        if (!string.Equals(AudienceFor(request.Agent), issued.Audience, StringComparison.Ordinal))
        {
            await Audit("broker.execute", principal, issued.Credential, issued.Resource, "denied",
                $"agent={request.Agent.Value} wrong agent", cancellationToken).ConfigureAwait(false);
            return ExecutionResult.Failure("the grant is not usable for this request");
        }

        // A10: claim the grant's one execution *before* spending the grant or sending anything. The record
        // is written Executing, so an executor (or a test double) invoked below sees it. If the record
        // cannot be written, nothing is sent and the grant is not spent: fail closed (REQ-5).
        var executionKey = ExecutionKey.For(issued.Id, scope);
        ExecutionRecord? claimed;
        try
        {
            claimed = await _executions.TryBeginAsync(issued.Id, executionKey, _clock.UtcNow, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // Nothing was written; the caller's cancellation stands.
            throw;
        }
        catch (Exception)
        {
            await Audit("broker.execute", principal, issued.Credential, issued.Resource, "failed",
                $"agent={request.Agent.Value} execution record unavailable", CancellationToken.None).ConfigureAwait(false);
            return ExecutionResult.Failure("the execution could not be recorded");
        }

        if (claimed is null)
        {
            // The grant already has an execution record (Executing, Executed or Indeterminate). Never retry,
            // and never invoke the executor again: the handler sees at most one call per grant (A10).
            await Audit("broker.execute", principal, issued.Credential, issued.Resource, "denied",
                $"agent={request.Agent.Value} the grant already has an execution record", cancellationToken).ConfigureAwait(false);
            return ExecutionResult.Failure("the grant has already been executed");
        }

        // The store checks principal, audience (= this agent), provider, port, method exactly, expiry and
        // the single use, atomically; only a matching use is consumed.
        var use = new GrantUseRequest(principal, AudienceFor(request.Agent), _provider, DenyByDefaultPolicy.HttpsPort, request.Method);
        var outcome = await _grants.UseAsync(issued.Id, use, cancellationToken).ConfigureAwait(false);
        if (outcome.Result != GrantUseResult.Released || outcome.Grant is null)
        {
            // The claim never reached an executor. It cannot become Executed; record it as indeterminate so
            // it is never mistaken for an execution that succeeded.
            await CompleteExecution(issued.Id, ExecutionState.Indeterminate).ConfigureAwait(false);
            return ExecutionResult.Failure("the grant is not usable for this request");
        }

        ExecutionReceipt receipt;
        try
        {
            // The executor sends the record's key, so the resource can recognise a repeat, and sends at
            // most one request; it never retries.
            receipt = await _executor.ExecuteAsync(outcome.Grant, executionKey, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Timeout, cancellation or transport failure: the request may have reached the resource, so the
            // outcome is Indeterminate and the grant is never retried. The exception is not passed on: its
            // message could carry whatever the executor saw, including the secret it applied (REQ-1).
            await CompleteExecution(issued.Id, ExecutionState.Indeterminate).ConfigureAwait(false);
            await Audit("broker.execute", principal, issued.Credential, issued.Resource, "indeterminate",
                $"agent={request.Agent.Value} executor indeterminate", CancellationToken.None).ConfigureAwait(false);
            return ExecutionResult.Failure("execution failed and may have happened");
        }

        // A response came back: the one execution is complete and can never run again.
        await CompleteExecution(issued.Id, ExecutionState.Executed).ConfigureAwait(false);
        return ExecutionResult.Success(receipt);
    }

    /// <summary>
    /// Records the execution outcome. Best effort on purpose: if the store cannot write it, the record
    /// stays Executing -- which still refuses a retry, the direction that matters -- and the result the
    /// caller already earned is not turned into a failure. Uses no cancellation token, so a cancelled
    /// call can still record that it is Indeterminate.
    /// </summary>
    private async Task CompleteExecution(GrantId grant, ExecutionState state)
    {
        try
        {
            await _executions.CompleteAsync(grant, state, _clock.UtcNow, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // The record remains Executing: still at most once, still no retry.
        }
    }

    private async Task<string?> RefuseRequest(GrantRequest? request, AgentId agent, CancellationToken cancellationToken)
    {
        string? refusal = null;
        if (request is null) refusal = "no request";
        else if (string.IsNullOrWhiteSpace(agent.Value) || !_agents.ContainsKey(agent)) refusal = "unknown agent";
        else if (Canonical(request.Method, request.Url) is null) refusal = "request is not canonical";

        if (refusal is not null)
        {
            await Audit("broker.request", null, request?.Credential, null, "denied", $"agent={agent.Value} {refusal}", cancellationToken)
                .ConfigureAwait(false);
        }
        return refusal;
    }

    /// <summary>
    /// The scope for a method and URL, or null unless both are already canonical: the method exactly as
    /// <see cref="ResourceScope.Parse"/> would produce it and the URL exactly <c>https://{host}{path}</c>.
    /// A request is never rewritten into a different one (no case folding, no dot-segment collapsing).
    /// </summary>
    private static ResourceScope? Canonical(string? method, string? url)
    {
        if (string.IsNullOrWhiteSpace(method) || string.IsNullOrWhiteSpace(url)) return null;
        ResourceScope scope;
        try
        {
            scope = ResourceScope.Parse(url, method);
        }
        catch (ArgumentException)
        {
            return null;
        }
        if (!string.Equals(scope.Method, method, StringComparison.Ordinal)) return null;
        if (!string.Equals(CanonicalUrl(scope), url, StringComparison.Ordinal)) return null;
        return scope;
    }

    internal static string CanonicalUrl(ResourceScope scope) => $"{scope.Scheme}://{scope.Host}{scope.Path}";

    /// <summary>The operation a method asks for. Anything else is refused by the policy's method check.</summary>
    private static Operation OperationFor(string method) => method switch
    {
        "GET" => Operation.Read,
        "POST" => Operation.Write,
        _ => Operation.Execute,
    };

    /// <summary>A grant's audience names the agent, so another agent acting for the same principal cannot use it.</summary>
    private static string AudienceFor(AgentId agent) => $"agent:{agent.Value}";

    private Task Audit(
        string kind, PrincipalId? principal, CredentialRef? credential, ResourceScope? resource, string outcome, string detail,
        CancellationToken cancellationToken)
        => _audit.AppendAsync(
            new AuditEvent(Guid.NewGuid(), _clock.UtcNow, kind, principal, credential, resource, outcome, detail), cancellationToken);
}
