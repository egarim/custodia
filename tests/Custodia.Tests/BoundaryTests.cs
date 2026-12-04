using System.Reflection;
using System.Runtime.CompilerServices;
using Custodia.Core;
using Custodia.Providers.Fake;

namespace Custodia.Tests;

// One test per attack in the R3 architecture review (docs/reviews/2026-11-29-custodia-r3-architecture.md)
// for its two Critical findings:
//
// A1 — a consumer could construct or widen a Grant, call the store without a policy decision, and forge
//      an allow through the public PolicyDecision.Allow factory.
// A2 — a write-then-throw audit sink un-spent a committed grant, and a second redemption succeeded.
//
// The A1 tests are reflection checks of the compiled surface: they say what the compiler already refuses
// a consumer, so a later change that makes a type public again fails here. They do not claim to stop
// reflection itself -- in-process code is trusted (docs/threat-model.md).
public sealed class BoundaryTests
{
    private static readonly PrincipalId Alice = new("alice");
    private static readonly PrincipalId Bob = new("bob");
    private static readonly Assembly Core = typeof(PolicyDecision).Assembly;

    private const BindingFlags Everything =
        BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly;

    private static void AssertNotConstructibleOrWidenable(Type type)
    {
        Assert.True(type.IsClass && type.IsSealed, $"{type.Name} must be a sealed class");
        Assert.All(type.GetConstructors(Everything), ctor => Assert.True(ctor.IsPrivate, $"{type.Name} has a non-private constructor"));
        // A record has a compiler-generated <Clone>$ (what `with` calls) and an EqualityContract.
        Assert.Null(type.GetMethod("<Clone>$", Everything));
        Assert.Null(type.GetProperty("EqualityContract", Everything));
        // No setter of any kind, init included: nothing can change a dimension after construction.
        Assert.All(type.GetProperties(Everything), property => Assert.False(property.CanWrite, $"{type.Name}.{property.Name} is writable"));
    }

    [Fact]
    public void A1_a_grant_cannot_be_constructed_or_widened_from_outside_the_assembly()
    {
        Assert.False(typeof(Grant).IsVisible, "Grant must not be public");
        AssertNotConstructibleOrWidenable(typeof(Grant));

        Assert.False(typeof(AllowedGrant).IsVisible, "the allow capability must not be public");
        AssertNotConstructibleOrWidenable(typeof(AllowedGrant));
    }

    [Fact]
    public void A1_the_store_and_the_executor_are_not_public()
    {
        foreach (var type in new[] { typeof(IGrantStore), typeof(InMemoryGrantStore), typeof(IProtectedExecutor), typeof(GrantState) })
            Assert.False(type.IsVisible, $"{type.Name} must not be public");

        // The whole public surface of Custodia.Core, so adding an authority-bearing public type fails here.
        // T-CUS-04 (A12) added the public broker API and its value types (AgentId, BrokerGrant,
        // BrokerGrantState, ExecuteRequest, ExecutionResult, GrantRequest, PublicBrokerApi); BrokerApiTests
        // proves none of them carries a secret or exposes the store, the capability or the internal grant.
        var exported = Core.GetExportedTypes().Select(type => type.Name).OrderBy(name => name, StringComparer.Ordinal).ToArray();
        Assert.Equal(new[]
        {
            "AgentId", "ApprovalRequest", "AuditEvent", "BrokerGrant", "BrokerGrantState", "CredentialMetadata", "CredentialRef",
            "DenyByDefaultPolicy", "ExecuteRequest", "ExecutionReceipt", "ExecutionResult", "FakeClock", "GrantId", "GrantRequest",
            "IApprovalService", "IAuditSink", "IClock", "ICredentialProvider", "IPolicyEvaluator", "InMemoryAuditSink", "Operation",
            "PolicyDecision", "PrincipalId", "PublicBrokerApi", "ResourceScope",
        }, exported);
    }

    [Fact]
    public void A1_issuing_takes_the_policy_capability_not_raw_fields()
    {
        // The review issued a grant for Bob over Alice's credential by calling the store directly. Issue
        // now has no principal, credential, scope or operation parameter to put Bob in.
        var issue = typeof(IGrantStore).GetMethod(nameof(IGrantStore.IssueAsync))!;
        var parameters = issue.GetParameters().Select(parameter => parameter.ParameterType).ToArray();

        Assert.Equal(typeof(AllowedGrant), parameters[0]);
        Assert.DoesNotContain(typeof(PrincipalId), parameters);
        Assert.DoesNotContain(typeof(CredentialRef), parameters);
        Assert.DoesNotContain(typeof(ResourceScope), parameters);
        Assert.DoesNotContain(typeof(Operation), parameters);
    }

    [Fact]
    public async Task A1_a_policy_decision_cannot_be_forged_and_a_deny_carries_no_capability()
    {
        var type = typeof(PolicyDecision);
        Assert.True(type.IsSealed);
        Assert.Empty(type.GetConstructors(BindingFlags.Public | BindingFlags.Instance));
        Assert.Null(type.GetMethod("<Clone>$", Everything));
        Assert.DoesNotContain(type.GetMethods(BindingFlags.Public | BindingFlags.Static), method => method.ReturnType == type);
        Assert.False(type.GetProperty(nameof(PolicyDecision.Grant), Everything)!.GetMethod!.IsPublic);

        // The review's attack: the policy denies Bob over Alice's credential, so there is nothing to issue.
        var clock = new FakeClock();
        var vault = new FakeCredentialProvider();
        var policy = new DenyByDefaultPolicy(new[] { "api.example.test" }, clock, vault.OwnerOf);
        var aliceRef = await vault.EnrollAsync(Alice, "Alice API key", FakeCredentialProvider.CanaryPrefix + "a1", CancellationToken.None);
        var denied = policy.Evaluate(Bob, aliceRef, new ResourceScope("https", "api.example.test", "/admin/delete-all", "POST"), Operation.Write);

        Assert.False(denied.Allowed);
        Assert.Null(denied.Grant);
    }

    [Fact]
    public async Task A1_an_allow_binds_exactly_the_evaluated_dimensions_into_the_grant()
    {
        var clock = new FakeClock();
        var vault = new FakeCredentialProvider();
        var policy = new DenyByDefaultPolicy(new[] { "api.example.test" }, clock, vault.OwnerOf);
        var reference = await vault.EnrollAsync(Alice, "Alice API key", FakeCredentialProvider.CanaryPrefix + "b", CancellationToken.None);
        var scope = new ResourceScope("https", "api.example.test", "/v1/reports", "GET");

        var decision = policy.Evaluate(Alice, reference, scope, Operation.Read);
        var grant = await new InMemoryGrantStore(clock, new InMemoryAuditSink())
            .IssueAsync(decision.Grant!, "aud", "nonce", TimeSpan.FromMinutes(5), CancellationToken.None);

        Assert.Equal(Alice, grant.Principal);
        Assert.Equal(reference, grant.Credential);
        Assert.Equal(scope, grant.Resource);
        Assert.Equal(Operation.Read, grant.Operation);
    }

    [Fact]
    public async Task A1_the_store_refuses_a_null_or_unbound_capability()
    {
        var store = new InMemoryGrantStore(new FakeClock(), new InMemoryAuditSink());

        await Assert.ThrowsAsync<ArgumentNullException>(() =>
            store.IssueAsync(null!, "aud", "nonce", TimeSpan.FromMinutes(5), CancellationToken.None));

        // A capability that never went through the policy: every field null or default.
        var forged = (AllowedGrant)RuntimeHelpers.GetUninitializedObject(typeof(AllowedGrant));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            store.IssueAsync(forged, "aud", "nonce", TimeSpan.FromMinutes(5), CancellationToken.None));

        Assert.Equal(0, store.Count);

        // The mint refuses the same unbound dimensions, so even internal code cannot make one.
        var scope = new ResourceScope("https", "api.example.test", "/v1", "GET");
        Assert.Throws<ArgumentException>(() => AllowedGrant.Mint(default, new CredentialRef("c"), scope, Operation.Read));
        Assert.Throws<ArgumentException>(() => AllowedGrant.Mint(Alice, default, scope, Operation.Read));
        Assert.Throws<ArgumentException>(() => AllowedGrant.Mint(Alice, new CredentialRef(" "), scope, Operation.Read));
        Assert.Throws<ArgumentException>(() => AllowedGrant.Mint(Alice, new CredentialRef("c"), null!, Operation.Read));
        Assert.Throws<ArgumentException>(() => AllowedGrant.Mint(Alice, new CredentialRef("c"), scope with { Path = null! }, Operation.Read));
        Assert.Throws<ArgumentException>(() => AllowedGrant.Mint(Alice, new CredentialRef("c"), scope, (Operation)42));
    }

    /// <summary>Records every event, then throws on a successful redemption: the acknowledgement-lost shape.</summary>
    private sealed class WriteThenThrowSink : IAuditSink
    {
        private readonly List<AuditEvent> _events = new();

        public bool ThrowAfterRedeemWrite { get; set; } = true;
        public bool Yield { get; init; }

        public int RedeemOk
        {
            get { lock (_events) return _events.Count(e => e.Kind == "grant.redeem" && e.Outcome == "ok"); }
        }

        public async Task AppendAsync(AuditEvent auditEvent, CancellationToken cancellationToken)
        {
            if (Yield) await Task.Yield();
            lock (_events) _events.Add(auditEvent);
            if (ThrowAfterRedeemWrite && auditEvent.Kind == "grant.redeem" && auditEvent.Outcome == "ok")
                throw new InvalidOperationException("audit acknowledgement lost");
        }
    }

    [Fact]
    public async Task A2_a_write_then_throw_audit_sink_leaves_the_grant_committed()
    {
        var sink = new WriteThenThrowSink();
        var (grants, grant) = await ContractTests.AliceGrant(sink);

        // The first redemption fails closed: the caller gets the error, not the grant.
        await Assert.ThrowsAsync<InvalidOperationException>(() => grants.RedeemAsync(grant.Id, Alice, "aud", CancellationToken.None));
        Assert.Equal(1, sink.RedeemOk);
        Assert.Equal(GrantState.Committed, grants.StateOf(grant.Id));

        // The review's attack: the second redemption used to succeed. It is refused, and the log still
        // holds exactly one "redeemed".
        sink.ThrowAfterRedeemWrite = false;
        Assert.Null(await grants.RedeemAsync(grant.Id, Alice, "aud", CancellationToken.None));
        Assert.Equal(1, sink.RedeemOk);
        Assert.Equal(GrantState.Committed, grants.StateOf(grant.Id));
    }

    [Fact]
    public async Task A2_concurrent_redemption_with_a_yielding_sink_has_exactly_one_winner_and_one_record()
    {
        var sink = new WriteThenThrowSink { Yield = true, ThrowAfterRedeemWrite = false };
        var (grants, grant) = await ContractTests.AliceGrant(sink);

        var results = await Task.WhenAll(Enumerable.Range(0, 64)
            .Select(_ => Task.Run(() => grants.RedeemAsync(grant.Id, Alice, "aud", CancellationToken.None))));

        Assert.Equal(1, results.Count(result => result is not null));
        Assert.Equal(1, sink.RedeemOk);
        Assert.Equal(GrantState.Committed, grants.StateOf(grant.Id));
    }

    [Fact]
    public async Task A2_concurrent_redemption_with_a_yielding_write_then_throw_sink_never_un_spends()
    {
        var sink = new WriteThenThrowSink { Yield = true };
        var (grants, grant) = await ContractTests.AliceGrant(sink);

        var attempts = Enumerable.Range(0, 64)
            .Select(_ => Task.Run(async () =>
            {
                try { return await grants.RedeemAsync(grant.Id, Alice, "aud", CancellationToken.None); }
                catch (InvalidOperationException) { return null; }
            }));
        var results = await Task.WhenAll(attempts);

        // Nobody gets the grant (the only reservation holder got the audit error), exactly one record
        // says redeemed, and the grant stays spent afterwards.
        Assert.All(results, Assert.Null);
        Assert.Equal(1, sink.RedeemOk);
        sink.ThrowAfterRedeemWrite = false;
        Assert.Null(await grants.RedeemAsync(grant.Id, Alice, "aud", CancellationToken.None));
        Assert.Equal(1, sink.RedeemOk);
    }

    [Fact]
    public async Task A2_a_cancellation_before_the_audit_is_the_only_release_and_it_returns_the_grant()
    {
        var sink = new WriteThenThrowSink { ThrowAfterRedeemWrite = false };
        var (grants, grant) = await ContractTests.AliceGrant(sink);
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();

        // Reserved, then released before anything was written: Reserved → Available.
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => grants.RedeemAsync(grant.Id, Alice, "aud", cancelled.Token));
        Assert.Equal(GrantState.Available, grants.StateOf(grant.Id));
        Assert.Equal(0, sink.RedeemOk);

        Assert.NotNull(await grants.RedeemAsync(grant.Id, Alice, "aud", CancellationToken.None));
        Assert.Null(await grants.RedeemAsync(grant.Id, Alice, "aud", CancellationToken.None));
    }

    /// <summary>Holds a successful redemption's audit write until released.</summary>
    private sealed class GatedSink : IAuditSink
    {
        public TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Gate { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public async Task AppendAsync(AuditEvent auditEvent, CancellationToken cancellationToken)
        {
            if (auditEvent.Kind == "grant.redeem" && auditEvent.Outcome == "ok")
            {
                Entered.TrySetResult();
                await Gate.Task.ConfigureAwait(false);
            }
        }
    }

    [Fact]
    public async Task A2_a_revocation_while_the_audit_is_pending_is_not_overwritten()
    {
        var sink = new GatedSink();
        var (grants, grant) = await ContractTests.AliceGrant(sink);

        var redemption = grants.RedeemAsync(grant.Id, Alice, "aud", CancellationToken.None);
        await sink.Entered.Task;
        Assert.Equal(GrantState.Reserved, grants.StateOf(grant.Id));

        await grants.RevokeAsync(grant.Id, CancellationToken.None);
        sink.Gate.SetResult();

        Assert.Null(await redemption);
        Assert.Equal(GrantState.Revoked, grants.StateOf(grant.Id));
    }

    [Fact]
    public async Task A2_revoking_a_committed_grant_does_not_move_it()
    {
        var (grants, grant) = await ContractTests.AliceGrant(new InMemoryAuditSink());
        Assert.NotNull(await grants.RedeemAsync(grant.Id, Alice, "aud", CancellationToken.None));

        await grants.RevokeAsync(grant.Id, CancellationToken.None);

        Assert.Equal(GrantState.Committed, grants.StateOf(grant.Id));
    }
}
