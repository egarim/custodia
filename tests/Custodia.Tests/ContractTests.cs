using System.Text.Json;
using Custodia.Core;
using Custodia.Providers.Fake;

namespace Custodia.Tests;

// The contract tests from custodia#2, revised after the first independent review (PR #4).
//
// Two of the original tests were not testing what they said: C01's scoping assertion was vacuous (C02 is
// the real one) and C06 passed with the lock deleted. Both are fixed here, and the review's F1/F2/F7
// findings are covered.
public sealed class ContractTests
{
    private static readonly PrincipalId Alice = new("alice");
    private static readonly PrincipalId Bob = new("bob");

    /// <summary>An audit sink that actually yields, so a consume-outside-the-lock regression can interleave.</summary>
    private sealed class YieldingAuditSink : IAuditSink
    {
        public async Task AppendAsync(AuditEvent auditEvent, CancellationToken cancellationToken)
        {
            await Task.Yield();
        }
    }

    private static (FakeCredentialProvider Vault, FakeClock Clock, InMemoryAuditSink Audit, InMemoryGrantStore Grants, DenyByDefaultPolicy Policy) NewWorld(IAuditSink? audit = null)
    {
        var clock = new FakeClock();
        var sink = audit ?? new InMemoryAuditSink();
        var vault = new FakeCredentialProvider();
        var policy = new DenyByDefaultPolicy(new[] { "api.example.test" }, clock, vault.OwnerOf);
        return (vault, clock, (InMemoryAuditSink)sink, new InMemoryGrantStore(clock, sink), policy);
    }

    private static ResourceScope Scope(string host = "api.example.test", string path = "/v1/thing", string method = "GET")
        => new("https", host, path, method);

    /// <summary>
    /// A1: the only way to issue is through a policy allow. Tests go the same way a broker would: ask the
    /// policy, then hand its capability to the store.
    /// </summary>
    private static Task<Grant> IssueAllowed(
        DenyByDefaultPolicy policy, InMemoryGrantStore grants, PrincipalId principal, CredentialRef credential,
        string audience, string nonce, TimeSpan lifetime)
    {
        var decision = policy.Evaluate(principal, credential, Scope(), Operation.Read);
        Assert.True(decision.Allowed, decision.Reason);
        return grants.IssueAsync(decision.Grant!, audience, nonce, lifetime, CancellationToken.None);
    }

    /// <summary>A policy allow for Alice over a credential she enrolled, for tests that build their own store.</summary>
    internal static async Task<AllowedGrant> AliceMayRead()
    {
        var clock = new FakeClock();
        var vault = new FakeCredentialProvider();
        var policy = new DenyByDefaultPolicy(new[] { "api.example.test" }, clock, vault.OwnerOf);
        var reference = await vault.EnrollAsync(Alice, "Alice API key", FakeCredentialProvider.CanaryPrefix + "w", CancellationToken.None);
        var decision = policy.Evaluate(Alice, reference, Scope(), Operation.Read);
        Assert.True(decision.Allowed, decision.Reason);
        return decision.Grant!;
    }

    /// <summary>A store with its own sink and a grant issued through the policy.</summary>
    internal static async Task<(InMemoryGrantStore Grants, Grant Grant)> AliceGrant(IAuditSink sink)
    {
        var grants = new InMemoryGrantStore(new FakeClock(), sink);
        var grant = await grants.IssueAsync(await AliceMayRead(), "aud", "nonce", TimeSpan.FromMinutes(5), CancellationToken.None);
        return (grants, grant);
    }

    [Fact]
    public async Task C01_metadata_is_scoped_to_the_enrolling_principal_and_carries_no_secret()
    {
        var (vault, _, _, _, _) = NewWorld();
        var secretA = FakeCredentialProvider.CanaryPrefix + Guid.NewGuid().ToString("N");
        var reference = await vault.EnrollAsync(Alice, "Alice API key", secretA, CancellationToken.None);

        var visible = await vault.ListAsync(Alice, CancellationToken.None);

        Assert.Single(visible);
        Assert.Equal(reference, visible[0].Reference);
        Assert.Equal("Alice API key", visible[0].DisplayName);

        var serialized = JsonSerializer.Serialize(visible);
        Assert.DoesNotContain(secretA, serialized);
        Assert.DoesNotContain(FakeCredentialProvider.CanaryPrefix, serialized);
    }

    [Fact]
    public async Task C02_enumeration_by_another_principal_returns_nothing()
    {
        var (vault, _, _, _, _) = NewWorld();
        await vault.EnrollAsync(Alice, "Alice API key", FakeCredentialProvider.CanaryPrefix + "a", CancellationToken.None);

        var bobsView = await vault.ListAsync(Bob, CancellationToken.None);

        Assert.Empty(bobsView);
    }

    [Fact]
    public async Task C03_a_forged_or_missing_identity_is_denied_by_policy()
    {
        var (vault, _, _, _, policy) = NewWorld();
        var reference = await vault.EnrollAsync(Alice, "Alice API key", FakeCredentialProvider.CanaryPrefix + "x", CancellationToken.None);

        Assert.False(policy.Evaluate(new PrincipalId(""), reference, Scope(), Operation.Read).Allowed);
        Assert.False(policy.Evaluate(default, reference, Scope(), Operation.Read).Allowed);
        // A reference that was never enrolled is not a credential.
        Assert.False(policy.Evaluate(Alice, new CredentialRef("cred-nope"), Scope(), Operation.Read).Allowed);
    }

    [Fact]
    public async Task C04_wrong_audience_operation_or_resource_is_denied()
    {
        var (vault, clock, audit, grants, policy) = NewWorld();
        var reference = await vault.EnrollAsync(Alice, "Alice API key", FakeCredentialProvider.CanaryPrefix + "x", CancellationToken.None);

        Assert.False(policy.Evaluate(Alice, reference, Scope(host: "evil.example"), Operation.Read).Allowed);
        Assert.False(policy.Evaluate(Alice, reference, new ResourceScope("http", "api.example.test", "/v1/thing", "GET"), Operation.Read).Allowed);
        Assert.False(policy.Evaluate(Alice, reference, Scope(method: "DELETE"), Operation.Write).Allowed);
        Assert.False(policy.Evaluate(Alice, reference, Scope(path: "/v1/../secrets"), Operation.Read).Allowed);
        Assert.True(policy.Evaluate(Alice, reference, Scope(), Operation.Read).Allowed);

        // F1: a path that begins with two slashes is how a relative reference escapes to another host.
        Assert.False(policy.Evaluate(Alice, reference, Scope(path: "//evil.test/v1"), Operation.Read).Allowed);

        // F2: holding a reference is not permission to spend it -- the credential must be the principal's.
        Assert.False(policy.Evaluate(Bob, reference, Scope(), Operation.Read).Allowed);

        var grant = await IssueAllowed(policy, grants, Alice, reference, "audience-a", "nonce-1", TimeSpan.FromMinutes(5));

        // F4: a wrong-audience attempt is refused and does not consume the grant.
        Assert.Null(await grants.RedeemAsync(grant.Id, Alice, "audience-b", "GET", CancellationToken.None));
        Assert.NotNull(await grants.RedeemAsync(grant.Id, Alice, "audience-a", "GET", CancellationToken.None));
        // And it is single-use.
        Assert.Null(await grants.RedeemAsync(grant.Id, Alice, "audience-a", "GET", CancellationToken.None));
        Assert.NotEmpty(audit.Events);
    }

    [Fact]
    public async Task C05_an_expired_grant_is_not_redeemable()
    {
        var (vault, clock, _, grants, policy) = NewWorld();
        var reference = await vault.EnrollAsync(Alice, "Alice API key", FakeCredentialProvider.CanaryPrefix + "e", CancellationToken.None);
        var grant = await IssueAllowed(policy, grants, Alice, reference, "aud", "nonce", TimeSpan.FromMinutes(1));

        clock.Advance(TimeSpan.FromMinutes(2));

        Assert.Null(await grants.RedeemAsync(grant.Id, Alice, "aud", "GET", CancellationToken.None));
    }

    [Fact]
    public async Task C05b_a_revoked_grant_is_not_redeemable()
    {
        var (vault, _, _, grants, policy) = NewWorld();
        var reference = await vault.EnrollAsync(Alice, "Alice API key", FakeCredentialProvider.CanaryPrefix + "r", CancellationToken.None);
        var grant = await IssueAllowed(policy, grants, Alice, reference, "aud", "nonce", TimeSpan.FromMinutes(5));

        await grants.RevokeAsync(grant.Id, CancellationToken.None);

        Assert.Null(await grants.RedeemAsync(grant.Id, Alice, "aud", "GET", CancellationToken.None));
    }

    [Fact]
    public async Task C06_concurrent_redemption_has_exactly_one_winner()
    {
        // A sink that yields is what makes this a concurrency test: with a synchronous sink the attempts
        // never interleave, which is why the first version passed with the lock deleted (F3).
        var (grants, grant) = await AliceGrant(new YieldingAuditSink());

        var attempts = Enumerable.Range(0, 64)
            .Select(_ => Task.Run(() => grants.RedeemAsync(grant.Id, Alice, "aud", "GET", CancellationToken.None)))
            .ToArray();
        var results = await Task.WhenAll(attempts);

        Assert.Equal(1, results.Count(result => result is not null));
    }

    [Fact]
    public async Task F7_an_incomplete_scope_is_denied_rather_than_throwing()
    {
        var (vault, _, _, _, policy) = NewWorld();
        var reference = await vault.EnrollAsync(Alice, "k", FakeCredentialProvider.CanaryPrefix + "n", CancellationToken.None);

        Assert.False(policy.Evaluate(Alice, reference, new ResourceScope("https", "api.example.test", null!, "GET"), Operation.Read).Allowed);
        Assert.False(policy.Evaluate(Alice, reference, null!, Operation.Read).Allowed);
        Assert.False(policy.Evaluate(Alice, reference, new ResourceScope("https", "", "/x", "GET"), Operation.Read).Allowed);
    }

    [Fact]
    public void F1_Parse_produces_the_scope_a_policy_expects()
    {
        var scope = ResourceScope.Parse("https://API.example.test/v1/thing", "get");

        Assert.Equal("https", scope.Scheme);
        Assert.Equal("api.example.test", scope.Host);
        Assert.Equal("/v1/thing", scope.Path);
        Assert.Equal("GET", scope.Method);

        Assert.Throws<ArgumentException>(() => ResourceScope.Parse("http://api.example.test/x", "GET"));
        Assert.Throws<ArgumentException>(() => ResourceScope.Parse("https://api.example.test/x?y=1", "GET"));
        Assert.Throws<ArgumentException>(() => ResourceScope.Parse("/relative", "GET"));
    }

    [Fact]
    public async Task F5_a_secret_requires_the_owning_principal()
    {
        var (vault, _, _, _, _) = NewWorld();
        var secret = FakeCredentialProvider.CanaryPrefix + Guid.NewGuid().ToString("N");
        var reference = await vault.EnrollAsync(Alice, "Alice API key", secret, CancellationToken.None);

        Assert.Equal(secret, await vault.ResolveSecretAsync(reference, Alice, CancellationToken.None));
        Assert.Null(await vault.ResolveSecretAsync(reference, Bob, CancellationToken.None));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => vault.RevokeAsync(reference, Bob, CancellationToken.None));
    }

    [Fact]
    public async Task C15_no_canary_reaches_the_audit_log_or_a_serialized_receipt()
    {
        var (vault, clock, audit, grants, policy) = NewWorld();
        var secret = FakeCredentialProvider.CanaryPrefix + Guid.NewGuid().ToString("N");
        var reference = await vault.EnrollAsync(Alice, "Alice API key", secret, CancellationToken.None);
        var grant = await IssueAllowed(policy, grants, Alice, reference, "aud", "nonce", TimeSpan.FromMinutes(5));
        await grants.RedeemAsync(grant.Id, Alice, "aud", "GET", CancellationToken.None);

        var receipt = new ExecutionReceipt(grant.Id, Alice, Scope(), Operation.Read, 200, clock.UtcNow, Redacted: true);

        // The receipt is the thing an agent actually sees; serializing the grant alone was not that.
        var receiptJson = JsonSerializer.Serialize(receipt);
        var auditJson = JsonSerializer.Serialize(audit.Events);

        Assert.DoesNotContain(secret, receiptJson);
        Assert.DoesNotContain(secret, auditJson);
        Assert.Equal(new[] { secret }, vault.AllSecrets().ToArray());
    }

    /// <summary>An audit sink that can be switched to fail, for the fail-closed tests.</summary>
    private sealed class ToggleAuditSink : IAuditSink
    {
        public bool Failing { get; set; }

        public Task AppendAsync(AuditEvent auditEvent, CancellationToken cancellationToken)
        {
            if (Failing) throw new InvalidOperationException("audit unavailable");
            return Task.CompletedTask;
        }
    }

    [Fact]
    public async Task R1_an_audit_outage_on_redemption_fails_closed_and_the_grant_stays_spent()
    {
        // Changed by A2 (decision 0002): this test used to assert that the grant came back after an audit
        // outage. The sink cannot say whether a failed write happened, and restoring is what let a
        // write-then-throw sink un-spend a grant (A2_*). So the caller gets the error, and the grant is gone.
        var sink = new ToggleAuditSink();
        var (grants, grant) = await AliceGrant(sink);

        sink.Failing = true;
        await Assert.ThrowsAsync<InvalidOperationException>(() => grants.RedeemAsync(grant.Id, Alice, "aud", "GET", CancellationToken.None));

        sink.Failing = false;
        Assert.Null(await grants.RedeemAsync(grant.Id, Alice, "aud", "GET", CancellationToken.None));
        Assert.Equal(GrantState.Committed, grants.StateOf(grant.Id));
    }

    [Fact]
    public async Task R1_an_audit_outage_leaves_no_grant_behind()
    {
        var clock = new FakeClock();
        var sink = new ToggleAuditSink { Failing = true };
        var grants = new InMemoryGrantStore(clock, sink);
        var allowed = await AliceMayRead();

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            grants.IssueAsync(allowed, "aud", "nonce", TimeSpan.FromMinutes(5), CancellationToken.None));

        Assert.Equal(0, grants.Count);
    }

    [Fact]
    public void R2_a_non_default_port_is_refused()
    {
        Assert.Throws<ArgumentException>(() => ResourceScope.Parse("https://api.example.test:8443/v1", "GET"));
        Assert.Equal("/v1", ResourceScope.Parse("https://api.example.test:443/v1", "GET").Path);
    }
}
