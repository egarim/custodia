using System.Text.Json;
using Custodia.Core;
using Custodia.Providers.Fake;

namespace Custodia.Tests;

// The first six contract tests from custodia#2. They target the properties that a credential broker is
// useless without: scoped visibility, deny-by-default, single-use redemption, and no secret anywhere a
// caller can read it.
public sealed class ContractTests
{
    private static readonly PrincipalId Alice = new("alice");
    private static readonly PrincipalId Bob = new("bob");

    private static (FakeCredentialProvider Vault, FakeClock Clock, InMemoryAuditSink Audit, InMemoryGrantStore Grants) NewWorld()
    {
        var clock = new FakeClock();
        var audit = new InMemoryAuditSink();
        return (new FakeCredentialProvider(), clock, audit, new InMemoryGrantStore(clock, audit));
    }

    private static ResourceScope Scope(string host = "api.example.test", string path = "/v1/thing", string method = "GET")
        => new("https", host, path, method);

    [Fact]
    public async Task C01_metadata_is_scoped_to_the_enrolling_principal_and_carries_no_secret()
    {
        var (vault, _, _, _) = NewWorld();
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
        var (vault, _, _, _) = NewWorld();
        await vault.EnrollAsync(Alice, "Alice API key", FakeCredentialProvider.CanaryPrefix + "a", CancellationToken.None);

        var bobsView = await vault.ListAsync(Bob, CancellationToken.None);

        Assert.Empty(bobsView);
    }

    [Fact]
    public void C03_a_forged_or_missing_identity_is_denied_by_policy()
    {
        var clock = new FakeClock();
        var policy = new DenyByDefaultPolicy(new[] { "api.example.test" }, clock);

        var forged = policy.Evaluate(new PrincipalId(""), new CredentialRef("cred-1"), Scope(), Operation.Read);
        Assert.False(forged.Allowed);

        // The policy takes the principal as a value because the broker supplies it from the authenticated
        // transport. What it must never do is accept "no principal" as anonymous-but-allowed.
        var anonymous = policy.Evaluate(default, new CredentialRef("cred-1"), Scope(), Operation.Read);
        Assert.False(anonymous.Allowed);
    }

    [Fact]
    public async Task C04_wrong_audience_operation_or_resource_is_denied()
    {
        var (vault, clock, audit, grants) = NewWorld();
        var reference = await vault.EnrollAsync(Alice, "Alice API key", FakeCredentialProvider.CanaryPrefix + "x", CancellationToken.None);
        var policy = new DenyByDefaultPolicy(new[] { "api.example.test" }, clock);

        // Resource and method are policy, not caller preference.
        Assert.False(policy.Evaluate(Alice, reference, Scope(host: "evil.example"), Operation.Read).Allowed);
        Assert.False(policy.Evaluate(Alice, reference, new ResourceScope("http", "api.example.test", "/v1/thing", "GET"), Operation.Read).Allowed);
        Assert.False(policy.Evaluate(Alice, reference, Scope(method: "DELETE"), Operation.Write).Allowed);
        Assert.False(policy.Evaluate(Alice, reference, Scope(path: "/v1/../secrets"), Operation.Read).Allowed);
        Assert.True(policy.Evaluate(Alice, reference, Scope(), Operation.Read).Allowed);

        var grant = await grants.IssueAsync(Alice, reference, Scope(), Operation.Read, "audience-a", "nonce-1", TimeSpan.FromMinutes(5), CancellationToken.None);

        // Right grant id, wrong audience: no.
        Assert.Null(await grants.RedeemAsync(grant.Id, Alice, "audience-b", CancellationToken.None));
        // And a grant is single-use, so that attempt consumed it -- the second is refused too.
        Assert.Null(await grants.RedeemAsync(grant.Id, Alice, "audience-a", CancellationToken.None));
        Assert.NotEmpty(audit.Events);
    }

    [Fact]
    public async Task C05_an_expired_grant_is_not_redeemable()
    {
        var (vault, clock, _, grants) = NewWorld();
        var reference = await vault.EnrollAsync(Alice, "Alice API key", FakeCredentialProvider.CanaryPrefix + "e", CancellationToken.None);
        var grant = await grants.IssueAsync(Alice, reference, Scope(), Operation.Read, "aud", "nonce", TimeSpan.FromMinutes(1), CancellationToken.None);

        clock.Advance(TimeSpan.FromMinutes(2));

        Assert.Null(await grants.RedeemAsync(grant.Id, Alice, "aud", CancellationToken.None));
    }

    [Fact]
    public async Task C05b_a_revoked_grant_is_not_redeemable()
    {
        var (vault, _, _, grants) = NewWorld();
        var reference = await vault.EnrollAsync(Alice, "Alice API key", FakeCredentialProvider.CanaryPrefix + "r", CancellationToken.None);
        var grant = await grants.IssueAsync(Alice, reference, Scope(), Operation.Read, "aud", "nonce", TimeSpan.FromMinutes(5), CancellationToken.None);

        await grants.RevokeAsync(grant.Id, CancellationToken.None);

        Assert.Null(await grants.RedeemAsync(grant.Id, Alice, "aud", CancellationToken.None));
    }

    [Fact]
    public async Task C06_concurrent_redemption_has_exactly_one_winner()
    {
        var (vault, _, _, grants) = NewWorld();
        var reference = await vault.EnrollAsync(Alice, "Alice API key", FakeCredentialProvider.CanaryPrefix + "c", CancellationToken.None);
        var grant = await grants.IssueAsync(Alice, reference, Scope(), Operation.Read, "aud", "nonce", TimeSpan.FromMinutes(5), CancellationToken.None);

        var attempts = Enumerable.Range(0, 32).Select(_ => grants.RedeemAsync(grant.Id, Alice, "aud", CancellationToken.None));
        var results = await Task.WhenAll(attempts);

        Assert.Equal(1, results.Count(result => result is not null));
    }

    [Fact]
    public async Task C15_no_canary_reaches_the_audit_log_or_a_serialized_receipt()
    {
        var (vault, clock, audit, grants) = NewWorld();
        var secret = FakeCredentialProvider.CanaryPrefix + Guid.NewGuid().ToString("N");
        var reference = await vault.EnrollAsync(Alice, "Alice API key", secret, CancellationToken.None);
        var grant = await grants.IssueAsync(Alice, reference, Scope(), Operation.Read, "aud", "nonce", TimeSpan.FromMinutes(5), CancellationToken.None);
        await grants.RedeemAsync(grant.Id, Alice, "aud", CancellationToken.None);

        var auditJson = JsonSerializer.Serialize(audit.Events);
        var grantJson = JsonSerializer.Serialize(grant);

        Assert.DoesNotContain(secret, auditJson);
        Assert.DoesNotContain(secret, grantJson);
        Assert.Equal(new[] { secret }, vault.AllSecrets().ToArray());
    }
}
