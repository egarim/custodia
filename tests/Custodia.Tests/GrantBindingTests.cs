using System.Runtime.CompilerServices;
using Custodia.Core;
using Custodia.Providers.Fake;

namespace Custodia.Tests;

// T-CUS-01 / R3 A4 and A5: a grant binds the credential provider, the effective port and a use limit, and
// a use that does not match any one of them is denied without releasing the grant (and so the credential).
// Only fake canary secrets are used.
public sealed class GrantBindingTests
{
    private static readonly PrincipalId Alice = new("alice");
    private const string Fake = FakeCredentialProvider.ProviderName;

    private static async Task<(InMemoryGrantStore Grants, Grant Grant, InMemoryAuditSink Audit)> AliceGrant()
    {
        var clock = new FakeClock();
        var vault = new FakeCredentialProvider();
        var policy = new DenyByDefaultPolicy(new[] { "api.example.test" }, clock, vault);
        var reference = await vault.EnrollAsync(Alice, "Alice API key", FakeCredentialProvider.CanaryPrefix + "t-cus-01", CancellationToken.None);
        var decision = policy.Evaluate(Alice, reference, new ResourceScope("https", "api.example.test", "/v1/thing", "GET"), Operation.Read);
        Assert.True(decision.Allowed, decision.Reason);

        var audit = new InMemoryAuditSink();
        var grants = new InMemoryGrantStore(clock, audit);
        var grant = await grants.IssueAsync(decision.Grant!, "aud", "nonce", TimeSpan.FromMinutes(5), CancellationToken.None);
        return (grants, grant, audit);
    }

    private static Task<GrantUseOutcome> Use(InMemoryGrantStore grants, Grant grant, string provider, int port)
        => grants.UseAsync(grant.Id, new GrantUseRequest(Alice, "aud", provider, port, "GET"), CancellationToken.None);

    [Fact]
    public async Task T01_the_policy_binds_provider_port_and_use_limit_into_the_grant()
    {
        var (_, grant, _) = await AliceGrant();

        Assert.Equal("fake", grant.Provider);
        Assert.Equal(443, grant.Port);
        Assert.Equal(1, grant.UseLimit);

        // Read-only: no setter of any kind on the grant or the capability it came from.
        foreach (var name in new[] { nameof(Grant.Provider), nameof(Grant.Port), nameof(Grant.UseLimit) })
        {
            Assert.False(typeof(Grant).GetProperty(name)!.CanWrite, $"Grant.{name} is writable");
            Assert.False(typeof(AllowedGrant).GetProperty(name)!.CanWrite, $"AllowedGrant.{name} is writable");
        }
    }

    [Fact]
    public async Task T02_a_use_through_another_provider_is_denied_and_releases_nothing()
    {
        var (grants, grant, audit) = await AliceGrant();

        var outcome = await Use(grants, grant, "other-provider", 443);

        Assert.Equal(GrantUseResult.Denied, outcome.Result);
        Assert.Null(outcome.Grant);
        Assert.Equal(GrantState.Available, grants.StateOf(grant.Id));
        Assert.Contains(audit.Events, e => e.Kind == "grant.redeem" && e.Outcome == "denied" && e.Detail == "wrong provider");
        Assert.DoesNotContain(audit.Events, e => e.Kind == "grant.redeem" && e.Outcome == "ok");
    }

    [Fact]
    public async Task T03_a_use_to_another_port_is_denied_and_releases_nothing()
    {
        var (grants, grant, audit) = await AliceGrant();

        var outcome = await Use(grants, grant, Fake, 8443);

        Assert.Equal(GrantUseResult.Denied, outcome.Result);
        Assert.Null(outcome.Grant);
        Assert.Equal(GrantState.Available, grants.StateOf(grant.Id));
        Assert.Contains(audit.Events, e => e.Kind == "grant.redeem" && e.Outcome == "denied" && e.Detail == "wrong port");
        Assert.DoesNotContain(audit.Events, e => e.Kind == "grant.redeem" && e.Outcome == "ok");
    }

    [Fact]
    public async Task T04_a_grant_with_use_limit_one_is_denied_on_the_second_use()
    {
        var (grants, grant, audit) = await AliceGrant();
        Assert.Equal(1, grant.UseLimit);

        var first = await Use(grants, grant, Fake, 443);
        Assert.Equal(GrantUseResult.Released, first.Result);
        Assert.Same(grant, first.Grant);

        var second = await Use(grants, grant, Fake, 443);
        Assert.Equal(GrantUseResult.Denied, second.Result);
        Assert.Null(second.Grant);
        Assert.Equal(GrantState.Committed, grants.StateOf(grant.Id));
        Assert.Contains(audit.Events, e => e.Kind == "grant.redeem" && e.Outcome == "denied" && e.Detail == "use limit reached");
        Assert.Single(audit.Events, e => e.Kind == "grant.redeem" && e.Outcome == "ok");
    }

    [Fact]
    public async Task T05_mismatched_uses_do_not_consume_the_grant_and_the_matching_use_still_counts_once()
    {
        var (grants, grant, _) = await AliceGrant();

        Assert.Equal(GrantUseResult.Denied, (await Use(grants, grant, "other-provider", 443)).Result);
        Assert.Equal(GrantUseResult.Denied, (await Use(grants, grant, Fake, 8443)).Result);
        Assert.Equal(GrantUseResult.Denied, (await Use(grants, grant, "FAKE", 443)).Result);

        Assert.Equal(GrantUseResult.Released, (await Use(grants, grant, Fake, 443)).Result);
        Assert.Equal(GrantUseResult.Denied, (await Use(grants, grant, Fake, 443)).Result);
    }

    [Fact]
    public async Task T06_concurrent_matching_uses_of_a_use_limit_one_grant_release_it_once()
    {
        var (grants, grant, _) = await AliceGrant();

        var results = await Task.WhenAll(Enumerable.Range(0, 64)
            .Select(_ => Task.Run(() => Use(grants, grant, Fake, 443))));

        Assert.Equal(1, results.Count(r => r.Result == GrantUseResult.Released));
    }

    [Fact]
    public void T07_an_unspecified_or_out_of_range_dimension_cannot_be_minted()
    {
        // A5: unspecified denies. Leaving out the provider, port or use limit fails rather than widening.
        var scope = new ResourceScope("https", "api.example.test", "/v1", "GET");
        var credential = new CredentialRef("c");

        Assert.Throws<ArgumentException>(() => AllowedGrant.Mint(Alice, credential, scope, Operation.Read));
        Assert.Throws<ArgumentException>(() => AllowedGrant.Mint(Alice, credential, scope, Operation.Read, " ", 443, 1));
        Assert.Throws<ArgumentException>(() => AllowedGrant.Mint(Alice, credential, scope, Operation.Read, Fake, 0, 1));
        Assert.Throws<ArgumentException>(() => AllowedGrant.Mint(Alice, credential, scope, Operation.Read, Fake, 65536, 1));
        Assert.Throws<ArgumentException>(() => AllowedGrant.Mint(Alice, credential, scope, Operation.Read, Fake, 443, 0));
        Assert.Throws<ArgumentException>(() => AllowedGrant.Mint(Alice, credential, scope, Operation.Read, Fake, 443, 2));

        var minted = AllowedGrant.Mint(Alice, credential, scope, Operation.Read, Fake, 443, 1);
        Assert.Equal((Fake, 443, 1), (minted.Provider, minted.Port, minted.UseLimit));
    }

    [Fact]
    public async Task T08_a_capability_built_without_the_policy_has_no_provider_and_is_refused()
    {
        var store = new InMemoryGrantStore(new FakeClock(), new InMemoryAuditSink());
        var forged = (AllowedGrant)RuntimeHelpers.GetUninitializedObject(typeof(AllowedGrant));

        await Assert.ThrowsAsync<ArgumentException>(() =>
            store.IssueAsync(forged, "aud", "nonce", TimeSpan.FromMinutes(5), CancellationToken.None));
        Assert.Equal(0, store.Count);
    }

    [Fact]
    public void T09_a_policy_that_cannot_name_its_provider_is_refused()
    {
        var clock = new FakeClock();
        Func<CredentialRef, PrincipalId?> anonymous = _ => Alice;

        Assert.Throws<ArgumentException>(() => new DenyByDefaultPolicy(new[] { "api.example.test" }, clock, anonymous));
        Assert.Throws<ArgumentException>(() => new DenyByDefaultPolicy(new[] { "api.example.test" }, clock, anonymous, " "));
        _ = new DenyByDefaultPolicy(new[] { "api.example.test" }, clock, anonymous, "named");
    }
}
