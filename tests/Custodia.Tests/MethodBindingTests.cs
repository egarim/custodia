using Custodia.Core;
using Custodia.Providers.Fake;

namespace Custodia.Tests;

// T-CUS-02 / R3 A6: an operation is bound to its HTTP method. Before this, a grant carried the method only
// inside its resource scope and a use never looked at it, so a grant the policy allowed for GET could be
// spent on a POST to the same URL. These are the attack tests for that: a grant is refused for any method
// other than the exact one it was issued for, the refusal releases nothing and consumes nothing, and no
// secret goes anywhere.
//
// Only the fake vault and canary secrets are used here (R-SEC2).
public sealed class MethodBindingTests
{
    private const string ReportsUrl = "https://api.example.test/reports";
    private const string Fake = FakeCredentialProvider.ProviderName;
    private static readonly PrincipalId Alice = new("alice");

    private sealed record World(
        InMemoryAuditSink Audit, InMemoryGrantStore Grants, DenyByDefaultPolicy Policy, CredentialRef ReportsKey, string Canary);

    /// <summary>Alice has enrolled `reports-key` in the fake vault; the policy allowlists api.example.test.</summary>
    private static async Task<World> NewWorld()
    {
        var clock = new FakeClock();
        var audit = new InMemoryAuditSink();
        var vault = new FakeCredentialProvider();
        var policy = new DenyByDefaultPolicy(new[] { "api.example.test" }, clock, vault);
        var canary = FakeCredentialProvider.CanaryPrefix + Guid.NewGuid().ToString("N");
        var reportsKey = await vault.EnrollAsync(Alice, "reports-key", canary, CancellationToken.None);
        return new World(audit, new InMemoryGrantStore(clock, audit), policy, reportsKey, canary);
    }

    /// <summary>Asks the policy for <paramref name="method"/> on the reports URL and issues what it allowed.</summary>
    private static async Task<Grant> IssueFor(World world, string method, Operation operation)
    {
        var decision = world.Policy.Evaluate(Alice, world.ReportsKey, ResourceScope.Parse(ReportsUrl, method), operation);
        Assert.True(decision.Allowed, decision.Reason);
        return await world.Grants.IssueAsync(decision.Grant!, "aud", "nonce", TimeSpan.FromMinutes(5), CancellationToken.None);
    }

    /// <summary>Uses the grant with the same principal, audience, provider and port it was issued for; only the method varies.</summary>
    private static Task<GrantUseOutcome> UseWith(World world, Grant grant, string method)
        => world.Grants.UseAsync(
            grant.Id, new GrantUseRequest(Alice, "aud", Fake, DenyByDefaultPolicy.HttpsPort, method), CancellationToken.None);

    private static void AssertNoCanaryInAudit(World world)
    {
        Assert.All(world.Audit.Events, e =>
        {
            Assert.DoesNotContain(world.Canary, e.ToString());
            Assert.DoesNotContain(FakeCredentialProvider.CanaryPrefix, e.ToString());
        });
    }

    private static void AssertRefusedAndUnspent(World world, Grant grant, GrantUseOutcome outcome)
    {
        // Refused: no grant comes back, so there is nothing for an executor to resolve the secret with.
        Assert.Equal(GrantUseResult.Denied, outcome.Result);
        Assert.Null(outcome.Grant);
        // Not marked used.
        Assert.Equal(GrantState.Available, world.Grants.StateOf(grant.Id));
        Assert.Contains(world.Audit.Events, e => e.Kind == "grant.redeem" && e.Outcome == "denied" && e.Detail == "wrong method");
        Assert.DoesNotContain(world.Audit.Events, e => e.Kind == "grant.redeem" && e.Outcome == "ok");
        AssertNoCanaryInAudit(world);
    }

    [Fact]
    public async Task A6_a_grant_for_get_reports_stores_method_get()
    {
        var world = await NewWorld();

        var get = await IssueFor(world, "GET", Operation.Read);
        var post = await IssueFor(world, "POST", Operation.Write);

        Assert.Equal("GET", get.Method);
        Assert.Equal("POST", post.Method);
        // The method is the one in the evaluated scope, not a second, separately supplied value.
        Assert.Equal(get.Resource.Method, get.Method);
        Assert.False(typeof(Grant).GetProperty(nameof(Grant.Method))!.CanWrite, "Grant.Method is writable");
        Assert.Contains(world.Audit.Events, e => e.Kind == "grant.issue" && e.Detail!.Contains("method=GET"));
    }

    [Fact]
    public async Task A6_attack_a_get_grant_is_refused_for_post_and_is_not_used_up()
    {
        var world = await NewWorld();
        var grant = await IssueFor(world, "GET", Operation.Read);

        // The attack: spend Alice's GET grant on a POST to the same URL, provider, port and credential.
        var outcome = await UseWith(world, grant, "POST");

        AssertRefusedAndUnspent(world, grant, outcome);

        // The grant was not marked used: the matching GET still releases it, exactly once.
        Assert.Equal(GrantUseResult.Released, (await UseWith(world, grant, "GET")).Result);
        Assert.Equal(GrantUseResult.Denied, (await UseWith(world, grant, "GET")).Result);
    }

    [Fact]
    public async Task A6_attack_a_post_grant_is_refused_for_get_and_is_not_used_up()
    {
        var world = await NewWorld();
        var grant = await IssueFor(world, "POST", Operation.Write);

        var outcome = await UseWith(world, grant, "GET");

        AssertRefusedAndUnspent(world, grant, outcome);
        Assert.Equal(GrantUseResult.Released, (await UseWith(world, grant, "POST")).Result);
    }

    [Theory]
    [InlineData("get")]
    [InlineData("Get")]
    [InlineData("GET ")]
    [InlineData(" GET")]
    [InlineData("")]
    [InlineData("HEAD")]
    [InlineData("PUT")]
    [InlineData("DELETE")]
    [InlineData(null)]
    public async Task A6_attack_only_the_exact_method_releases_the_grant(string? method)
    {
        var world = await NewWorld();
        var grant = await IssueFor(world, "GET", Operation.Read);

        AssertRefusedAndUnspent(world, grant, await UseWith(world, grant, method!));
    }

    [Fact]
    public async Task A6_concurrent_wrong_method_uses_do_not_consume_the_grant()
    {
        var world = await NewWorld();
        var grant = await IssueFor(world, "GET", Operation.Read);

        var results = await Task.WhenAll(Enumerable.Range(0, 32)
            .Select(_ => Task.Run(() => UseWith(world, grant, "POST"))));

        Assert.All(results, r => Assert.Equal(GrantUseResult.Denied, r.Result));
        Assert.Equal(GrantState.Available, world.Grants.StateOf(grant.Id));
        Assert.Equal(GrantUseResult.Released, (await UseWith(world, grant, "GET")).Result);
    }
}
