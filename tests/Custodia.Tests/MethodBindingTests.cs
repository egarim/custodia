using Custodia.Core;
using Custodia.Providers.Fake;

namespace Custodia.Tests;

// R3 A6: an operation is bound to its HTTP method. Before this, a grant carried the method only inside its
// resource scope and redemption never looked at it, so a grant the policy allowed for GET could be spent on
// a POST to the same URL. These are the attack tests for that: a grant is refused for any method other
// than the one the policy evaluated, the refusal consumes nothing, and no secret goes anywhere.
//
// Only the fake vault and canary secrets are used here (R-SEC2).
public sealed class MethodBindingTests
{
    private const string ReportsUrl = "https://api.example.test/reports";
    private static readonly PrincipalId Alice = new("alice");

    private sealed record World(
        FakeCredentialProvider Vault, InMemoryAuditSink Audit, InMemoryGrantStore Grants, DenyByDefaultPolicy Policy,
        CredentialRef ReportsKey, string Canary);

    /// <summary>Alice has enrolled `reports-key` in the fake vault; the policy allowlists api.example.test.</summary>
    private static async Task<World> NewWorld()
    {
        var clock = new FakeClock();
        var audit = new InMemoryAuditSink();
        var vault = new FakeCredentialProvider();
        var policy = new DenyByDefaultPolicy(new[] { "api.example.test" }, clock, vault.OwnerOf);
        var canary = FakeCredentialProvider.CanaryPrefix + Guid.NewGuid().ToString("N");
        var reportsKey = await vault.EnrollAsync(Alice, "reports-key", canary, CancellationToken.None);
        return new World(vault, audit, new InMemoryGrantStore(clock, audit), policy, reportsKey, canary);
    }

    /// <summary>Asks the policy for <paramref name="method"/> on the reports URL and issues what it allowed.</summary>
    private static async Task<Grant> IssueFor(World world, string method, Operation operation)
    {
        var decision = world.Policy.Evaluate(Alice, world.ReportsKey, ResourceScope.Parse(ReportsUrl, method), operation);
        Assert.True(decision.Allowed, decision.Reason);
        return await world.Grants.IssueAsync(decision.Grant!, "aud", "nonce", TimeSpan.FromMinutes(5), CancellationToken.None);
    }

    private static string MethodOf(string method) => ResourceScope.Parse(ReportsUrl, method).Method;

    private static void AssertNoCanaryInAudit(World world)
    {
        Assert.All(world.Audit.Events, e =>
        {
            Assert.DoesNotContain(world.Canary, e.ToString());
            Assert.DoesNotContain(FakeCredentialProvider.CanaryPrefix, e.ToString());
        });
    }

    [Fact]
    public async Task A6_a_grant_records_the_http_method_it_was_issued_for()
    {
        var world = await NewWorld();

        var get = await IssueFor(world, "GET", Operation.Read);
        var post = await IssueFor(world, "POST", Operation.Write);

        Assert.Equal("GET", get.Method);
        Assert.Equal("POST", post.Method);
        // The method is the one in the evaluated scope, not a second, separately supplied value.
        Assert.Equal(get.Resource.Method, get.Method);
        Assert.Equal(post.Resource.Method, post.Method);
    }

    [Fact]
    public async Task A6_attack_a_get_grant_is_refused_for_post_and_is_not_used_up()
    {
        var world = await NewWorld();
        var grant = await IssueFor(world, "GET", Operation.Read);

        // The attack: spend Alice's GET grant on a POST to the same URL, provider, port and credential.
        var redeemed = await world.Grants.RedeemAsync(grant.Id, Alice, "aud", MethodOf("POST"), CancellationToken.None);

        // Refused: nothing comes back for an executor to resolve the secret with, and the grant is not spent.
        Assert.Null(redeemed);
        Assert.Equal(GrantState.Available, world.Grants.StateOf(grant.Id));
        Assert.Contains(world.Audit.Events, e => e.Kind == "grant.redeem" && e.Outcome == "denied" && e.Detail == "wrong method");
        Assert.DoesNotContain(world.Audit.Events, e => e.Kind == "grant.redeem" && e.Outcome == "ok");
        AssertNoCanaryInAudit(world);

        // The grant was not marked used: the matching GET still redeems it, exactly once.
        Assert.NotNull(await world.Grants.RedeemAsync(grant.Id, Alice, "aud", "GET", CancellationToken.None));
        Assert.Null(await world.Grants.RedeemAsync(grant.Id, Alice, "aud", "GET", CancellationToken.None));
    }

    [Fact]
    public async Task A6_attack_a_post_grant_is_refused_for_get_and_is_not_used_up()
    {
        var world = await NewWorld();
        var grant = await IssueFor(world, "POST", Operation.Write);

        var redeemed = await world.Grants.RedeemAsync(grant.Id, Alice, "aud", MethodOf("GET"), CancellationToken.None);

        Assert.Null(redeemed);
        Assert.Equal(GrantState.Available, world.Grants.StateOf(grant.Id));
        Assert.Contains(world.Audit.Events, e => e.Kind == "grant.redeem" && e.Outcome == "denied" && e.Detail == "wrong method");
        AssertNoCanaryInAudit(world);

        Assert.NotNull(await world.Grants.RedeemAsync(grant.Id, Alice, "aud", "POST", CancellationToken.None));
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
    public async Task A6_attack_only_the_exact_method_redeems(string? method)
    {
        var world = await NewWorld();
        var grant = await IssueFor(world, "GET", Operation.Read);

        Assert.Null(await world.Grants.RedeemAsync(grant.Id, Alice, "aud", method!, CancellationToken.None));
        Assert.Equal(GrantState.Available, world.Grants.StateOf(grant.Id));
    }

    [Fact]
    public async Task A6_concurrent_wrong_method_redemptions_do_not_consume_the_grant()
    {
        var world = await NewWorld();
        var grant = await IssueFor(world, "GET", Operation.Read);

        var results = await Task.WhenAll(Enumerable.Range(0, 32)
            .Select(_ => Task.Run(() => world.Grants.RedeemAsync(grant.Id, Alice, "aud", "POST", CancellationToken.None))));

        Assert.All(results, Assert.Null);
        Assert.Equal(GrantState.Available, world.Grants.StateOf(grant.Id));
        Assert.NotNull(await world.Grants.RedeemAsync(grant.Id, Alice, "aud", "GET", CancellationToken.None));
    }
}
