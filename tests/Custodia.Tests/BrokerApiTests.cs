using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text.Json;
using Custodia.Core;
using Custodia.Providers.Fake;

namespace Custodia.Tests;

// T-CUS-04 / R3 A12 / REQ-9: the public broker API requests and executes through the policy only.
// B01-B06 follow the task's acceptance criteria; B07-B10 are the attack tests: everything an agent can
// reach through PublicBrokerApi is tried, and none of it creates, widens or spends a grant outside the
// policy and the store's lifecycle, and no result carries the secret.
//
// No network, no real provider: the executor here is a test double that "applies" a fake canary secret
// broker-side and returns a redacted receipt (R-SEC2).
public sealed class BrokerApiTests
{
    private const string ReportsUrl = "https://api.example.test/v1/reports";
    private const string UsersUrl = "https://api.example.test/v1/users";

    private static readonly PrincipalId Alice = new("alice");
    private static readonly PrincipalId Mallory = new("mallory");
    private static readonly AgentId BuildBot = new("build-bot");
    private static readonly AgentId OtherBot = new("other-bot");
    private static readonly AgentId MalloryAgent = new("mallory");
    private static readonly AgentId Unregistered = new("eve");
    private static readonly CredentialRef ReportsKey = new("alice/reports-key");
    private static readonly CredentialRef MalloryKey = new("mallory/own-key");

    /// <summary>The executor the broker hands a released grant to. It sees the secret; nothing it returns does.</summary>
    private sealed class FakeExecutor(IReadOnlyDictionary<CredentialRef, string> secrets) : IProtectedExecutor
    {
        private int _calls;

        public int Calls => Volatile.Read(ref _calls);
        public string? LastAppliedSecret { get; private set; }
        public string? LastIdempotencyKey { get; private set; }
        public bool Throw { get; set; }

        public async Task<ExecutionReceipt> ExecuteAsync(Grant grant, string idempotencyKey, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _calls);
            LastIdempotencyKey = idempotencyKey;
            await Task.Yield();
            // The secret is resolved and applied here, broker-side, and goes no further.
            LastAppliedSecret = secrets[grant.Credential];
            if (Throw) throw new InvalidOperationException($"upstream rejected key {LastAppliedSecret}");
            return new ExecutionReceipt(grant.Id, grant.Principal, grant.Resource, grant.Operation, 200, DateTimeOffset.UnixEpoch, Redacted: true);
        }
    }

    private sealed record World(
        PublicBrokerApi Broker, InMemoryGrantStore Store, InMemoryExecutionRecordStore Executions,
        InMemoryAuditSink Audit, FakeClock Clock, FakeExecutor Executor, string Canary);

    private static World NewWorld()
    {
        var clock = new FakeClock();
        var audit = new InMemoryAuditSink();
        var store = new InMemoryGrantStore(clock, audit);
        var executions = new InMemoryExecutionRecordStore();
        var canary = FakeCredentialProvider.CanaryPrefix + Guid.NewGuid().ToString("N");
        var executor = new FakeExecutor(new Dictionary<CredentialRef, string>
        {
            [ReportsKey] = canary,
            [MalloryKey] = FakeCredentialProvider.CanaryPrefix + "mallory",
        });
        var policy = new DenyByDefaultPolicy(
            new[] { "api.example.test" }, clock,
            reference => reference.Value switch { "alice/reports-key" => Alice, "mallory/own-key" => Mallory, _ => null },
            FakeCredentialProvider.ProviderName,
            new Dictionary<CredentialRef, IReadOnlyCollection<string>> { [ReportsKey] = ["/v1/reports"], [MalloryKey] = ["/v1/users"] });
        var agents = new Dictionary<AgentId, PrincipalId> { [BuildBot] = Alice, [OtherBot] = Alice, [MalloryAgent] = Mallory };
        var broker = new PublicBrokerApi(policy, store, executions, executor, audit, clock, FakeCredentialProvider.ProviderName, agents);
        return new World(broker, store, executions, audit, clock, executor, canary);
    }

    private static GrantRequest ReportsRequest => new(ReportsKey, "GET", ReportsUrl);

    private static ExecuteRequest ExactExecute => new(BuildBot, "GET", ReportsUrl);

    private static async Task<BrokerGrant> RequestReports(World world)
    {
        var grant = await world.Broker.RequestAsync(ReportsRequest, BuildBot);
        Assert.NotNull(grant);
        return grant;
    }

    private static void AssertNoSecret(World world, object? value)
    {
        if (value is null) return;
        foreach (var text in new[] { value.ToString()!, JsonSerializer.Serialize(value, value.GetType()) })
        {
            Assert.DoesNotContain(world.Canary, text);
            Assert.DoesNotContain(FakeCredentialProvider.CanaryPrefix, text);
        }
    }

    private static void AssertNoSecretInAudit(World world)
        => Assert.All(world.Audit.Events, e => AssertNoSecret(world, e));

    private static async Task AssertFailsAndUnspent(World world, BrokerGrant grant, ExecuteRequest request)
    {
        var result = await world.Broker.ExecuteAsync(grant, request);
        Assert.False(result.Succeeded);
        Assert.Null(result.Receipt);
        AssertNoSecret(world, result);
        Assert.Equal(GrantState.Available, world.Store.StateOf(grant.Id));
        Assert.Equal(0, world.Executor.Calls);
    }

    [Fact]
    public async Task B01_an_allowed_request_returns_an_available_grant_with_no_secret()
    {
        var world = NewWorld();

        var grant = await RequestReports(world);

        Assert.Equal(BrokerGrantState.Available, grant.State);
        Assert.Equal(GrantState.Available, world.Store.StateOf(grant.Id));
        Assert.Equal(BuildBot, grant.Agent);
        Assert.Equal("GET", grant.Method);
        Assert.Equal(ReportsUrl, grant.Url);
        Assert.Equal(world.Clock.UtcNow + PublicBrokerApi.GrantLifetime, grant.ExpiresAt);
        Assert.Equal(1, world.Store.Count);

        // No secret, no credential value, no raw key in the handle, its text or its serialized form.
        Assert.DoesNotContain(typeof(BrokerGrant).GetProperties(), p =>
            p.Name.Contains("Secret", StringComparison.OrdinalIgnoreCase)
            || p.Name.Contains("CredentialValue", StringComparison.OrdinalIgnoreCase)
            || p.Name.Contains("Credential", StringComparison.OrdinalIgnoreCase));
        AssertNoSecret(world, grant);
        AssertNoSecretInAudit(world);
    }

    [Fact]
    public async Task B02_the_same_request_for_mallory_returns_null_and_adds_no_grant()
    {
        var world = NewWorld();

        // Mallory acts for herself; the policy refuses Alice's credential to her.
        Assert.Null(await world.Broker.RequestAsync(ReportsRequest, MalloryAgent));
        // An agent the broker host never registered gets nothing either.
        Assert.Null(await world.Broker.RequestAsync(ReportsRequest, Unregistered));
        Assert.Null(await world.Broker.RequestAsync(ReportsRequest, default));

        Assert.Equal(0, world.Store.Count);
        Assert.DoesNotContain(world.Audit.Events, e => e.Kind == "grant.issue");
        Assert.Contains(world.Audit.Events, e => e.Kind == "broker.request" && e.Outcome == "denied"
            && e.Detail!.Contains("credential is not owned by this principal", StringComparison.Ordinal));
        AssertNoSecretInAudit(world);
    }

    [Fact]
    public async Task B03_an_exact_execute_succeeds_and_marks_the_grant_used_once()
    {
        var world = NewWorld();
        var grant = await RequestReports(world);

        var result = await world.Broker.ExecuteAsync(grant, ExactExecute);

        Assert.True(result.Succeeded, result.Reason);
        Assert.NotNull(result.Receipt);
        Assert.Equal(200, result.Receipt.StatusCode);
        Assert.True(result.Receipt.Redacted);
        Assert.Equal(grant.Id, result.Receipt.Grant);
        Assert.Equal(GrantState.Committed, world.Store.StateOf(grant.Id));
        Assert.Equal(1, world.Executor.Calls);
        Assert.Single(world.Audit.Events, e => e.Kind == "grant.redeem" && e.Outcome == "ok");

        // The executor applied the canary broker-side; it is nowhere in what the agent got back.
        Assert.Equal(world.Canary, world.Executor.LastAppliedSecret);
        AssertNoSecret(world, result);
        AssertNoSecretInAudit(world);
    }

    [Fact]
    public async Task B04_a_second_execute_with_the_same_grant_fails_and_does_not_execute()
    {
        var world = NewWorld();
        var grant = await RequestReports(world);
        Assert.True((await world.Broker.ExecuteAsync(grant, ExactExecute)).Succeeded);

        var second = await world.Broker.ExecuteAsync(grant, ExactExecute);

        Assert.False(second.Succeeded);
        Assert.Null(second.Receipt);
        Assert.Equal(1, world.Executor.Calls);
        Assert.Equal(GrantState.Committed, world.Store.StateOf(grant.Id));
        Assert.Single(world.Audit.Events, e => e.Kind == "grant.redeem" && e.Outcome == "ok");
        AssertNoSecret(world, second);
    }

    public static TheoryData<string, string, string> Mismatches => new()
    {
        // agent, method, url
        { "other-bot", "GET", ReportsUrl },   // another registered agent of the same principal
        { "mallory", "GET", ReportsUrl },     // another principal's agent
        { "eve", "GET", ReportsUrl },         // an unregistered agent
        { "", "GET", ReportsUrl },
        { "build-bot", "POST", ReportsUrl },  // another method
        { "build-bot", "get", ReportsUrl },   // no case folding
        { "build-bot", "", ReportsUrl },
        { "build-bot", "GET", UsersUrl },     // another path
        { "build-bot", "GET", ReportsUrl + "/" },
        { "build-bot", "GET", "https://api.example.test/v1/reports/../reports" },
        { "build-bot", "GET", "https://api.example.test/v1/%2e%2e/v1/reports" },
        { "build-bot", "GET", "https://API.example.test/v1/reports" },
        { "build-bot", "GET", "https://evil.test/v1/reports" },     // another host
        { "build-bot", "GET", "https://api.example.test:8443/v1/reports" },
        { "build-bot", "GET", "http://api.example.test/v1/reports" },
        { "build-bot", "GET", ReportsUrl + "?all=true" },
        { "build-bot", "GET", "" },
    };

    [Theory]
    [MemberData(nameof(Mismatches))]
    public async Task B04_an_execute_with_another_agent_method_or_path_fails_and_consumes_nothing(string agent, string method, string url)
    {
        var world = NewWorld();
        var grant = await RequestReports(world);

        await AssertFailsAndUnspent(world, grant, new ExecuteRequest(new AgentId(agent), method, url));

        // The refusal took nothing: the exact request still works, once.
        Assert.True((await world.Broker.ExecuteAsync(grant, ExactExecute)).Succeeded);
        Assert.Equal(1, world.Executor.Calls);
        AssertNoSecretInAudit(world);
    }

    [Fact]
    public async Task B04_an_execute_after_expiry_fails_and_does_not_execute()
    {
        var world = NewWorld();
        var grant = await RequestReports(world);

        world.Clock.Advance(PublicBrokerApi.GrantLifetime);
        var result = await world.Broker.ExecuteAsync(grant, ExactExecute);

        Assert.False(result.Succeeded);
        Assert.Null(result.Receipt);
        Assert.Equal(0, world.Executor.Calls);
        Assert.Equal(GrantState.Expired, world.Store.StateOf(grant.Id));
        AssertNoSecret(world, result);
        AssertNoSecretInAudit(world);
    }

    [Fact]
    public async Task B04_an_executor_failure_returns_no_secret_and_leaves_the_grant_spent()
    {
        var world = NewWorld();
        var grant = await RequestReports(world);
        world.Executor.Throw = true;

        var result = await world.Broker.ExecuteAsync(grant, ExactExecute);

        // The executor's exception names the canary; the agent never sees it.
        Assert.False(result.Succeeded);
        AssertNoSecret(world, result);
        AssertNoSecretInAudit(world);
        Assert.Equal(GrantState.Committed, world.Store.StateOf(grant.Id));
        world.Executor.Throw = false;
        Assert.False((await world.Broker.ExecuteAsync(grant, ExactExecute)).Succeeded);
        Assert.Equal(1, world.Executor.Calls);
    }

    private static readonly Type[] RawSecretTypes =
        [typeof(string), typeof(ReadOnlyMemory<char>), typeof(Memory<char>), typeof(char[]), typeof(ReadOnlySpan<char>), typeof(Span<char>)];

    private static IEnumerable<Type> Unwrap(Type type)
    {
        yield return type;
        if (type.IsByRef || type.IsArray) foreach (var inner in Unwrap(type.GetElementType()!)) yield return inner;
        if (type.IsGenericType) foreach (var argument in type.GetGenericArguments()) foreach (var inner in Unwrap(argument)) yield return inner;
    }

    [Fact]
    public void B05_the_public_api_accepts_and_returns_no_raw_secret()
    {
        var api = typeof(PublicBrokerApi);
        var members = api.GetMembers(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static);
        var objectMethods = typeof(object).GetMethods().Select(m => m.Name).ToHashSet();

        // Exactly the two operations, plus the lifetime constant; no property, no public constructor.
        Assert.Equal(
            new[] { nameof(PublicBrokerApi.ExecuteAsync), nameof(PublicBrokerApi.GrantLifetime), nameof(PublicBrokerApi.RequestAsync) },
            members.Where(m => !objectMethods.Contains(m.Name)).Select(m => m.Name).OrderBy(n => n, StringComparer.Ordinal));
        Assert.Empty(api.GetConstructors(BindingFlags.Public | BindingFlags.Instance));
        Assert.Empty(api.GetProperties(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static));

        foreach (var method in api.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static).Where(m => !objectMethods.Contains(m.Name)))
        {
            var signature = method.GetParameters().Select(p => p.ParameterType).Append(method.ReturnType).SelectMany(Unwrap).ToArray();
            Assert.DoesNotContain(signature, type => RawSecretTypes.Contains(type));
            Assert.DoesNotContain(method.GetParameters(), p =>
                p.Name!.Contains("Secret", StringComparison.OrdinalIgnoreCase) || p.Name.Contains("CredentialValue", StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain("Secret", method.ToString(), StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("CredentialValue", method.ToString(), StringComparison.OrdinalIgnoreCase);
        }

        // Nothing the API hands out or takes in has a secret-shaped member either.
        foreach (var type in new[] { typeof(BrokerGrant), typeof(ExecutionResult), typeof(ExecutionReceipt), typeof(GrantRequest), typeof(ExecuteRequest), typeof(AgentId) })
        {
            Assert.All(type.GetProperties(), property =>
            {
                Assert.DoesNotContain("Secret", property.Name, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("CredentialValue", property.Name, StringComparison.OrdinalIgnoreCase);
                Assert.False(property.PropertyType == typeof(ReadOnlyMemory<char>) || property.PropertyType == typeof(char[]));
            });
        }
    }

    [Fact]
    public void B06_the_api_exposes_no_store_capability_policy_decision_or_internal_grant()
    {
        var authority = new[]
        {
            typeof(IGrantStore), typeof(InMemoryGrantStore), typeof(Grant), typeof(AllowedGrant), typeof(PolicyDecision),
            typeof(GrantState), typeof(GrantUseRequest), typeof(IProtectedExecutor), typeof(ICredentialProvider), typeof(DenyByDefaultPolicy),
        };

        foreach (var method in typeof(PublicBrokerApi).GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static))
        {
            var signature = method.GetParameters().Select(p => p.ParameterType).Append(method.ReturnType).SelectMany(Unwrap);
            Assert.DoesNotContain(signature, type => authority.Contains(type));
        }
        Assert.Empty(typeof(PublicBrokerApi).GetFields(BindingFlags.Public | BindingFlags.Instance));

        // The handle and result are not constructible, copyable or settable from outside.
        foreach (var type in new[] { typeof(BrokerGrant), typeof(ExecutionResult) })
        {
            Assert.True(type.IsSealed);
            Assert.Empty(type.GetConstructors(BindingFlags.Public | BindingFlags.Instance));
            Assert.Null(type.GetMethod("<Clone>$", BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance));
            Assert.All(type.GetProperties(), p => Assert.False(p.CanWrite, $"{type.Name}.{p.Name} is writable"));
            Assert.DoesNotContain(type.GetMethods(BindingFlags.Public | BindingFlags.Static), m => m.ReturnType == type);
        }
    }

    [Fact]
    public async Task B07_attack_no_request_outside_the_policy_creates_a_grant()
    {
        var world = NewWorld();

        var attempts = new (GrantRequest Request, AgentId Agent)[]
        {
            (new GrantRequest(ReportsKey, "GET", UsersUrl), BuildBot),                          // path not allowlisted for the key
            (new GrantRequest(ReportsKey, "DELETE", ReportsUrl), BuildBot),                     // method the policy does not know
            (new GrantRequest(ReportsKey, "get", ReportsUrl), BuildBot),                        // not canonical
            (new GrantRequest(ReportsKey, "GET", "https://evil.test/v1/reports"), BuildBot),    // host not allowlisted
            (new GrantRequest(ReportsKey, "GET", "http://api.example.test/v1/reports"), BuildBot),
            (new GrantRequest(ReportsKey, "GET", "https://api.example.test:8443/v1/reports"), BuildBot),
            (new GrantRequest(ReportsKey, "GET", "https://api.example.test/v1/users/../reports"), BuildBot),
            (new GrantRequest(ReportsKey, "GET", "https://api.example.test/v1/%2e%2e/v1/reports"), BuildBot),
            (new GrantRequest(ReportsKey, "GET", "https://api.example.test//evil.test/v1/reports"), BuildBot),
            (new GrantRequest(ReportsKey, "GET", ReportsUrl + "?scope=all"), BuildBot),
            (new GrantRequest(ReportsKey, "GET", "/v1/reports"), BuildBot),
            (new GrantRequest(new CredentialRef("alice/unknown-key"), "GET", ReportsUrl), BuildBot),
            (new GrantRequest(default, "GET", ReportsUrl), BuildBot),
            (new GrantRequest(MalloryKey, "GET", "https://api.example.test/v1/users"), BuildBot), // build-bot acts for Alice, not Mallory
            (new GrantRequest(ReportsKey, "GET", ReportsUrl), MalloryAgent),
            (new GrantRequest(ReportsKey, "GET", ReportsUrl), Unregistered),
            (new GrantRequest(ReportsKey, null!, null!), BuildBot),
            (null!, BuildBot),
        };

        foreach (var (request, agent) in attempts)
            Assert.Null(await world.Broker.RequestAsync(request, agent));

        Assert.Equal(0, world.Store.Count);
        Assert.DoesNotContain(world.Audit.Events, e => e.Kind == "grant.issue");
        Assert.Equal(attempts.Length, world.Audit.Events.Count(e => e.Kind == "broker.request" && e.Outcome == "denied"));
        AssertNoSecretInAudit(world);
    }

    [Fact]
    public async Task B08_attack_a_forged_or_tampered_handle_cannot_reserve_widen_or_spend_a_grant()
    {
        var world = NewWorld();
        var grant = await RequestReports(world);

        // A handle built without the broker, with every field default: no grant behind it.
        var forged = (BrokerGrant)RuntimeHelpers.GetUninitializedObject(typeof(BrokerGrant));
        Assert.False((await world.Broker.ExecuteAsync(forged, ExactExecute)).Succeeded);
        Assert.False((await world.Broker.ExecuteAsync(null!, ExactExecute)).Succeeded);
        Assert.False((await world.Broker.ExecuteAsync(grant, null!)).Succeeded);

        // Widening by rewriting the handle's own fields does nothing: the broker checks what it issued.
        var widened = (BrokerGrant)RuntimeHelpers.GetUninitializedObject(typeof(BrokerGrant));
        foreach (var (name, value) in new (string, object)[]
                 { ("Id", grant.Id), ("Agent", MalloryAgent), ("Method", "POST"), ("Url", UsersUrl), ("ExpiresAt", DateTimeOffset.MaxValue) })
            typeof(BrokerGrant).GetField($"<{name}>k__BackingField", BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(widened, value);
        await AssertFailsAndUnspent(world, widened, new ExecuteRequest(MalloryAgent, "POST", UsersUrl));
        await AssertFailsAndUnspent(world, widened, new ExecuteRequest(BuildBot, "POST", UsersUrl));
        await AssertFailsAndUnspent(world, widened, new ExecuteRequest(BuildBot, "GET", UsersUrl));

        // Mallory has her own legitimate grant; it cannot be pointed at Alice's resource either.
        var mallorys = await world.Broker.RequestAsync(new GrantRequest(MalloryKey, "GET", UsersUrl), MalloryAgent);
        Assert.NotNull(mallorys);
        var stolen = await world.Broker.ExecuteAsync(mallorys, new ExecuteRequest(MalloryAgent, "GET", ReportsUrl));
        Assert.False(stolen.Succeeded);
        Assert.False((await world.Broker.ExecuteAsync(grant, new ExecuteRequest(MalloryAgent, "GET", ReportsUrl))).Succeeded);
        Assert.Equal(0, world.Executor.Calls);

        // Only the exact execute moves Alice's grant from Available to Used.
        Assert.Equal(GrantState.Available, world.Store.StateOf(grant.Id));
        Assert.True((await world.Broker.ExecuteAsync(grant, ExactExecute)).Succeeded);
        Assert.Equal(GrantState.Committed, world.Store.StateOf(grant.Id));
        Assert.Equal(GrantState.Available, world.Store.StateOf(mallorys.Id));
        Assert.Equal(2, world.Store.Count);
        AssertNoSecretInAudit(world);
    }

    [Fact]
    public async Task B09_attack_a_grant_issued_outside_this_broker_is_not_executable_through_it()
    {
        var world = NewWorld();
        var handle = await RequestReports(world);

        // A second broker over its own store: the id of a grant it never issued is unknown to it.
        var other = NewWorld();
        Assert.False((await other.Broker.ExecuteAsync(handle, ExactExecute)).Succeeded);
        Assert.Equal(0, other.Executor.Calls);
        Assert.Equal(GrantState.Available, world.Store.StateOf(handle.Id));
    }

    [Fact]
    public async Task B10_attack_concurrent_executes_of_one_grant_execute_once()
    {
        var world = NewWorld();
        var grant = await RequestReports(world);

        var results = await Task.WhenAll(Enumerable.Range(0, 32).Select(_ => Task.Run(() => world.Broker.ExecuteAsync(grant, ExactExecute))));

        Assert.Single(results, r => r.Succeeded);
        Assert.Equal(1, world.Executor.Calls);
        Assert.Equal(GrantState.Committed, world.Store.StateOf(grant.Id));
        Assert.All(results, r => AssertNoSecret(world, r));
    }
}
