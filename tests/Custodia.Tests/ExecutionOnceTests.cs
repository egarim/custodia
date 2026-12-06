using System.Net;
using System.Text;
using System.Text.Json;
using Custodia.Core;
using Custodia.Providers.Fake;

namespace Custodia.Tests;

// T-CUS-06 / R3 A10: at-most-once execution. A per-grant execution record is written (Executing) before
// the executor runs, moves once to Executed or Indeterminate, and a grant that already has one is never
// executed again. The executor sends the record's key as Idempotency-Key, never retries, and timeouts or
// cancellations become Indeterminate. No network, no real secret: a fake handler and a canary in the fake
// vault (R-SEC2).
//
// X01-X07 are the acceptance criteria; X08-X10 are attack tests on what this closes (R-SEC1).
public sealed class ExecutionOnceTests
{
    private const string Canary = "fake-secret-canary-t-cus-06";
    private const string ReportsUrl = "https://api.example.test/v1/reports";
    private const string SecretHeaderName = "X-Test-Secret";

    private static readonly PrincipalId Alice = new("alice");
    private static readonly AgentId BuildBot = new("build-bot");

    private sealed record Fixture(
        FakeClock Clock,
        InMemoryAuditSink Audit,
        InMemoryGrantStore Grants,
        InMemoryExecutionRecordStore Executions,
        FakeCredentialProvider Vault,
        CredentialRef Credential,
        DenyByDefaultPolicy Policy,
        string Canary)
    {
        public PublicBrokerApi Broker(IProtectedExecutor executor)
            => new(Policy, Grants, Executions, executor, Audit, Clock, Vault.Name,
                new Dictionary<AgentId, PrincipalId> { [BuildBot] = Alice });
    }

    /// <summary>What the handler saw: the idempotency key it was sent, copied before the request is disposed.</summary>
    private sealed class FakeHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, CancellationToken, int, Task<HttpResponseMessage>> _respond;
        private int _calls;

        public FakeHandler(Func<HttpRequestMessage, CancellationToken, int, Task<HttpResponseMessage>>? respond = null)
            => _respond = respond ?? ((_, _, _) => Task.FromResult(Ok()));

        public int Calls => Volatile.Read(ref _calls);
        public List<string?> IdempotencyKeys { get; } = new();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var call = Interlocked.Increment(ref _calls);
            lock (IdempotencyKeys)
                IdempotencyKeys.Add(request.Headers.TryGetValues(ExecutionKey.HeaderName, out var values) ? values.Single() : null);
            var response = await _respond(request, cancellationToken, call).ConfigureAwait(false);
            response.RequestMessage ??= request;
            return response;
        }
    }

    private static HttpResponseMessage Ok(string body = "{}")
        => new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    private static async Task<Fixture> NewFixture(string canary = Canary)
    {
        var clock = new FakeClock();
        var audit = new InMemoryAuditSink();
        var grants = new InMemoryGrantStore(clock, audit);
        var executions = new InMemoryExecutionRecordStore();
        var vault = new FakeCredentialProvider();
        var credential = await vault.EnrollAsync(Alice, "reports key", canary, CancellationToken.None);
        var policy = new DenyByDefaultPolicy(
            new[] { "api.example.test" }, clock, vault.OwnerOf, vault.Name,
            new Dictionary<CredentialRef, IReadOnlyCollection<string>> { [credential] = ["/v1/reports"] });
        return new Fixture(clock, audit, grants, executions, vault, credential, policy, canary);
    }

    private static HttpProtectedExecutor NewHttpExecutor(Fixture fixture, FakeHandler handler, TimeSpan? timeout = null)
        => new(handler, fixture.Vault,
            new Dictionary<CredentialRef, SecretHeader> { [fixture.Credential] = new SecretHeader(SecretHeaderName) },
            fixture.Clock, timeout);

    private static async Task<BrokerGrant> Request(PublicBrokerApi broker, Fixture fixture)
    {
        var grant = await broker.RequestAsync(new GrantRequest(fixture.Credential, "POST", ReportsUrl), BuildBot);
        Assert.NotNull(grant);
        return grant;
    }

    private static ExecuteRequest ExactExecute => new(BuildBot, "POST", ReportsUrl);

    private static void AssertNoCanary(string? text, string canary = Canary)
    {
        if (text is not null) Assert.DoesNotContain(canary, text, StringComparison.Ordinal);
    }

    private static void AssertNoCanary(object value, string canary = Canary)
    {
        AssertNoCanary(value.ToString(), canary);
        AssertNoCanary(JsonSerializer.Serialize(value, value.GetType()), canary);
    }

    /// <summary>An executor that reads the execution store on entry, so X01 can see what the broker wrote.</summary>
    private sealed class RecordingExecutor(IExecutionRecordStore executions) : IProtectedExecutor
    {
        public int Calls { get; private set; }
        public ExecutionRecord? SeenOnEntry { get; private set; }
        public string? Key { get; private set; }

        public async Task<ExecutionReceipt> ExecuteAsync(Grant grant, string idempotencyKey, CancellationToken cancellationToken)
        {
            Calls++;
            Key = idempotencyKey;
            SeenOnEntry = await executions.FindAsync(grant.Id).ConfigureAwait(false);
            return new ExecutionReceipt(grant.Id, grant.Principal, grant.Resource, grant.Operation,
                200, DateTimeOffset.UnixEpoch, Redacted: true);
        }
    }

    // ---- acceptance criteria ----

    [Fact]
    public async Task X01_the_execution_record_is_executing_before_the_executor_is_invoked()
    {
        var fixture = await NewFixture();
        var probe = new RecordingExecutor(fixture.Executions);
        var broker = fixture.Broker(probe);
        var grant = await Request(broker, fixture);

        var result = await broker.ExecuteAsync(grant, ExactExecute);

        Assert.True(result.Succeeded, result.Reason);
        Assert.Equal(1, probe.Calls);
        // The record existed, and was still Executing, when the executor read the store on entry.
        Assert.NotNull(probe.SeenOnEntry);
        Assert.Equal(ExecutionState.Executing, probe.SeenOnEntry!.State);
        Assert.Equal(grant.Id, probe.SeenOnEntry.Grant);
        Assert.Equal(probe.Key, probe.SeenOnEntry.Key);
        // The successful call then moved it to Executed.
        Assert.Equal(ExecutionState.Executed, fixture.Executions.StateOf(grant.Id));
    }

    [Fact]
    public async Task X02_a_second_execution_is_refused_without_calling_the_http_executor_again()
    {
        var fixture = await NewFixture();
        var handler = new FakeHandler();
        var broker = fixture.Broker(NewHttpExecutor(fixture, handler));
        var grant = await Request(broker, fixture);

        var first = await broker.ExecuteAsync(grant, ExactExecute);
        var second = await broker.ExecuteAsync(grant, ExactExecute);

        Assert.True(first.Succeeded, first.Reason);
        Assert.False(second.Succeeded);
        Assert.Null(second.Receipt);
        Assert.Equal(1, handler.Calls);
        Assert.Equal(ExecutionState.Executed, fixture.Executions.StateOf(grant.Id));
        AssertNoCanary(second);
    }

    [Fact]
    public async Task X02_concurrent_executions_of_one_grant_call_the_http_executor_once()
    {
        var fixture = await NewFixture();
        var handler = new FakeHandler();
        var broker = fixture.Broker(NewHttpExecutor(fixture, handler));
        var grant = await Request(broker, fixture);

        var results = await Task.WhenAll(Enumerable.Range(0, 32)
            .Select(_ => Task.Run(() => broker.ExecuteAsync(grant, ExactExecute))));

        Assert.Single(results, result => result.Succeeded);
        Assert.Equal(1, handler.Calls);
        Assert.Equal(ExecutionState.Executed, fixture.Executions.StateOf(grant.Id));
        Assert.All(results, result => AssertNoCanary(result));
    }

    [Fact]
    public async Task X03_success_moves_the_record_to_executed_and_sends_its_key_as_idempotency_key()
    {
        var fixture = await NewFixture();
        var handler = new FakeHandler();
        var broker = fixture.Broker(NewHttpExecutor(fixture, handler));
        var grant = await Request(broker, fixture);

        var result = await broker.ExecuteAsync(grant, ExactExecute);

        Assert.True(result.Succeeded, result.Reason);
        var record = fixture.Executions.RecordOf(grant.Id);
        Assert.NotNull(record);
        Assert.Equal(ExecutionState.Executed, record!.State);
        // The header the fake handler captured is the record's own key.
        Assert.Equal(new[] { record.Key }, handler.IdempotencyKeys);
        Assert.Equal(ExecutionKey.For(grant.Id, ResourceScope.Parse(ReportsUrl, "POST")), record.Key);
    }

    [Fact]
    public async Task X04_a_timeout_moves_the_record_to_indeterminate_and_is_not_retried()
    {
        var fixture = await NewFixture();
        // The handler never returns; the executor's own timeout cancels it.
        var handler = new FakeHandler(async (_, token, _) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, token);
            return Ok();
        });
        var broker = fixture.Broker(NewHttpExecutor(fixture, handler, TimeSpan.FromMilliseconds(50)));
        var grant = await Request(broker, fixture);

        var result = await broker.ExecuteAsync(grant, ExactExecute);

        Assert.False(result.Succeeded);
        Assert.Equal(1, handler.Calls);
        Assert.Equal(ExecutionState.Indeterminate, fixture.Executions.StateOf(grant.Id));

        // A later attempt on the same grant is refused and sends nothing.
        var again = await broker.ExecuteAsync(grant, ExactExecute);
        Assert.False(again.Succeeded);
        Assert.Equal(1, handler.Calls);
        AssertNoCanary(again);
    }

    [Fact]
    public async Task X04_a_cancellation_moves_the_record_to_indeterminate_and_is_not_retried()
    {
        var fixture = await NewFixture();
        using var cts = new CancellationTokenSource();
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var handler = new FakeHandler(async (_, token, _) =>
        {
            started.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, token);
            return Ok();
        });
        var broker = fixture.Broker(NewHttpExecutor(fixture, handler));
        var grant = await Request(broker, fixture);

        var executing = broker.ExecuteAsync(grant, ExactExecute, cts.Token);
        await started.Task;
        cts.Cancel();
        var result = await executing;

        Assert.False(result.Succeeded);
        Assert.Equal(1, handler.Calls);
        Assert.Equal(ExecutionState.Indeterminate, fixture.Executions.StateOf(grant.Id));

        var again = await broker.ExecuteAsync(grant, ExactExecute);
        Assert.False(again.Succeeded);
        Assert.Equal(1, handler.Calls);
    }

    [Fact]
    public void X05_the_key_is_stable_for_a_grant_and_request_and_changes_with_the_request()
    {
        var grant = new GrantId(Guid.NewGuid());
        var reports = ResourceScope.Parse(ReportsUrl, "POST");

        var key = ExecutionKey.For(grant, reports);

        Assert.Equal(key, ExecutionKey.For(grant, ResourceScope.Parse(ReportsUrl, "POST")));
        Assert.NotEqual(key, ExecutionKey.For(new GrantId(Guid.NewGuid()), reports));
        Assert.NotEqual(key, ExecutionKey.For(grant, ResourceScope.Parse(ReportsUrl, "GET")));
        Assert.NotEqual(key, ExecutionKey.For(grant, ResourceScope.Parse("https://api.example.test/v1/users", "POST")));
        Assert.NotEqual(key, ExecutionKey.For(grant, ResourceScope.Parse("https://other.example.test/v1/reports", "POST")));
        // A digest, lowercase hex, carrying no secret.
        Assert.Equal(64, key.Length);
        Assert.All(key, c => Assert.True(c is >= '0' and <= '9' or >= 'a' and <= 'f'));
        AssertNoCanary(key);
    }

    [Fact]
    public async Task X06_an_unwritable_record_fails_closed_without_sending_or_releasing()
    {
        var fixture = await NewFixture();
        var handler = new FakeHandler();
        var broker = fixture.Broker(NewHttpExecutor(fixture, handler));
        var grant = await Request(broker, fixture);
        fixture.Executions.FailClosed = true;

        var result = await broker.ExecuteAsync(grant, ExactExecute);

        Assert.False(result.Succeeded);
        Assert.Equal(0, handler.Calls);                        // the executor was never invoked
        Assert.Equal(GrantState.Available, fixture.Grants.StateOf(grant.Id)); // nothing was released
        Assert.Equal(0, fixture.Executions.Count);             // no record was written
        AssertNoCanary(result);
    }

    [Fact]
    public async Task X07_the_canary_is_in_neither_the_record_the_result_nor_an_error()
    {
        var fixture = await NewFixture();
        var handler = new FakeHandler((_, _, _) => Task.FromResult(Ok($"{{\"token\":\"{Canary}\"}}")));
        var broker = fixture.Broker(NewHttpExecutor(fixture, handler));
        var grant = await Request(broker, fixture);

        var success = await broker.ExecuteAsync(grant, ExactExecute);

        Assert.True(success.Succeeded, success.Reason);
        var record = fixture.Executions.RecordOf(grant.Id);
        Assert.NotNull(record);
        AssertNoCanary(record!);
        AssertNoCanary(success);
        AssertNoCanary(success.Reason!);
        AssertNoCanary(success.Receipt!);

        // A failing execution records an error result that also carries nothing from the secret.
        var failing = await NewFixture();
        var failingBroker = failing.Broker(new ThrowingExecutor(Canary));
        var failingGrant = await Request(failingBroker, failing);
        var failure = await failingBroker.ExecuteAsync(failingGrant, ExactExecute);
        Assert.False(failure.Succeeded);
        AssertNoCanary(failure);
        AssertNoCanary(failure.Reason!);
        AssertNoCanary(failing.Executions.RecordOf(failingGrant.Id)!);
    }

    // ---- attack tests (R-SEC1) ----

    [Fact]
    public async Task X08_attack_a_failing_executor_leaves_indeterminate_and_never_retries()
    {
        var fixture = await NewFixture();
        var throwing = new ThrowingExecutor(Canary);
        var broker = fixture.Broker(throwing);
        var grant = await Request(broker, fixture);

        var first = await broker.ExecuteAsync(grant, ExactExecute);
        var second = await broker.ExecuteAsync(grant, ExactExecute);

        Assert.False(first.Succeeded);
        Assert.False(second.Succeeded);
        Assert.Equal(1, throwing.Calls);
        Assert.Equal(ExecutionState.Indeterminate, fixture.Executions.StateOf(grant.Id));
        AssertNoCanary(first);
        AssertNoCanary(second);
    }

    [Fact]
    public async Task X09_attack_the_record_is_one_per_grant_and_a_terminal_record_never_moves()
    {
        var fixture = await NewFixture();
        var grant = new GrantId(Guid.NewGuid());
        var other = new GrantId(Guid.NewGuid());

        var first = await fixture.Executions.TryBeginAsync(grant, "key-one", fixture.Clock.UtcNow, CancellationToken.None);
        Assert.NotNull(first);
        Assert.Equal(ExecutionState.Executing, first!.State);
        // A different request/key for the same grant is still refused: one execution per grant.
        Assert.Null(await fixture.Executions.TryBeginAsync(grant, "key-two", fixture.Clock.UtcNow, CancellationToken.None));
        // A different grant is independent.
        Assert.NotNull(await fixture.Executions.TryBeginAsync(other, "key-three", fixture.Clock.UtcNow, CancellationToken.None));

        await fixture.Executions.CompleteAsync(grant, ExecutionState.Executed, fixture.Clock.UtcNow, CancellationToken.None);
        // A terminal record is never revived or overwritten by a later completion.
        var unchanged = await fixture.Executions.CompleteAsync(grant, ExecutionState.Indeterminate, fixture.Clock.UtcNow, CancellationToken.None);
        Assert.Equal(ExecutionState.Executed, unchanged!.State);
        Assert.Equal(ExecutionState.Executed, fixture.Executions.StateOf(grant));
        Assert.Null(await fixture.Executions.TryBeginAsync(grant, "key-four", fixture.Clock.UtcNow, CancellationToken.None));

        // Concurrent beginnings have exactly one winner.
        var fresh = new GrantId(Guid.NewGuid());
        var winners = await Task.WhenAll(Enumerable.Range(0, 64)
            .Select(i => Task.Run(() => fixture.Executions.TryBeginAsync(fresh, $"race-{i}", fixture.Clock.UtcNow, CancellationToken.None))));
        Assert.Single(winners, record => record is not null);
    }

    [Fact]
    public async Task X10_attack_an_idempotency_key_cannot_smuggle_a_header_or_a_secret()
    {
        var fixture = await NewFixture();
        var handler = new FakeHandler();
        var executor = NewHttpExecutor(fixture, handler);
        var grant = await GrantAsync(fixture);

        // A CR/LF in the key would inject a header; it is refused before anything is sent.
        var injected = await executor.ExecuteAsync(grant, "abc\r\nX-Evil: 1", CancellationToken.None);
        Assert.False(injected.IsSuccess);
        Assert.Equal(0, handler.Calls);

        // A blank key is refused too.
        var blank = await executor.ExecuteAsync(grant, "", CancellationToken.None);
        Assert.False(blank.IsSuccess);
        Assert.Equal(0, handler.Calls);

        // The real key is a digest, not the credential, and carries no canary.
        var key = ExecutionKey.For(grant.Id, ResourceScope.Parse(ReportsUrl, "POST"));
        AssertNoCanary(key);
        Assert.DoesNotContain(fixture.Credential.Value, key, StringComparison.Ordinal);
        Assert.Empty(handler.IdempotencyKeys);
    }

    /// <summary>An executor that fails with a message naming the canary, as a real transport or vault might.</summary>
    private sealed class ThrowingExecutor(string canary) : IProtectedExecutor
    {
        public int Calls { get; private set; }

        public Task<ExecutionReceipt> ExecuteAsync(Grant grant, string idempotencyKey, CancellationToken cancellationToken)
        {
            Calls++;
            throw new InvalidOperationException($"upstream rejected key {canary}");
        }
    }

    /// <summary>A released grant for the direct-executor tests, built the same way the broker does.</summary>
    private static async Task<Grant> GrantAsync(Fixture fixture)
    {
        var decision = fixture.Policy.Evaluate(Alice, fixture.Credential, ResourceScope.Parse(ReportsUrl, "POST"), Operation.Write);
        Assert.True(decision.Allowed, decision.Reason);
        var issued = await fixture.Grants.IssueAsync(decision.Grant!, "agent:build-bot", "nonce", TimeSpan.FromMinutes(5), CancellationToken.None);
        var outcome = await fixture.Grants.UseAsync(issued.Id,
            new GrantUseRequest(Alice, "agent:build-bot", fixture.Vault.Name, DenyByDefaultPolicy.HttpsPort, "POST"),
            CancellationToken.None);
        Assert.Equal(GrantUseResult.Released, outcome.Result);
        return outcome.Grant!;
    }
}
