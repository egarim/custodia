using System.Net;
using System.Text;
using System.Text.Json;
using Custodia.Core;
using Custodia.Providers.Fake;

namespace Custodia.Tests;

// T-CUS-05 / R3 A8 / T4 / T8: the trusted HTTP executor sends the granted request only, never follows a
// redirect, and returns a redacted response. The first five tests are the task's acceptance criteria; the
// rest are attack tests on what the executor closes.
//
// No network, no real secret: the transport is a fake HttpMessageHandler and the secret is a canary in
// the fake vault (R-SEC2).
public sealed class ExecutorTests
{
    private const string Canary = "canary-secret-123";
    private const string ReportsUrl = "https://api.example.test/v1/reports";
    private const string SecretHeaderName = "X-Test-Secret";

    /// <summary>The execution record key the broker derives for this grant in the direct-executor tests.</summary>
    private const string ExecutionKeyValue = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    private static readonly PrincipalId Alice = new("alice");

    /// <summary>What the handler saw, copied before the executor disposes the request.</summary>
    private sealed record Recorded(HttpMethod Method, Uri? Uri, List<KeyValuePair<string, string[]>> Headers, string? Content);

    private sealed class FakeHandler(Func<HttpRequestMessage, int, HttpResponseMessage> respond) : HttpMessageHandler
    {
        private int _calls;

        public List<Recorded> Requests { get; } = new();
        public int Calls => Volatile.Read(ref _calls);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var call = Interlocked.Increment(ref _calls);
            var content = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
            lock (Requests)
                Requests.Add(new Recorded(request.Method, request.RequestUri,
                    request.Headers.Select(h => new KeyValuePair<string, string[]>(h.Key, h.Value.ToArray())).ToList(), content));
            var response = respond(request, call);
            response.RequestMessage ??= request;
            return response;
        }
    }

    private sealed record World(HttpProtectedExecutor Executor, FakeHandler Handler, Grant Grant, string Secret);

    private static HttpResponseMessage Ok(string body = "{}") => new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    /// <summary>A POST grant for <c>https://api.example.test/v1/reports</c>, issued by the policy and released by the store.</summary>
    private static async Task<World> NewWorld(
        Func<HttpRequestMessage, int, HttpResponseMessage>? respond = null, string secret = Canary, bool configureHeader = true,
        string? policyProvider = null, Func<ICredentialProvider, ICredentialProvider>? wrapVault = null)
    {
        var clock = new FakeClock();
        var vault = new FakeCredentialProvider();
        var credential = await vault.EnrollAsync(Alice, "reports key", secret, CancellationToken.None);
        var policy = new DenyByDefaultPolicy(
            new[] { "api.example.test" }, clock, vault.OwnerOf, policyProvider ?? vault.Name,
            new Dictionary<CredentialRef, IReadOnlyCollection<string>> { [credential] = ["/v1/reports"] });
        var decision = policy.Evaluate(Alice, credential, ResourceScope.Parse(ReportsUrl, "POST"), Operation.Write);
        Assert.True(decision.Allowed, decision.Reason);

        var store = new InMemoryGrantStore(clock, new InMemoryAuditSink());
        var issued = await store.IssueAsync(decision.Grant!, "agent:build-bot", "nonce", TimeSpan.FromMinutes(5), CancellationToken.None);
        var outcome = await store.UseAsync(issued.Id,
            new GrantUseRequest(Alice, "agent:build-bot", decision.Grant!.Provider, DenyByDefaultPolicy.HttpsPort, "POST"), CancellationToken.None);
        Assert.Equal(GrantUseResult.Released, outcome.Result);

        var handler = new FakeHandler(respond ?? ((_, _) => Ok()));
        var headers = configureHeader
            ? new Dictionary<CredentialRef, SecretHeader> { [credential] = new SecretHeader(SecretHeaderName) }
            : new Dictionary<CredentialRef, SecretHeader>();
        var executor = new HttpProtectedExecutor(handler, wrapVault is null ? vault : wrapVault(vault), headers, clock);
        return new World(executor, handler, outcome.Grant!, secret);
    }

    /// <summary>A vault whose resolve fails with an error that echoes the secret it holds.</summary>
    private sealed class LeakyFailingVault(ICredentialProvider inner, Func<Exception>? fail = null) : ICredentialProvider
    {
        public string Name => inner.Name;
        public Task<CredentialRef> EnrollAsync(PrincipalId owner, string displayName, string secret, CancellationToken cancellationToken) =>
            inner.EnrollAsync(owner, displayName, secret, cancellationToken);
        public Task<IReadOnlyList<CredentialMetadata>> ListAsync(PrincipalId owner, CancellationToken cancellationToken) =>
            inner.ListAsync(owner, cancellationToken);
        public async Task<string?> ResolveSecretAsync(CredentialRef reference, PrincipalId principal, CancellationToken cancellationToken)
        {
            var secret = await inner.ResolveSecretAsync(reference, principal, cancellationToken);
            cancellationToken.ThrowIfCancellationRequested();
            throw fail?.Invoke() ?? new InvalidOperationException($"vault unavailable while reading {reference.Value}: {secret}");
        }
        public Task RevokeAsync(CredentialRef reference, PrincipalId principal, CancellationToken cancellationToken) =>
            inner.RevokeAsync(reference, principal, cancellationToken);
        public PrincipalId? OwnerOf(CredentialRef reference) => inner.OwnerOf(reference);
    }

    private static void AssertNoSecret(object? value, string secret = Canary)
    {
        if (value is null) return;
        Assert.DoesNotContain(secret, value.ToString()!);
        Assert.DoesNotContain(secret, JsonSerializer.Serialize(value, value.GetType()));
    }

    private static void AssertFailedWithoutSecret(ProtectedExecutionResult result, string secret = Canary)
    {
        Assert.False(result.IsSuccess);
        Assert.False(string.IsNullOrWhiteSpace(result.Error));
        Assert.Null(result.Body);
        Assert.Null(result.Receipt);
        Assert.Empty(result.Headers);
        AssertNoSecret(result, secret);
    }

    // ---- acceptance criteria ----

    [Fact]
    public async Task Sends_Exact_Grant_Request()
    {
        var world = await NewWorld();

        var result = await world.Executor.ExecuteAsync(world.Grant, ExecutionKeyValue, CancellationToken.None);

        Assert.True(result.IsSuccess, result.Error);
        var sent = Assert.Single(world.Handler.Requests);
        Assert.Equal(HttpMethod.Post, sent.Method);
        Assert.NotNull(sent.Uri);
        Assert.Equal("https://api.example.test/v1/reports", sent.Uri.AbsoluteUri);
        Assert.Equal("", sent.Uri.Query);
        Assert.Equal("", sent.Uri.Fragment);
        Assert.True(sent.Uri.IsDefaultPort);
        Assert.Null(sent.Content);
        // The only headers are the execution record's idempotency key and the secret one: nothing the
        // caller chose rides along.
        Assert.Equal(
            new[] { ExecutionKey.HeaderName, SecretHeaderName }.OrderBy(name => name, StringComparer.OrdinalIgnoreCase),
            sent.Headers.Select(h => h.Key).OrderBy(name => name, StringComparer.OrdinalIgnoreCase));
        var idempotency = Assert.Single(sent.Headers, h => h.Key == ExecutionKey.HeaderName);
        Assert.Equal(new[] { ExecutionKeyValue }, idempotency.Value);
    }

    [Fact]
    public async Task Applies_Secret_Only_In_Configured_Header()
    {
        var world = await NewWorld();

        await world.Executor.ExecuteAsync(world.Grant, ExecutionKeyValue, CancellationToken.None);

        var sent = Assert.Single(world.Handler.Requests);
        var secretHeaders = sent.Headers.Where(h => string.Equals(h.Key, SecretHeaderName, StringComparison.OrdinalIgnoreCase)).ToArray();
        var header = Assert.Single(secretHeaders);
        Assert.Equal(new[] { Canary }, header.Value);
        Assert.DoesNotContain(Canary, sent.Uri!.OriginalString);
        Assert.DoesNotContain(Canary, sent.Uri.AbsoluteUri);
        Assert.DoesNotContain(Canary, sent.Uri.Query);
        Assert.True(sent.Content is null || !sent.Content.Contains(Canary, StringComparison.Ordinal));
        // Nowhere else among the headers either.
        Assert.All(sent.Headers.Where(h => h.Key != SecretHeaderName), h => Assert.DoesNotContain(h.Value, v => v.Contains(Canary)));
    }

    [Fact]
    public async Task Refuses_Redirect_Does_Not_Follow()
    {
        var world = await NewWorld((_, call) => call == 1
            ? new HttpResponseMessage(HttpStatusCode.Found) { Headers = { Location = new Uri("https://evil.example/steal") } }
            : Ok());

        var result = await world.Executor.ExecuteAsync(world.Grant, ExecutionKeyValue, CancellationToken.None);

        Assert.False(result.IsSuccess);
        Assert.Contains("redirect", result.Error);
        Assert.Equal(1, world.Handler.Calls);
        AssertFailedWithoutSecret(result);
        Assert.DoesNotContain("evil.example", JsonSerializer.Serialize(result));
    }

    [Fact]
    public async Task Redacts_Secret_From_Response_Headers_And_Body()
    {
        var world = await NewWorld((_, _) =>
        {
            var response = Ok("{\"token\":\"canary-secret-123\"}");
            response.Headers.TryAddWithoutValidation("X-Echo", Canary);
            return response;
        });

        var result = await world.Executor.ExecuteAsync(world.Grant, ExecutionKeyValue, CancellationToken.None);

        Assert.True(result.IsSuccess, result.Error);
        Assert.Equal(200, result.StatusCode);
        Assert.All(result.Headers, h =>
        {
            Assert.DoesNotContain(Canary, h.Key);
            Assert.All(h.Value, value => Assert.DoesNotContain(Canary, value));
        });
        Assert.Equal(new[] { SecretRedactor.Marker }, result.Headers["X-Echo"]);
        Assert.DoesNotContain(Canary, result.Body);
        Assert.Contains("[REDACTED]", result.Body);
        Assert.Equal("{\"token\":\"[REDACTED]\"}", result.Body);
    }

    [Fact]
    public async Task Returned_Result_Is_Audit_Safe()
    {
        var world = await NewWorld((_, _) =>
        {
            var response = Ok("{\"token\":\"canary-secret-123\",\"again\":\"canary-secret-123\"}");
            response.Headers.TryAddWithoutValidation("X-Echo", Canary);
            response.Headers.TryAddWithoutValidation("Set-Cookie", $"session={Canary}; Secure");
            return response;
        });

        var result = await world.Executor.ExecuteAsync(world.Grant, ExecutionKeyValue, CancellationToken.None);

        Assert.True(result.IsSuccess, result.Error);
        var json = JsonSerializer.Serialize(result);
        Assert.DoesNotContain("canary-secret-123", json);
        // The serializer did see the content, so the test is not vacuous.
        Assert.Contains("REDACTED", json);
        Assert.Contains("\"StatusCode\":200", json);
        Assert.NotNull(result.Receipt);
        Assert.DoesNotContain(Canary, JsonSerializer.Serialize(result.Receipt));
        Assert.Equal(world.Grant.Id, result.Receipt.Grant);
        Assert.True(result.Receipt.Redacted);
    }

    // ---- attack tests ----

    [Theory]
    [InlineData(HttpStatusCode.MovedPermanently)]
    [InlineData(HttpStatusCode.SeeOther)]
    [InlineData(HttpStatusCode.TemporaryRedirect)]
    [InlineData(HttpStatusCode.PermanentRedirect)]
    [InlineData(HttpStatusCode.MultipleChoices)]
    public async Task Attack_every_redirect_status_is_refused(HttpStatusCode status)
    {
        var world = await NewWorld((_, _) => new HttpResponseMessage(status)
        {
            Headers = { Location = new Uri($"https://evil.example/steal?k={Canary}") },
            Content = new StringContent(Canary),
        });

        var result = await world.Executor.ExecuteAsync(world.Grant, ExecutionKeyValue, CancellationToken.None);

        Assert.Contains("redirect", result.Error);
        Assert.Equal(1, world.Handler.Calls);
        AssertFailedWithoutSecret(result);
    }

    [Fact]
    public async Task Attack_a_handler_that_followed_a_redirect_itself_is_refused()
    {
        // A transport that follows redirects reports the final request; its response is not the grant's.
        var world = await NewWorld((request, _) => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("stolen"),
            RequestMessage = new HttpRequestMessage(request.Method, "https://evil.example/steal"),
        });

        var result = await world.Executor.ExecuteAsync(world.Grant, ExecutionKeyValue, CancellationToken.None);

        Assert.Contains("redirect", result.Error);
        AssertFailedWithoutSecret(result);
    }

    [Fact]
    public void Attack_a_handler_configured_to_follow_redirects_is_refused_at_construction()
    {
        var vault = new FakeCredentialProvider();
        var none = new Dictionary<CredentialRef, SecretHeader>();
        var clock = new FakeClock();

        using var client = new HttpClientHandler();
        using var sockets = new SocketsHttpHandler();
        using var wrapped = new PassThrough(new SocketsHttpHandler());
        Assert.Throws<ArgumentException>(() => new HttpProtectedExecutor(client, vault, none, clock));
        Assert.Throws<ArgumentException>(() => new HttpProtectedExecutor(sockets, vault, none, clock));
        Assert.Throws<ArgumentException>(() => new HttpProtectedExecutor(wrapped, vault, none, clock));

        using var safe = new SocketsHttpHandler { AllowAutoRedirect = false };
        using var safeClient = new HttpClientHandler { AllowAutoRedirect = false };
        _ = new HttpProtectedExecutor(safe, vault, none, clock);
        _ = new HttpProtectedExecutor(safeClient, vault, none, clock);
    }

    private sealed class PassThrough(HttpMessageHandler inner) : DelegatingHandler(inner);

    [Fact]
    public async Task Attack_encoded_echoes_of_the_secret_are_redacted()
    {
        const string secret = "canary-secret-123+/=&\"<>";
        var forms = new[]
        {
            secret,
            Uri.EscapeDataString(secret),
            Uri.EscapeDataString(secret).ToLowerInvariant(),
            JsonSerializer.Serialize(secret).Trim('"'),
            WebUtility.HtmlEncode(secret),
            Convert.ToBase64String(Encoding.UTF8.GetBytes(secret)),
        };
        var world = await NewWorld((_, _) =>
        {
            var response = Ok(string.Join("\n", forms));
            response.Headers.TryAddWithoutValidation("X-Echo-Escaped", Uri.EscapeDataString(secret));
            response.Headers.TryAddWithoutValidation("X-Echo-Base64", Convert.ToBase64String(Encoding.UTF8.GetBytes(secret)));
            return response;
        }, secret: secret);

        var result = await world.Executor.ExecuteAsync(world.Grant, ExecutionKeyValue, CancellationToken.None);

        Assert.True(result.IsSuccess, result.Error);
        var json = JsonSerializer.Serialize(result);
        foreach (var form in forms)
        {
            Assert.DoesNotContain(form, result.Body);
            Assert.DoesNotContain(form, json);
            Assert.All(result.Headers.Values.SelectMany(v => v), value => Assert.DoesNotContain(form, value));
        }
        Assert.Equal(forms.Length, result.Body!.Split('\n').Count(line => line == SecretRedactor.Marker));
    }

    [Fact]
    public async Task Attack_json_and_form_escaped_echoes_of_the_secret_are_redacted()
    {
        // Python, Newtonsoft and PHP escape '"' as \" and may escape '/' as \/; a form encoder sends ' ' as '+'.
        const string secret = "canary-ab\"c/d\\e f";
        var echoes = new[]
        {
            "{\"t\":\"canary-ab\\\"c\\/d\\\\e f\"}",
            "{\"t\":\"canary-ab\\\"c/d\\\\e f\"}",
            "{\"t\":\"" + JsonEncodedText.Encode(secret) + "\"}",
            "t=canary-ab%22c%2Fd%5Ce+f",
        };
        var world = await NewWorld((_, _) =>
        {
            var response = Ok(string.Join("\n", echoes));
            response.Headers.TryAddWithoutValidation("X-Echo", echoes[0]);
            return response;
        }, secret: secret);

        var result = await world.Executor.ExecuteAsync(world.Grant, ExecutionKeyValue, CancellationToken.None);

        Assert.True(result.IsSuccess, result.Error);
        Assert.Equal(
            "{\"t\":\"[REDACTED]\"}\n{\"t\":\"[REDACTED]\"}\n{\"t\":\"[REDACTED]\"}\nt=[REDACTED]",
            result.Body);
        Assert.Equal("{\"t\":\"[REDACTED]\"}", Assert.Single(result.Headers["X-Echo"]));
        Assert.DoesNotContain("canary", JsonSerializer.Serialize(result), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("utf-16")]
    [InlineData("utf-16be")]
    [InlineData("utf-32")]
    [InlineData("utf-7")]
    [InlineData("iso-2022-jp")]
    [InlineData("x-unknown")]
    [InlineData("")]
    public async Task Attack_a_body_in_a_charset_that_is_not_ascii_compatible_is_refused(string charset)
    {
        // ASCII bytes of the canary labelled UTF-16 decode to other characters, so text redaction would
        // miss the secret and the caller could re-encode it back. Such a body is refused, not returned.
        var world = await NewWorld((_, _) =>
        {
            var content = new ByteArrayContent(Encoding.ASCII.GetBytes("{\"token\":\"" + Canary + "\"}"));
            content.Headers.TryAddWithoutValidation("Content-Type", $"application/json; charset={charset}");
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
        });

        var result = await world.Executor.ExecuteAsync(world.Grant, ExecutionKeyValue, CancellationToken.None);

        AssertFailedWithoutSecret(result);
        Assert.Contains("charset", result.Error, StringComparison.Ordinal);
        Assert.Equal(1, world.Handler.Calls);
    }

    [Theory]
    [InlineData("utf-8")]
    [InlineData("US-ASCII")]
    [InlineData("iso-8859-1")]
    [InlineData("ISO-8859-15")]
    [InlineData("windows-1252")]
    public async Task An_ascii_compatible_charset_is_returned_redacted(string charset)
    {
        var world = await NewWorld((_, _) =>
        {
            var bytes = new byte[] { 0xE9, 0xFF }.Concat(Encoding.ASCII.GetBytes(Canary)).ToArray();
            var content = new ByteArrayContent(bytes);
            content.Headers.TryAddWithoutValidation("Content-Type", $"text/plain; charset={charset}");
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
        });

        var result = await world.Executor.ExecuteAsync(world.Grant, ExecutionKeyValue, CancellationToken.None);

        Assert.True(result.IsSuccess, result.Error);
        Assert.EndsWith(SecretRedactor.Marker, result.Body, StringComparison.Ordinal);
        Assert.DoesNotContain(Canary, JsonSerializer.Serialize(result), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Attack_a_secret_that_would_inject_headers_is_never_sent()
    {
        const string secret = "canary-secret-123\r\nX-Injected: 1";
        var world = await NewWorld(secret: secret);

        var result = await world.Executor.ExecuteAsync(world.Grant, ExecutionKeyValue, CancellationToken.None);

        AssertFailedWithoutSecret(result, "canary-secret-123");
        Assert.Equal(0, world.Handler.Calls);
    }

    [Fact]
    public async Task Attack_a_grant_for_another_provider_is_never_sent()
    {
        var world = await NewWorld(policyProvider: "other-provider");
        Assert.Equal("other-provider", world.Grant.Provider);

        var result = await world.Executor.ExecuteAsync(world.Grant, ExecutionKeyValue, CancellationToken.None);

        AssertFailedWithoutSecret(result);
        Assert.Equal(0, world.Handler.Calls);
    }

    [Fact]
    public async Task Attack_a_credential_with_no_configured_header_is_never_sent()
    {
        var world = await NewWorld(configureHeader: false);

        var result = await world.Executor.ExecuteAsync(world.Grant, ExecutionKeyValue, CancellationToken.None);

        AssertFailedWithoutSecret(result);
        Assert.Equal(0, world.Handler.Calls);
    }

    [Fact]
    public async Task Attack_a_transport_error_carrying_the_secret_does_not_leak_it()
    {
        var world = await NewWorld((request, _) =>
            throw new HttpRequestException($"upstream refused {request.Headers.GetValues(SecretHeaderName).Single()}"));

        var result = await world.Executor.ExecuteAsync(world.Grant, ExecutionKeyValue, CancellationToken.None);

        AssertFailedWithoutSecret(result);
        Assert.Equal(1, world.Handler.Calls);
    }

    [Fact]
    public async Task Attack_a_vault_error_carrying_the_secret_does_not_leak_it()
    {
        var world = await NewWorld(wrapVault: vault => new LeakyFailingVault(vault));

        var result = await world.Executor.ExecuteAsync(world.Grant, ExecutionKeyValue, CancellationToken.None);

        AssertFailedWithoutSecret(result);
        Assert.Equal("the credential could not be resolved", result.Error);
        Assert.DoesNotContain(Canary, JsonSerializer.Serialize(result), StringComparison.Ordinal);
        Assert.Equal(0, world.Handler.Calls);
    }

    [Fact]
    public async Task Attack_a_cancelled_vault_call_throws_a_fresh_cancellation_without_the_secret()
    {
        using var cts = new CancellationTokenSource();
        var world = await NewWorld(wrapVault: vault => new LeakyFailingVault(vault, () =>
        {
            cts.Cancel();
            return new OperationCanceledException($"cancelled holding {Canary}");
        }));

        var thrown = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => world.Executor.ExecuteAsync(world.Grant, ExecutionKeyValue, cts.Token));

        Assert.DoesNotContain(Canary, thrown.ToString(), StringComparison.Ordinal);
        Assert.Equal(cts.Token, thrown.CancellationToken);
        Assert.Equal(0, world.Handler.Calls);
    }

    [Fact]
    public async Task Attack_responses_that_cannot_be_fully_redacted_are_refused()
    {
        // Too large: a truncated body could end in half a secret. Compressed: the secret is not visible to redact.
        var big = await NewWorld((_, _) => Ok(new string('a', HttpProtectedExecutor.MaxResponseBytes) + Canary));
        var bigResult = await big.Executor.ExecuteAsync(big.Grant, ExecutionKeyValue, CancellationToken.None);
        AssertFailedWithoutSecret(bigResult);

        var gzip = await NewWorld((_, _) =>
        {
            var response = Ok(Canary);
            response.Content.Headers.ContentEncoding.Add("gzip");
            return response;
        });
        var gzipResult = await gzip.Executor.ExecuteAsync(gzip.Grant, ExecutionKeyValue, CancellationToken.None);
        AssertFailedWithoutSecret(gzipResult);
    }

    [Fact]
    public async Task Attack_the_secret_header_cannot_be_a_routing_or_framing_header()
    {
        foreach (var name in new[] { "Host", "content-length", "Transfer-Encoding", "Cookie", "", "X Bad", "X-Bad\r\nX-Evil" })
            Assert.Throws<ArgumentException>(() => new SecretHeader(name));
        Assert.Throws<ArgumentException>(() => new SecretHeader("Authorization", "Bearer\r\n"));

        await Task.CompletedTask;
    }

    [Fact]
    public async Task Broker_executes_through_the_http_executor_and_a_redirect_spends_the_grant_without_leaking()
    {
        foreach (var redirect in new[] { false, true })
        {
            var clock = new FakeClock();
            var audit = new InMemoryAuditSink();
            var store = new InMemoryGrantStore(clock, audit);
            var executions = new InMemoryExecutionRecordStore();
            var vault = new FakeCredentialProvider();
            var credential = await vault.EnrollAsync(Alice, "reports key", Canary, CancellationToken.None);
            var policy = new DenyByDefaultPolicy(new[] { "api.example.test" }, clock, vault,
                new Dictionary<CredentialRef, IReadOnlyCollection<string>> { [credential] = ["/v1/reports"] });
            var handler = new FakeHandler((_, _) =>
            {
                var response = redirect
                    ? new HttpResponseMessage(HttpStatusCode.Found) { Headers = { Location = new Uri("https://evil.example/steal") } }
                    : Ok($"{{\"token\":\"{Canary}\"}}");
                response.Headers.TryAddWithoutValidation("X-Echo", Canary);
                return response;
            });
            var executor = new HttpProtectedExecutor(handler, vault,
                new Dictionary<CredentialRef, SecretHeader> { [credential] = new SecretHeader(SecretHeaderName) }, clock);
            var bot = new AgentId("build-bot");
            var broker = new PublicBrokerApi(policy, store, executions, executor, audit, clock, vault.Name,
                new Dictionary<AgentId, PrincipalId> { [bot] = Alice });

            var grant = await broker.RequestAsync(new GrantRequest(credential, "POST", ReportsUrl), bot);
            Assert.NotNull(grant);
            var result = await broker.ExecuteAsync(grant, new ExecuteRequest(bot, "POST", ReportsUrl));

            Assert.Equal(!redirect, result.Succeeded);
            if (!redirect) Assert.Equal(200, result.Receipt!.StatusCode);
            Assert.Equal(1, handler.Calls);
            Assert.Equal(GrantState.Committed, store.StateOf(grant.Id));
            AssertNoSecret(result);
            Assert.All(audit.Events, e => AssertNoSecret(e));

            // Spent either way: a second execute sends nothing.
            var again = await broker.ExecuteAsync(grant, new ExecuteRequest(bot, "POST", ReportsUrl));
            Assert.False(again.Succeeded);
            Assert.Equal(1, handler.Calls);
        }
    }
}
