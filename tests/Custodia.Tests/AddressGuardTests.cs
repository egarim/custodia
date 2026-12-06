using System.Net;
using System.Net.Sockets;
using System.Text;
using Custodia.Core;
using Custodia.Providers.Fake;

namespace Custodia.Tests;

// T-CUS-07 / C13: no secret to a private address. G01-G10 are the acceptance criteria for AddressGuard;
// the policy test covers IP-literal hosts. Resolution is always injected: no test performs a DNS lookup
// or contacts a network host. The one real socket is a loopback listener that must never be reached (G09).
public sealed class AddressGuardTests
{
    private const string Host = "api.example.test";
    private static readonly IPAddress PublicIp = IPAddress.Parse("93.184.216.34");

    // ---- fakes -------------------------------------------------------------------------------------

    /// <summary>Returns the queued answers in order (the last one repeats) and counts every call.</summary>
    private sealed class FakeResolver(params IPAddress[][] answers) : IHostResolver
    {
        private int _calls;
        public int Calls => Volatile.Read(ref _calls);
        public List<string> Hosts { get; } = [];

        public ValueTask<IReadOnlyList<IPAddress>> ResolveAsync(string host, CancellationToken cancellationToken)
        {
            var call = Interlocked.Increment(ref _calls);
            lock (Hosts) Hosts.Add(host);
            return ValueTask.FromResult<IReadOnlyList<IPAddress>>(answers[Math.Min(call, answers.Length) - 1]);
        }
    }

    /// <summary>
    /// Stands in for the network: records every endpoint the guard asks to open and answers each request
    /// on that "connection" with a canned HTTP/1.1 response. No socket is created.
    /// </summary>
    private sealed class RecordingConnector(string response)
    {
        public List<IPEndPoint> Endpoints { get; } = [];
        public List<string> Requests { get; } = [];

        public ValueTask<Stream> ConnectAsync(IPEndPoint endpoint, CancellationToken cancellationToken)
        {
            lock (Endpoints) Endpoints.Add(endpoint);
            return ValueTask.FromResult<Stream>(new CannedHttpStream(response, Requests));
        }
    }

    private sealed class CannedHttpStream(string response, List<string> requests) : Stream
    {
        private readonly StringBuilder _written = new();
        private readonly TaskCompletionSource _requestComplete = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly byte[] _response = Encoding.ASCII.GetBytes(response);
        private int _offset;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            _written.Append(Encoding.ASCII.GetString(buffer));
            var text = _written.ToString();
            if (text.Contains("\r\n\r\n", StringComparison.Ordinal) && !_requestComplete.Task.IsCompleted)
            {
                lock (requests) requests.Add(text);
                _requestComplete.TrySetResult();
            }
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Write(buffer.Span);
            return ValueTask.CompletedTask;
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            => WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override int Read(byte[] buffer, int offset, int count)
            => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await _requestComplete.Task.WaitAsync(cancellationToken);
            var n = Math.Min(buffer.Length, _response.Length - _offset);
            _response.AsMemory(_offset, n).CopyTo(buffer);
            _offset += n;
            return n;
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            => ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
    }

    private const string Ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

    private const string Redirect =
        "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    private static Task<HttpResponseMessage> SendAsync(HttpMessageHandler handler, string url)
    {
        var invoker = new HttpMessageInvoker(handler, disposeHandler: false);
        return invoker.SendAsync(new HttpRequestMessage(HttpMethod.Get, url), CancellationToken.None);
    }

    private static async Task AssertRefusedAsync(Task<HttpResponseMessage> send)
    {
        var error = await Assert.ThrowsAsync<HttpRequestException>(() => send);
        Exception? current = error;
        while (current is not null and not AddressRefusedException) current = current.InnerException;
        var refused = Assert.IsType<AddressRefusedException>(current);
        Assert.Equal(AddressRefusedException.FixedMessage, refused.Message);
    }

    /// <summary>Resolves to <paramref name="answer"/>; asserts the connect is refused and nothing was opened.</summary>
    private static async Task AssertRefusedFor(params IPAddress[] answer)
    {
        var resolver = new FakeResolver(answer);
        var connector = new RecordingConnector(Ok);
        using var handler = AddressGuard.CreateHandler(resolver, connector.ConnectAsync);

        await AssertRefusedAsync(SendAsync(handler, $"http://{Host}/v1/reports"));

        Assert.Equal(1, resolver.Calls);
        Assert.Empty(connector.Endpoints);
        Assert.Empty(connector.Requests);
    }

    // ---- G01: resolve once, connect to the vetted address ----------------------------------------------

    [Fact]
    public async Task G01_resolves_once_per_connection_and_connects_to_the_returned_ip()
    {
        // A rebinding resolver: public first, loopback on any later lookup. The guard must ask once and
        // connect to the first answer; the socket layer must not resolve the name again.
        var resolver = new FakeResolver([PublicIp], [IPAddress.Loopback]);
        var connector = new RecordingConnector(Ok);
        using var handler = AddressGuard.CreateHandler(resolver, connector.ConnectAsync);

        using var response = await SendAsync(handler, $"http://{Host}:8080/v1/reports");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(1, resolver.Calls);
        Assert.Equal([Host], resolver.Hosts);
        var endpoint = Assert.Single(connector.Endpoints);
        Assert.Equal(PublicIp, endpoint.Address);
        Assert.Equal(8080, endpoint.Port);
        Assert.Single(connector.Requests);

        // A second request needs a new connection (the first said Connection: close): one more lookup,
        // and now the rebound loopback answer is refused rather than connected to.
        await AssertRefusedAsync(SendAsync(handler, $"http://{Host}:8080/v1/reports"));
        Assert.Equal(2, resolver.Calls);
        Assert.Single(connector.Endpoints);
    }

    [Fact]
    public async Task G01_a_public_ipv6_answer_is_connected_to_as_returned()
    {
        var v6 = IPAddress.Parse("2606:4700:4700::1111");
        var resolver = new FakeResolver([v6]);
        var connector = new RecordingConnector(Ok);
        using var handler = AddressGuard.CreateHandler(resolver, connector.ConnectAsync);

        using var response = await SendAsync(handler, $"http://{Host}/");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(1, resolver.Calls);
        Assert.Equal(v6, Assert.Single(connector.Endpoints).Address);
    }

    // ---- G02-G04: loopback, private, link-local, CGNAT ---------------------------------------------------

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("127.255.255.254")]
    [InlineData("::1")]
    public Task G02_loopback_is_refused_and_no_socket_is_opened(string address) => AssertRefusedFor(IPAddress.Parse(address));

    [Theory]
    [InlineData("10.0.0.1")]
    [InlineData("10.255.255.255")]
    [InlineData("172.16.0.1")]
    [InlineData("172.31.255.254")]
    [InlineData("192.168.0.1")]
    [InlineData("192.168.255.255")]
    [InlineData("fc00::1")]
    [InlineData("fd12:3456::1")]
    public Task G03_private_is_refused_and_no_socket_is_opened(string address) => AssertRefusedFor(IPAddress.Parse(address));

    [Theory]
    [InlineData("169.254.169.254")]
    [InlineData("169.254.0.1")]
    [InlineData("fe80::1")]
    [InlineData("febf::1")]
    [InlineData("100.64.0.1")]
    [InlineData("100.127.255.254")]
    public Task G04_link_local_and_cgnat_are_refused_and_no_socket_is_opened(string address)
        => AssertRefusedFor(IPAddress.Parse(address));

    // ---- G05-G07: unspecified, multicast, IPv4-mapped ------------------------------------------------

    [Theory]
    [InlineData("0.0.0.0")]
    [InlineData("::")]
    public Task G05_unspecified_is_refused(string address) => AssertRefusedFor(IPAddress.Parse(address));

    [Theory]
    [InlineData("224.0.0.1")]
    [InlineData("239.255.255.250")]
    [InlineData("255.255.255.255")]
    [InlineData("ff02::1")]
    [InlineData("ff0e::1")]
    public Task G06_multicast_and_broadcast_are_refused(string address) => AssertRefusedFor(IPAddress.Parse(address));

    [Theory]
    [InlineData("::ffff:127.0.0.1")]
    [InlineData("::ffff:10.0.0.1")]
    [InlineData("::ffff:169.254.169.254")]
    [InlineData("::ffff:192.168.1.1")]
    [InlineData("::127.0.0.1")]          // IPv4-compatible (deprecated) form
    [InlineData("64:ff9b::7f00:1")]      // NAT64 of 127.0.0.1
    [InlineData("2002:7f00:1::1")]       // 6to4 embedding 127.0.0.1
    [InlineData("2001:0:7f00:1::1")]     // Teredo
    public Task G07_ipv4_mapped_and_embedding_forms_are_refused(string address) => AssertRefusedFor(IPAddress.Parse(address));

    [Theory]
    [InlineData("93.184.216.34")]
    [InlineData("8.8.8.8")]
    [InlineData("::ffff:93.184.216.34")]
    [InlineData("2606:4700:4700::1111")]
    public void IsPublic_accepts_global_unicast(string address) => Assert.True(AddressGuard.IsPublic(IPAddress.Parse(address)));

    [Fact]
    public async Task An_empty_answer_is_refused() => await AssertRefusedFor();

    // ---- G08: a mixed answer uses nothing -----------------------------------------------------------------

    [Theory]
    [InlineData("93.184.216.34", "127.0.0.1")]
    [InlineData("127.0.0.1", "93.184.216.34")]
    [InlineData("93.184.216.34", "10.0.0.5")]
    [InlineData("2606:4700:4700::1111", "::ffff:169.254.169.254")]
    public Task G08_a_mix_of_public_and_non_public_is_refused(string first, string second)
        => AssertRefusedFor(IPAddress.Parse(first), IPAddress.Parse(second));

    // ---- G09: a real loopback listener is never reached -----------------------------------------------

    [Fact]
    public async Task G09_a_host_resolving_to_a_real_loopback_listener_is_refused_and_never_accepted()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var accepted = 0;
        using var stop = new CancellationTokenSource();
        var acceptLoop = Task.Run(async () =>
        {
            try
            {
                while (true)
                {
                    using var client = await listener.AcceptTcpClientAsync(stop.Token);
                    Interlocked.Increment(ref accepted);
                }
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
            catch (SocketException) { }
        });

        try
        {
            // The real connector: if the guard let 127.0.0.1 through, this would open a socket to the listener.
            var resolver = new FakeResolver([IPAddress.Loopback]);
            using var handler = AddressGuard.CreateHandler(resolver);
            Assert.NotNull(handler.ConnectCallback);

            await AssertRefusedAsync(SendAsync(handler, $"http://internal.example.test:{port}/admin"));
            Assert.Equal(1, resolver.Calls);

            await Task.Delay(200);
            Assert.False(listener.Pending());
            Assert.Equal(0, Volatile.Read(ref accepted));

            // Control: the listener does record a connection that is actually made, so zero above means none.
            using (var control = new TcpClient())
            {
                await control.ConnectAsync(IPAddress.Loopback, port);
                var deadline = DateTime.UtcNow.AddSeconds(5);
                while (Volatile.Read(ref accepted) == 0 && DateTime.UtcNow < deadline) await Task.Delay(10);
            }
            Assert.Equal(1, Volatile.Read(ref accepted));
        }
        finally
        {
            stop.Cancel();
            listener.Stop();
            await acceptLoop;
        }
    }

    // ---- G10: no redirect is followed, no proxy is used ---------------------------------------------------

    [Fact]
    public async Task G10_a_302_is_returned_as_is_with_no_second_request_and_redirects_and_proxy_are_off()
    {
        var resolver = new FakeResolver([PublicIp]);
        var connector = new RecordingConnector(Redirect);
        using var handler = AddressGuard.CreateHandler(resolver, connector.ConnectAsync);

        Assert.False(handler.AllowAutoRedirect);
        Assert.False(handler.UseProxy);
        Assert.Null(handler.Proxy);
        Assert.NotNull(handler.ConnectCallback);

        using var response = await SendAsync(handler, $"http://{Host}/v1/reports");

        Assert.Equal(HttpStatusCode.Found, response.StatusCode);
        Assert.Equal(new Uri("http://169.254.169.254/latest/meta-data/"), response.Headers.Location);
        Assert.Single(connector.Requests);
        Assert.StartsWith("GET /v1/reports HTTP/1.1", connector.Requests[0], StringComparison.Ordinal);
        Assert.Single(connector.Endpoints);
        Assert.Equal(1, resolver.Calls);
    }

    [Fact]
    public void G10_the_public_factory_has_redirects_and_proxy_off()
    {
        using var handler = AddressGuard.CreateHandler(new FakeResolver([PublicIp]));
        Assert.False(handler.AllowAutoRedirect);
        Assert.False(handler.UseProxy);
        Assert.NotNull(handler.ConnectCallback);
        Assert.Throws<ArgumentNullException>(() => AddressGuard.CreateHandler(null!));
    }

    [Fact]
    public async Task An_ip_literal_request_host_is_vetted_without_a_lookup()
    {
        var resolver = new FakeResolver([PublicIp]);
        var connector = new RecordingConnector(Ok);
        using var handler = AddressGuard.CreateHandler(resolver, connector.ConnectAsync);

        await AssertRefusedAsync(SendAsync(handler, "http://127.0.0.1/"));
        await AssertRefusedAsync(SendAsync(handler, "http://[::1]/"));
        await AssertRefusedAsync(SendAsync(handler, "http://169.254.169.254/"));

        Assert.Equal(0, resolver.Calls);
        Assert.Empty(connector.Endpoints);
    }

    // ---- policy: IP-literal hosts are denied ------------------------------------------------------------

    private static readonly PrincipalId Alice = new("alice");
    private static readonly CredentialRef ReportsKey = new("alice/reports-key");

    [Fact]
    public void Policy_denies_ip_literal_hosts_even_when_allowlisted_and_allows_an_allowlisted_dns_name()
    {
        string[] literals = ["127.0.0.1", "10.0.0.5", "[::1]", "::1", "169.254.169.254", "93.184.216.34", "2130706433"];
        var policy = new DenyByDefaultPolicy(
            [Host, .. literals], new FakeClock(),
            reference => reference == ReportsKey ? Alice : null, FakeCredentialProvider.ProviderName);

        foreach (var literal in literals)
        {
            var decision = policy.Evaluate(Alice, ReportsKey, new ResourceScope("https", literal, "/v1/reports", "GET"), Operation.Read);
            Assert.False(decision.Allowed, literal);
            Assert.Contains("IP address", decision.Reason, StringComparison.Ordinal);
        }

        // Through the parser too: Uri strips the brackets from an IPv6 host, and it is still denied.
        var parsed = ResourceScope.Parse("https://[::1]/v1/reports", "GET");
        Assert.False(policy.Evaluate(Alice, ReportsKey, parsed, Operation.Read).Allowed);

        var allowed = policy.Evaluate(Alice, ReportsKey, new ResourceScope("https", Host, "/v1/reports", "GET"), Operation.Read);
        Assert.True(allowed.Allowed, allowed.Reason);
    }
}
