using System.Text.Json;
using Custodia.Core;

namespace Custodia.Tests;

// T-CUS-08 / C08: the in-memory approval service binds an approval to principal, credential, resource,
// HTTP method, operation, expiry and nonce; approves only through a configured approver that is not the
// requester; spends it once; and fails closed when the audit sink cannot record a step.
//
// A01-A14 are the task's acceptance criteria. No real secret or key is used: the "secret" below is a
// canary string (R-SEC2), and the clock is always the FakeClock, never the system clock.
public sealed class ApprovalServiceTests
{
    private static readonly PrincipalId Alice = new("alice");
    private static readonly PrincipalId Bob = new("approver-bob");
    private static readonly PrincipalId Mallory = new("mallory");
    private static readonly CredentialRef Credential = new("cred:alice/reports");

    private const string Url = "https://api.example.test/v1/reports";
    private const string OtherUrl = "https://api.example.test/v1/users";
    private const string Nonce = "nonce-approval-123";
    private const string Canary = "canary-approval-secret-456";

    private sealed record World(InMemoryApprovalService Service, FakeClock Clock, InMemoryAuditSink Audit);

    private static World NewWorld()
    {
        var clock = new FakeClock();
        var audit = new InMemoryAuditSink();
        return new World(new InMemoryApprovalService(clock, audit, new[] { Bob }), clock, audit);
    }

    private static ResourceScope Scope(string method = "POST", string url = Url) => ResourceScope.Parse(url, method);

    private static Task<ApprovalRequest> Request(
        World world,
        string nonce = Nonce,
        TimeSpan? lifetime = null,
        Operation operation = Operation.Execute,
        PrincipalId? principal = null,
        CredentialRef? credential = null,
        ResourceScope? resource = null)
        => world.Service.RequestAsync(
            principal ?? Alice,
            credential ?? Credential,
            resource ?? Scope(),
            operation,
            nonce,
            lifetime ?? TimeSpan.FromMinutes(5),
            CancellationToken.None);

    private static Task<bool> Approve(World world, ApprovalRequest request, PrincipalId? approver = null, string? nonce = null)
        => world.Service.ApproveAsync(request.Id, approver ?? Bob, nonce ?? request.Nonce, CancellationToken.None);

    private static Task<bool> Consume(
        World world,
        ApprovalRequest request,
        PrincipalId? principal = null,
        CredentialRef? credential = null,
        ResourceScope? resource = null,
        Operation? operation = null,
        string? nonce = null)
        => world.Service.ConsumeAsync(
            request.Id,
            principal ?? request.Principal,
            credential ?? request.Credential,
            resource ?? request.Resource,
            operation ?? request.Operation,
            nonce ?? request.Nonce,
            CancellationToken.None);

    // ---- A01-A05: exact binding (acceptance criterion 1) ----

    [Fact]
    public async Task A01_an_approval_is_accepted_once_for_exactly_its_request()
    {
        var world = NewWorld();
        var request = await Request(world);

        Assert.True(await Approve(world, request));
        Assert.True(await Consume(world, request));
        // The same approval cannot be used a second time, even for an identical request.
        Assert.False(await Consume(world, request));
    }

    [Fact]
    public async Task A02_a_changed_principal_is_refused_and_the_original_still_succeeds()
    {
        var world = NewWorld();
        var request = await Request(world);
        Assert.True(await Approve(world, request));

        Assert.False(await Consume(world, request, principal: Mallory));
        Assert.True(await Consume(world, request));
    }

    [Fact]
    public async Task A03_a_changed_credential_is_refused_and_the_original_still_succeeds()
    {
        var world = NewWorld();
        var request = await Request(world);
        Assert.True(await Approve(world, request));

        Assert.False(await Consume(world, request, credential: new CredentialRef("cred:alice/other")));
        Assert.True(await Consume(world, request));
    }

    [Fact]
    public async Task A04_a_changed_resource_is_refused_and_the_original_still_succeeds()
    {
        var world = NewWorld();
        var request = await Request(world);
        Assert.True(await Approve(world, request));

        Assert.False(await Consume(world, request, resource: Scope(url: OtherUrl)));
        Assert.True(await Consume(world, request));
    }

    [Fact]
    public async Task A05_a_changed_http_method_is_refused_and_the_original_still_succeeds()
    {
        var world = NewWorld();
        var request = await Request(world);
        Assert.True(await Approve(world, request));

        Assert.False(await Consume(world, request, resource: Scope("GET")));
        Assert.True(await Consume(world, request));
    }

    // ---- A06-A07: nonce rules (acceptance criterion 2) ----

    [Fact]
    public async Task A06_a_reused_nonce_is_refused_even_when_every_other_field_matches()
    {
        var world = NewWorld();
        var first = await Request(world);
        var second = await Request(world); // identical binding and nonce
        var third = await Request(world);

        Assert.True(await Approve(world, first));
        Assert.True(await Approve(world, second));

        Assert.True(await Consume(world, first));
        // Same nonce, same principal/credential/resource/method/operation: still refused.
        Assert.False(await Consume(world, second));
        // A later approval request carrying a spent nonce is refused too.
        Assert.False(await Approve(world, third));
        Assert.False(world.Service.IsApproved(third.Id));

        // The nonce is part of the binding: a different but unused nonce is refused and spends nothing.
        var fourth = await Request(world, nonce: "nonce-fourth");
        Assert.True(await Approve(world, fourth));
        Assert.False(await Consume(world, fourth, nonce: "nonce-different"));
        Assert.True(await Consume(world, fourth));
    }

    [Fact]
    public async Task A07_a_missing_or_empty_nonce_is_refused()
    {
        var world = NewWorld();

        await Assert.ThrowsAsync<ArgumentException>(
            () => world.Service.RequestAsync(Alice, Credential, Scope(), Operation.Execute, "", TimeSpan.FromMinutes(5), CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(
            () => world.Service.RequestAsync(Alice, Credential, Scope(), Operation.Execute, null!, TimeSpan.FromMinutes(5), CancellationToken.None));

        var request = await Request(world);
        Assert.True(await Approve(world, request));

        Assert.False(await world.Service.ConsumeAsync(
            request.Id, request.Principal, request.Credential, request.Resource, request.Operation, "", CancellationToken.None));
        Assert.False(await world.Service.ConsumeAsync(
            request.Id, request.Principal, request.Credential, request.Resource, request.Operation, null!, CancellationToken.None));

        // A refused empty nonce spends nothing; the original still succeeds.
        Assert.True(await Consume(world, request));
    }

    // ---- A08-A09: approver rules (acceptance criterion 3) ----

    [Fact]
    public async Task A08_the_requester_may_not_approve_their_own_request()
    {
        var world = NewWorld();
        var request = await Request(world);

        Assert.False(await Approve(world, request, approver: Alice));
        Assert.False(world.Service.IsApproved(request.Id));
        Assert.Contains(world.Audit.Events,
            e => e.Kind == "approval.approve" && e.Outcome == "denied");
    }

    [Fact]
    public async Task A09_an_approver_outside_the_configured_set_is_refused()
    {
        var world = NewWorld();
        var request = await Request(world);

        Assert.False(await Approve(world, request, approver: Mallory));
        Assert.False(world.Service.IsApproved(request.Id));
        Assert.Contains(world.Audit.Events,
            e => e.Kind == "approval.approve" && e.Outcome == "denied");
    }

    // ---- A10: expiry through IClock (acceptance criterion 4) ----

    [Fact]
    public async Task A10_an_approval_is_accepted_before_expiry_and_refused_at_or_past_it()
    {
        var world = NewWorld();

        var early = await Request(world, lifetime: TimeSpan.FromMinutes(5));
        Assert.True(await Approve(world, early));
        world.Clock.Advance(TimeSpan.FromMinutes(5) - TimeSpan.FromTicks(1));
        Assert.True(await Consume(world, early)); // one tick before ExpiresAt

        var atExpiry = await Request(world, nonce: "nonce-approval-at-expiry", lifetime: TimeSpan.FromTicks(1));
        Assert.True(await Approve(world, atExpiry));
        world.Clock.Advance(TimeSpan.FromTicks(1)); // clock == ExpiresAt exactly
        Assert.False(await Consume(world, atExpiry));
        Assert.False(world.Service.IsApproved(atExpiry.Id));

        // Approval itself is refused at the expiry instant too.
        var approveLate = await Request(world, nonce: "nonce-approve-late", lifetime: TimeSpan.FromTicks(1));
        world.Clock.Advance(TimeSpan.FromTicks(1)); // clock == approveLate.ExpiresAt
        Assert.False(await Approve(world, approveLate));
        Assert.False(world.Service.IsApproved(approveLate.Id));

        // The FakeClock is on 2030-01-01, so nothing here can be reading the system clock.
        Assert.Equal(
            new DateTimeOffset(2030, 1, 1, 0, 5, 0, TimeSpan.Zero).AddTicks(1),
            world.Clock.UtcNow);
    }

    // ---- A11-A12: single use and IsApproved (acceptance criterion 5) ----

    [Fact]
    public async Task A11_an_approval_is_single_use_and_IsApproved_tracks_it()
    {
        var world = NewWorld();
        var request = await Request(world);

        Assert.False(world.Service.IsApproved(request.Id)); // pending
        Assert.True(await Approve(world, request));
        Assert.True(world.Service.IsApproved(request.Id)); // granted, unspent
        Assert.True(await Consume(world, request));
        Assert.False(world.Service.IsApproved(request.Id)); // spent
        Assert.False(await Consume(world, request));
    }

    [Fact]
    public async Task A12_IsApproved_is_false_after_expiry_and_for_unknown_requests()
    {
        var world = NewWorld();
        var request = await Request(world, lifetime: TimeSpan.FromMinutes(5));
        Assert.True(await Approve(world, request));
        Assert.True(world.Service.IsApproved(request.Id));

        world.Clock.Advance(TimeSpan.FromMinutes(5)); // at ExpiresAt
        Assert.False(world.Service.IsApproved(request.Id));
        Assert.False(await Consume(world, request));
        Assert.False(world.Service.IsApproved(Guid.NewGuid()));
    }

    // ---- A13-A14: fail closed (acceptance criterion 6) ----

    [Fact]
    public async Task A13_an_audit_failure_while_approving_records_nothing()
    {
        var world = NewWorld();
        var request = await Request(world);
        var eventsBefore = world.Audit.Events.Count;

        world.Audit.FailClosed = true;
        await Assert.ThrowsAsync<InvalidOperationException>(() => Approve(world, request));
        Assert.False(world.Service.IsApproved(request.Id));

        world.Audit.FailClosed = false;
        Assert.Equal(eventsBefore, world.Audit.Events.Count); // no "approval.approve ok" was written
    }

    [Fact]
    public async Task A14_an_audit_failure_while_consuming_spends_it_and_releases_nothing_without_secrets()
    {
        var world = NewWorld();
        // The canary stands in for a sensitive value: the audit log must not carry the nonce.
        var request = await Request(world, nonce: Canary);
        Assert.Equal(Canary, request.Nonce);
        Assert.True(await Approve(world, request));

        world.Audit.FailClosed = true;
        await Assert.ThrowsAsync<InvalidOperationException>(() => Consume(world, request));
        Assert.False(world.Service.IsApproved(request.Id));

        // Even with the sink healthy again the approval stays spent: nothing is released.
        world.Audit.FailClosed = false;
        Assert.False(await Consume(world, request));

        // Every audit entry the tests wrote is free of the canary string.
        Assert.NotEmpty(world.Audit.Events);
        foreach (var auditEvent in world.Audit.Events)
        {
            Assert.DoesNotContain(Canary, JsonSerializer.Serialize(auditEvent), StringComparison.Ordinal);
            Assert.DoesNotContain(Canary, auditEvent.ToString() ?? "", StringComparison.Ordinal);
        }
    }
}
