using Custodia.Core;
using Custodia.Providers.Fake;

namespace Custodia.Tests;

// T-CUS-03 / R3 A7: one path matcher, and a per-credential path allowlist enforced by the policy.
// P01-P05 are the acceptance criteria; the P1x tests are the attacks the matcher closes.
// Only fake references and canary secrets are used.
public sealed class PathMatcherTests
{
    private static readonly PrincipalId Alice = new("alice");
    private static readonly PrincipalId Bob = new("bob");
    private static readonly CredentialRef ReportsKey = new("alice/reports-key");
    private static readonly CredentialRef OtherKey = new("alice/other-key");
    private static readonly CredentialRef BobsKey = new("bob/key");

    private static PrincipalId? OwnerOf(CredentialRef reference) => reference.Value switch
    {
        "alice/reports-key" or "alice/other-key" or "alice/unlisted-key" => Alice,
        "bob/key" => Bob,
        _ => null,
    };

    private static DenyByDefaultPolicy ReportsPolicy() => new(
        new[] { "api.example.test" }, new FakeClock(), OwnerOf, FakeCredentialProvider.ProviderName,
        new Dictionary<CredentialRef, IReadOnlyCollection<string>>
        {
            [ReportsKey] = ["/v1/reports"],
            [OtherKey] = ["/v1/users"],
            [BobsKey] = ["/v1/reports"],
        });

    private static ResourceScope Get(string path) => new("https", "api.example.test", path, "GET");

    [Fact]
    public void P01_normalize_collapses_dot_segments_and_encoded_dot_segments()
    {
        Assert.Equal("/a/c", PathMatcher.Normalize("/a/./b/../c"));
        Assert.Equal("/b", PathMatcher.Normalize("/a/%2e%2e/b"));
    }

    [Fact]
    public void P02_is_allowed_matches_the_allowlist_exactly()
    {
        Assert.True(PathMatcher.IsAllowed("/v1/reports", ["/v1/reports"]));
        Assert.False(PathMatcher.IsAllowed("/v1/users", ["/v1/reports"]));
    }

    [Fact]
    public void P03_traversal_out_of_the_allowlist_is_refused()
    {
        Assert.False(PathMatcher.IsAllowed("/v1/reports/../users", ["/v1/reports"]));
        Assert.False(PathMatcher.IsAllowed("/v1/%2e%2e/users", ["/v1/reports"]));
    }

    [Fact]
    public void P04_the_policy_enforces_the_credentials_path_allowlist()
    {
        var policy = ReportsPolicy();

        var allowed = policy.Evaluate(Alice, ReportsKey, Get("/v1/reports"), Operation.Read);
        Assert.True(allowed.Allowed, allowed.Reason);
        Assert.Equal("/v1/reports", allowed.Grant!.Resource.Path);

        var denied = policy.Evaluate(Alice, ReportsKey, Get("/v1/users"), Operation.Read);
        Assert.False(denied.Allowed);
        Assert.Null(denied.Grant);
        Assert.Contains("not allowlisted for this credential", denied.Reason);
    }

    [Fact]
    public void P05_the_status_page_marks_the_matcher_implemented_and_no_proposal_done()
    {
        var status = File.ReadAllText(Path.Combine(RepoRoot(), "docs", "status.md"));
        var implemented = Section(status, "## Implemented today", "## Proposed, not implemented");
        var proposed = Section(status, "## Proposed, not implemented", "## Test status");

        Assert.Contains("path matcher", implemented, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("per-credential path allowlist", implemented, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("A7", proposed);
        // A proposal is never marked done or implemented.
        Assert.DoesNotContain("**implemented", proposed, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("done", proposed, StringComparison.OrdinalIgnoreCase);
        foreach (var id in new[] { "P01", "P02", "P03", "P04", "P05", "P10", "P11", "P12", "P13", "P14", "P15" })
            Assert.Matches($@"\| {id} \|[^\n]*\*\*PASS\*\*", status);
    }

    [Fact]
    public void P10_the_policy_refuses_traversal_and_encoded_traversal_into_an_allowlisted_path()
    {
        var policy = ReportsPolicy();

        // Each of these normalizes to /v1/reports or reaches outside it; the grant must only ever bind the
        // canonical path, so none of them is allowed even when it would land on an allowlisted path.
        foreach (var path in new[]
        {
            "/v1/reports/../users",
            "/v1/%2e%2e/users",
            "/v1/%2E%2E/users",
            "/v1/.%2e/users",
            "/v1/users/../reports",
            "/v1/users/%2e%2e/reports",
            "/v1/./reports",
            "/v1/%2e/reports",
            "/v1/reports/.",
            "/v1/reports/",
            "/v1//reports",
            "//api.example.test/v1/reports",
            "/v1/reports/..;/users",
            "/v1/reports%2f..%2fusers",
            "/v1/reports/%252e%252e/users",
            "/v1/reports/%c0%ae%c0%ae/users",
            "/v1/reports\\..\\users",
            "/v1/reports?x=1",
            "/v1/reports#frag",
            "/v1/reports\n",
            "/V1/REPORTS",
            "v1/reports",
        })
        {
            var decision = policy.Evaluate(Alice, ReportsKey, Get(path), Operation.Read);
            Assert.False(decision.Allowed, $"{path}: {decision.Reason}");
            Assert.Null(decision.Grant);
        }
    }

    [Fact]
    public void P11_the_allowlist_is_per_credential()
    {
        var policy = ReportsPolicy();

        // Another credential of the same principal has its own list.
        Assert.False(policy.Evaluate(Alice, OtherKey, Get("/v1/reports"), Operation.Read).Allowed);
        Assert.True(policy.Evaluate(Alice, OtherKey, Get("/v1/users"), Operation.Read).Allowed);

        // A credential with no list reaches nothing (deny by default).
        var unlisted = policy.Evaluate(Alice, new CredentialRef("alice/unlisted-key"), Get("/v1/reports"), Operation.Read);
        Assert.False(unlisted.Allowed);
        Assert.Equal("credential has no path allowlist", unlisted.Reason);

        // An allowlisted path does not lift ownership (F2): Bob cannot use Alice's key, nor Alice Bob's.
        Assert.False(policy.Evaluate(Bob, ReportsKey, Get("/v1/reports"), Operation.Read).Allowed);
        Assert.False(policy.Evaluate(Alice, BobsKey, Get("/v1/reports"), Operation.Read).Allowed);
        Assert.True(policy.Evaluate(Bob, BobsKey, Get("/v1/reports"), Operation.Read).Allowed);
    }

    [Fact]
    public void P12_is_allowed_needs_an_exact_match_not_a_prefix()
    {
        string[] allowlist = ["/v1/reports"];

        Assert.False(PathMatcher.IsAllowed("/v1/reports/2026", allowlist));
        Assert.False(PathMatcher.IsAllowed("/v1/reportsX", allowlist));
        Assert.False(PathMatcher.IsAllowed("/v1/report", allowlist));
        Assert.False(PathMatcher.IsAllowed("/v1/reports/", allowlist));
        Assert.False(PathMatcher.IsAllowed("/V1/Reports", allowlist));
        Assert.False(PathMatcher.IsAllowed("/v1", allowlist));
        Assert.False(PathMatcher.IsAllowed("/", allowlist));
        Assert.False(PathMatcher.IsAllowed("/v1/reports", []));
        Assert.False(PathMatcher.IsAllowed("/v1/reports", null));
        Assert.False(PathMatcher.IsAllowed(null, allowlist));
        Assert.False(PathMatcher.IsAllowed("v1/reports", allowlist));
    }

    [Fact]
    public void P13_is_allowed_refuses_encodings_it_does_not_decode()
    {
        string[] allowlist = ["/v1/reports", "/v1/users"];

        // An encoded slash, a double-encoded dot, an overlong UTF-8 dot, a backslash, an empty segment, a
        // query and a fragment are all refused rather than interpreted.
        Assert.False(PathMatcher.IsAllowed("/v1%2freports", allowlist));
        Assert.False(PathMatcher.IsAllowed("/v1/reports/%252e%252e/users", allowlist));
        Assert.False(PathMatcher.IsAllowed("/v1/reports/%c0%ae%c0%ae/users", allowlist));
        Assert.False(PathMatcher.IsAllowed("/v1/reports\\..\\users", allowlist));
        Assert.False(PathMatcher.IsAllowed("/v1//reports", allowlist));
        Assert.False(PathMatcher.IsAllowed("//v1/reports", allowlist));
        Assert.False(PathMatcher.IsAllowed("/v1/reports?x=1", allowlist));
        Assert.False(PathMatcher.IsAllowed("/v1/reports#x", allowlist));
        Assert.False(PathMatcher.IsAllowed("/v1/reports\0", allowlist));

        // A non-canonical allowlist entry never matches anything.
        Assert.False(PathMatcher.IsAllowed("/v1/users", ["/v1/reports/../users"]));
        Assert.False(PathMatcher.IsAllowed("/v1/reports", ["/v1/%72eports"]));
    }

    [Fact]
    public void P14_normalize_handles_the_edges()
    {
        Assert.Equal("/", PathMatcher.Normalize("/"));
        Assert.Equal("/", PathMatcher.Normalize("/.."));
        Assert.Equal("/x", PathMatcher.Normalize("/../../x"));
        Assert.Equal("/a/", PathMatcher.Normalize("/a/b/.."));
        Assert.Equal("/a/", PathMatcher.Normalize("/a/."));
        Assert.Equal("/b", PathMatcher.Normalize("/a/.%2E/b"));
        Assert.Equal("/a/b/", PathMatcher.Normalize("/a/b/"));
        Assert.Equal("/a/%252e%252e/b", PathMatcher.Normalize("/a/%252e%252e/b"));
        Assert.Equal("/a/...", PathMatcher.Normalize("/a/..."));
        Assert.Throws<ArgumentNullException>(() => PathMatcher.Normalize(null!));
        Assert.Throws<ArgumentException>(() => PathMatcher.Normalize("a/b"));
    }

    [Fact]
    public void P15_the_policy_refuses_a_non_canonical_allowlist_and_cannot_be_widened_later()
    {
        var clock = new FakeClock();
        foreach (var bad in new[] { "/v1/../users", "/v1/%2e%2e", "v1/reports", "//evil.test/v1", "/v1/reports?x", "/v1/./reports", "" })
        {
            Assert.Throws<ArgumentException>(() => new DenyByDefaultPolicy(
                new[] { "api.example.test" }, clock, OwnerOf, "fake",
                new Dictionary<CredentialRef, IReadOnlyCollection<string>> { [ReportsKey] = [bad] }));
        }

        Assert.Throws<ArgumentException>(() => new DenyByDefaultPolicy(
            new[] { "api.example.test" }, clock, OwnerOf, "fake",
            new Dictionary<CredentialRef, IReadOnlyCollection<string>> { [default] = ["/v1/reports"] }));

        // The policy copies the list: changing the caller's collection afterwards widens nothing.
        var paths = new List<string> { "/v1/reports" };
        var policy = new DenyByDefaultPolicy(
            new[] { "api.example.test" }, clock, OwnerOf, "fake",
            new Dictionary<CredentialRef, IReadOnlyCollection<string>> { [ReportsKey] = paths });
        paths.Add("/v1/users");
        Assert.False(policy.Evaluate(Alice, ReportsKey, Get("/v1/users"), Operation.Read).Allowed);
        Assert.True(policy.Evaluate(Alice, ReportsKey, Get("/v1/reports"), Operation.Read).Allowed);
    }

    private static string Section(string text, string start, string end)
    {
        var from = text.IndexOf(start, StringComparison.Ordinal);
        var to = text.IndexOf(end, from + start.Length, StringComparison.Ordinal);
        Assert.True(from >= 0 && to > from, $"status.md must have '{start}' before '{end}'");
        return text[from..to];
    }

    private static string RepoRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            if (File.Exists(Path.Combine(dir.FullName, "Custodia.slnx"))) return dir.FullName;
        }

        throw new InvalidOperationException("Custodia.slnx not found above the test output");
    }
}
