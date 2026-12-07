using System.Globalization;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Custodia.Audit.Sqlite;
using Custodia.Core;
using Microsoft.Data.Sqlite;

namespace Custodia.Tests;

// T-CUS-09 / C11 / REQ-5: a durable audit log. Append-only and hash-chained in SQLite, fail closed, owner
// only, and a verifier that finds edits, deletions and reordering. S01-S11 are the task's acceptance
// criteria; the tamper tests are the attack tests for what the chain closes.
//
// Every database lives in a fresh temporary directory. The events carry references only; no secret,
// real or fake, is needed (R-SEC2).
public sealed class SqliteAuditSinkTests : IDisposable
{
    private static readonly PrincipalId Alice = new("alice");
    private static readonly CredentialRef Cred = new("cred-ref-1");

    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("custodia-audit-");

    private string DbPath => Path.Combine(_dir.FullName, "audit.db");

    public void Dispose()
    {
        if (File.Exists(DbPath)) SetReadOnly(DbPath, false);
        _dir.Delete(recursive: true);
    }

    private static AuditEvent Event(int n, string outcome = "allowed") => new(
        Guid.NewGuid(),
        new DateTimeOffset(2030, 1, 1, 0, 0, n, TimeSpan.Zero),
        "grant.used",
        Alice,
        Cred,
        ResourceScope.Parse("https://api.example.test/v1/reports", "GET"),
        outcome,
        $"event {n}");

    private async Task<SqliteAuditSink> SinkWithThreeAsync()
    {
        var sink = new SqliteAuditSink(DbPath);
        for (var n = 0; n < 3; n++) await sink.AppendAsync(Event(n), CancellationToken.None);
        return sink;
    }

    private sealed record Row(long Idx, string Payload, string PrevHash, string Hash);

    private static List<Row> ReadRows(string path)
    {
        using var connection = Open(path, SqliteOpenMode.ReadOnly);
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT idx, payload, prev_hash, hash FROM audit_log ORDER BY idx";
        using var reader = command.ExecuteReader();
        var rows = new List<Row>();
        while (reader.Read())
            rows.Add(new Row(reader.GetInt64(0), reader.GetString(1), reader.GetString(2), reader.GetString(3)));
        return rows;
    }

    private static SqliteConnection Open(string path, SqliteOpenMode mode = SqliteOpenMode.ReadWrite)
    {
        var connection = new SqliteConnection(
            new SqliteConnectionStringBuilder { DataSource = path, Mode = mode, Pooling = false }.ToString());
        connection.Open();
        return connection;
    }

    private static void Exec(string path, string sql)
    {
        using var connection = Open(path);
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        command.ExecuteNonQuery();
    }

    /// <summary>An attacker with write access to the file: drop the triggers, then change rows.</summary>
    private static void Tamper(string path, string sql) =>
        Exec(path,
            "DROP TRIGGER audit_log_no_update; DROP TRIGGER audit_log_no_delete; DROP TRIGGER audit_log_append_at_tail; " + sql);

    /// <summary>The chain format, recomputed here independently of the library.</summary>
    private static string ExpectedHash(long idx, string payload, string prev) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(
            idx.ToString(CultureInfo.InvariantCulture) + "\n" + payload + "\n" + prev)));

    private static void SetReadOnly(string path, bool readOnly)
    {
        if (OperatingSystem.IsWindows())
            File.SetAttributes(path, readOnly ? FileAttributes.ReadOnly : FileAttributes.Normal);
        else
            File.SetUnixFileMode(path, readOnly ? UnixFileMode.UserRead : UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }

    // ---- Chain format -------------------------------------------------------------------------------

    [Fact]
    public async Task S01_each_row_hash_is_sha256_over_its_canonical_fields_and_the_previous_hash()
    {
        using var sink = await SinkWithThreeAsync();

        var rows = ReadRows(DbPath);

        Assert.Equal(3, rows.Count);
        Assert.Equal(new long[] { 0, 1, 2 }, rows.Select(r => r.Idx));
        foreach (var row in rows)
        {
            Assert.Matches("^[0-9a-f]{64}$", row.Hash);
            Assert.Equal(ExpectedHash(row.Idx, row.Payload, row.PrevHash), row.Hash);
            Assert.Equal(AuditChain.ComputeHash(row.Idx, row.Payload, row.PrevHash), row.Hash);
        }
    }

    [Fact]
    public async Task S02_first_row_links_to_64_zeros_and_every_other_row_to_its_predecessor()
    {
        using var sink = await SinkWithThreeAsync();

        var rows = ReadRows(DbPath);

        Assert.Equal(new string('0', 64), rows[0].PrevHash);
        Assert.Equal(AuditChain.GenesisHash, rows[0].PrevHash);
        Assert.Equal(rows[0].Hash, rows[1].PrevHash);
        Assert.Equal(rows[1].Hash, rows[2].PrevHash);
    }

    [Fact]
    public async Task S02_payload_is_the_canonical_event_exactly_as_the_caller_passed_it()
    {
        var auditEvent = Event(7, outcome: "denied");
        using (var sink = new SqliteAuditSink(DbPath))
            await sink.AppendAsync(auditEvent, CancellationToken.None);

        var payload = ReadRows(DbPath).Single().Payload;

        Assert.Equal(AuditChain.CanonicalPayload(auditEvent), payload);
        using var json = JsonDocument.Parse(payload);
        var root = json.RootElement;
        Assert.Equal(
            new[] { "id", "at", "kind", "principal", "credential", "resource", "outcome", "detail" },
            root.EnumerateObject().Select(p => p.Name));
        Assert.Equal(auditEvent.Id.ToString("D"), root.GetProperty("id").GetString());
        Assert.Equal("2030-01-01T00:00:07.0000000+00:00", root.GetProperty("at").GetString());
        Assert.Equal("grant.used", root.GetProperty("kind").GetString());
        Assert.Equal("alice", root.GetProperty("principal").GetString());
        Assert.Equal("cred-ref-1", root.GetProperty("credential").GetString());
        Assert.Equal("api.example.test", root.GetProperty("resource").GetProperty("host").GetString());
        Assert.Equal("denied", root.GetProperty("outcome").GetString());
        Assert.Equal("event 7", root.GetProperty("detail").GetString());
    }

    [Fact]
    public async Task S02_absent_fields_are_stored_as_null_and_still_chain()
    {
        using (var sink = new SqliteAuditSink(DbPath))
            await sink.AppendAsync(
                new AuditEvent(Guid.NewGuid(), DateTimeOffset.UnixEpoch, "startup", null, null, null, "ok", null),
                CancellationToken.None);

        using var json = JsonDocument.Parse(ReadRows(DbPath).Single().Payload);
        Assert.Equal(JsonValueKind.Null, json.RootElement.GetProperty("principal").ValueKind);
        Assert.Equal(JsonValueKind.Null, json.RootElement.GetProperty("resource").ValueKind);
        Assert.True(AuditChainVerifier.Verify(DbPath).IsValid);
    }

    // ---- Verifier -----------------------------------------------------------------------------------

    [Fact]
    public async Task S03_verifier_accepts_an_untouched_chain_with_its_count()
    {
        using var sink = await SinkWithThreeAsync();

        var result = AuditChainVerifier.Verify(DbPath);

        Assert.True(result.IsValid, result.Reason);
        Assert.Equal(3, result.Count);
        Assert.Null(result.FirstBrokenIndex);
        Assert.Equal(ReadRows(DbPath)[2].Hash, result.HeadHash);
    }

    [Fact]
    public void S03_verifier_accepts_an_empty_chain()
    {
        using var sink = new SqliteAuditSink(DbPath);

        var result = AuditChainVerifier.Verify(DbPath);

        Assert.True(result.IsValid);
        Assert.Equal(0, result.Count);
        Assert.Equal(AuditChain.GenesisHash, result.HeadHash);
    }

    [Fact]
    public void S03_verifier_does_not_create_a_missing_database()
    {
        Assert.Throws<FileNotFoundException>(() => AuditChainVerifier.Verify(DbPath));
        Assert.False(File.Exists(DbPath));
    }

    // ---- Tamper detection (attack tests) ------------------------------------------------------------

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public async Task S04_an_edited_payload_is_invalid_at_that_row(int row)
    {
        using var sink = await SinkWithThreeAsync();

        Tamper(DbPath, $"UPDATE audit_log SET payload = replace(payload, '\"allowed\"', '\"denied\"') WHERE idx = {row}");

        var result = AuditChainVerifier.Verify(DbPath);
        Assert.False(result.IsValid);
        Assert.Equal(row, result.FirstBrokenIndex);
    }

    [Fact]
    public async Task S04_an_edited_payload_with_its_own_hash_recomputed_breaks_the_next_row()
    {
        using var sink = await SinkWithThreeAsync();
        var rows = ReadRows(DbPath);
        var forged = rows[1].Payload.Replace("\"allowed\"", "\"denied\"", StringComparison.Ordinal);

        Tamper(DbPath,
            $"UPDATE audit_log SET payload = '{forged.Replace("'", "''", StringComparison.Ordinal)}', " +
            $"hash = '{ExpectedHash(1, forged, rows[1].PrevHash)}' WHERE idx = 1");

        var result = AuditChainVerifier.Verify(DbPath);
        Assert.False(result.IsValid);
        Assert.Equal(2, result.FirstBrokenIndex);
    }

    [Fact]
    public async Task S04_an_edited_hash_is_invalid_at_that_row()
    {
        using var sink = await SinkWithThreeAsync();

        Tamper(DbPath, $"UPDATE audit_log SET hash = '{new string('a', 64)}' WHERE idx = 0");

        var result = AuditChainVerifier.Verify(DbPath);
        Assert.False(result.IsValid);
        Assert.Equal(0, result.FirstBrokenIndex);
    }

    [Fact]
    public async Task S05_a_deleted_middle_row_is_invalid_at_its_position()
    {
        using var sink = await SinkWithThreeAsync();

        Tamper(DbPath, "DELETE FROM audit_log WHERE idx = 1");

        var result = AuditChainVerifier.Verify(DbPath);
        Assert.False(result.IsValid);
        Assert.Equal(1, result.FirstBrokenIndex);
    }

    [Fact]
    public async Task S05_a_deleted_middle_row_with_the_rest_renumbered_is_invalid_at_its_position()
    {
        using var sink = await SinkWithThreeAsync();

        Tamper(DbPath, "DELETE FROM audit_log WHERE idx = 1; UPDATE audit_log SET idx = 1 WHERE idx = 2");

        var result = AuditChainVerifier.Verify(DbPath);
        Assert.False(result.IsValid);
        Assert.Equal(1, result.FirstBrokenIndex);
    }

    [Theory]
    [InlineData(0, 1)]
    [InlineData(1, 2)]
    [InlineData(0, 2)]
    public async Task S05_two_swapped_rows_are_invalid_at_the_first_of_them(int a, int b)
    {
        using var sink = await SinkWithThreeAsync();

        // Swap whole rows: each keeps its stored fields and takes the other's position.
        Tamper(DbPath,
            $"UPDATE audit_log SET idx = idx + 100 WHERE idx IN ({a}, {b}); " +
            $"UPDATE audit_log SET idx = {b} WHERE idx = {a + 100}; " +
            $"UPDATE audit_log SET idx = {a} WHERE idx = {b + 100};");
        Assert.Equal(3, ReadRows(DbPath).Count);

        var result = AuditChainVerifier.Verify(DbPath);
        Assert.False(result.IsValid);
        Assert.Equal(a, result.FirstBrokenIndex);
    }

    [Fact]
    public async Task S05_a_row_inserted_into_the_middle_is_invalid_at_its_position()
    {
        using var sink = await SinkWithThreeAsync();
        var rows = ReadRows(DbPath);
        var payload = AuditChain.CanonicalPayload(Event(9));

        // A well-formed row appended after row 0, with row 1 and 2 moved up one place.
        Tamper(DbPath,
            "UPDATE audit_log SET idx = idx + 10 WHERE idx >= 1; " +
            "UPDATE audit_log SET idx = idx - 9 WHERE idx >= 10; " +
            $"INSERT INTO audit_log VALUES (1, '{payload}', '{rows[0].Hash}', '{ExpectedHash(1, payload, rows[0].Hash)}');");

        var result = AuditChainVerifier.Verify(DbPath);
        Assert.False(result.IsValid);
        Assert.Equal(2, result.FirstBrokenIndex);
    }

    // ---- Append-only --------------------------------------------------------------------------------

    [Theory]
    [InlineData("UPDATE audit_log SET payload = 'x' WHERE idx = 1")]
    [InlineData("UPDATE audit_log SET idx = 5 WHERE idx = 2")]
    [InlineData("DELETE FROM audit_log WHERE idx = 1")]
    [InlineData("DELETE FROM audit_log")]
    [InlineData("INSERT OR REPLACE INTO audit_log SELECT idx, 'x', prev_hash, hash FROM audit_log WHERE idx = 0")]
    public async Task S06_update_and_delete_are_aborted_by_the_database(string sql)
    {
        using var sink = await SinkWithThreeAsync();
        var before = ReadRows(DbPath);

        var error = Assert.Throws<SqliteException>(() => Exec(DbPath, sql));

        Assert.Contains("append-only", error.Message, StringComparison.Ordinal);
        Assert.Equal(before, ReadRows(DbPath));
        Assert.True(AuditChainVerifier.Verify(DbPath).IsValid);
    }

    [Fact]
    public void S07_the_sink_exposes_append_and_nothing_that_updates_or_deletes()
    {
        var methods = typeof(SqliteAuditSink)
            .GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly)
            .Where(m => !m.IsSpecialName)
            .Select(m => m.Name)
            .Order(StringComparer.Ordinal)
            .ToArray();

        Assert.Equal(new[] { "AppendAsync", "Dispose" }, methods);
        Assert.DoesNotContain(typeof(SqliteAuditSink).GetProperties(), p => p.CanWrite);
    }

    // ---- Fail closed --------------------------------------------------------------------------------

    [Fact]
    public async Task S08_a_read_only_file_makes_append_throw_and_nothing_is_written()
    {
        using var sink = new SqliteAuditSink(DbPath);
        await sink.AppendAsync(Event(0), CancellationToken.None);
        SetReadOnly(DbPath, true);

        await Assert.ThrowsAsync<SqliteException>(() => sink.AppendAsync(Event(1), CancellationToken.None));

        SetReadOnly(DbPath, false);
        Assert.Single(ReadRows(DbPath));
        // The failed append left no trace in the chain: the next one is row 1 and the chain verifies.
        await sink.AppendAsync(Event(2), CancellationToken.None);
        Assert.Equal(new long[] { 0, 1 }, ReadRows(DbPath).Select(r => r.Idx));
        Assert.True(AuditChainVerifier.Verify(DbPath).IsValid);
    }

    [Fact]
    public async Task S08_a_failed_audit_write_releases_no_grant()
    {
        // The grant store audits before it makes a grant usable (R1), so a sink that throws stops the issue.
        using var sink = new SqliteAuditSink(DbPath);
        var store = new InMemoryGrantStore(new FakeClock(), sink);
        var allowed = AllowedGrant.Mint(Alice, Cred, ResourceScope.Parse("https://api.example.test/v1/reports", "GET"),
            Operation.Read, provider: "fake", port: 443, useLimit: 1);
        SetReadOnly(DbPath, true);

        await Assert.ThrowsAsync<SqliteException>(() =>
            store.IssueAsync(allowed, "api.example.test", "nonce-1", TimeSpan.FromMinutes(1), CancellationToken.None));

        SetReadOnly(DbPath, false);
        Assert.Empty(ReadRows(DbPath));
    }

    [Fact]
    public async Task S09_a_closed_sink_throws_and_writes_nothing()
    {
        var sink = new SqliteAuditSink(DbPath);
        await sink.AppendAsync(Event(0), CancellationToken.None);
        sink.Dispose();

        await Assert.ThrowsAsync<ObjectDisposedException>(() => sink.AppendAsync(Event(1), CancellationToken.None));

        Assert.Single(ReadRows(DbPath));
    }

    [Fact]
    public async Task S09_a_deleted_file_makes_append_throw_instead_of_starting_a_new_chain()
    {
        using var sink = new SqliteAuditSink(DbPath);
        await sink.AppendAsync(Event(0), CancellationToken.None);
        File.Delete(DbPath);

        await Assert.ThrowsAsync<SqliteException>(() => sink.AppendAsync(Event(1), CancellationToken.None));

        Assert.False(File.Exists(DbPath));
    }

    [Fact]
    public async Task S09_a_dropped_table_makes_append_throw()
    {
        using var sink = new SqliteAuditSink(DbPath);
        Exec(DbPath, "DROP TABLE audit_log");

        await Assert.ThrowsAsync<SqliteException>(() => sink.AppendAsync(Event(0), CancellationToken.None));
    }

    [Fact]
    public async Task S09_a_cancelled_append_throws_and_writes_nothing()
    {
        using var sink = new SqliteAuditSink(DbPath);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            sink.AppendAsync(Event(0), new CancellationToken(canceled: true)));

        Assert.Empty(ReadRows(DbPath));
    }

    // ---- Owner-only file ----------------------------------------------------------------------------

    [Fact]
    public async Task S10_a_new_database_file_is_mode_0600()
    {
        if (!OperatingSystem.IsLinux()) return;

        using var sink = new SqliteAuditSink(DbPath);
        await sink.AppendAsync(Event(0), CancellationToken.None);

        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(DbPath));
    }

    [Fact]
    public void S10_an_existing_file_open_to_group_or_others_is_refused()
    {
        if (!OperatingSystem.IsLinux()) return;
        File.WriteAllBytes(DbPath, []);
        File.SetUnixFileMode(DbPath, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.OtherRead);

        Assert.Throws<InvalidOperationException>(() => new SqliteAuditSink(DbPath));
    }

    [Fact]
    public void S10_a_link_in_place_of_the_database_is_refused()
    {
        if (!OperatingSystem.IsLinux()) return;
        var target = Path.Combine(_dir.FullName, "elsewhere.db");
        File.WriteAllBytes(target, []);
        File.SetUnixFileMode(target, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        File.CreateSymbolicLink(DbPath, target);

        Assert.Throws<InvalidOperationException>(() => new SqliteAuditSink(DbPath));
    }

    // ---- Restart continuity -------------------------------------------------------------------------

    [Fact]
    public async Task S11_a_second_sink_on_the_same_file_continues_the_chain()
    {
        using (var first = new SqliteAuditSink(DbPath))
        {
            await first.AppendAsync(Event(0), CancellationToken.None);
            await first.AppendAsync(Event(1), CancellationToken.None);
        }

        using (var second = new SqliteAuditSink(DbPath))
            await second.AppendAsync(Event(2), CancellationToken.None);

        var rows = ReadRows(DbPath);
        Assert.Equal(new long[] { 0, 1, 2 }, rows.Select(r => r.Idx));
        Assert.Equal(rows[1].Hash, rows[2].PrevHash);
        var result = AuditChainVerifier.Verify(DbPath);
        Assert.True(result.IsValid, result.Reason);
        Assert.Equal(3, result.Count);
    }

    [Fact]
    public async Task S11_two_open_sinks_on_one_file_interleave_into_one_valid_chain()
    {
        using var a = new SqliteAuditSink(DbPath);
        using var b = new SqliteAuditSink(DbPath);

        await Task.WhenAll(Enumerable.Range(0, 10).Select(n =>
            (n % 2 == 0 ? a : b).AppendAsync(Event(n), CancellationToken.None)));

        var result = AuditChainVerifier.Verify(DbPath);
        Assert.True(result.IsValid, result.Reason);
        Assert.Equal(10, result.Count);
    }
}
