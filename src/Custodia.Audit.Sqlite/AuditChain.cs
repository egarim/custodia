using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Custodia.Core;
using Microsoft.Data.Sqlite;

namespace Custodia.Audit.Sqlite;

/// <summary>
/// The chain format shared by <see cref="SqliteAuditSink"/> and <see cref="AuditChainVerifier"/> (C11, REQ-5).
///
/// One row per event in table <c>audit_log</c>: <c>idx</c> (0, 1, 2, ... with no gaps), <c>payload</c> (the
/// event as canonical JSON), <c>prev_hash</c> and <c>hash</c>. A row's hash is
/// <c>SHA-256(UTF-8(idx + "\n" + payload + "\n" + prev_hash))</c> as 64 lower-case hex characters, and its
/// prev_hash is the previous row's hash, or <see cref="GenesisHash"/> for row 0. The index is inside the
/// hash, so moving a row to another position breaks it; the previous hash is inside it, so deleting or
/// reordering a row breaks the next one.
/// </summary>
public static class AuditChain
{
    /// <summary>The previous hash of the first row: 64 zero characters.</summary>
    public const string GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000";

    internal const string Table = "audit_log";

    /// <summary>
    /// The table and the triggers that make it append-only at the database: an UPDATE or a DELETE is
    /// aborted by SQLite itself, whoever issues it. INSERT OR REPLACE removes a conflicting row without
    /// firing the DELETE trigger, so an insert must also be the next index and link to the current tail.
    /// Someone who can write the file can still drop the triggers; that is what <see cref="AuditChainVerifier"/> is for.
    /// </summary>
    internal const string Schema = $"""
        CREATE TABLE IF NOT EXISTS {Table} (
            idx       INTEGER PRIMARY KEY NOT NULL CHECK (idx >= 0),
            payload   TEXT NOT NULL,
            prev_hash TEXT NOT NULL CHECK (length(prev_hash) = 64),
            hash      TEXT NOT NULL CHECK (length(hash) = 64)
        );
        CREATE TRIGGER IF NOT EXISTS {Table}_no_update BEFORE UPDATE ON {Table}
        BEGIN SELECT RAISE(ABORT, 'audit_log is append-only: UPDATE is not permitted'); END;
        CREATE TRIGGER IF NOT EXISTS {Table}_no_delete BEFORE DELETE ON {Table}
        BEGIN SELECT RAISE(ABORT, 'audit_log is append-only: DELETE is not permitted'); END;
        CREATE TRIGGER IF NOT EXISTS {Table}_append_at_tail BEFORE INSERT ON {Table}
        WHEN NEW.idx IS NOT (SELECT coalesce(max(idx) + 1, 0) FROM {Table})
          OR NEW.prev_hash IS NOT coalesce((SELECT hash FROM {Table} ORDER BY idx DESC LIMIT 1), '{GenesisHash}')
        BEGIN SELECT RAISE(ABORT, 'audit_log is append-only: a row must extend the chain at its tail'); END;
        """;

    /// <summary>The hash of a row: SHA-256 over its index, its payload and the previous row's hash.</summary>
    public static string ComputeHash(long index, string payload, string previousHash)
    {
        ArgumentNullException.ThrowIfNull(payload);
        ArgumentNullException.ThrowIfNull(previousHash);
        // The index is digits and the payload is JSON, whose writer escapes every control character, so
        // neither contains a raw newline and the separator is unambiguous.
        var canonical = string.Create(CultureInfo.InvariantCulture, $"{index}\n{payload}\n{previousHash}");
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));
    }

    /// <summary>
    /// The event as canonical JSON: fixed property order, invariant formats, absent values as null. It
    /// holds exactly the fields of <see cref="AuditEvent"/> -- references and outcomes, which is all the
    /// caller passes. The sink adds nothing and resolves nothing.
    /// </summary>
    public static string CanonicalPayload(AuditEvent auditEvent)
    {
        ArgumentNullException.ThrowIfNull(auditEvent);
        using var buffer = new MemoryStream();
        using (var json = new Utf8JsonWriter(buffer))
        {
            json.WriteStartObject();
            json.WriteString("id", auditEvent.Id.ToString("D"));
            json.WriteString("at", auditEvent.At.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
            json.WriteString("kind", auditEvent.Kind);
            WriteNullable(json, "principal", auditEvent.Principal?.Value);
            WriteNullable(json, "credential", auditEvent.Credential?.Value);
            if (auditEvent.Resource is { } resource)
            {
                json.WriteStartObject("resource");
                json.WriteString("scheme", resource.Scheme);
                json.WriteString("host", resource.Host);
                json.WriteString("path", resource.Path);
                json.WriteString("method", resource.Method);
                json.WriteEndObject();
            }
            else
            {
                json.WriteNull("resource");
            }
            json.WriteString("outcome", auditEvent.Outcome);
            WriteNullable(json, "detail", auditEvent.Detail);
            json.WriteEndObject();
        }
        return Encoding.UTF8.GetString(buffer.ToArray());
    }

    private static void WriteNullable(Utf8JsonWriter json, string name, string? value)
    {
        if (value is null) json.WriteNull(name);
        else json.WriteString(name, value);
    }

    /// <summary>A connection string for one file. No pooling: a closed connection releases the file.</summary>
    internal static string ConnectionString(string path, SqliteOpenMode mode) => new SqliteConnectionStringBuilder
    {
        DataSource = path,
        Mode = mode,
        Pooling = false,
    }.ToString();
}
