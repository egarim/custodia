using Custodia.Core;
using Microsoft.Data.Sqlite;

namespace Custodia.Audit.Sqlite;

/// <summary>
/// A durable <see cref="IAuditSink"/> (C11, REQ-5): an append-only, hash-chained SQLite log in one file.
///
/// Fail closed: <see cref="AppendAsync"/> returns only after the row is committed. Any failure -- a
/// read-only or missing file, a lock, a dropped table, a disposed sink -- throws, so a caller that audits
/// before it releases (the grant store does) releases nothing.
///
/// Append-only: the class has no update or delete method, and triggers in the database abort an UPDATE or
/// DELETE on the table whoever issues it. Owner-only: on Unix the file is created with mode 0600, and an
/// existing file with any group or other bit is refused rather than written to.
///
/// It stores exactly the <see cref="AuditEvent"/> the caller passes: references, outcomes and details,
/// never a secret, because the sink resolves nothing. It is not wired into the broker or the executor yet.
/// </summary>
public sealed class SqliteAuditSink : IAuditSink, IDisposable
{
    private const UnixFileMode OwnerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite;

    private const UnixFileMode GroupOrOther =
        UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
        | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;

    private readonly string _connectionString;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private bool _disposed;

    /// <summary>Opens the log at <paramref name="path"/>, creating it owner-only if it does not exist.</summary>
    public SqliteAuditSink(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        Path = System.IO.Path.GetFullPath(path);
        CreateOwnerOnlyOrCheck(Path);

        // Appends open the file read-write but never create it: if the file goes away, the next append
        // fails instead of silently starting a new chain.
        _connectionString = AuditChain.ConnectionString(Path, SqliteOpenMode.ReadWrite);
        using var connection = new SqliteConnection(_connectionString);
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = AuditChain.Schema;
        command.ExecuteNonQuery();
    }

    /// <summary>The full path of the database file.</summary>
    public string Path { get; }

    /// <summary>
    /// Appends one event as the next row of the chain and returns once it is committed. Throws on any
    /// failure; when it throws, the caller must treat the event as not recorded.
    /// </summary>
    public async Task AppendAsync(AuditEvent auditEvent, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(auditEvent);
        ObjectDisposedException.ThrowIf(_disposed, this);
        var payload = AuditChain.CanonicalPayload(auditEvent);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            await using var connection = new SqliteConnection(_connectionString);
            await connection.OpenAsync(cancellationToken).ConfigureAwait(false);

            // BEGIN IMMEDIATE: the write lock is taken before the tail is read, so two sinks (or two
            // processes) on one file cannot both chain onto the same previous row.
            await using var transaction = (SqliteTransaction)await connection
                .BeginTransactionAsync(cancellationToken).ConfigureAwait(false);

            long index = 0;
            var previousHash = AuditChain.GenesisHash;
            await using (var tail = connection.CreateCommand())
            {
                tail.Transaction = transaction;
                tail.CommandText = $"SELECT idx, hash FROM {AuditChain.Table} ORDER BY idx DESC LIMIT 1";
                await using var reader = await tail.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
                if (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
                {
                    index = reader.GetInt64(0) + 1;
                    previousHash = reader.GetString(1);
                }
            }

            await using (var insert = connection.CreateCommand())
            {
                insert.Transaction = transaction;
                insert.CommandText =
                    $"INSERT INTO {AuditChain.Table} (idx, payload, prev_hash, hash) VALUES ($idx, $payload, $prev, $hash)";
                insert.Parameters.AddWithValue("$idx", index);
                insert.Parameters.AddWithValue("$payload", payload);
                insert.Parameters.AddWithValue("$prev", previousHash);
                insert.Parameters.AddWithValue("$hash", AuditChain.ComputeHash(index, payload, previousHash));
                if (await insert.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false) != 1)
                    throw new InvalidOperationException("the audit row was not written");
            }

            // Past this point the row is durable; a cancellation no longer applies.
            await transaction.CommitAsync(CancellationToken.None).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Closes the sink. Every later append throws.</summary>
    public void Dispose()
    {
        if (_disposed) return;
        _gate.Wait();
        try
        {
            _disposed = true;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>
    /// Creates the file with mode 0600 before SQLite touches it (the umask can only remove bits), or, if
    /// it exists, refuses one that is a link or that group or others may access.
    /// </summary>
    private static void CreateOwnerOnlyOrCheck(string path)
    {
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = OwnerOnly;
        try
        {
            using (new FileStream(path, options)) { }
            return;
        }
        catch (IOException) when (File.Exists(path))
        {
            // It already exists: check it below.
        }

        if (new FileInfo(path).LinkTarget is not null)
            throw new InvalidOperationException($"the audit database '{path}' is a link; refusing to use it");
        if (!OperatingSystem.IsWindows() && (File.GetUnixFileMode(path) & GroupOrOther) != 0)
            throw new InvalidOperationException(
                $"the audit database '{path}' is accessible to group or others; refusing to use it");
    }
}
