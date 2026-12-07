using Microsoft.Data.Sqlite;

namespace Custodia.Audit.Sqlite;

/// <summary>What <see cref="AuditChainVerifier"/> found.</summary>
/// <param name="IsValid">True when every row is intact and in place.</param>
/// <param name="Count">The number of rows read.</param>
/// <param name="FirstBrokenIndex">On an invalid chain, the position (0-based, in index order) of the first row that does not verify.</param>
/// <param name="HeadHash">On a valid chain, the hash of the last row (or the genesis hash when empty), to anchor elsewhere.</param>
/// <param name="Reason">Why the chain is invalid, or null.</param>
public sealed record AuditChainVerification(bool IsValid, int Count, int? FirstBrokenIndex, string? HeadHash, string? Reason);

/// <summary>
/// Re-reads an audit database and recomputes the chain (C11, REQ-5). An edited payload or hash, a deleted
/// row, an inserted row and two swapped rows each break the chain at the first row they touch, and the
/// verifier names that position. It opens the file read-only and changes nothing.
///
/// What it cannot see on its own: rows removed from the end (the shorter chain is still a valid chain).
/// Compare <see cref="AuditChainVerification.Count"/> and <see cref="AuditChainVerification.HeadHash"/>
/// with a copy kept elsewhere to catch that.
/// </summary>
public static class AuditChainVerifier
{
    public static AuditChainVerification Verify(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        if (!File.Exists(path))
            throw new FileNotFoundException("the audit database does not exist", path);

        using var connection = new SqliteConnection(AuditChain.ConnectionString(path, SqliteOpenMode.ReadOnly));
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = $"SELECT idx, payload, prev_hash, hash FROM {AuditChain.Table} ORDER BY idx ASC";
        using var reader = command.ExecuteReader();

        var expectedPrevious = AuditChain.GenesisHash;
        var position = 0;
        while (reader.Read())
        {
            var index = reader.GetInt64(0);
            var payload = reader.GetString(1);
            var previousHash = reader.GetString(2);
            var hash = reader.GetString(3);

            if (index != position)
                return Broken(position, $"row at position {position} has index {index}");
            if (!string.Equals(previousHash, expectedPrevious, StringComparison.Ordinal))
                return Broken(position, $"row {position} does not link to the previous row");
            if (!string.Equals(hash, AuditChain.ComputeHash(index, payload, previousHash), StringComparison.Ordinal))
                return Broken(position, $"row {position} does not match its hash");

            expectedPrevious = hash;
            position++;
        }

        return new AuditChainVerification(true, position, null, expectedPrevious, null);
    }

    private static AuditChainVerification Broken(int position, string reason) =>
        new(false, position, position, null, reason);
}
