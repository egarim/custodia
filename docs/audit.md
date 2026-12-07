# Durable audit

- **Status:** built and tested in T-CUS-09 (C11, REQ-5): `src/Custodia.Audit.Sqlite`, proven by
  `tests/Custodia.Tests/SqliteAuditSinkTests.cs` (S01–S11).
- **Not wired in yet.** `SqliteAuditSink` implements `IAuditSink`, but neither the broker
  (`PublicBrokerApi`, the grant store) nor the executor (`HttpProtectedExecutor`) is constructed with it
  anywhere. They still take whatever `IAuditSink` their caller passes; in the tests that is
  `InMemoryAuditSink`. Wiring the durable sink in is a separate task.

## What it stores

The sink stores exactly the `AuditEvent` the caller passes and nothing else: an id, a time, a kind,
the principal id, the credential **reference**, the resource scope, an outcome and a detail string. It
resolves nothing and reads no vault, so it never holds a secret of its own. Whether a secret reaches the
log depends only on whether a caller puts one into an event; callers pass references, never secrets, and
must keep it that way (nothing in the sink could tell a secret from any other string).

## Chain format

One SQLite file, one table, `audit_log`:

| column | meaning |
| --- | --- |
| `idx` | position in the chain: 0, 1, 2, … with no gaps |
| `payload` | the event as canonical JSON (fixed property order `id, at, kind, principal, credential, resource, outcome, detail`; `at` in UTC round-trip format; absent values as `null`) |
| `prev_hash` | the previous row's `hash`; for row 0, 64 zero characters |
| `hash` | `SHA-256(UTF-8(idx + "\n" + payload + "\n" + prev_hash))`, 64 lower-case hex characters |

The index is inside the hash, so a row moved to another position no longer matches. The previous hash
is inside it, so deleting, inserting or reordering a row breaks the link of the row after it. Neither the
decimal index nor the JSON (whose writer escapes control characters) contains a raw newline, so the
separator is unambiguous.

Each append runs in one `BEGIN IMMEDIATE` transaction: take the write lock, read the tail, insert the
next row, commit. Two sinks on one file (or a sink reopened after a restart) therefore always chain onto
the real tail.

## Append-only

- `SqliteAuditSink` has `AppendAsync` and `Dispose`, and no method that updates or deletes.
- In the database, triggers abort any `UPDATE` or `DELETE` on `audit_log`, whoever issues it, and an
  `INSERT` that is not the next index or does not link to the current tail (this also stops
  `INSERT OR REPLACE`, which would otherwise remove a row without firing the delete trigger).

Triggers stop mistakes and other code that uses the database normally. They do not stop someone who can
write the file: that person can drop the triggers. That is what the verifier is for.

## Verifier

`AuditChainVerifier.Verify(path)` opens the file read-only, reads the rows in index order and, for each
position, checks that the index equals the position, that `prev_hash` equals the previous row's hash
(or the zeros for row 0), and that `hash` recomputes. It returns `IsValid`, the `Count` of rows, the
`FirstBrokenIndex` (0-based position of the first row that fails) and, for a valid chain, the
`HeadHash`. An edited payload or hash, a deleted, inserted or renumbered row and two swapped rows are each
reported at the first position they break.

What a hash chain alone cannot show:

- **Truncation at the end.** A chain with its last rows removed is still a valid, shorter chain.
- **A full rewrite.** There is no key: someone with write access can rewrite a row and recompute every
  hash after it.

Both are caught by keeping the `Count` and `HeadHash` somewhere the writer of the file cannot change and
comparing them on the next verification. No such anchor exists yet.

## Fail closed

`AppendAsync` returns only after the row is committed. Any failure throws: a read-only file, a deleted
file (appends never create the file, so a missing log is an error rather than a new, empty chain), a
dropped table, a lock that does not clear, a cancelled call before commit, or a disposed sink. When it
throws, no row is written and the caller must treat the event as not recorded. The grant store audits
before it makes a grant usable, so with this sink a failed write releases nothing (test S08).

## Owner-only file

On Unix the sink creates the database file itself, with mode `0600`, before SQLite opens it; the umask
can only remove bits, never add them. SQLite gives its journal the same mode as the database. An existing
file that grants any group or other bit, or a symbolic link in place of the file, is refused rather than
used. The directory that holds the file is the deployer's to protect.
