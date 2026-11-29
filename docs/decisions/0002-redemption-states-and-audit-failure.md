# 0002 — Redemption states, and what an audit failure may release

- **Status:** proposed 2026-11-29; pending independent review.
- **Context:** R1 in the re-review. The fix restores a grant when the audit cannot be written. That is
  directionally right and **not yet sufficient** — restoring can resurrect an expired grant, overwrite a
  revocation, or let one operation execute twice.

## States

A grant is in exactly one state. Transitions are the only legal way to change it.

| state | meaning | may move to |
| --- | --- | --- |
| **Available** | issued, not spent, within its lifetime | Reserved, Revoked, Expired |
| **Reserved** | one redemption holds it, audit pending | Committed, Available (release only), Revoked, Expired |
| **Committed** | spent; audit recorded; operation may execute | — (terminal) |
| **Revoked** | authority withdrawn by its owner or the system | — (terminal) |
| **Expired** | lifetime passed | — (terminal) |

**Committed is terminal.** Nothing in this design un-spends a grant. A rollback may only return
`Reserved → Available`, and only under the conditions below.

## Audit failure matrix

| # | scenario | required behaviour | in-memory today |
| --- | --- | --- | --- |
| 1 | audit fails **before** persistence | reservation released → Available; caller sees a refusal | covered (R1 test) |
| 2 | audit **persisted**, acknowledgement lost | must not release: the record exists; treat as Committed and surface an indeterminate result | **not covered** — the in-memory sink cannot distinguish |
| 3 | cancellation during audit persistence | release only if the write did not complete; otherwise indeterminate, never a silent release | **not covered** |
| 4 | process termination between reservation and audit | recovery must reconcile: a Reserved grant older than a bound is resolved by policy, not by guessing | **not applicable** — no persistence |
| 5 | concurrent redemption while audit pending | exactly one reservation holder; others refuse without waiting on the audit | covered by the atomic reserve |
| 6 | expiry or revocation during rollback | a release must **not** resurrect: if the grant expired or was revoked after reservation, it stays terminal | **not covered** — the restore can overwrite |
| 7 | the release itself fails | fail closed: leave Reserved, report indeterminate, never claim success | **not covered** |

## Release rules (the only safe form)

Release `Reserved → Available` **only if all** hold:

1. the reservation id matches the one attempting the release — not merely the grant id;
2. the state is still `Reserved` (nothing has committed or revoked it since);
3. the grant has not expired;
4. no newer state was written (monotonic version check);
5. the release is recorded; if that write fails, leave `Reserved` and report indeterminate.

Rule 2's "not merely the grant id" is what prevents a late release from undoing someone else's
commitment.

## What the in-memory implementation guarantees

- single-process atomic transitions under a lock;
- exactly-once redemption under concurrency (20×64 trials, one winner);
- a failed audit before persistence does not spend the grant (scenario 1);
- a revoked, expired, foreign-principal or wrong-audience redemption does not spend the grant.

## What requires the production adapter

- **durability**: scenario 4 needs persistence and a reconciliation pass;
- **acknowledgement semantics**: scenario 2 needs a store that reports "written" versus "unknown";
- **idempotency keys**: a retry after an indeterminate audit must not create a second commitment;
- **transactional outbox** for audit + state, so state and record cannot diverge;
- **monotonic versioning** for rule 4;
- **reservation expiry and reconciliation** for rule 2/3 under crash.

## Non-goal

No distributed infrastructure in the in-memory implementation. It is a reference implementation and a
test double; giving it consensus would make it neither.

## Open questions for the independent review

1. Is a reservation id separate from the grant id worth the complexity, or does a version counter give
   the same protection?
2. For scenario 2, is "indeterminate" an honest outcome to return, or should the design require an
   acknowledgement protocol at the adapter boundary?
3. Is the five-state machine sufficient for approval-bound grants, or does approval need its own state?
