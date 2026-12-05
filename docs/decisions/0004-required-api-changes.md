# 0004 — API changes required before PR #3 can claim a boundary

- **Status:** required 2026-11-29, from the architecture review (custodia PR #7, findings A1–A16).
- **Relation to 0001:** 0001 described the boundary that *should* exist. This record states what the
  code must change for 0001 to be true, because at `fb61b44` it is not: authority is constructible
  without the policy, and the review demonstrated it.

## The decisive finding (A1)

`Grant` is a public record with a public constructor and `with`; `InMemoryGrantStore` and
`IProtectedExecutor.ExecuteAsync(Grant)` are public. The reviewer's probe: the policy **denied** Bob
over Alice's credential for `/admin/delete-all`, and the store still issued that grant; `new Grant(...)`
compiled in a consumer; `with` changed a real grant's resource to `/admin/delete-all` while keeping its
`Id`; and one committed grant was executed **twice**.

So "the broker is the boundary" is currently a sentence, not a property. The remedy is type-level, not a
check someone must remember.

## Required changes

| # | change | why |
| --- | --- | --- |
| 1 | `Grant` becomes an **opaque handle**: no public constructor, no `with`, no public resource/principal accessors beyond an opaque id | a consumer cannot forge authority or retarget a grant (A1) |
| 2 | `InMemoryGrantStore` and the provider become **internal**; no `InternalsVisibleTo` to a name a consumer can choose | `Custodia.Tests` and any assembly of that name reached internal state; reflection reached it from an ordinary assembly (A3) |
| 3 | A public **`IBroker`** with explicit operations (`RequestAsync`, `ExecuteAsync`, `RevokeAsync`) and an `ExecutionRequest` type that carries no authority | the app surface currently names no operations, and `IProtectedExecutor` publicly accepts a `Grant` (A12) |
| 4 | `IProtectedExecutor` is **internal**, and its receipt is the only thing that escapes | a public executor taking a `Grant` is a bypass |
| 5 | `ResourceScope` gains **effective port** and a **provider**, and `Grant` gains **provider and redemption limit** | 0001 lists them as mandatory; the code has none (A4) |
| 6 | `Grant` and `ResourceScope` gain **non-null invariants** and a factory that rejects unspecified dimensions; `PolicyDecision.Allow` becomes internal | "unspecified denies" is unenforceable while `default` and `null` are accepted and `Allow` is public (A5) |
| 7 | `Operation` and HTTP method are **bound together** in one canonical value | `Operation.Read` + `POST` is allowed today (A6) |
| 8 | Path scope is computed by **one parser** that returns a canonical path and the segments the matcher will use, and the matcher is written after 0001's semantics are reviewed | `Parse` resolves `..` and `%2e%2e` rather than rejecting them; `/` is universal; `/admin/delete-all` is allowed (A7) |
| 9 | Execution gets a **receipt and an `Executed` state**, with an idempotency key derived from the grant and the request | a committed grant is executable repeatedly (A10) |
| 10 | `RevokeAsync` takes a **principal**; unknown-id redemption must not record a caller-supplied principal as fact | audit identity and revocation are caller-controlled today (A14) |

## Corrections to 0001 and 0002

The review found statements in my records that the code does not support. They are corrected here rather
than quietly edited:

- **0001** said `Parse` rejects `..` and percent-escapes. It does not: `Uri` resolves them
  (`/v1/reports/../admin` → `/v1/admin`). The claim was wrong.
- **0001** said grant construction is internal to the store. It is not: `Grant` has a public constructor.
- **0002** claimed scenario 5 ("others refuse without waiting on the audit") and scenario 6 ("restore
  can overwrite") as in-memory behaviour. Neither holds: losers wait and throw, and revoked/expired
  grants stayed terminal under release. The claim was wrong in the safe direction, which is still wrong.
- **0002** cited "20×64 trials" for C06; the suite has one 64-way race. The review ran the 20×64 itself.

## What this means for the merge gate

Gate condition 1 in `0003` ("R3 has an independently reviewed architectural resolution") is **not
satisfied by a document**. It is satisfied when changes 1–3 are in the candidate commit and a reviewer
has tried to bypass them and failed. The rest — 4–10 — may be deferred, but only with `README` and the
threat model saying **not implemented**, and only if no code path exposes them.

## What the gate must add (A11)

The review showed all six conditions can be met while path matching, provider binding, audit atomicity
and execution idempotency are missing. A seventh condition:

> **No public type in the candidate commit can construct, retarget or execute authority without passing
> through the broker.** Demonstrated by a consumer-assembly test that tries, and fails to compile or fails
> at runtime.
