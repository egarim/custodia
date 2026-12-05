# 0003 — What must be true before PR #3 merges

- **Status:** adopted 2026-11-29 by the owner.

PR #3 (`feat/pr1-contracts-policy-fake`) stays unmerged until **all** of the following hold. Each is a
gate, not a preference.

| # | condition | evidence required |
| --- | --- | --- |
| 1 | **R3 has an independently reviewed architectural resolution** | `0001-broker-is-the-policy-boundary.md` reviewed by an agent that did not write it; verdict recorded in `docs/reviews/` |
| 2 | **R1's revised semantics have been independently examined** | the seven scenarios in `0002` walked through against the code; the uncovered ones named as uncovered |
| 3 | **R2's canonicalisation correction has been re-attacked** | a reviewer tries to win an allow for a port, a `//`, an IDN fold, a percent-escape; result recorded |
| 4 | **the exact candidate commit passes CI** | the SHA in the PR body equals the SHA CI ran on, and it is the one merged |
| 5 | **outstanding findings have explicit dispositions** | every finding from both reviews is fixed, or openly deferred with a reason and a home (production adapter, PR2, PR3) |
| 6 | **the independent verifier reproduces the critical evidence** | a separate agent re-runs the mutation tests and the concurrency evidence, not just the suite |

## The rule behind the gate

**No missing guarantee may be represented as an implemented security property.** A deferred item may
ship; a deferred item described as done may not. `README.md` and `docs/threat-model.md` must say
"not implemented" for every such item at the candidate commit.

## What does not block

Concerns that belong to the production adapter — partitioned storage (F6), transactional persistence,
idempotency keys, reconciliation — are recorded as requirements in `0002` and do not block this PR. They
block a *production* claim, and the documentation must not make one.
