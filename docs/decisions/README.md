# Decisions and reviews (2026-11-29)

The design record from before the broker was built. The code follows them as listed in [docs/status.md](../status.md); that file, not these, says what is built.

| record | what it is | where it stands (2026-12-05) |
| --- | --- | --- |
| [0001](0001-broker-is-the-policy-boundary.md) | The broker is the only way to reach policy, grants and secrets (R3) | Reviewed **fail** in [the R3 architecture review](../reviews/2026-11-29-custodia-r3-architecture.md); its required changes are 0004 |
| [0002](0002-redemption-states-and-audit-failure.md) | Grant states, and audit failure fails closed | Reviewed **fail** in the same review; the states and fail-closed audit are built (A2) |
| [0003](0003-pr3-merge-gate.md) | The merge gate for the broker work | Adopted by the owner |
| [0004](0004-required-api-changes.md) | The changes the review requires (A1–A16) | A1, A2, A4, A6, A7 and A12 are built (factory tasks T-CUS-01..04); the rest are open in status.md |

Reviews of the first pull request: [review](../reviews/2026-11-29-custodia-pr1.md) (fail) and [re-review](../reviews/2026-11-29-custodia-pr1-rereview.md) (pass with follow-ups).
