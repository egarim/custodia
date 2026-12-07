# Approvals

This page describes the in-memory approval service in `src/Custodia.Core/InMemoryApprovalService.cs`
and what the tests in `tests/Custodia.Tests/ApprovalServiceTests.cs` prove about it. It does not mark
anything as done in `docs/status.md`; it records the design and the rules the tests enforce.

The service is internal (A1): approval is authority, so it is not part of the application surface. It is
in memory and is not a real approval channel; a human approval channel and its authenticated transport
are not built. It holds no secret: an `ApprovalRequest` carries an opaque `CredentialRef`, never a
credential value. Tests use only fake canary strings (R-SEC2).

## What an approval binds

An approval is bound to all of the following, and a consumption must match every one of them:

| field | source | rule |
| --- | --- | --- |
| principal | `ApprovalRequest.Principal` | the requester; a different principal is refused |
| credential | `ApprovalRequest.Credential` | the opaque credential reference; a different reference is refused |
| resource | `ApprovalRequest.Resource` (scheme, host, path) | all three must match; a different resource is refused |
| HTTP method | `ApprovalRequest.Resource.Method` | exact, ordinal match; another verb is refused |
| operation | `ApprovalRequest.Operation` | the requested operation; a different operation is refused |
| expiry | `ApprovalRequest.ExpiresAt` | fixed from `IClock.UtcNow` plus the requested lifetime; at or past that instant both approval and consumption are refused |
| nonce | `ApprovalRequest.Nonce` | required, non-empty, and single-use (see below) |

Every string binding is compared with `CryptographicOperations.FixedTimeEquals` over its UTF-8 bytes,
not with string equality. The service never reads the system clock; it reads only the injected
`IClock`.

The requested lifetime must be positive and at most eight hours. A request with a missing or empty
nonce, incomplete resource, or unknown operation is refused at request time.

## Nonce rules

- A request must carry a non-empty nonce; `RequestAsync` refuses an empty or missing one.
- A nonce is spent for every future request as soon as any approval that carried it is consumed. A
  second consumption with the same nonce is refused even when every other binding field matches.
- An approval request whose nonce has already been spent cannot be approved.
- A refused consumption (wrong binding, pending approval, expired approval, empty nonce) spends
  nothing, so the original request still succeeds.

## Approver rules

- The approver must be one of the configured approvers the service was constructed with.
- The approver may not be the same principal as the requester.
- A refused approval records nothing: `IsApproved` stays false for that request.

## Single-use rule

- `IsApproved(requestId)` is true only while the request has been approved, has not been consumed, and
  has not expired. It is false for a pending request, a spent approval, an expired approval, and an
  unknown id.
- The first successful `ConsumeAsync` spends the approval. Every later consumption of the same
  approval is refused, even for an identical request.

## Fail-closed rule

- Approval is audited before it is recorded. If the audit sink throws, the approval is not recorded,
  `IsApproved` remains false, and the exception propagates to the caller.
- Consumption is recorded (spent) before it is audited. If the audit sink throws, the approval stays
  spent, `IsApproved` returns false, the caller gets the exception, and nothing is released. A later
  attempt cannot revive it.
- Audit events carry ids, principals, the opaque credential reference, the resource, the outcome and a
  fixed refusal reason. They never carry the nonce or any secret value.

## What the tests prove

| test | assertion |
| --- | --- |
| A01 | an approval is accepted once by exactly the request it was issued for; a second consume fails |
| A02 | changing the principal is refused and the original request still succeeds |
| A03 | changing the credential is refused and the original request still succeeds |
| A04 | changing the resource is refused and the original request still succeeds |
| A05 | changing the HTTP method is refused and the original request still succeeds |
| A06 | a reused nonce is refused even when every other field matches; a later request with that nonce cannot be approved; a different, unused nonce is refused as a binding mismatch and spends nothing |
| A07 | an empty or missing nonce is refused at request time and at consumption; the original still succeeds |
| A08 | self-approval is refused and no approval is recorded |
| A09 | an approver outside the configured set is refused and no approval is recorded |
| A10 | using a `FakeClock` on 2030-01-01, consumption is accepted one tick before expiry, and consumption and approval are refused at the expiry instant |
| A11 | the first consume succeeds and the second fails; `IsApproved` is true before the first consume and false after it |
| A12 | `IsApproved` is false at and after expiry and for an unknown id |
| A13 | an audit failure while approving records nothing and leaves `IsApproved` false |
| A14 | an audit failure while consuming spends the approval, releases nothing, leaves `IsApproved` false, and every audit entry is free of the canary string |
