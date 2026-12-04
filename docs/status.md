# Custodia: what is built and what is not

The detailed status, moved here from the README on 2026-12-04. "Implemented" means code and a passing test; everything else is a proposal.



## Implemented today

| capability | state |
| --- | --- |
| Domain contracts (`PrincipalId`, `CredentialRef`, `ResourceScope`, `ExecutionReceipt`, `AuditEvent`, `PolicyDecision`) | **implemented** |
| Policy boundary (A1): `Grant` is internal with a private constructor (no `with`, no setters); the grant store and `IProtectedExecutor` are internal; `PolicyDecision` has no public factory, and only an allow carries the capability the store needs to issue. There is no public way to issue or redeem a grant until the broker API exists. In-process code is trusted -- see the threat model | **implemented for the public API** |
| Deny-by-default policy: HTTPS only (default port), allowlisted hosts, known methods, canonical paths, credential bound to its owner | **implemented** |
| Fake vault with canary secrets; references opaque, listing scoped to the enrolling principal | **implemented** |
| Single-use grants: states Available → Reserved → Committed (terminal) plus Revoked/Expired, audience binding, expiry, revocation (decision 0002, in memory) | **implemented** |
| Grant binds provider, effective port and use limit (A4): the policy binds the credential provider's name, port 443 and a use limit of 1; a use through another provider, to another port, or past the limit returns `GrantUseResult.Denied`, does not release the grant and does not consume it. An unspecified provider, port or use limit cannot be minted (A5 for these three dimensions) | **implemented** (in memory) |
| Operation bound to its HTTP method (A6): a grant stores the exact `Method` of the scope the policy evaluated, and a use that names any other method (another verb, other case, blank or null) returns `GrantUseResult.Denied`, does not release the grant and does not consume it | **implemented** (in memory; no executor or broker API uses it yet) |
| Audit failure fails closed (A2): once the audit write may have happened the grant stays spent and the caller gets the error | **implemented** (in memory; not atomic with a durable store) |
| Audit sink (in-memory) with a fail-closed mode | **implemented** |
| Contract tests C01–C06, C15, F1/F2/F5/F7, R1/R2, A1/A2 boundary tests, T01–T09 grant binding tests, A6 method-binding attack tests | **implemented** — 48 tests |

## Proposed, not implemented

| capability | state |
| --- | --- |
| Broker host and its authenticated transport | **not started** |
| Trusted HTTP executor (allowlisted origin/path/method, fixed template, redirect validation, response redaction) | **not started** |
| Approval service on a separate authenticated channel | **interface only** |
| Agent-facing API (list metadata, request approval, check, execute, revoke own grant) | **not started** |
| Real OS vault adapter | **not started** |
| Terminal and browser adapters | **blocked by design** until there is an enforceable boundary |
| SQLite metadata/audit persistence; atomic audit + state (outbox) | **not started** |
| Public broker API that issues and redeems through the policy (A12) | **not started** |
| Optional-dimension semantics (A5) for body digest, content type and headers (these dimensions do not exist yet) | **not started** |
| Path scope matcher and path allowlist (A7) | **not started** |
| At-most-once execution of a committed grant (A10) | **not started** |

## Test status

| id | assertion | status |
| --- | --- | --- |
| C01 | metadata is scoped to the enrolling principal and carries no secret | **PASS** |
| C02 | enumeration by another principal returns nothing | **PASS** |
| C03 | a forged or missing identity is denied by policy | **PASS** |
| C04 | wrong audience, operation or resource is denied | **PASS** |
| C05 | an expired grant is not redeemable | **PASS** |
| C05b | a revoked grant is not redeemable | **PASS** |
| C06 | concurrent redemption has exactly one winner | **PASS** |
| C15 | no canary reaches the audit log or a serialized receipt | **PASS** |
| R1 | an audit outage on issue leaves no grant; on redemption it fails closed and the grant stays spent (changed by A2: it used to be restored) | **PASS** |
| A1 | a grant cannot be built or widened outside the assembly; store and executor are not public; issue takes the policy capability, not raw fields; no forgeable allow; the store refuses a null or unbound capability | **PASS** |
| A2 | a write-then-throw sink leaves the grant committed and a second redemption is refused; concurrent redemption with a yielding sink has one winner and one record; cancellation before the audit is the only release; a revocation during the audit is not overwritten | **PASS** |
| T01 | the policy binds provider, port and use limit into the grant; none of them is writable | **PASS** |
| T02 | a use through another provider (`other-provider`) is denied and releases nothing | **PASS** |
| T03 | a use to another port (8443) is denied and releases nothing | **PASS** |
| T04 | a grant with use limit 1 is denied on the second use | **PASS** |
| T05 | mismatched uses do not consume the grant; the matching use still counts once | **PASS** |
| T06 | concurrent matching uses of a use-limit-1 grant release it once | **PASS** |
| T07 | an unspecified or out-of-range provider, port or use limit cannot be minted (A5) | **PASS** |
| T08 | a capability built without the policy has no provider and is refused by the store | **PASS** |
| T09 | a policy that cannot name its credential provider is refused | **PASS** |
| A6 | a grant for `GET https://api.example.test/reports` stores `Method == "GET"`; a GET grant used for POST and a POST grant used for GET (same URL, provider, port and credential) are denied, release nothing, leave the grant unspent and put no canary in the audit; only the exact method releases (no case folding, blanks, null or other methods); concurrent wrong-method uses do not consume it | **PASS** |
| C07–C14, C16–C20 | replay, approval tampering, provider outage, redirects, echo, crash artifacts, cancellation, restart, rotation, tenant separation, terminal/browser extraction | **NOT TESTED** — the code they exercise does not exist yet |

