# custodia

A credential broker for agents. Agents ask for **permission to use** a credential; they never receive
the credential.

> **Status: PR1 of 3 — contracts, policy and a fake vault.** There is no broker host, no transport and
> no real vault yet. Nothing here is ready to hold a production secret, and this document says which
> parts are proposals rather than describing an intention as if it were a fact.

## What this repository is for

An agent that needs to call an API, open a page or drive a terminal should not be trusted with the
secret. It should be able to say *"let me read `api.example.test/v1/reports`"* and have something else
decide whether that is allowed — for a short time, for that resource only, with a record of what
happened.

## Implemented today

| capability | state |
| --- | --- |
| Domain contracts (`PrincipalId`, `CredentialRef`, `ResourceScope`, `ExecutionReceipt`, `AuditEvent`, `PolicyDecision`) | **implemented** |
| Policy boundary (A1): `Grant` is internal with a private constructor (no `with`, no setters); the grant store and `IProtectedExecutor` are internal; `PolicyDecision` has no public factory, and only an allow carries the capability the store needs to issue. There is no public way to issue or redeem a grant until the broker API exists. In-process code is trusted -- see the threat model | **implemented for the public API** |
| Deny-by-default policy: HTTPS only (default port), allowlisted hosts, known methods, canonical paths, credential bound to its owner | **implemented** |
| Fake vault with canary secrets; references opaque, listing scoped to the enrolling principal | **implemented** |
| Single-use grants: states Available → Reserved → Committed (terminal) plus Revoked/Expired, audience binding, expiry, revocation (decision 0002, in memory) | **implemented** |
| Audit failure fails closed (A2): once the audit write may have happened the grant stays spent and the caller gets the error | **implemented** (in memory; not atomic with a durable store) |
| Audit sink (in-memory) with a fail-closed mode | **implemented** |
| Contract tests C01–C06, C15, F1/F2/F5/F7, R1/R2, A1/A2 boundary tests | **implemented** — 26 tests |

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
| Grant dimensions for provider, effective port and redemption limit (A4); optional-dimension semantics (A5) | **not started** |
| `Operation` bound to HTTP method (A6) | **not started** |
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
| C07–C14, C16–C20 | replay, approval tampering, provider outage, redirects, echo, crash artifacts, cancellation, restart, rotation, tenant separation, terminal/browser extraction | **NOT TESTED** — the code they exercise does not exist yet |

## Run it

```bash
dotnet build -warnaserror
dotnet test
```

The same two commands run on the factory's own computers (Linux, macOS, Windows) before every merge; there is no GitHub Actions workflow.

## Security posture

Deny by default. No agent-facing API returns a secret, and there is no `getSecret` endpoint by design —
the trusted executor resolves the secret internally and never injects it into a shell, an environment
variable, an argument or a browser session.

**This does not defend against an OS administrator or a compromised host process.** See
[`docs/threat-model.md`](docs/threat-model.md); no absolute secrecy claim is made, here or anywhere.

## Licence

See [`LICENSE`](LICENSE).
