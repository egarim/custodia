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
| Domain contracts (`PrincipalId`, `CredentialRef`, `ResourceScope`, `Grant`, `ExecutionReceipt`, `AuditEvent`) | **implemented** |
| Deny-by-default policy: HTTPS only (default port), allowlisted hosts, known methods, canonical paths, credential bound to its owner | **implemented** |
| Fake vault with canary secrets; references opaque, listing scoped to the enrolling principal | **implemented** |
| Single-use grants: atomic redemption, audience binding, expiry, revocation | **implemented** |
| Audit sink (in-memory) with a fail-closed mode | **implemented** |
| Contract tests C01–C06, C15, F1/F2/F5/F7, R1/R2 | **implemented** — 14 tests |

## Proposed, not implemented

| capability | state |
| --- | --- |
| Broker host and its authenticated transport | **not started** |
| Trusted HTTP executor (allowlisted origin/path/method, fixed template, redirect validation, response redaction) | **not started** |
| Approval service on a separate authenticated channel | **interface only** |
| Agent-facing API (list metadata, request approval, check, execute, revoke own grant) | **not started** |
| Real OS vault adapter | **not started** |
| Terminal and browser adapters | **blocked by design** until there is an enforceable boundary |
| SQLite metadata/audit persistence | **not started** |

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
| C07–C14, C16–C20 | replay, approval tampering, provider outage, redirects, echo, crash artifacts, cancellation, restart, rotation, tenant separation, terminal/browser extraction | **NOT TESTED** — the code they exercise does not exist yet |

## Run it

```bash
dotnet build -warnaserror
dotnet test
```

CI runs the same on Ubuntu, Windows and macOS with a pinned SDK.

## Security posture

Deny by default. No agent-facing API returns a secret, and there is no `getSecret` endpoint by design —
the trusted executor resolves the secret internally and never injects it into a shell, an environment
variable, an argument or a browser session.

**This does not defend against an OS administrator or a compromised host process.** See
[`docs/threat-model.md`](docs/threat-model.md); no absolute secrecy claim is made, here or anywhere.

## Licence

See [`LICENSE`](LICENSE).
