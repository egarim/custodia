# Threat model

- **Status:** first draft, written with PR1. It covers what exists (contracts, policy, fake vault,
  grant store) and names what it cannot yet cover because the code does not exist.
- **Reviewer:** none. This is the builder's model; it is not independently reviewed and must not be
  read as an audit.

## What is being protected

1. **Credential secrets.** The value itself, in the vault and while resolved by the trusted executor.
2. **Use of a credential.** Not the same thing: an agent that cannot read a secret can still abuse it.
3. **The audit trail.** Who used what, when, for which resource, and what came back.
4. **Other tenants.** Credentials, grants and audit for one principal must not be visible to another.

## Trust boundaries

| boundary | what crosses it | who is trusted |
| --- | --- | --- |
| agent → broker API | identity (from the authenticated transport), resource, operation | the transport, not the caller's claim |
| broker → vault | credential reference | the adapter; only the trusted executor receives a secret |
| broker → protected resource | the request, with the secret applied broker-side | the executor and its allowlist |
| broker → approval channel | an approval request and its nonce | the human's own authenticated session |

**Identity comes from the transport.** A principal id in a request body is a claim, not an identity;
the broker must take it from the authenticated channel. This is why the policy takes a `PrincipalId`
value rather than reading one out of a payload: there is no code path where a caller supplies it.

## Threats and controls

| # | threat | control | state |
| --- | --- | --- | --- |
| T1 | an agent reads a secret | no secret in any DTO; references opaque; `getSecret` does not exist. **There is no agent API yet**, so this is a property of the contracts, not of a running service | **partly** (C01, C15) |
| T2 | an agent enumerates another principal's credentials | listing filtered to the owner inside the provider; the filter is a LINQ `Where`, not a storage-level partition, and its timing still reveals the vault's total size (F6) | **partly** (C02) |
| T3 | a forged identity | principal supplied by the transport; policy denies an empty principal | **implemented** (C03) |
| T4 | a credential used somewhere it was not granted for | `ResourceScope.Parse` canonicalises, the policy re-checks scheme/host/method/path shape and binds the credential to its owner | **partly** (C04, F1, F2) — no executor exists to enforce it yet |
| T5 | replay of an approval or grant | single-use redemption, audience binding, nonce | **partly** — redemption is atomic and single-use (C06); approval replay is not implemented |
| T6 | an expired or revoked grant keeps working | expiry and revocation checked on redemption | **implemented** (C05, C05b) |
| T7 | double redemption under concurrency | validate first, then consume inside one lock; an audit outage restores the grant rather than spending it | **implemented and mutation-tested** (C06 fails 10/10 with the guard removed; R1 covers the outage) |
| T8 | an agent escapes the fixed request template | the executor does not exist yet; the template is not implemented | **not implemented** — and terminal/browser adapters stay disabled until it is |
| T9 | secrets leak through logs, errors, traces or crash dumps | canary test over audit and serialized receipts today | **partly** (C15); error paths and crash artifacts not yet exercised |
| T10 | provider outage silently allows | the broker must fail closed when the vault is unreachable | **not implemented** (C10) |
| T11 | audit unavailable, so nothing is recorded | `IAuditSink` fail-closed mode exists; the broker does not yet call it on every path | **partly** |
| T12 | tampering with an approval request | approval is bound to principal, resource, operation, expiry and nonce | **interface only** |
| T13 | cross-tenant access | single-process, single-owner store today | **not implemented** (C19) |

## Out of scope, and said plainly

- **An OS administrator** can read process memory and the vault. The broker raises the cost of
  mishandling a secret; it does not make one unfindable on a machine someone else controls.
- **A compromised broker process** is a total compromise of everything it can reach. Process isolation
  is the mitigation, and it is not built.
- **A compromised agent** may still abuse a grant it legitimately holds for the rest of its lifetime
  and scope. That is why lifetimes are short and resources narrow, not because it is prevented.

## Open questions for a reviewer

1. Is `ResourceScope` canonical enough to be a policy input, or does normalisation belong in a single
   parser the policy cannot be called without?
2. Is a per-grant nonce meaningful without a server-side challenge store, or is audience binding the
   real control?
3. Should the audit record the *decision reason* for allows as well as denies? It does today; that
   leaks policy structure to anyone who can read the log.
