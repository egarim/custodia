# Threat model

- **Status:** first draft, written with PR1. It covers what exists (contracts, policy, fake vault,
  grant store, broker API, HTTP executor, address guard, execution records) and names what it cannot yet cover because
  the code does not exist. Revised for the R3 architecture review's two Critical findings, A1 and A2, and for A10 (T15;
  see "Still open" for the rest).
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

**In-process code is trusted; `internal` is not a boundary (A1, A3).** The supported public API of
`Custodia.Core` exposes no authority-bearing type a consumer can construct: `Grant` is an internal sealed
class with a private constructor (no record, no `with`, no setters); the grant store and
`IProtectedExecutor` are internal; `PolicyDecision` has a private constructor and no public factory, and
only an allow carries the internal `AllowedGrant` capability that the store requires to issue. That
makes *forgetting* the policy fail to compile. It does not stop code running in the same process:
reflection, `RuntimeHelpers.GetUninitializedObject`, or an assembly that names itself `Custodia.Tests`
(the `InternalsVisibleTo` used by the tests is not strong-named) can still reach the internals, and the
secret is in the broker process by design. The real boundary is a separate broker process with an
authenticated transport. It is not built, and nothing here claims it.

Consequence for now: there is no public way to issue or redeem a grant. That is deliberate until the
broker API exists (A12); a public store would be the A1 bypass again.

## Threats and controls

| # | threat | control | state |
| --- | --- | --- | --- |
| T1 | an agent reads a secret | no secret in any DTO; references opaque; `getSecret` does not exist. **There is no agent API yet**, so this is a property of the contracts, not of a running service | **partly** (C01, C15) |
| T2 | an agent enumerates another principal's credentials | listing filtered to the owner inside the provider; the filter is a LINQ `Where`, not a storage-level partition, and its timing still reveals the vault's total size (F6) | **partly** (C02) |
| T3 | a forged identity | principal supplied by the transport; policy denies an empty principal | **implemented** (C03) |
| T4 | a credential used somewhere it was not granted for | `ResourceScope.Parse` canonicalises, the policy re-checks scheme/host/method/path shape and binds the credential to its owner | **partly** (C04, F1, F2, E01, E02, E06) — `HttpProtectedExecutor` sends exactly the grant's method, origin and canonical path, adds only the broker's idempotency key and the credential's configured header, and refuses a grant for another provider; there is no host or real transport yet |
| T5 | replay of an approval or grant | single-use redemption, audience binding, nonce | **partly** — redemption is atomic and single-use (C06); approval replay is not implemented |
| T6 | an expired or revoked grant keeps working | expiry and revocation checked on redemption | **implemented** (C05, C05b) |
| T7 | double redemption under concurrency, or after a lost audit acknowledgement | validate and reserve in one lock; states Available → Reserved → Committed (terminal), plus Revoked and Expired (decision 0002). The only rollback is Reserved → Available, for the matching reservation id, before the audit is attempted (a cancellation). Once the audit call has started the grant is never released: an audit failure commits it and the caller gets the exception (A2) | **implemented in memory and mutation-tested** (C06, A2_* tests; restoring on audit failure fails 3 tests, dropping the state check fails 8). Durable atomic audit+state (outbox) is not built |
| T8 | an agent escapes the fixed request template | the executor builds the request from the grant alone: method, `https://{host}{path}`, port 443, no query, fragment, body or caller-chosen header; the only headers are the broker's execution-record key (`Idempotency-Key`) and the secret one it applies itself. It never follows a redirect (3xx is a failure, an auto-redirecting handler is refused at construction, a response for another request is refused), and it redacts the secret (raw; URL-escaped with `%20` or form-encoded `+`; JSON-escaped both as `\u0022` and in the minimal `\"`, `\\`, `\/` form; HTML-escaped; base64) from response headers and body, refusing a body it cannot fully redact (over 1 MiB, compressed, or declared in a charset that is not ASCII-compatible: only UTF-8, US-ASCII, ISO-8859-x and windows-125x are read) | **implemented for HTTP** (E01–E06, fake handler only). Redaction cannot catch a transformed secret (a substring, a hash, base64 of `user:secret`, or one echo mixing escape styles). Terminal and browser adapters stay disabled |
| T9 | secrets leak through logs, errors, traces or crash dumps | canary test over audit and serialized receipts; executor failures carry a fixed reason, never a transport or vault message or response content (a vault error becomes "the credential could not be resolved") | **partly** (C15, E05, E06); crash artifacts not yet exercised |
| T10 | provider outage silently allows | the broker must fail closed when the vault is unreachable | **not implemented** (C10) |
| T11 | audit unavailable, so nothing is recorded | issue audits before the grant exists (no record, no grant); redemption fails closed and leaves the grant spent; revocation takes effect before its audit and is never undone. A write-then-throw on issue leaves a record of a grant that never became usable -- the safe direction. The broker does not exist yet to call this on every path | **partly** (R1, A2_*) |
| T12 | tampering with an approval request | approval is bound to principal, resource, operation, expiry and nonce | **interface only** |
| T13 | cross-tenant access | single-process, single-owner store today | **not implemented** (C19) |
| T14 | a consumer mints or widens a grant without the policy | `Grant` internal, private constructor, no `with`/setters; store internal and issues only from the policy's `AllowedGrant`; no public allow factory; the store re-checks the capability so a null or uninitialised one is refused | **implemented for the public API** (A1_* tests); in-process code is trusted, see above |
| T15 | one committed grant executed twice (A10), or blindly retried after an unknown outcome | one execution record per grant, claimed atomically **before** the grant is spent or the executor is called: `TryBeginAsync` writes `Executing` and returns null if any record already exists (Executing, Executed or Indeterminate), so the broker refuses a second or concurrent attempt and never invokes the executor again. The record moves once to `Executed` (a response came back) or `Indeterminate` (timeout, cancellation, transport or executor failure); there is no blind retry, and a terminal record is never revived. The executor carries a deterministic key -- SHA-256 of the grant and canonical request -- as `Idempotency-Key`, so the resource can recognise a repeat, and the key contains no secret. If the record cannot be written, nothing is sent and the grant is not spent (fail closed). Covered by X01–X10 | **implemented** (in memory; broker and HTTP executor only). Limits: the record is not durable -- a process restart forgets it; a crash after the request is sent but before completion leaves `Executing`, which refuses every later attempt (at most once, outcome unknown); and the header only lets a resource recognise a repeat, it does not make the resource idempotent |
| T16 | a secret sent to a private address (SSRF): an allowlisted name that resolves, or is rebound, to loopback, a private network or the cloud metadata service (`169.254.169.254`), or a request host that is an IP literal (C13) | the policy denies IP-literal hosts. `AddressGuard`'s handler resolves the host **once** through an injected resolver, refuses the connection if any returned address is not public (including IPv4-mapped and IPv4-embedding IPv6 forms), and connects to the vetted IP itself, so the socket layer never resolves the name again: DNS rebinding between check and connect is closed. Redirects and proxies are off, so neither a `Location` nor a proxy picks another destination | **partly** (G01–G10, policy test) -- the guard is built and tested with an injected resolver; `HttpProtectedExecutor` is not yet given this handler (there is no host to compose them), and no production resolver is provided. A public address that is itself hostile, or an internal service reachable on a public IP, is not caught |

## Still open from the R3 architecture review

The two Critical findings (A1, A2) are fixed here, and A10 is addressed in memory by the per-grant execution record (T15). The rest remain open and are not claimed:

| finding | what is missing |
| --- | --- |
| A3 | `internal` is a compile-time convention; the process boundary is not built (stated above) |
| A4 | provider, effective port and redemption limit are not grant dimensions in the types |
| A5 | "unspecified denies" for optional dimensions (body digest, content type, headers) has no type |
| A6 | `Operation` and HTTP method are independent: a `Read` grant can carry a `POST` |
| A7 | no `PathScope` matcher and no path allowlist; `/admin/delete-all` on an allowlisted host is allowed |
| A8 | addressed by refusal rather than re-authorisation: the HTTP executor never follows a redirect (E03, E06). Re-authorising a redirect through the policy is not built |
| A9 | partly: the five states and a reservation id exist in memory; no version counter, no durable store |
| A11–A16 | merge gate, public broker API, decision-record wording, audit identity, status, naming |

**What the in-memory store does not give:** commit and audit are not one durable atomic write. A crash
between them is not handled (there is no persistence), and a thrown audit call is treated as "may have
been written", so it errs toward a spent grant, never a second redemption. The production adapter needs
a transactional outbox or an audit contract that reports written / not written / unknown.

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
