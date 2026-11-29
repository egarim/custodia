# 0001 — The broker is the mandatory policy boundary (R3)

- **Status:** proposed 2026-11-29; pending independent review (custodia#3, finding R3).
- **Supersedes:** the implicit assumption in PR1 that a caller can be trusted to use the store and
  provider correctly. It cannot: the public types allowed it.

## Context

The re-review found that `InMemoryGrantStore.IssueAsync`/`RedeemAsync` accept any principal, credential,
resource and operation with **no policy call and no ownership check**, and that the policy has no path
allowlist — `/admin/delete-all` is allowed. A consumer holding the store could mint and redeem authority
the policy never saw.

That is not a missing check; it is a missing boundary. Any design where correctness depends on every
caller remembering to call the policy first will fail, and will fail silently.

## Decision

**The broker is the only enforcement point.** The policy engine, grant store and provider adapter are
internal to the broker; the public application surface exposes broker operations only.

| component | responsibility | may not |
| --- | --- | --- |
| **Policy engine** | decide whether an operation is authorised, from the grant's bound dimensions | hold state, perform I/O, or be skipped |
| **Grant store** | grant state and atomic transitions | decide authorisation; accept unbound authority |
| **Broker** | coordinate authorise → redeem → execute in that order, fail closed | delegate the decision to a caller |
| **Provider adapter** | perform the authorised external operation | be reachable from the application surface |
| **Audit subsystem** | record security-relevant transitions | be optional on a path that grants or spends authority |

**Bypass must be impossible through the public interface**, not merely discouraged. Concretely: the store
and provider are not public types outside the broker assembly; a consumer cannot construct a `Grant`
that the policy has not evaluated, because `Grant` construction is internal to the store and the store is
internal to the broker.

## What a grant binds — mandatory and optional

| dimension | status | note |
| --- | --- | --- |
| principal | **mandatory** | who may spend it |
| provider | **mandatory** | which adapter may resolve it |
| operation | **mandatory** | read / write / execute |
| destination scheme | **mandatory** | HTTPS only today |
| canonical host | **mandatory** | lower-cased, IDN-folded, exact match |
| effective port | **mandatory** | the default for the scheme, or explicitly allowlisted |
| path scope | **mandatory** | see semantics below |
| HTTP method | **mandatory where applicable** | not applicable to a non-HTTP provider |
| expiry | **mandatory** | short, capped |
| redemption limit | **mandatory** | exactly once today |
| body digest, content type, header set | optional | only when the provider needs them |

**An unspecified dimension denies.** It does not mean "any". A grant that does not name a path scope is
not a grant for every path; it is a grant that cannot be redeemed.

## Path scope semantics (defined before any matcher is written)

Deliberately minimal, because a path matcher with unclear semantics is a security hole with a test suite:

1. The path is canonicalised by the same parser that produced the grant — one parser, not two.
2. Matching is **segment-boundary prefix**: `/v1/reports` permits `/v1/reports` and `/v1/reports/2026`,
   never `/v1/reports-secret`.
3. Case-sensitive. No globs, no regex, no `..`, no percent-escapes (rejected upstream).
4. An empty scope denies; `/` must be granted explicitly.
5. Trailing slashes are normalised before comparison.

## Redirects

Followed only if the adapter is explicitly configured to follow them, and **re-authorised at every hop**
against the same grant dimensions: scheme, host, port, method and path scope. A redirect to a host not in
the grant is a refusal, not a follow. Hop count is bounded.

## Consequences

- PR1's store and provider become internal; the tests exercise the broker surface instead.
- `IGrantStore` and `ICredentialProvider` stay as interfaces but are no longer part of the application
  surface. This is a deliberate breaking change to PR1's shape.
- A consumer that wants to issue or redeem authority calls the broker, which calls the policy.
- The alternative — documenting "call the policy first" — is rejected: it is the design that produced R3.

## Open questions for the independent review

1. Is assembly-internal sufficient, or does the process need a stronger boundary for a plugin-loaded
   provider?
2. Should the policy receive the *grant* (dimensions already bound) rather than re-deriving them from the
   request, to remove a place where request and grant can diverge?
3. Is "unspecified denies" enforceable at construction time — i.e. can the grant type make an unbound
   dimension unrepresentable rather than merely rejected?
