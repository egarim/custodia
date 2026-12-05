# Review — custodia R3 architecture: the policy boundary, redemption states, and the merge gate

- **Reviewer:** Independent Architecture Reviewer — `custodia-architect-reviewer`, a delegated DeepSeek
  Harness agent. I wrote none of the three decision records, none of PR1's code, tests, README or threat
  model, and had no part in PR #6. I read the prior reviews rather than relitigating them.
- **Commit:** `6f4898883585745f4278030f75d06ed017f7f563` (`docs/r3-adr`, PR #6). Because the decisions
  describe code that is not on this branch, the code evidence below is from
  `fb61b443486719db83be2ef585c0160a474e5d79` (`feat/pr1-contracts-policy-fake`, PR #3).
- **Date:** 2026-11-29
- **Role:** Reviewer (architecture / security)

Commissioned as an adversarial review: the purpose is to invalidate these decisions, not to approve them.
I reviewed against the text of [custodia#1](https://github.com/egarim/custodia/issues/1),
[custodia#2](https://github.com/egarim/custodia/issues/2), the two earlier reviews, and the code the
decisions claim to describe — not against the PR body's summary of itself.

## Scope

**Examined.** Every tracked file on `docs/r3-adr` (three decision records, `README.md`, `LICENSE`,
`.gitignore`); every tracked file at `fb61b44` (`Contracts.cs`, `DenyByDefaultPolicy.cs`,
`InMemoryStores.cs`, `FakeCredentialProvider.cs`, `ContractTests.cs`, `README.md`,
`docs/threat-model.md`, `ci.yml`, the `.csproj`/`.slnx` files); the PR #6 diff and body; issues #1 and #2;
PRs #4 and #5 (the prior reviews); the public API surface of both shipped assemblies, attacked from four
throwaway harnesses; the grant store's audit and state behaviour under five failure shapes; and a local
HTTP redirect probe.

The question I kept asking: *if a reviewer accepts these three documents, what can the next builder
implement that is still wrong, and would the merge gate catch it?*

**Deliberately not examined** — see [Not examined](#not-examined). Everything the repository does not
contain (broker host, transport, executor, approval service, real vault, SQLite, terminal/browser
adapters) is absent; findings about those are about what these decisions constrain, not about behaviour I
could run.

## Environment

| | |
| --- | --- |
| decisions commit | `6f4898883585745f4278030f75d06ed017f7f563` (`docs/r3-adr`, PR #6) |
| code commit | `fb61b443486719db83be2ef585c0160a474e5d79` (`feat/pr1-contracts-policy-fake`, PR #3) |
| clone | `C:\Users\joche\source\repos\custodia-arch` (owner's checkout untouched) |
| OS | Windows 11 Pro 10.0.26200, AMD64 |
| dotnet SDK | 10.0.400 |
| probes | `%TEMP%\custodia-arch-probe\{consumer,ivt,state,redirect}` |

## What I executed

| # | command / artifact | result |
| --- | --- | --- |
| 1 | `git clone https://github.com/egarim/custodia.git custodia-arch && git checkout docs/r3-adr` | HEAD `6f48988` |
| 2 | `git worktree add ..\custodia-arch-pr1 feat/pr1` | HEAD `fb61b44` |
| 3 | `dotnet restore && dotnet build -warnaserror && dotnet test --no-build` at `fb61b44` | **0 warnings, 0 errors; 14 passed, 0 failed** |
| 4 | `gh pr checks 6 -R egarim/custodia` | **no checks reported** — the decisions branch has no `.github/` |
| 5 | `gh pr view 3 --json headRefOid,statusCheckRollup` | head `fb61b44`; 3/3 SUCCESS (ubuntu, windows, macos; run `46235866177`) — observed, not run by me |
| 6 | `gh pr diff 6`, `gh issue view 1`, `gh issue view 2`, `git show review/pr1:docs/reviews/...`, `git show review/pr1-rereview:docs/reviews/...` | read |
| 7 | probe `consumer` (ordinary assembly `Contoso.Consumer`, references the shipped DLLs) | public surface, forged `Grant`, store-without-policy, `with`, executor twice, path vectors, reflected `AllSecrets()` |
| 8 | probe `ivt` (assembly named `Custodia.Tests`, references the shipped DLLs) | direct internal `AllSecrets()` |
| 9 | probe `state` (AckLostSink, GatedSink, FailingSink) | scenario 2 double redemption, scenario 5 waiting/throwing, scenario 6 revocation/expiry, redeem-then-revoke, reservation-id reflection |
| 10 | probe `redirect` (two loopback `TcpListener`s + `HttpClient`) | 302/307 header and body forwarding; `Uri` port comparison |

`git status --porcelain` was empty on both worktrees before and after: **the decisions and the code were
not modified**, and every probe ran in `%TEMP%`.

## Answers to the eight questions

### 1. Is "internal" a boundary or a convention?

**A convention, and at the code commit the decision is not even implemented.** At `fb61b44`,
`InMemoryGrantStore`, `InMemoryAuditSink`, `DenyByDefaultPolicy` and `FakeCredentialProvider` are all
`public sealed class` in the two shipped assemblies, and `Grant` has a public positional constructor.
A consumer can call the store directly, with no policy call; I did (Q2, A1). If 0001 is implemented and
those types become `internal`, a normal consumer cannot compile against them, but:

- `InternalsVisibleTo` is keyed by the **simple assembly name**. `Custodia.Providers.Fake.csproj` adds
  `<InternalsVisibleTo Include="Custodia.Tests" />` with no strong-name key. An assembly that calls itself
  `Custodia.Tests` compiled and called the internal `AllSecrets()` directly, returning the fake vault's
  plaintext (reproduced, R6 of the prior review).
- Reflection from an ordinary assembly named `Contoso.Consumer` also reached `AllSecrets()` and returned
  the plaintext. `internal` is not visible to the C# compiler from another assembly, but it is visible to
  `MethodInfo.Invoke` in a full-trust .NET process. A strong name closes the name-spoofing half; it does
  not close reflection.
- The secret is in the broker process by design (the trusted executor resolves it there). Any code that
  can run in that process can read it; `internal` does not create a trust domain.

**The strongest statement 0001 can honestly make:** "The supported public API does not expose the store,
the provider or a constructible grant; unsupported in-process code can still reach them, so the design
treats all in-process code as trusted. The real boundary is a separate process/OS trust domain with an
authenticated transport; that boundary is not built and this decision does not require it." "Bypass must
be impossible through the public interface" is defensible only if the public interface actually contains
no authority-bearing type; 0001 does not define that interface, and `IProtectedExecutor` is one.

### 2. Can a grant be constructed without a policy decision?

**Yes.** `Grant` is a `public sealed record` with a public positional constructor; `new Grant(...)`
compiled and ran. `Grant` is also a record, so `with` changed a real grant's `Resource` from
`/v1/reports` to `/admin/delete-all` and its `Operation` from `Read` to `Write` while preserving the
`Id`; the store still recognised it. `IProtectedExecutor.ExecuteAsync(Grant grant, ...)` is a public
interface whose authority-bearing parameter is that grant; two calls with the same grant produced two executions.

The store itself is a policy bypass: with the policy denying Bob over Alice's credential for
`/admin/delete-all`, `InMemoryGrantStore.IssueAsync(Bob, aliceRef, /admin/delete-all, ...)` issued a grant
and `RedeemAsync` returned it. `IssueAsync` validates only lifetime, audience and nonce; it does not take
a `PolicyDecision`, an owner, or a policy-approved scope. `PolicyDecision.Allow(...)` is also a public
static factory, so a future store that took a `PolicyDecision` could be handed a forged allow.

The document says "`Grant` construction is internal to the store and the store is internal to the
broker." The second half is false at `fb61b44`; the first half is false and, if made true, breaks
`IProtectedExecutor`'s public signature. 0001 does not define the replacement (an execution handle, an
opaque ticket, or a broker-only `Execute` operation). See A1 and A12.

### 3. Is "unspecified denies" enforceable at the type level, or only by validation that can be forgotten?

**Only by validation today, and the validation is missing in the store.** `Grant` and `ResourceScope` use
non-nullable reference types, but nullable annotations are compile-time only; `default(PrincipalId)` is a
valid struct with a null `Value`, `null!` is accepted, and `IssueAsync` does not check `resource`,
`principal` or `credential`. I issued a grant with a null scope and redeemed it (the returned grant's
`Resource` was null), and issued/redeemed one with `default` principal and credential. That is the exact
"unbound authority" 0001 says the store may not accept.

The table also contradicts itself: it labels body digest, content type and header set **optional**, then
says "an unspecified dimension denies". If optional means "unconstrained", an omitted body digest permits
any body (the 307 probe forwards the body to the redirect target). If it means "denies", every grant that
omits an optional dimension is unusable. The document needs `Bound<T>` versus `Unconstrained<T>` and a
matcher rule for each; "optional" is not a third state.

**The design that makes an unbound dimension unrepresentable** (in the type system, not against
reflection):

- No public `Grant`. The public surface is `IBroker.ExecuteAsync(ExecutionRequest)`, returning an
  `ExecutionReceipt`; `Grant` and the store are internal to the broker assembly.
- `Grant` is an internal **class** (not a record) with a private constructor and one required,
  non-defaultable value object per dimension: `ProviderId`, `Destination` (scheme, host, port),
  `PathScope` (segments), `HttpMethod`, `Operation`, `Expiry`, `RedemptionLimit`; no `with`, no public
  setters, no public parameterless constructor.
- `PolicyDecision` is a sealed class with a private constructor and no public `Allow` factory; only the
  policy can mint an `AllowedGrant` capability. `IssueAsync` takes `AllowedGrant`, not raw fields, so
  "policy not called" does not type-check. The policy receives the same bound dimensions the store will
  write, closing the request/grant divergence in 0001's open question 2.
- `PathScope` is a value object with a private constructor and a `Matches(Uri)` method; the grant and the
  request both go through it. No `string.StartsWith` outside the type.
- A compile-fail test (a snippet that tries `new Grant(...)` or `IssueAsync(raw...)` and must not build)
  documents the boundary.

Caveat: C# still permits `default`, `null!`, reflection and `RuntimeHelpers.GetUninitializedObject`, so
this makes **forgetting** hard, not **adversarial construction** impossible. That is the honest scope of
"unrepresentable"; the process boundary is separate.

### 4. Path-scope semantics: does segment-boundary prefix have a hole?

**Yes — the prose is not the control, and the code already contradicts it.**

- There is no matcher and no path allowlist. `DenyByDefaultPolicy` shape-checks a path (absolute, no
  leading `//`, no `..`, no `%`, no `\`, no `?`/`#`) and then allows any path on an allowlisted host.
  `policy.Evaluate(Alice, aliceRef, /admin/delete-all, Write)` returns **allow**. A grant's "path scope"
  is whatever `IssueAsync` was given; nothing checks it against an allowlist.
- `ResourceScope.Parse("https://api.example.test")` returns path `/`, and the policy allows it. `/` is a
  segment-boundary prefix of every path; "an empty scope denies; `/` must be granted explicitly" is not
  enforceable because there is no allowlist to grant it against and `Parse` silently creates it from a
  host-only URL.
- `Parse` resolves dot segments and percent-encoded dots through `System.Uri`:
  `https://api.example.test/v1/reports/../admin` becomes `/v1/admin`;
  `https://api.example.test/v1/%2e%2e/admin` becomes `/admin`. The policy sees the resolved path and
  allows it. 0001 says "no `..`, no percent-escapes (rejected upstream)" — they are **resolved**, not
  rejected. `%2F` survives in `AbsolutePath` (`/v1/reports%2F..%2Fadmin`) and is then rejected by the
  policy's `%` check, but the decode order on the request side is unspecified.
- Trailing slashes are **not** normalised by `Parse` (`/v1/reports/` stays `/v1/reports/`); the ADR says
  they are normalised before comparison, but there is no comparison. Case is preserved; the ADR says
  case-sensitive, but provider case folding and Unicode normalisation are unspecified. An empty segment
  (`/v1//admin`) is allowed by the policy and preserved by `Parse`; "segment-boundary prefix" does not say
  whether empty segments are kept or collapsed.
- **The decisive ambiguity:** the ADR defines the grant's path but not the request path's treatment. If a
  matcher compares `request.Path` raw with a string prefix, `/v1/reports/../admin` starts with
  `/v1/reports` and passes; if it runs both through `Uri`, the request becomes `/v1/admin` and fails. The
  rule "the path is canonicalised by the same parser that produced the grant — one parser, not two" is the
  right fix, but it is only prose; the parser it names (`ResourceScope.Parse`) resolves traversal rather
  than rejecting it, and no request-side parser exists.
- The policy also rejects any `..` substring, including a legitimate `/v1/a..b`; that is fail-closed, but it
  shows the shape check is not a segment semantics.

**Is defining semantics in prose before code safer?** It is better than writing a matcher with no stated
intent, but only if the prose is a normative, executable specification. Here it is ambiguous at exactly
the points that decide security (request vs grant, decode order, root, empty segments, case/Unicode), and
it is already contradicted by `Parse` and the policy. It defers the risk to the matcher author. Safer:
put the semantics in a `PathScope` type with a private constructor, `Parse`/`FromSegments`, and
`Matches(Uri)`, and put a table of vectors in the ADR:

```
grant /v1/reports  request /v1/reports          => allow
grant /v1/reports  request /v1/reports/2026     => allow
grant /v1/reports  request /v1/reports-secret   => deny
grant /v1/reports  request /v1/reports/../admin => deny (after canonicalisation)
grant /v1/reports  request /v1/reports/%2e%2e/admin => deny
grant /v1/reports  request /v1/Reports          => deny (case-sensitive)
grant /               request /admin             => deny unless "/" was explicitly granted
```

and property tests for the parser/matcher pair.

### 5. Redirects: is per-hop re-authorisation sufficient?

**No.** It is necessary and not sufficient, for five reasons.

1. **The credential is already at hop 1.** The adapter sends the request, then sees the redirect. If hop
   1 is an allowlisted host shared with another provider, the secret has already reached that provider;
   re-authorising hop 2 cannot recall it. The only prevention is not to apply the credential until the
   final destination is pinned, or to treat redirects as failures.
2. **A 307 forwards the body.** In the local probe, hop 1 saw `Authorization`; .NET's default handler
   stripped `Authorization` at hop 2, but the 307 preserved the POST body and hop 2 received it. If the
   body carries a secret or sensitive data, the redirect leaks it. The ADR makes body digest, content type
   and header set optional, so a grant cannot require the body to match.
3. **A permitted host + permitted path can be a different provider.** 0001 makes "provider" mandatory,
   but `Grant` has no provider field and `DenyByDefaultPolicy`'s host allowlist is global. Two providers
   can share a host (a gateway, a multi-tenant API); host+path re-authorisation cannot distinguish them.
   The grant must bind a provider identity, and the allowlist must be per provider, not global.
4. **The port dimension cannot be compared.** `Grant`/`ResourceScope` have no port. A redirect to
   `https://api.example.test:8443/v1/reports` has the same scheme, host and path as a grant for
   `https://api.example.test/v1/reports`; my probe printed `host+path+scheme match = True`. `Parse` would
   reject `:8443` at issuance, but the ADR does not say the redirect target is parsed; a comparator on
   `Uri.Host`/`AbsolutePath`/`Scheme` matches. The "effective port" row is unimplementable with the
   current types.
5. **DNS/IP is not pinned.** A hostname allowlist does not stop a permitted name resolving to a private,
   loopback, link-local or metadata address, or changing between validation and connect. Issue #2's C13
   asks for a private-address policy; 0001/0002 do not mention it. Per-hop host-string re-auth does not
   address SSRF or DNS rebinding.

**What the adapter needs:** default `AllowAutoRedirect=false`; a 3xx is a refusal unless the grant binds a
redirect policy; if following, discover the final URL with a credential-less request, pin the final
origin (scheme/host/port) and the resolved IP (reject private/loopback/link-local/metadata), require the
provider identity and destination to match exactly, strip `Authorization`/cookies on any origin change,
and never forward a body unless its digest and content type are bound and match. A redirect to a permitted
host with a permitted path but a different provider must be a refusal **by construction**, not a
judgement at the adapter.

### 6. The state machine: can a legal transition sequence produce double execution?

**Yes — twice over.**

**Double execution after one commitment.** `Committed` means "operation may execute", not "executed
once". `IProtectedExecutor.ExecuteAsync(Grant)` is public and unguarded; two calls with the same committed
grant produced two executions in my probe. The state machine has no `Executed`/`Indeterminate` state and
no execution receipt write; a retry after an unknown outcome (timeout, crash, lost acknowledgement)
executes again. Exactly-once **redemption** is not at-most-once **execution**. To fix it, the executor
must be internal and called once by the broker, the execution receipt must be persisted in the same
transition (or an idempotency key recorded), and the provider needs an idempotency contract; "Committed is
terminal" does not provide any of that.

A legal trace under the table: `Available → Reserved → Committed`, then `ExecuteAsync` any number of
times. Terminality restricts state changes, not execution calls.

**`Committed` is not terminal in the only implementation.** `InMemoryGrantStore` has
`Entry(Grant Grant, bool Redeemed)` — two states, not five. Redemption sets `Redeemed = true` under the
lock, then audits. If the audit throws, `catch when (consumed)` sets `Redeemed = false` and rethrows. I
built a sink that writes the record and then throws (the "acknowledgement lost" shape of scenario 2):

```
first redeem threw: InvalidOperationException
audit records 'redeem ok' after the failed call = 1
second redeem returned grant = True
'redeem ok' records now = 2
```

That is an un-spend of a committed grant and a second redemption, with two "ok" records in the audit. It
is exactly the case 0002 says "must not release". The in-memory sink "cannot distinguish" is true of the
`Task AppendAsync` interface — a thrown exception is ambiguous — but the code resolves the ambiguity in
the unsafe direction on every throw. The production adapter cannot fix this by ordering alone: commit
first and a crash loses the audit record; audit first and a crash leaves state Available while the audit
says committed, so a retry can double-execute. `Committed` is terminal only if commit and audit are **one
durable atomic write** (transaction or outbox). 0002 lists a transactional outbox as a production
requirement, but presents "Committed is terminal" as a property of the design now.

**Does release rule 2 ("reservation id") prevent a late release undoing someone else's commitment?** The
text says "Rule 2's 'not merely the grant id' is what prevents…", but the reservation-id clause is
**rule 1**; rule 2 is "the state is still Reserved". A reservation id that matches a committed
reservation does not prevent the un-spend; the state check (or a monotonic version) does. No reservation
id or version exists in `Grant` or `InMemoryGrantStore.Entry` (the entry has only `Grant` and `Redeemed`),
and `IGrantStore` has no reservation operation. A monotonic version incremented on every transition is
sufficient and simpler; a reservation id is redundant unless versions can repeat, which they should not.
The open question "is a reservation id separate from the grant id worth the complexity, or does a version
counter give the same protection?" contradicts the normative "only safe form" that mandates the id.

### 7. The merge gate: can all six conditions hold while a known guarantee is missing?

**Yes.** The gate measures process evidence, not closure. A concrete state that satisfies all six:

1. **Condition 1** says "independently reviewed … verdict recorded", not "verdict pass". This review is
   an independent review with a verdict; it is a **fail**, and the condition is still met.
2. **Condition 2** says the seven scenarios are "walked through against the code; the uncovered ones
   named as uncovered". 0002 itself names four as not covered and one as not applicable; that is the
   condition's stated form.
3. **Condition 3** says a reviewer "tries to win an allow … result recorded". A result of "still allowed"
   satisfies it. Port rejection at issuance is in place; the redirect/port hole in Q5 is a recorded
   result, not a failure of the condition.
4. **Condition 4** is "the exact candidate commit passes CI". CI at `fb61b44` is green with 14 tests, none
   of which exercises the missing path matcher, provider binding, redirect, ack-lost audit, reservation
   id or execution idempotency. Green CI is not evidence of those guarantees.
5. **Condition 5** says every finding is "fixed, or openly deferred with a reason and a home (production
   adapter, PR2, PR3)". That is an escape hatch with no non-deferrable list. Path allowlisting, provider
   binding and audit acknowledgement can all be deferred to "PR2" or "production adapter"; 0003's "What
   does not block" explicitly defers transactional persistence, idempotency keys and reconciliation —
   exactly the mechanisms that make 0002's "Committed terminal" and "no double execution" true.
6. **Condition 6** says a verifier "re-runs the mutation tests and the concurrency evidence". The verifier
   can reproduce C06's one 64-way race and the existing mutants; that says nothing about the new claims.
   "Critical evidence" is undefined.

At that point the candidate still has no path matcher, no provider dimension, a publicly constructible
`Grant`, an ack-lost double redemption, and no `Reserved` state — and the gate is "satisfied".

Other holes:

- The "rule behind the gate" — "No missing guarantee may be represented as an implemented security
  property" — applies to `README.md` and `docs/threat-model.md`, not to the decision records. 0001 and
  0002 themselves assert "bypass must be impossible", "a consumer cannot construct a `Grant`", "Committed
  is terminal" and "Nothing in this design un-spends a grant" while the code does not. The rule should
  apply to every document that makes the claim.
- Condition 1 reviews only 0001; 0002 is examined for its seven scenarios, not its state machine; 0003 is
  not independently reviewed at all — it is "adopted by the owner".
- The gate does not require the ADRs' **open questions** to be resolved. 0001's three open questions
  include the boundary (Q1), the policy/grant binding (Q2) and unrepresentability (Q3); 0002's Q1 is the
  reservation-id mechanism its release rule mandates. A decision record whose core mechanism is an open
  question is a proposal, not a decision.
- The decisions are on a branch based on `main`'s initial commit, with no `src/` and no CI; the code is
  on `feat/pr1-contracts-policy-fake`. `gh pr checks 6` reports no checks. Condition 4's "exact candidate
  commit" cannot be the commit that contains these decisions; if PR #6 merges first, PR #3's base and SHA
  change, and the gate's SHA equality is fragile. The gate must name the candidate as a commit that
  contains both the decisions and the code, or require the docs to merge into the code branch before the
  gate is evaluated.
- "PR3" is ambiguous: repository PR #3 is `feat/pr1-contracts-policy-fake` (the first deliverable), while
  issue #2's "PR3" is the real vault adapter. The file name `0003-pr3-merge-gate` and the body "PR #3"
  should say "the PR1 merge gate" or name the branch explicitly.

### 8. Is anything in 0002 presented as more certain than it is?

**Yes — several claims, and two of them are wrong in the code, not merely uncovered.**

The brief describes 0002 as claiming the in-memory implementation covers scenario 1 only; the document
actually claims scenarios 1 and 5. Scenario 1 matches for a sink that fails before writing; scenario 5
does not match (the losers wait, and an outage makes them throw). I use the document's own matrix below,
because the "only scenario 1" shorthand understates what it claims.

| 0002 claim | code at `fb61b44` | verdict |
| --- | --- | --- |
| scenario 1 is covered (R1 test) | two R1 tests; the sink throws **before** writing | **true for that sink only**; the code's `catch` treats every throw as "before" |
| scenario 2 "must not release" | a sink that writes then throws causes `Redeemed = false`; second redemption returns the grant; two "ok" records | **wrong**: the code releases |
| scenario 5 "others refuse without waiting on the audit" | a second redemption is still pending while the winner's audit is blocked; under an audit outage 16 concurrent attempts gave 16 exceptions and 0 null refusals | **wrong** |
| scenario 6 "not covered — the restore can overwrite" | revocation removes the entry, so the restore's `TryGetValue` finds nothing; expiry is rechecked at the next redeem; both stayed terminal in the probe | **wrong description** (the code is safer here, but the matrix is not describing it) |
| exactly-once under concurrency, "20×64 trials" | C06 is **one** run of 64 `Task.Run` attempts; the 20×64 figure was the re-reviewer's external probe, not a test in the repo | **evidence overstated** |
| "single-process atomic transitions under a lock" | dictionary updates are under the lock; `IssueAsync` inserts before auditing and removes on failure; `RevokeAsync` removes before auditing; audit is not transactional | **true for the dictionary, not for the transition** |
| "a failed audit before persistence does not spend the grant" | true for a sink that throws before writing; a sink that writes then throws spends then restores, then allows a second redemption | **true only for the narrow shape** |

The five-state machine is also not the implementation: `Entry(Grant, bool Redeemed)` has no `Reserved`,
`Committed`, `Revoked` or `Expired`; `Redeemed` is the only state bit, `Expired` is a clock predicate, and
`RevokeAsync` removes a redeemed grant and audits `revoke/ok`, which the table declares impossible
(`Committed` has no outgoing transition). 0002 should present the in-memory implementation as a degenerate
projection of the design, with the exact scenarios it covers and the exact ones it does not, rather than a
five-state machine "today".

## Findings

| severity | findings |
| --- | --- |
| **Critical** | A1, A2 |
| **High** | A3, A4, A5, A6, A7, A8, A9, A10, A11 |
| **Medium** | A12, A13, A14, A15 |
| **Low** | A16 |

### A1 — The public `Grant` and the public store/executor let a caller mint and spend authority without the policy. **Critical** (document 0001; Q2)

`Grant` is a `public sealed record` with a public positional constructor and `with`; `GrantId(Guid)` is
public; `IProtectedExecutor.ExecuteAsync(Grant)` is public; `InMemoryGrantStore` is public and its
`IssueAsync` takes raw principal, credential, resource, operation, audience, nonce and lifetime, with no
`PolicyDecision` and no owner check. `PolicyDecision` is a public record with a public `Allow` factory.

Demonstration (`Contoso.Consumer`, no test hooks):

```
policy(bob, aliceRef, /admin/delete-all, Write).Allowed = False (credential is not owned by this principal)
store.IssueAsync(bob, aliceRef, /admin/delete-all) = issued 9405a19b-...
store.RedeemAsync(same, bob) = GRANT RETURNED

new Grant(...) compiled and ran: ... /admin/delete-all
real grant resource = /v1/reports; widened with same Id = /admin/delete-all; Id unchanged = True
two ExecuteAsync calls with one grant => 2 executions
```

The document's sentence "a consumer cannot construct a `Grant` that the policy has not evaluated, because
`Grant` construction is internal to the store" is false at the commit it describes. Making `Grant`
internal is necessary but not sufficient: the public executor signature must stop taking it, and the
store must take a non-forgeable policy capability. **Required change:** delete or internalise `Grant`,
`IssueAsync`/`RedeemAsync`/`RevokeAsync`, `InMemoryGrantStore`, `InMemoryAuditSink`,
`DenyByDefaultPolicy` and `FakeCredentialProvider`; define a public `IBroker` surface that takes only
unbound intent and returns an `ExecutionReceipt`; make `IProtectedExecutor` internal; make
`PolicyDecision` non-constructible outside the policy. A public `Grant` with a public constructor cannot
be the boundary.

### A2 — A lost audit acknowledgement un-spends a committed grant and permits a second redemption. **Critical** (document 0002; Q6/Q8)

The code commits (`Redeemed = true`), then audits; `catch when (consumed)` restores `Redeemed = false` on
**any** exception. A sink that writes and then throws is the scenario 2 shape; the first call throws, the
audit has one `grant.redeem/ok`, the second call returns the grant, and the audit ends with two `ok`
records. That is an un-spend of a committed grant and a double redemption — the exact behaviour 0002 says
must not happen. `IssueAsync` has the same ambiguity in the other direction: it inserts, audits, and
removes the grant if the audit throws; a sink that writes then throws leaves a `grant.issue` record for
a grant that does not exist.

The `IAuditSink` interface (`Task AppendAsync`) has no "written / not written / unknown" result, so the
store cannot distinguish the cases. That is an interface decision, not an implementation detail.
**Required change:** either make the audit write and the state commit one atomic durable operation
(transaction/outbox), or change the sink contract to report an outcome and make "unknown" a distinct
result that leaves a recovery record rather than releasing; add a test with a write-then-throw sink (the
existing R1 test throws before writing). Do not claim "Committed is terminal" until the atomic write
exists.

### A3 — "Internal" is a compile-time convention, not a security boundary, and at the commit it describes 0001 is not implemented. **High** (document 0001; Q1)

At `fb61b44` the store, policy and provider are public. The repo's existing `InternalsVisibleTo` (on the
provider, no strong-name key) already lets an assembly named `Custodia.Tests` call an internal member, and
an ordinary assembly reaches it through reflection. `AllSecrets()` returned plaintext in both probes. The
secret is in the broker process by design, so any code in that process can read it.

**Strongest honest statement for 0001:** "The supported public API does not expose the store, provider or
a constructible grant. Unsupported in-process code can still reach them; the design treats in-process
code as trusted. Process isolation and an authenticated transport are the real boundary, and are not part
of this decision." Add the assembly topology: the provider is a separate assembly (`Custodia.Providers.Fake`
today, a real vault later), so "internal to the broker" either requires another `InternalsVisibleTo` or a
narrow public interface; a plugin-loaded provider must be outside the trust boundary. If the ADR wants
"impossible", it must say "impossible for a consumer using the supported API, in a separate process".

### A4 — The "ten mandatory dimensions" are not represented in the types. **High** (document 0001; Q3)

`Grant` properties: `Id, Principal, Credential, Resource, Operation, IssuedAt, ExpiresAt, Audience, Nonce`.
`ResourceScope` properties: `Scheme, Host, Path, Method`. There is **no provider**, **no port**, **no
redemption limit**, **no body digest/content type/header set**; `Credential` is bound but is not in the
table, and `Audience`/`Nonce` are in the grant but not in the table. "Effective port" is only implicitly
443 because `Parse` rejects non-default ports; the "or explicitly allowlisted" half is unimplemented, and
`ResourceScope` cannot carry a port for a redirect comparison. "Redemption limit" is an implicit bool,
not a dimension. The table and the type disagree; a reader cannot tell which is normative.

**Required change:** add the missing dimensions as types (`ProviderId`, `Destination` with `Port`,
`RedemptionLimit`, and an explicit `Bound`/`Unconstrained` representation for the optional ones), or
remove them from the "mandatory" table and say the grant is not the place they are enforced. Also fix the
table: it omits the credential and includes dimensions the code does not have.

### A5 — "Unspecified denies" is not enforceable, is contradicted by the optional dimensions, and the store accepts unbound authority. **High** (document 0001; Q3)

`IssueAsync` accepted a null scope and a `default` principal/credential; `RedeemAsync` returned them; the
returned grant's `Resource` was null. Nullable annotations do not run; `default(PrincipalId)` has a null
`Value`; `null!` passes. `PolicyDecision.Allow` is public, so even a policy-capability design needs a
non-forgeable type. The table labels body digest/content type/header set optional and then says an
unspecified dimension denies; either an omitted body digest denies every grant, or it permits any body
(and the 307 probe forwards the body).

**Required change:** validate every dimension in the constructor/factory, not only in the policy; use
non-defaultable classes with private constructors; make the optional dimensions an explicit
`Unconstrained<T>` with a documented matcher rule; make `PolicyDecision` non-constructible outside the
policy; state the scope of "unrepresentable" as "forgetting is a compile error", not "adversarial
construction is impossible".

### A6 — `Operation` and HTTP method are independent, so a `Read` grant can carry a `POST`. **High** (document 0001; Q3/Q4)

`Operation` is `Read/Write/Execute/Approve`; `ResourceScope.Method` is `GET/POST`. The policy allows
`Read`, `Write` or `Execute` for any allowed method (GET/POST), and `IssueAsync` does not relate them. A
grant `Operation.Read, Resource.Method.POST` is allowed; a grant `Operation.Write, Resource.Method.GET`
is allowed. The executor must interpret the pair, but 0001 never defines the mapping, and the decision
calls the method dimension "mandatory where applicable" without saying it constrains the operation. A
reader can implement a read grant that performs a POST.

**Required change:** either derive the allowed method(s) from the operation (a `Read` grant cannot carry
POST), or make the pair a single `Action` type with a closed mapping, and put the mapping in the policy,
not in the executor.

### A7 — Path scope is prose with no matcher, no path allowlist, and a universal `/`. **High** (document 0001; Q4)

Evidence: `policy(/admin/delete-all) = allow`; `Parse("https://api.example.test")` → `/`, allowed;
`Parse(".../v1/reports/../admin")` → `/v1/admin`, allowed; `Parse(".../v1/%2e%2e/admin")` → `/admin`;
`Parse(".../v1/reports/")` keeps the trailing slash; `Parse(".../v1//admin")` keeps the empty segment and
is allowed; a hand-built `/v1/reports/./admin` is allowed. The policy has no path allowlist; the only
path control is a shape check that does not implement "segment-boundary prefix". The ADR says "no `..`,
no percent-escapes (rejected upstream)" but `Uri` resolves both before the policy sees them. The
request-side path is undefined: a raw string prefix allows `/v1/reports/../admin`, a `Uri` parser turns it
into `/v1/admin`.

**Required change:** make `PathScope` the only path type, with a private constructor, segment array,
`Matches(Uri)` and a fixed canonicalisation (decode unreserved escapes, reject reserved separators and dot
segments, NFC, trailing-slash normalisation, explicit empty-segment rule, case-sensitive comparison).
Route both the grant and the request through it. Add the vector table and property tests; do not ship a
`StartsWith` matcher. Define `/` as an explicit "entire host" grant that requires approval, not as the
default of a host-only URL. "Defined before the matcher" is only safer if the definition is executable.

### A8 — Per-hop redirect re-authorisation is insufficient: hop 1 sees the credential, 307 forwards the body, the provider is not bound, and the port cannot be compared. **High** (document 0001; Q5)

Probe: 302/307 hop 1 saw `Authorization`; .NET's default handler stripped it at hop 2; the 307 forwarded
the body and hop 2 received it. A redirect to `https://api.example.test:8443/v1/reports` has
`scheme+host+path` equal to a grant for `https://api.example.test/v1/reports`; the grant has no port, so a
naive comparator matches. `Grant` has no provider, so a permitted host+path shared by another provider
cannot be distinguished. DNS/IP is not pinned, so a permitted name can resolve to a private address.
**Required change:** default to no redirects; if following, pin the final origin and IP before applying
the credential, bind the provider and destination in the grant, compare the exact port, strip
`Authorization`/cookies on any origin change, never forward a body unless its digest/content type are
bound, and add the private-address policy from C13. "Re-authorised at every hop" is necessary but not
sufficient, and the "explicitly configured to follow" switch is a fail-open default unless the grant
itself binds the redirect policy.

### A9 — The five-state machine is not the implementation, and the release rule cites the wrong rule and a type that does not exist. **High** (document 0002; Q6)

`InMemoryGrantStore.Entry` has only `Grant` and `bool Redeemed`; no `Reserved`, `Committed`, `Revoked` or
`Expired` state; no reservation id; no version; `IGrantStore` has `IssueAsync`, `RedeemAsync`,
`RevokeAsync` only. `Expired` is a clock check (`ExpiresAt > _clock.UtcNow`), not a state; `RevokeAsync`
removes a redeemed grant and audits `revoke/ok`, although the table says `Committed` has no outgoing
transition. The text "Rule 2's 'not merely the grant id'" is wrong: the reservation-id clause is rule 1;
rule 2 is the state check. A reservation id that matches a committed reservation does not prevent an
un-spend; the state check or a monotonic version does. No such field exists in the code.

**Required change:** either implement the five states and the reservation/version fields in the store, or
present the in-memory store as a two-state projection and mark the five-state table as the production
target. Fix the rule numbering and reconcile the "only safe form" with the open question about whether a
reservation id is needed; a monotonic version is the simpler sufficient guard. Define whether `Expired`
is a state or a predicate, and make the transition atomic with the clock.

### A10 — `Committed` does not prevent double execution. **High** (document 0002; Q6)

The executor takes a `Grant` and can be called any number of times; two calls with one grant produced two
executions. There is no `Executed`/`Indeterminate` state, no persisted `ExecutionReceipt`, no idempotency
key. A retry after an unknown outcome executes the external operation again. 0002 says "Committed is
terminal" as if this solved double execution; it only prevents an un-spend of the grant (and, as A2
shows, not even that in the current implementation). **Required change:** add an execution attempt/receipt
record keyed by grant and idempotency key; persist the receipt in the same transition as the commit; make
the executor internal and single-call from the broker; require a provider-side idempotency contract for
at-most-once. State plainly: "exactly-once redemption; at-most-once execution only if the provider
supports idempotency."

### A11 — The merge gate can be satisfied while a known guarantee is missing. **High** (document 0003; Q7)

Conditions 1, 2 and 3 require a review, a walk-through and an attempted attack — not a pass, closure, or
a failed attack. Condition 5 permits any finding to be "openly deferred with a reason and a home"; 0003's
"What does not block" explicitly defers transactional persistence, idempotency and reconciliation, which
are the mechanisms 0002 relies on. Condition 4's green CI cannot see the missing guarantees; condition
6's verifier can reproduce the existing C06 race and mutants without attacking the new claims. The
"rule behind the gate" applies only to README/threat-model, so 0001/0002 can assert "bypass impossible"
and "Committed terminal" while the code does not. The gate does not require the ADRs' open questions to be
resolved. The decisions and the code are on different branches, and `gh pr checks 6` reports no checks.

**Required change:** condition 1 must require **verdict pass** and no open High/Critical finding;
condition 2 must require the covered claims to be true, not merely named; condition 3 must require the
attack to fail (or the finding to be fixed, not recorded); condition 5 needs a named non-deferrable list
(path scope, provider binding, audit atomicity, execution idempotency) and no "deferred" for those;
condition 4 must name a candidate commit that contains both the decisions and the code; condition 6 must
have the verifier attack the new claims (path vectors, redirect/port, ack-lost, double execution), not
only the old mutants. Apply the "no missing guarantee as implemented" rule to the decision records
themselves.

### A12 — "The broker is the only enforcement point" has no defined public broker API. **Medium** (document 0001; Q1/Q2)

The decision lists broker responsibilities, but the repository has no `IBroker`, no `ExecutionRequest`,
no public operation that binds authenticate → authorise → redeem → execute. The only public surface is
the store, policy, provider and executor. A builder cannot implement "the application surface exposes
broker operations only" because the operations are not named. `IProtectedExecutor` is public and accepts
the authority-bearing `Grant`, which is the opposite of the stated shape.

**Required change:** specify the public API in 0001: the request type (identity comes from the transport,
not the body), the operation methods, the return types (metadata/receipt, never a secret), the error
taxonomy, and which types are internal. Without that, "broker is the only enforcement point" is a
diagram, not an interface.

### A13 — 0002 overstates the in-memory evidence and misdescribes two scenarios. **Medium** (document 0002; Q8)

Detail in the Q8 table. The important ones: scenario 2 is not "not covered" — the code chooses release;
scenario 5 says losers "refuse without waiting on the audit", but they wait and throw under an outage;
scenario 6 says "the restore can overwrite", but revocation removes the entry and expiry is rechecked, so
the stated failure mode does not occur in the in-memory code. "20×64 trials" is not in the repo; C06 is
one 64-way race. "Single-process atomic transitions under a lock" is true for the dictionary, not for the
audit-coupled transition. **Required change:** replace the "in-memory today" column with what the code
actually does (including the ack-lost failure), add a test for a write-then-throw sink, and label the
20×64 figure as external evidence, not a suite test.

### A14 — Audit identity and revocation are caller-controlled. **Medium** (documents 0001/0002; Q6)

`IGrantStore.RevokeAsync(GrantId, CancellationToken)` has no principal, so any caller can revoke any
grant; `RedeemAsync` of an unknown id audits the **caller-supplied** `PrincipalId` as fact
(`principal = mallory`, outcome `denied`, `unknown grant`); `RevokeAsync` of an unknown id audits
`grant.revoke/ok` with a null principal. The audit trail is a security record, but the code lets an
unauthenticated (in-process) caller write a principal into it. **Required change:** revocation takes the
authenticated principal and enforces owner/system authority; unknown-id redemptions record the transport
identity or `null`, not the caller's claim; unknown-id revokes are `denied`, not `ok`. If the store is
internal to the broker and only the broker calls it, say so and make the audit event carry a
broker-attested principal, not a parameter.

### A15 — The core mechanisms are left as open questions, and the status is "proposed". **Medium** (documents 0001/0002; Q7)

0001's open questions are the boundary (Q1), whether the policy receives the grant or re-derives it (Q2),
and whether unrepresentability is possible (Q3) — the three load-bearing mechanisms of the decision. 0002's
open question 1 asks whether the reservation id is needed, while the release rules mandate it. A decision
record whose central mechanism is an open question is a proposal; the merge gate treats it as a reviewed
resolution. **Required change:** answer the questions in the decision (or split them into a follow-up
decision with an explicit "not decided" status), and make the gate distinguish a proposal from a
decision.

### A16 — "PR3" names two different artifacts, and the docs/code branch split makes the merge gate's SHA condition fragile. **Low** (document 0003; Q7)

The repository's PR #3 is `feat/pr1-contracts-policy-fake` (the first deliverable); issue #2's "PR3" is
the real vault adapter. `0003-pr3-merge-gate.md` and "PR #3 stays unmerged" are ambiguous. The decisions
branch is based on `main`'s initial commit and has no `.github/` or `src/`, so the commit under review
cannot be built or tested (`gh pr checks 6`: no checks). If PR #6 merges before PR #3, PR #3's base moves
and the merged commit is no longer `fb61b44` unless the branch is rebased, which changes its SHA; "the SHA
in the PR body equals the SHA CI ran on, and it is the one merged" then no longer identifies a commit that
contains the decisions. **Required change:** name the gate after the branch or
the deliverable ("the PR1 merge gate"), and require a candidate commit that contains both the decisions
and the code (or a merge commit whose tree is verified to contain both).

## Per-document verdicts

| document | verdict | decisive findings |
| --- | --- | --- |
| `0001-broker-is-the-policy-boundary.md` | **fail** | A1, A3, A4, A5, A6, A7, A8, A12 |
| `0002-redemption-states-and-audit-failure.md` | **fail** | A2, A9, A10, A13, A14 |
| `0003-pr3-merge-gate.md` | **fail** | A11, A15, A16 |
| **overall** | **fail** | — |

0001 fails on its central claim. "The broker is the only enforcement point" is not true of the code it
describes: the store is public and takes raw authority, `Grant` is publicly constructible and mutable, the
executor takes the grant, provider, port and redemption limit are absent, and the path/redirect semantics
are prose that the code contradicts. The idea is right; the decision does not yet make it a boundary.

0002 fails on its central claim. "Committed is terminal" and "nothing un-spends a grant" are contradicted
by the in-memory implementation's write-then-throw path, which un-spends and permits a second redemption.
The five-state machine is not mapped to the two-state store, the reservation-id rule cites the wrong rule
and a field that does not exist, and the document describes scenario 6 as a failure mode the code does
not have while missing the one it does.

0003 fails because it is a process gate, not a closure gate. A fail review with all findings deferred to
"PR2" or "production adapter", a green CI that cannot see the missing guarantees, and a verifier that
reproduces the old mutants all satisfy it. The gate's own "no missing guarantee as implemented" rule is
not one of its conditions and does not apply to the decision records.

## Verdict

**fail.**

This is not a verdict that the architecture is worthless. 0001's instinct — the broker, not the caller,
is the enforcement point — is the right one, and 0002's separation of redemption from audit is the right
problem. The failures are that the documents state as facts things the code does not do, and that the
merge gate is designed so a builder can satisfy it without making them true.

What would change the verdict:

1. **0001:** define the public broker API; make `Grant` and the executor internal; make the store take a
   non-forgeable policy capability; represent provider, port, redemption limit and the optional
   dimensions; replace the path prose with a `PathScope` type and vectors; make redirect following
   default-deny with a pinned final destination and a provider binding; state the honest internal-boundary
   sentence.
2. **0002:** make the audit write and the state commit atomic (or make "unknown" a distinct outcome that
   does not release); add the write-then-throw test; map or explicitly project the five states; add the
   reservation/version fields or drop the rule; add the execution receipt/idempotency story; correct the
   scenario 5/6 and 20×64 claims.
3. **0003:** require a pass verdict and no open High/Critical; make path/provider/audit/idempotency
   non-deferrable; require the candidate commit to contain the decisions and the code; have the verifier
   attack the new claims; apply the "no missing guarantee as implemented" rule to the ADRs.

I would expect a re-review to move this to **pass-with-follow-ups** if 0001's boundary and 0002's
ack-lost path are fixed, even if the production adapter remains future work — because those two are the
difference between a design that can be implemented and a design that documents a guarantee it does not
have.

## Not examined

- **The production adapter.** No real vault, SQLite, transactional store, outbox, reconciliation pass,
  reservation expiry or monotonic versioning exists. A2's atomicity and A9's five states are design
  requirements, not behaviour I could exercise; the in-memory store is the only implementation.
- **The broker process and transport.** No host, authenticated channel, identity provider, approval
  service, agent API, rate limit, cancellation path or tenant separation. A3's process-boundary sentence
  is about a component that is not built.
- **Redirects over HTTPS, DNS and IP.** My probe used loopback HTTP and `HttpClient`'s default handler; I
  did not test a custom handler, TLS, DNS rebinding, private-address filtering, proxies, or a real
  provider's redirect behaviour. The 302/307 result is a .NET default, not a statement about every
  adapter.
- **Crash and restart.** The store is in-memory; I could not crash between commit and audit in a durable
  store, and I did not build one. A2's "commit first vs audit first" argument is a design argument, not a
  crash test.
- **Multi-OS execution.** I read `ci.yml` and observed the three green jobs at `fb61b44`; I did not run
  Linux or macOS myself, and I did not verify the SDK pin resolves to 10.0.400 on those images. PR #6 has
  no checks.
- **Secrets at rest / in memory.** Heap dumps, crash dumps, swap and page-file forensics; A3's reflection
  probe is an in-process API surface, not memory inspection.
- **Cryptography and randomness.** `Guid.NewGuid()` for `GrantId`/`CredentialRef`; I did not assess the
  platform RNG or the right capability resistance.
- **Fuzzing / property-based testing.** My path table is hand-written; a property test is what A7 wants
  and I did not write one.
- **The other prior-review findings** (F6 timing, R4 `OwnerOf`, R5 `Parse` comment, R7 C06 flakiness,
  R8 stale PR body): I read them and did not re-run their mutants, because the code paths are unchanged
  from the re-review except where `fb61b44` touches them. A13/A14 touch the same area; F6/R4/R7/R8 remain
  as recorded.
- **NuGet packaging / consumer surface.** Whether `Custodia.Core` and `Custodia.Providers.Fake` are
  intended to ship; I treated them as shipped because their `.csproj` files do not set
  `IsPackable=false`. The reflection/IVT result is about in-process reachability, not package metadata.
- **The decision records' prose style and completeness** beyond the security claims above; I did not
  attempt to rewrite them, per the instruction to record objections here.

## Appendix — probe output (selected)

Consumer (`Contoso.Consumer`, ordinary assembly):

```
InMemoryGrantStore public: True
InMemoryAuditSink public: True
FakeCredentialProvider public: True
DenyByDefaultPolicy public: True
Grant public ctors: Void .ctor(GrantId, PrincipalId, CredentialRef, ResourceScope, Operation, DateTimeOffset, DateTimeOffset, String, String)
Grant properties: Id, Principal, Credential, Resource, Operation, IssuedAt, ExpiresAt, Audience, Nonce
ResourceScope properties: Scheme, Host, Path, Method
IGrantStore methods: IssueAsync(PrincipalId,CredentialRef,ResourceScope,Operation,String,String,TimeSpan,CancellationToken); RedeemAsync(GrantId,PrincipalId,String,CancellationToken); RevokeAsync(GrantId,CancellationToken)
IProtectedExecutor.ExecuteAsync parameter: Custodia.Core.Grant

policy(bob, aliceRef, /admin/delete-all, Write).Allowed = False (credential is not owned by this principal)
store.IssueAsync(bob, aliceRef, /admin/delete-all) = issued ...
store.RedeemAsync(same, bob) = GRANT RETURNED
new Grant(...) compiled and ran: ... /admin/delete-all
real grant resource = /v1/reports; widened with same Id = /admin/delete-all; Id unchanged = True
two ExecuteAsync calls with one grant => 2 executions
reflected AllSecrets() => 1 secret(s), canary present = True

IssueAsync(null scope) = issued; RedeemAsync => returned, Resource is null = True
IssueAsync(default principal, default credential) = issued; RedeemAsync(default principal) => returned
PolicyDecision.Allow("because") is public and yields Allowed = True

policy(/admin/delete-all).Allowed = True
Parse("https://api.example.test") => path '/', policy.Allowed = True
Parse("https://api.example.test/v1/reports/../admin") => path '/v1/admin', policy.Allowed = True
Parse(trailing slash) => path '/v1/reports/' (no normalisation in Parse)
Parse(double slash inside path) => path '/v1//admin', policy.Allowed = True
hand-built '/v1/reports/./admin' => policy.Allowed = True
Parse(encoded separator) => path '/v1/reports%2F..%2Fadmin'
Parse(encoded dot) => path '/admin'
Parse(case) => path '/V1/Reports' (case preserved)
```

IVT (`Custodia.Tests`):

```
probe assembly = Custodia.Tests
direct AllSecrets() => 1 secret(s), canary present = True
```

State (`AckLostSink`, `GatedSink`):

```
scenario 2: first redeem threw; audit 'redeem ok' = 1; second redeem returned grant = True; 'redeem ok' now = 2
scenario 5: second redemption completed while the winner's audit is pending = False
scenario 5 outage: 16 concurrent redemptions: 16 exceptions, 0 null refusals, 0 grants returned
scenario 6 revocation: after revocation during rollback, redeem = null (stays revoked)
scenario 6 expiry: after expiry during rollback, redeem = null (still expired)
redeem then revoke: redeemed = True; RevokeAsync recorded kind=grant.revoke outcome=ok; redeem after = null
Entry fields: Grant <Grant>k__BackingField, Boolean <Redeemed>k__BackingField
Committed outgoing transitions: 0; 'execute' appears as a state or transition: False
```

Redirect (`TcpListener` + `HttpClient`, loopback):

```
302: hop1 saw Authorization = True; hop2 saw Authorization = False; hop2 saw body canary = False; hop2 method line = GET /final HTTP/1.1
307: hop1 saw Authorization = True; hop2 saw Authorization = False; hop2 saw body canary = True; hop2 method line = POST /final HTTP/1.1
grant:  scheme=https host=api.example.test path=/v1/reports (no port field)
target: scheme=https host=api.example.test port=8443 path=/v1/reports
host+path+scheme match (the grant has no port to compare): True
ResourceScope.Parse(target) throws: True
```
