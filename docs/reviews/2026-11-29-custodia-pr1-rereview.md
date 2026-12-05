# Review — custodia PR1, second pass: contracts, deny-by-default policy, fake vault, single-use grants

- **Reviewer:** Independent Reviewer — a delegated agent (`custodia-rereviewer`, DeepSeek Harness) that
  wrote none of the code, tests, README, threat model or the first review, and had no part in
  `feat/pr1-contracts-policy-fake`. This is a **re-review**: the builder's commit
  "fix(security): close the PR1 review findings (#4)" claims to close the findings of
  [the first review](https://github.com/egarim/custodia/blob/review/pr1/docs/reviews/2026-11-29-custodia-pr1.md)
  ([PR #4](https://github.com/egarim/custodia/pull/4), verdict **fail**). That record is on a different
  branch, which is why the link is absolute.
- **Commit:** `0ce1b158f774f0390fa03d924e476263a2831e1d` — `fix(security): close the PR1 review findings (#4)`,
  head of PR #3. The first review examined `36aaab1`.
- **Date:** 2026-11-29
- **Role:** Reviewer (correctness / security / test integrity)

Commissioned as "be adversarial: a credential broker that leaks a secret is worse than none". I reviewed
against the text of [custodia#1](https://github.com/egarim/custodia/issues/1),
[custodia#2](https://github.com/egarim/custodia/issues/2), the first review's actual findings, and the
code — not against the claim table that says the findings are closed. No transport-level, agent-facing or
serialization path returned a secret to me, and no fix is called "fixed" below on the strength of the
builder's word alone.

## Scope

**Examined.** Every tracked file at `0ce1b15` (the fix commit touches 7 files, +233/−82 on top of
`36aaab1`): `Contracts.cs`, `DenyByDefaultPolicy.cs`, `InMemoryStores.cs`, `FakeCredentialProvider.cs`,
`ContractTests.cs`, `docs/threat-model.md`, `README.md`, the `.csproj`/`.slnx` files and `ci.yml`. Plus
the public API surface of both assemblies attacked from two throwaway harnesses, four mutants of the
grant store under `%TEMP%`, and an `InternalsVisibleTo` escape.

**Deliberately not examined** — see [Not examined](#not-examined). Everything PR1 does not contain
(transport, executor, approval service, real vault, persistence) is still absent, so every
canonicalisation finding below is about what PR2 will inherit.

## Environment

| | |
| --- | --- |
| commit | `0ce1b158f774f0390fa03d924e476263a2831e1d` |
| clone | `C:\Users\joche\source\repos\custodia-rereview` (the owner's checkout was not touched) |
| OS | Windows 11 Pro 10.0.26200, AMD64 |
| dotnet SDK | 10.0.400 |
| probes | `%TEMP%\custodia-rr-probe`, `%TEMP%\custodia-rr-probe2`, `%TEMP%\custodia-internal-probe`, mutants in `%TEMP%\custodia-mut\*` |

## What I executed

| # | command / artifact | result |
| --- | --- | --- |
| 1 | `git clone … && git checkout feat/pr1-contracts-policy-fake` | HEAD `0ce1b15` |
| 2 | `dotnet restore` | 3 projects restored |
| 3 | `dotnet build -warnaserror` | **0 warnings, 0 errors**, 3.52 s |
| 4 | `dotnet test --no-build` ×4 | **11 passed, 0 failed** every time (93–133 ms) |
| 5 | `gh pr view 3 --json statusCheckRollup` | 3/3 SUCCESS at `0ce1b15` (ubuntu, macos, windows; run [46231329493](https://github.com/egarim/custodia/actions/runs/46231329493)) — observed, not run by me |
| 6 | probe A: 27 URL inputs through `ResourceScope.Parse`, 26 hand-built scopes + null scope + `Approve`/`Write`, 7 grant-store attacks, provider refusals, 20×64 and barrier-synchronised redemption races | tables quoted below |
| 7 | probe B: Unicode case-folding, null method, control characters, cross-principal grant minting, `ListAsync` timing, unknown-id audit | tables quoted below |
| 8 | 4 mutants in `%TEMP%\custodia-mut\*`, `dotnet test --filter FullyQualifiedName~C06_concurrent` | [Mutation results](#mutation-results) |
| 9 | 30 extra runs of C06 against mutant M-A | 25/30 failed |
| 10 | assembly named `Custodia.Tests` but not the test project, calling `AllSecrets()` | compiles, returns 2 plaintext secrets |

`git status --porcelain` was empty before and after: **the PR's code and tests were not modified**, and
every mutation ran on a copy under `%TEMP%`.

## Answers to the six questions

**1. Do the F1/F2 fixes hold under attack?** The reported F1 vector is closed, in both entry points. `//evil.test`,
`..`, `%`, `\`, `?`, `#`, `http`, userinfo, prefix/suffix hosts, trailing dot and uppercase are all denied,
as are Unicode lookalike hosts (U+017F long s, U+212A Kelvin sign); `Parse` itself throws on
`//evil.test/v1`, on userinfo and on a query/fragment. **But two canonicalisation gaps remain**: `Parse` silently *drops a non-default port*
(`https://api.example.test:8443/v1` becomes the 443 scope and is **allowed**), and the host comparison is
on a lower-cased string rather than a canonical/IDN host, so `\u212Aube.example.test` is allowed against
an allowlist entry `kube.example.test` (the request still lands on the allowlisted host, so this is an
inconsistency, not an escape). F2 holds where it was put: `Bob` + Alice's reference is denied by the
policy and `ResolveSecretAsync` returns `null` for Bob; **but the grant store still mints and redeems a
grant for Bob over Alice's reference**, because the binding exists in exactly one place.

**2. Mutation-testing C06 myself.** The new test **fails** for both mutants the first review used:
lock deleted → failed **25/30** runs ("Expected: 1, Actual: 9"); consume moved after the audit `await` →
failed **10/10** runs ("Expected: 1, Actual: 62"). Control: the unmodified tree failed **0/10**. F3 is
genuinely fixed. Caveat: the lock-deletion mutant is caught only ~83 % of the time, because the window is
a few instructions wide — see R7.

**3. Did validate-then-consume open a double-redemption window?** **No, exactly one winner.** 20 runs of
64 concurrent redemptions under a yielding audit sink gave winner counts
`1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1`; 64 attempts released simultaneously by a `Barrier` gave
1 winner. The re-read under the lock is the right shape. One residue: a grant revoked in the
validate→consume window is refused, but the audit says `already redeemed` rather than `revoked`, which is
misleading but harmless.

**4. Provider principal checks, and are refusals distinguishable?** `ResolveSecretAsync` holds for all
three cases and is **not** an oracle: unknown, revoked and foreign all return `null`. `RevokeAsync` holds
too, but **is** an oracle: unknown → `InvalidOperationException("unknown credential")`, foreign →
`UnauthorizedAccessException("credential is not owned by this principal")`, own → silent success. On top
of that, `OwnerOf` is a public interface member that returns the owner for any reference — existence plus
identity, with no exception needed. See R4.

**5. Does the threat model match the code now?** Mostly, and better than before: T1, T2 and T4 are now
labelled **partly** and their text matches what the code does (T2 even names F6). **T7 was not re-labelled**
— the builder's summary says "T1/T2/T4/T7 re-labelled **partly**", but T7 still says **implemented**. That
claim now survives mutation testing, so I am not asking for "partly"; I am recording that the claimed change
did not happen. The remaining overstatements have moved out of the threat model and into **code comments**
(the `ListAsync` comment and the `InMemoryGrantStore` header both still assert controls that do not exist —
F6 and R1). T11 should name the consume-before-audit residual rather than only "the broker does not yet call
it on every path".

**6. Any new defect the fixes introduced?** Four, none of them a secret leak: the store's **consume-then-audit**
ordering (R1, and the new comment claims it was fixed), the public **`OwnerOf`** oracle (R4), the **port**
drop in `Parse` (R2), and `internal` `AllSecrets()` being one assembly name away from public (R6). The
fixes did **not** regress F1, F3 or F7.

## Findings

### R1 — Redemption still commits before the fail-closed audit write, and the new class comment says it does not. **Medium**

The rewritten `InMemoryGrantStore.RedeemAsync` is validate-first, as claimed. But the successful path is
still **consume, then audit**:

```csharp
lock (_grants) { /* … */ _grants[id.Value] = entry with { Redeemed = true }; consumed = true; }
await _audit.AppendAsync(new AuditEvent(… consumed ? "ok" : "denied" …), cancellationToken);
return consumed ? known : null;
```

So an audit sink that fails *after* the consume destroys the grant and throws — the exact case the new
header comment claims is gone: *"an audit outage burned it and then threw, and a cancelled call still
consumed it. Validation now happens first"*. Validation order does not affect that path at all. Measured
against the built assembly with a sink whose failure mode I toggle:

```
pre-cancelled token at entry          => OperationCanceledException; retry => grant returned (NOT consumed)  [fixed]
audit throws InvalidOperationException after the consume => retry => null  (grant CONSUMED, caller saw failure)
audit throws OperationCanceledException after the consume => retry => null (grant CONSUMED, caller saw cancellation)
IssueAsync under the same outage      => throws; store.Count 2 -> 3        (a grant exists with no audit record)
```

Consequences: (a) a transient audit failure converts into an unrecoverable, unaudited grant loss, which is
the opposite of "fail closed records what happened"; (b) cancellation that surfaces from the sink has the
same shape, so C16's "cancellation and unknown outcome, no blind retry" cannot be built on this store as
written; (c) `IssueAsync` mutates before auditing, so the fail-closed mode can leave a live grant that no
audit record mentions. The fix is ordering, not architecture: write the audit record first (intent), then
consume, and write a compensating record if the consume loses; or commit the consume only after a durable
audit. Either way **the comment must stop claiming this case is fixed** — that is the second time this
project has documented a control it does not have.

Note also that `RevokeAsync(GrantId)` still has no principal argument, so any in-process caller can revoke
any grant (`redeem => null` after an unrelated caller revoked Alice's grant) — a first-review bullet the
fix commit did not touch, and `RevokeAsync` never observes the cancellation token while `IssueAsync` and
`RedeemAsync` now do at entry.

### R2 — `ResourceScope.Parse` silently discards the port, so the policy allows a scope that is not the URL it was given. **Medium** (latent: the executor it constrains does not exist yet)

```
Parse("https://api.example.test:8443/v1")  => https://api.example.test/v1   [GET]
policy on that scope                        => ALLOW  "Read on an allowlisted resource"
Parse("https://api.example.test:443/v1")   => https://api.example.test/v1   [GET]   (same, fine)
```

`ResourceScope` has no port field and `Parse` never checks `uri.IsDefaultPort`, so **two different
destinations collapse to one scope and the policy cannot tell them apart**. Building the request from the
scope is safe (port 443); passing the caller's URL through after the policy checked a port-less scope sends
the secret to whatever port the caller chose on an allowlisted host — a shared host or a non-HTTP service.
Since T4 and the README both sell "the policy re-checks scheme/host/method/path", the port belongs in that
list or must be rejected. One line (`if (!uri.IsDefaultPort) throw …`) closes it now, before PR2 exists.

### R3 — F2's other half is untouched: there is still no path allowlist, and the grant store mints and redeems any (principal, credential, scope) triple. **Medium** (latent for the same reason)

```
policy: /admin/delete-all on an allowlisted host   => ALLOW
policy: bob + alice's reference                    => deny "credential is not owned by this principal"   [fixed]
store:  IssueAsync(bob, aliceRef, …)               => issued;  RedeemAsync(…, bob, "aud") => GRANT RETURNED
store:  IssueAsync validates lifetime, audience and nonce only — no scope, no policy, no ownership (code read)
```

The first review's F2 had two halves — "no path allowlist **and** no principal↔credential binding". The
binding half is genuinely fixed; the path half is not, and the fix commit's message does not claim it is.
The host allowlist is global, so one allowlisted host can still receive every credential in the vault, at
any path. Today that is not a leak because `ResolveSecretAsync` refuses a non-owner; it becomes one the
moment PR2's executor trusts a `Grant`. The contract should say, in `IGrantStore`, that `IssueAsync` is
only ever called with a scope the policy allowed, or the store should take the policy decision rather than
raw values.

### R4 — Two refusal oracles in the provider: `OwnerOf`, and `RevokeAsync`'s exception type. **Low**

```
resolve(unknownRef, alice) => null      resolve(revokedRef, alice) => null      resolve(aliceRef, bob) => null
revoke(unknownRef, alice)  => InvalidOperationException: "unknown credential"
revoke(aliceRef,   bob)    => UnauthorizedAccessException: "credential is not owned by this principal"
OwnerOf(unknownRef) => null   OwnerOf(aliceRef) => alice        (public, any caller, no exception)
```

`ResolveSecretAsync` is correctly indistinguishable, which is the one that matters. But `RevokeAsync` now
*is* an existence-and-ownership oracle where the previous version was a silent no-op, and `OwnerOf` — added
by this fix, on the public `ICredentialProvider` — hands existence **and the owning principal id** to any
in-process caller that holds a reference. Opaque 128-bit references make this impractical to exploit today,
and T2/T13 are already "partly"/"not implemented"; the point is that a broker which spends effort on
indistinguishable refusals should not add a new distinguishable one. Revoked and unknown are already
collapsed in `OwnerOf`; `RevokeAsync` should collapse them too (or take an admin principal it can audit).

### R5 — `Parse`'s output is not canonical enough for its own policy, and its comment about percent-escapes is false. **Low**

```csharp
// Parse's comment: "Uri.AbsolutePath is already normalised … percent-escapes are decoded"
Parse("https://api.example.test/v1/a%20b")  => path "/v1/a%20b"   policy => deny "path must be canonical and unencoded"
Parse("https://api.example.test/v1/ü")      => path "/v1/%C3%BC"  policy => deny "path must be canonical and unencoded"
Parse("https://api.example.test/v1/a..b")   => path "/v1/a..b"    policy => deny "path traversal is not permitted"
Parse("https://api.example.test/v1", null)  => NullReferenceException
```

Escapes are **not** decoded; they are preserved and then rejected by the policy's `%` rule, so every
legitimate URL containing a space, a non-ASCII character or a `..` inside a segment is refused after
`Parse` accepted it. That is fail-closed and therefore not a vulnerability, but a canonicaliser whose output
its own policy rejects is not a canonicaliser, and the comment misdescribes the behaviour the policy depends
on. `Parse(url, null)` throwing `NullReferenceException` rather than `ArgumentException` is the same small
class of defect F7 fixed in the evaluator. (The Unicode fold noted in Q1 belongs here too: comparing
lower-cased strings rather than `uri.IdnHost`/`Uri.CheckHostName` is how `\u212Aube.example.test` is
allowed against `kube.example.test`.)

### R6 — `internal AllSecrets()` is one assembly name away from public. **Low**

`Custodia.Providers.Fake.csproj` adds `<InternalsVisibleTo Include="Custodia.Tests" />` with no strong-name
key on either side, and assembly identity for `InternalsVisibleTo` is the *name*. A throwaway project with
`<AssemblyName>Custodia.Tests</AssemblyName>` that is not the test project compiles against the shipped
DLL and runs:

```
assembly = Custodia.Providers.Fake   referencing assembly = Custodia.Tests
AllSecrets() from a foreign assembly named Custodia.Tests => 2 plaintext secret(s), canary present: True
```

This is exactly the mechanism the first review asked for (`internal` + `InternalsVisibleTo`), so it is not
a regression — it is the boundary being thinner than it reads. The impact today is nil (only canaries in a
fake vault); the risk is that PR3 copies the pattern for the real adapter. A strong-name key, or a
test-only accessor that is not reachable by assembly name alone, would close it.

### R7 — C06 now catches lock deletion, but only ~83 % of the time. **Low** (test integrity)

| mutant (in `%TEMP%\custodia-mut\*`) | C06 | assertion |
| --- | --- | --- |
| M-A delete the `lock`, keep the check-and-set | failed **25/30** runs | `Expected: 1, Actual: 9` |
| M-B read `Redeemed` before the audit `await`, set it after | failed **10/10** runs | `Expected: 1, Actual: 62` |
| M-C delete the `!entry.Redeemed` re-check (keep the lock) | failed **10/10** runs | `Expected: 1, Actual: 64` |
| M-D M-A with the test's yielding sink swapped back for `InMemoryAuditSink` | failed **9/10** runs | (not captured) |
| control: unmodified tree | failed **0/10** runs | — |

So the sink and the thread-pool start are both doing work: the sink is what makes M-B deterministic, and
`Task.Run` is what supplies real concurrency for M-A (M-D shows the test would still catch lock deletion
without the sink, which is a stronger result than the first review predicted). The 5 misses in 30 are
because the unlocked check-and-set is only a few instructions wide; a deliberate `Thread.Yield` between check
and set, or a 512–1024 attempt count, would make it effectively deterministic. Not a fail — but "C06 is the
test that would catch a regression here" is true in about 5 runs out of 6, not every run.

### R8 — The PR body and README are stale in ways that mislead a reader. **Low**

- PR #3's body still says "**redemption consumes before it awaits**" and "a failed redemption still consumes
  the grant — deliberate". Both are now false: C04 asserts the opposite and the store was rewritten.
- README and the PR body both say **8 tests**; there are **11** (C01, C02, C03, C04, C05, C05b, C06, F1, F5,
  F7, C15).
- README still lists "canonical paths" as **implemented**; with R2 and R5, "shape-checked paths" is the
  accurate phrase.

None of these is a security claim in the wrong direction any more, but the PR body is what the next reviewer
reads first, and it currently describes the code that was replaced.

### Smaller notes (informational)

- `InMemoryAuditSink.FailClosed` is still a public settable property (first-review F8, not claimed fixed), so
  any in-process caller can turn the mandatory audit off. The 8-hour grant cap *was* added — good.
- `InMemoryGrantStore.Count` is public and global: a cross-tenant count oracle next to T13 being unimplemented.
- An unknown grant id is now audited (1 000 probes → 1 000 events), but with the **caller-supplied**
  principal recorded as fact; a probe can write an arbitrary principal into the audit trail.
- `C15`'s last assertion (`Assert.Equal(new[]{secret}, vault.AllSecrets())`) and `C01`'s "scoped to the
  enrolling principal" name are unchanged weak spots from F10 — C02 is still the test that catches owner-filter
  deletion.

## Mutation results

Copies of the tree under `%TEMP%\custodia-mut\`, one mutation each, `dotnet test --filter
FullyQualifiedName~C06_concurrent`, repeated to get a failure rate rather than a single sample. The PR's tree
was not modified.

| mutation | test | expected | observed | verdict |
| --- | --- | --- | --- | --- |
| M-A delete the lock around check-and-set | C06 | fail | 25/30 fail; `Actual: 9` winners | caught, probabilistically (R7) |
| M-B check before the audit await, consume after | C06 | fail | 10/10 fail; `Actual: 62` winners | **caught deterministically** |
| M-C delete the `!entry.Redeemed` re-check | C06 | fail | 10/10 fail | caught |
| M-D M-A + revert the sink to `InMemoryAuditSink` | C06 | fail (if the pool alone is enough) | 9/10 fail | the thread-pool start, not only the sink, supplies the concurrency |
| — unmodified | C06 | pass | 0/10 fail | not flaky |

I did not re-run the first review's other mutants (owner filter, host allowlist, audience, canary); those
code paths are unchanged by the fix commit and their tests are unchanged.

## Per-finding table

| # | first-review finding | claimed fix | status | evidence |
| --- | --- | --- | --- | --- |
| F1 | `Path="//evil.test/v1"` passed the policy | `Parse` canonicalises; policy re-checks shape | **fixed** (reported vector), with residuals R2/R5 | `//`, `..`, `%`, `\`, `?`, `#`, userinfo, prefix/suffix, trailing dot and Unicode lookalike hosts denied against the test allowlist; `Parse("//evil.test/v1")` throws |
| F2 | no principal↔credential binding | policy takes `ownerOf` | **partly fixed** | Bob+Alice's ref denied; provider refuses; **path allowlist and store-level binding still absent** (R3) |
| F3 | C06 passed with the lock deleted | yielding sink + thread-pool attempts | **fixed** | M-A 25/30, M-B 10/10, control 0/10 (R7 for the residual) |
| F4 | consume-before-validate | validate, then consume in one lock; cancellation honoured; unknown ids audited | **partly fixed** | wrong audience/principal no longer burns, pre-cancelled token does not consume, unknown ids audited (1 000/1 000); **audit outage and mid-flight cancellation still burn the grant** (R1); `RevokeAsync` still has no principal |
| F5 | `ResolveSecretAsync(ref)` had no principal; `AllSecrets()` public | principal required; `AllSecrets()` internal | **fixed** | `(unknown, revoked, foreign) → null`; `AllSecrets()` `internal`; thin IVT boundary (R6) |
| F6 | `ListAsync` timing reveals vault size | acknowledged, not fixed | **not fixed** | 0 / 20 000 / 200 000 other credentials → 0.0 / 2.0 / 61.6 µs median `ListAsync(bob)`; the code comment still claims the opposite |
| F7 | null scope threw | denies | **fixed** | null scope, null/blank host, path and method all return `deny` |
| F9 | threat model overstated T1/T2/T4/T7 | T1/T2/T4/T7 re-labelled **partly** | **mostly fixed** | T1, T2, T4 are **partly** and accurate; **T7 still reads "implemented"** (the claimed relabel did not happen), and it now survives mutation testing; the remaining overstatements moved into code comments (F6, R1) |
| F8 | unbounded lifetime; public `FailClosed` | not claimed in the fix table | **partly** | 8-hour cap added; `FailClosed` still publicly settable |
| F10 | smaller contract notes | not claimed | **mixed** | C15 now serializes a real `ExecutionReceipt`; the `AllSecrets()` tautology and C01's vacuous scoping remain |

No finding **regressed**. R1 is "claimed fixed, still present" rather than a regression — the behaviour is
the same as at `36aaab1`, but the comment now asserts it is fixed.

## Verdict

**pass-with-follow-ups.**

The two findings that produced the **fail** verdict are genuinely closed and I verified them by attack rather
than by reading: `//evil.test` cannot reach the policy in either entry point, and C06 now fails for both
mutants the first review used — deterministically for consume-after-await, 5 times in 6 for the deleted lock.
I could not obtain a secret through metadata, serialization, the audit trail, an exception, another
principal's reference or a foreign provider call. The only plaintext I obtained at all was in-process —
`AllSecrets()` from an assembly that named itself `Custodia.Tests` (R6) — and it was the fake vault's
canaries, which is what that method exists to hold.

What keeps this short of "pass" is that **one of the fixes documents a control it does not implement**. R1 is
not a secret leak, but a broker whose store destroys a grant on a transient audit failure and whose header
comment says that case was fixed is teaching the next reviewer the wrong lesson. R2 and R3 are the
canonicalisation and path-scoping gaps PR2 will inherit — cheap to close now, expensive to discover later.

**Required before PR2's executor is built on this store:** R1 (audit/consume ordering, and correct the
comment), R2 (reject or carry the port), R3 (write down — in the contract, not the README — that
`IGrantStore.IssueAsync` only ever receives a policy-approved scope, and that the path half of the allowlist
is still missing). **Follow-ups:** R4–R8.

Suggested next step for the builder: fix R1/R2, add one test for the audit-outage-after-consume path (there
is still no C11), and update the PR body's stale claims — then this is a defensible PR1.

## Not examined

- **Multi-OS execution.** I read `ci.yml` and observed three green jobs at `0ce1b15`; I did not run Linux or
  macOS, and did not verify the SDK pin resolves to 10.0.400 on those images.
- **Anything PR1 does not contain**: broker host, authenticated transport, HTTP executor, approval service,
  agent API, real OS vault, SQLite, terminal/browser adapters. Every latent finding (R2, R3) is about what
  those components inherit, not about behaviour I could exercise.
- **Secrets at rest / in memory**: heap dumps, crash dumps, swap, page-file forensics. R6 is an in-process
  API surface, not memory inspection.
- **Cryptography and randomness**: `Guid.NewGuid()` for `GrantId`/`CredentialRef`; I did not assess the
  platform RNG, nor whether a 128-bit reference is the right capability resistance target.
- **Fuzzing / property-based testing** of `ResourceScope.Parse`: my tables are hand-written (27 URLs, 26
  scopes). A property test would be the right tool for R2/R5 and I did not write one.
- **The other first-review mutants** (owner filter, host allowlist, audience comparison, canary injection):
  those code paths and their tests are unchanged, so I relied on the first review's recorded results.
- **NuGet packaging / consumer surface**: whether `Custodia.Providers.Fake` is intended to ship. I reviewed
  it as a shipped public API, since its `.csproj` still does not set `IsPackable=false`.
