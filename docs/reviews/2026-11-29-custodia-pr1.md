# Review — custodia PR1: contracts, deny-by-default policy, fake vault, single-use grants

- **Reviewer:** Independent Reviewer — a delegated agent (`custodia-reviewer`, DeepSeek Harness) that
  wrote none of the code, tests, README or threat model, and had no part in the branch.
- **Commit:** `36aaab1dde8e15aa45c3cc15d9c65da7dd2b9b4e` (`feat/pr1-contracts-policy-fake`, PR #3)
- **Date:** 2026-11-29
- **Role:** Reviewer (correctness / security / test integrity)

Commissioned as "be adversarial: a credential broker that leaks a secret is worse than no broker at
all". Reviewed against the text of [custodia#1](https://github.com/egarim/custodia/issues/1),
[custodia#2](https://github.com/egarim/custodia/issues/2) and the PR's own claims — not against the
README's summary of itself.

## Scope

**Examined.** Every tracked file at the commit above (1 218 lines added, 1 deleted, per the PR): `Contracts.cs`,
`DenyByDefaultPolicy.cs`, `InMemoryStores.cs`, `FakeCredentialProvider.cs`, `ContractTests.cs`,
`docs/threat-model.md`, `README.md`, `.github/workflows/ci.yml`, the `.csproj`/`.slnx` files. Plus the
public API surface of both shipped assemblies, attacked from a throwaway console harness, and five
mutation-test cycles against copies of the tree.

The question I kept asking: *if PR2 (transport + executor) were built on exactly these contracts,
which of today's decisions would leak a secret or let a caller use one it should not?*

**Deliberately not examined** — see [Not examined](#not-examined).

## Environment

| | |
| --- | --- |
| commit | `36aaab1dde8e15aa45c3cc15d9c65da7dd2b9b4e` |
| clone | `C:\Users\joche\source\repos\custodia-review` (owner's checkout untouched) |
| OS | Windows 11 Pro 10.0.26200, AMD64 |
| dotnet SDK | 10.0.400 |
| probes | `%TEMP%\custodia-probe`, `%TEMP%\custodia-probe2`, mutation copies under `%TEMP%\custodia-mut\*` |

## What I executed

| # | command | exit | result |
| --- | --- | --- | --- |
| 1 | `git checkout feat/pr1-contracts-policy-fake` | 0 | HEAD `36aaab1` |
| 2 | `dotnet restore` | 0 | 3 projects restored |
| 3 | `dotnet build -warnaserror` | 0 | **0 warnings, 0 errors**, 3.45 s |
| 4 | `dotnet test --no-build` | 0 | **8 passed, 0 failed, 0 skipped**, 65 ms |
| 5 | `gh pr checks 3` | 0 | `test (ubuntu-latest)` pass 29 s, `test (windows-latest)` pass 1 m 4 s, `test (macos-latest)` pass 32 s (run [46226027130](https://github.com/egarim/custodia/actions/runs/46226027130)) |
| 6 | probe harness (console app, `Reference` to the built DLLs, 33 policy inputs + 7 grant-store attacks + 3 provider attacks + canary-surface scan) | n/a | 11 demonstrated defects; output quoted below |
| 7 | 9 mutant copies under `%TEMP%\custodia-mut\*`, each `dotnet test --filter` | n/a | table below |

The PR's verification block is accurate: clean `-warnaserror` build, 8/8 tests, CI green on three OSes.
The CI workflow is honest about its own limits (`pull_request` trigger, pinned `10.0.x`) and I found no
way for it to report a pass without running the tests.

## Findings

### F1 — `DenyByDefaultPolicy` admits a protocol-relative path that moves the request to another host. **High** (latent; the executor it constrains does not exist yet)

`Path` is only checked for a leading `/`, no `..`, no `%`, no `\`. `//evil.test/v1` passes all four, and
that is a network-path reference: any executor that builds its request as `new Uri(base, scope.Path)` —
the obvious, and the .NET-idiomatic, thing to do — sends the request, and the secret, to `evil.test`.

```
protocol-relative Path //evil.test/v1          => ALLOW
Uri(base, "//evil.test/v1/thing")              => https://evil.test/v1/thing  host=evil.test
```

`ResourceScope` is documented as "already normalised" and `docs/threat-model.md` T4 says "resource is
canonical and allowlisted", but **there is no canonicaliser in the repository**. The policy is the only
place a resource is looked at, and it does not reject a path beginning `//`. The mitigation is one
line (reject `Path` that starts with `//`) or a real canonicaliser the policy cannot be called without
— and #2's own question, "normalisation belongs in a single parser the policy cannot be called
without", is the right one.

### F2 — There is no path allowlist and no principal↔credential binding, though the API shape implies both. **Medium**

```
any path on an allowlisted host                => ALLOW        (/admin/delete-all)
bob using alice's credential ref               => ALLOW        ("Read on an allowlisted resource")
grant issued to bob over alice's credential    => issued
```

`DenyByDefaultPolicy.Evaluate(principal, credential, resource, operation)` never consults a credential
owner or any store: the `credential` argument is only checked for emptiness. So *any* principal may use
*any* credential reference against *any* allowlisted host, and `InMemoryGrantStore.IssueAsync` will
mint a grant for that pair. The README table says "allowlisted hosts … canonical paths" and the PR says
"allowlisted hosts"; the path half is a shape check, not an allowlist, and the host allowlist is global
rather than per credential — so one allowlisted host can receive every credential in the vault. That
may be intended for PR2's executor to narrow, but nothing in PR1's contracts says so, and PR2 will
inherit the gap silently. This is the finding I would most want answered in writing before PR2.

### F3 — C06 does not test concurrency, and cannot catch the regression it is named for. **High** (test integrity; the headline claim of the PR)

Two mutants, both of which break single-use redemption, both of which **C06 passes**:

| mutation | what it destroys | C06 |
| --- | --- | --- |
| M5a: delete the `lock` and consume outside it | atomicity | **passes** (failed=0 passed=1) |
| M5b: move `Redeemed = true` after the `await _audit.AppendAsync(...)` | atomicity / TOCTOU | **passes** (failed=0 passed=1) |

They pass because every call in the test completes synchronously: `InMemoryAuditSink.AppendAsync`
returns `Task.CompletedTask`, so `RedeemAsync` never yields, and `Task.WhenAll` over 32 already-finished
tasks provides no interleaving at all. `Enumerable.Range(...).Select(...)` is lazy, so the 32
"concurrent" redemptions are 32 sequential ones.

It matters, and the mutants are genuinely exploitable. With an audit sink that actually yields (as any
file, SQLite or network sink will), against the **unmodified** store, single-use holds; against M5b it
fails completely:

| store | 64 concurrent redemptions, 5 runs | winners |
| --- | --- | --- |
| commit `36aaab1` (as shipped) | 1,1,1,1,1 | correct |
| M5a (no lock) | 12,1,1,1,1 | 12 winners on the first run |
| M5b (consume after await) | 64,64,64,64,64 | every attempt wins |

So: **the implementation is right and the test is blind.** PR1's claim "concurrent redemption exactly
one winner … C06 is the test that would catch a regression here" is false as stated. C06 should use an
`IAuditSink` that awaits (`Task.Yield()` or `Task.Delay`) and start the redemption attempts on the
thread pool. That is a ~10-line change to the test fixture. This is the same class of defect the
previous review found on a sibling project.

### F4 — Redemption consumes the grant before it validates, so a single unauthenticated probe destroys the legitimate holder's grant. **Medium**

```
wrong audience, then the correct one           => null, null   (grant burned)
third party with only the GrantId, then alice  => alice refused (burned)
audit sink unavailable, then retry             => throws, then null (burned)
already-cancelled token                        => grant returned AND consumed
```

The PR argues this is deliberate: "a grant presented with the wrong audience is a signal, and letting
it be retried would make audience binding advisory." That argument holds for the *audience*, and the
audit record does capture the attempt. It does not hold for the other three cases:

- **Any holder of a `GrantId`** — not necessarily the grantee, not necessarily authenticated — can
  permanently destroy a grant by calling `RedeemAsync(id, anyPrincipal, "wrong")`. `GrantId` is a GUID
  returned to the requester and recorded in the audit trail; a single retry-by-bug or a leaked id is a
  one-shot kill. With no rate limit and no binding of attempts to a session, a redemption attempt is
  also a revocation primitive; `RevokeAsync(GrantId)` likewise has no principal argument at all.
- **An audit outage** (the fail-closed path the threat model advertises) burns the grant and then
  throws. Fail-closed on *execution* is right; destroying the grant as a side effect of a transient
  audit failure converts a 2-second storage blip into a denied operation that cannot be retried. The
  consume should be committed only after validation and, ideally, after the audit write, with the
  redemption itself durable.
- **Cancellation is ignored entirely.** No `CancellationToken` is observed anywhere in
  `InMemoryGrantStore` or `FakeCredentialProvider`; a cancelled redemption still returns and consumes
  the grant. #2 asks for C16 (cancellation / unknown outcome); the store's current shape makes a
  correct C16 impossible.

Also: 1 000 redemptions with random unknown ids produced **0 audit events** — the `TryGetValue` miss
returns before the audit call, so grant-id guessing is invisible in the log. GUIDs make guessing
impractical, but "no record of a failed redemption" contradicts "append-only logical records … outcome".

### F5 — `FakeCredentialProvider.ResolveSecretAsync` takes no principal, and `AllSecrets()` is a public dump of the vault. **Medium**

```
ResolveSecretAsync(refOfAlice)                 => ALICE'S PLAINTEXT SECRET   (no principal argument exists)
FakeCredentialProvider.AllSecrets()            => 1 secret including canary  (public, on the shipped type)
RevokeAsync(refOfAlice) by anyone              => credential revoked
```

The interface comment is candid that `ResolveSecret` is "for the trusted executor only", but it is
enforced by nothing: the method has no owner parameter, so **the credential reference is the
capability**, exactly the property `Contracts.cs` says it is not ("possessing it is not authorisation").
Today no transport exists, so this is not reachable over a network; the defect is that PR1 ships the
authorisation-free primitive that PR2's executor will call, with the ownership check nowhere in the
contract.

`AllSecrets()` is worse in kind: a public method on a public class in a shippable library that returns
every principal's plaintext, with a doc comment calling it a test helper. `#[cfg(test)]`'s .NET
equivalent is `internal` + `InternalsVisibleTo`, or a test-only subclass — not a public member.

**Answer to "can a canary reach a caller through metadata, exceptions, serialization, `ToString()` or
the audit record?"** Not through any of those, and I checked each: `Json(CredentialMetadata)`,
`Json(AuditEvent)`, `Json(Grant)`, `Json(ExecutionReceipt)`, `CredentialMetadata.ToString()`,
`AuditEvent.ToString()`, `Grant.ToString()`, `ResourceScope.ToString()`, and `EnrollAsync` exception
text all contain no canary. `CredentialRef` is a random `cred-<guid>`, not derived from the secret. The
two ways out are F5's two methods, both of which require code in-process.

### F6 — `FakeCredentialProvider.ListAsync` leaks the vault's total size by timing, and its comment claims the opposite control. **Low–Medium**

`ListAsync` filters *after* enumerating every entry (`_entries.Values.Where(...)`), so its cost is
O(all credentials in the vault), not O(the caller's credentials):

| other principals' credentials | Bob's results | median `ListAsync(Bob)` |
| --- | --- | --- |
| 0 | 1 | 0.6 µs |
| 20 000 | 1 | 1 351 µs |
| 200 000 | 1 | 25 170 µs |

Bob learns nothing about *which* credentials Alice has, and nothing from the returned array (empty), but
he can infer the **total number of credentials in the broker** to within an order of magnitude from the
latency of his own empty listing — a cross-tenant count side channel. The code comment says "Scoped by
owner, not filtered after the fact: a caller that is not the owner learns nothing, not even how many
credentials exist", and `docs/threat-model.md` T2 ("implemented") repeats it. The code does the exact
thing the comment denies. Ordering is safe by accident: enumeration order varied between runs
(`one,three` then `three,one`), so it is not a stable insertion-order signal, but it is also not
deterministic — a listing API whose order changes run to run is a poor contract.

### F7 — Null `Host`/`Path` throw instead of denying. **Low**

```
host null  => THROW NullReferenceException
path null  => THROW NullReferenceException
```

A deny-by-default evaluator that throws on a malformed input is a fail-open risk the moment a host
catches the exception and continues, and a crash primitive either way. `ResourceScope` is a `record`
with a positional constructor, so `null!` is always one deserialization away. Every other malformed
input in my table (33 cases: `%2e%2e`, `..`, `\`, `//`, uppercase, trailing dot, port, userinfo,
Cyrillic homoglyph, prefix/suffix hosts, empty path, `http`, bad method, `Approve`, unknown operation)
was denied correctly — the host checks in particular are solid.

### F8 — Grant lifetime is unbounded, and the audit sink's fail-closed flag is publicly mutable. **Low**

`IssueAsync` rejects `lifetime <= 0` and nothing else, so a broker host can be asked for a 100-year
grant even though "short-lived" is the control that substitutes for real containment (threat model,
"A compromised agent may still abuse a grant"). `InMemoryAuditSink.FailClosed` is a public settable
property, so any in-process code — including the agent-facing layer PR2 adds — can turn the mandatory
audit off. Neither is exploitable today; both are sharp edges in a contract that will be consumed.

### F9 — Three threat-model rows overstate. **Medium** (documentation, but #2 requires "report any that overstate")

I took T1, T4 and T7 (and T2, which Q4 forced).

| # | says | code says | verdict |
| --- | --- | --- | --- |
| T1 | "an agent reads a secret — **implemented** (C01, C15)" | No agent API exists, so nothing is implemented *against an agent*; the in-process secret getters are F5. C01/C15 show no secret in two DTOs. | **overstated**: "partly" |
| T4 | "a credential used somewhere it was not granted for — resource is canonical and allowlisted; scheme, host, method and path are policy — **implemented** (C04)" | No canonicaliser exists; no path allowlist exists (F1, F2); C04 is a policy table test. | **overstated**: host and method are policy, path and canonicalisation are not |
| T7 | "double redemption under concurrency — consume-before-await under a lock — **implemented** (C06)" | The implementation is correct; C06 does not test it (F3). | **implementation confirmed, evidence overstated** |
| T2 | "enumerates another principal's credentials … scoped by owner inside the provider rather than filtered afterwards — **implemented** (C02)" | Filtered afterwards (F6). C02 does catch removal of the filter (mutation M1b → C02 fails), so the *property* holds; the described *control* does not. | **control description false; property holds** |

T3, T5, T6, T8–T13 are stated at a level I agree with; T10/T12/T13 correctly say "not implemented" /
"interface only". On the whole the threat model is unusually honest — the overstatements are specific
and fixable by re-labelling, which is the builder's job, not mine.

### F10 — Smaller contract notes. **Low / informational**

- `C15` serializes a `Grant` where its name says "serialized receipt"; no `ExecutionReceipt` exists yet,
  so the receipt half of C15 is untested. `ExecutionReceipt` has no secret field today, but the test
  that is supposed to protect it does not look at it.
- `C15`'s final assertion, `Assert.Equal(new[]{secret}, vault.AllSecrets())`, asserts that the fake
  vault *keeps* its secrets — a tautology, and the only assertion that a mutation can break trivially
  (M6: `AllSecrets()` returning `Array.Empty` → C15 fails).
- `C01`'s name says "scoped to the enrolling principal", but with one principal enrolled the scoping
  cannot be observed: mutation M1 (delete the owner filter) leaves C01 **passing**; C02 is the test
  that catches it. C01's live assertion is the serialization one (M2: secret added to
  `CredentialMetadata` → C01 fails).
- `IssueAsync` writes `audience` verbatim into `AuditEvent.Detail`; the audience is caller-supplied at
  issue time and unredacted, so a caller that passes something sensitive there writes it to the log.
- `InMemoryGrantStore.Count` is public and global — a direct cross-tenant count oracle, consistent with
  T13 being unimplemented, but worth knowing before someone exposes it.

## Claim-by-claim

| PR claim | status | evidence |
| --- | --- | --- |
| Domain contracts; no secret in any of them | **confirmed** | serialized/`ToString()` scan of all six records, no canary (F5's answer) |
| Deny-by-default, HTTPS only, allowlisted hosts | **confirmed** | 33-case table: `http`, bad scheme spelling, 6 host tricks, prefix/suffix, homoglyph, port, userinfo all denied |
| … GET/POST only | **confirmed** | `DELETE`/`HEAD`/`GET ` denied; `get`/`GET` allowed |
| … canonical paths | **refuted** | no canonicaliser exists; `//evil.test/v1`, `?query`, `\n`, `．．` accepted (F1) |
| Fake vault, listing scoped to the enrolling principal | **confirmed for rows, refuted for count** | Bob gets 0 rows and cannot resolve a ref without holding it; `ListAsync` cost reveals the global count (F6); `AllSecrets()` dumps everything (F5) |
| Single-use grants, atomic redemption | **confirmed in code, not in evidence** | unmodified store: 1 winner in 5×64 real-concurrency runs; C06 cannot distinguish that from a broken store (F3) |
| Audience binding | **confirmed** | wrong audience refused; M4 (audience check removed) → C04 fails |
| Expiry | **confirmed** | C05 passes; `ExpiresAt > now` checked at redemption; M4-adjacent code path read |
| Revocation | **confirmed, with a caveat** | C05b passes; `RevokeAsync(GrantId)` has no principal (F4) |
| Audit sink with fail-closed mode | **confirmed** | `FailClosed=true` throws; broker honours it by not returning the grant (F4 for the side effect) |
| Tests C01–C06, C15 — 8 passing | **confirmed as 8 passing; two are weaker than their names** | 8/8; F10, F3 |
| CI on Windows/Linux/macOS with pinned SDK | **confirmed by observation, not by me running it** | `gh pr checks 3`: 3/3 pass |
| Threat model T1–T13 | **partly overstated** | F9 |

## Verdict

**fail** — for merge as it stands.

Not because a secret leaks today: there is no transport, no executor and no agent-facing API, and I
could not get a canary out of the DTOs, the audit trail, serialization or an exception. The production
code is closer to right than the evidence offered for it.

It fails on two things that PR2 would inherit as facts:

1. **The policy admits an origin override** (`//evil.test/...`) and has neither a canonicaliser nor a
   path allowlist, while the README and threat model say paths are canonical and allowlisted. The
   executor that PR2 adds is exactly the component that would turn this into a secret sent to the wrong
   host.
2. **C06 is not a concurrency test.** Two mutants that destroy single-use redemption pass it; under a
   sink that yields, the second mutant hands the same grant to 64 of 64 callers. The PR's most
   load-bearing security claim rests on a test that cannot fail for the reason it names.

Both are small, contained fixes on this branch — reject `//` and add a `ResourceScope` parser the
policy cannot be called without; rewrite C06's sink to await and start attempts on the pool; add an
owner parameter to `ResolveSecretAsync`; make `AllSecrets()` internal. With those and the T1/T2/T4/T7
re-labelling, I would expect to move this to **pass-with-follow-ups** without re-architecting anything.

Findings by severity: **High** F1, F3 · **Medium** F2, F4, F5, F9 · **Low** F6, F7, F8, F10.

## Mutation results

Copies of the tree under `%TEMP%\custodia-mut\`, one mutation each, `dotnet test --filter` on the
affected test. The PR's tree was not modified.

| mutation | test | expected | observed | verdict |
| --- | --- | --- | --- | --- |
| M1 delete owner filter in `ListAsync` | C01 | fail | **passes** | C01 does not test scoping |
| M1b same mutation | C02 | fail | fails | C02 is the scoping test |
| M2 put the secret in `CredentialMetadata` | C01 | fail | fails | C01 does test "no secret in the DTO" |
| M3 delete the host allowlist check | C04 | fail | fails | C04 is real |
| M4 delete the audience comparison | C04 | fail | fails | C04 is real |
| M5a delete the lock, consume outside it | C06 | fail | **passes** | C06 is blind |
| M5b consume after the audit await | C06 | fail | **passes** | C06 is blind |
| M6 `AllSecrets()` returns empty | C15 | fail | fails | only live assertion is the tautology |
| M7 put the resolved secret into `AuditEvent.Detail` | C15 | fail | fails | C15 does catch a real audit leak |

M5a/M5b were then shown exploitable (F3 table) so that a "passing" mutant is not dismissed as a benign
mutation. M7 was run to be fair to C15: it is not entirely vacuous — it would catch a secret written
into an audit record.

## Not examined

- **Multi-OS execution.** I read `ci.yml` and observed the three green jobs; I did not run Linux or macOS
  myself, and I did not verify the SDK pin resolves to 10.0.400 on those images.
- **Anything not in PR1**: broker host, authenticated transport, HTTP executor, approval service, real
  OS vault, SQLite, terminal and browser adapters. All my policy findings are about what those
  components would inherit, not about behaviour I could exercise.
- **Secrets at rest / in memory**: crash dumps, `dotnet-dump`, swap, page-file forensics, and whether
  the fake vault's strings survive a managed heap dump. F5 is the in-process API surface; memory
  inspection is a different exercise and I did not attempt it.
- **Cryptography and randomness**: `Guid.NewGuid()` for `GrantId` and `CredentialRef` — I did not
  assess the platform RNG, and I did not look for an advisory on .NET 10 GUID entropy.
- **Persistence, restarts, rotation, tenant separation, rate limits, replay of approvals** (C07–C14,
  C16–C20): the code they exercise does not exist, which the README states correctly.
- **Performance beyond the `ListAsync` microbenchmark**, and no fuzzing of `ResourceScope` beyond the
  33 hand-written cases; a property-based parser test is what F1 wants and I did not write one.
- **NuGet packaging / consumer surface**: whether `Custodia.Providers.Fake` is intended to ship. I
  reviewed it as a shipped public API because its `.csproj` marks nothing `IsPackable=false` and
  `AllSecrets()` is `public`.
