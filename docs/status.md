# Custodia: what is built and what is not

The detailed status, moved here from the README on 2026-12-04. "Implemented" means code and a passing test; everything else is a proposal.



## Implemented today

| capability | state |
| --- | --- |
| Domain contracts (`PrincipalId`, `CredentialRef`, `ResourceScope`, `ExecutionReceipt`, `AuditEvent`, `PolicyDecision`) | **implemented** |
| Policy boundary (A1): `Grant` is internal with a private constructor (no `with`, no setters); the grant store and `IProtectedExecutor` are internal; `PolicyDecision` has no public factory, and only an allow carries the capability the store needs to issue. The only public way to issue or redeem a grant is the broker API (A12), which goes through the policy. In-process code is trusted -- see the threat model | **implemented for the public API** |
| Deny-by-default policy: HTTPS only (default port), allowlisted DNS-name hosts (an IP-literal host is denied, C13), known methods, canonical paths, credential bound to its owner | **implemented** |
| Fake vault with canary secrets; references opaque, listing scoped to the enrolling principal | **implemented** |
| Single-use grants: states Available → Reserved → Committed (terminal) plus Revoked/Expired, audience binding, expiry, revocation (decision 0002, in memory) | **implemented** |
| Grant binds provider, effective port and use limit (A4): the policy binds the credential provider's name, port 443 and a use limit of 1; a use through another provider, to another port, or past the limit returns `GrantUseResult.Denied`, does not release the grant and does not consume it. An unspecified provider, port or use limit cannot be minted (A5 for these three dimensions) | **implemented** (in memory) |
| Operation bound to its HTTP method (A6): a grant stores the exact `Method` of the scope the policy evaluated, and a use that names any other method (another verb, other case, blank or null) returns `GrantUseResult.Denied`, does not release the grant and does not consume it | **implemented** (in memory; the broker API uses it) |
| Path matcher and per-credential path allowlist (A7): one `PathMatcher` in Core normalizes a path (dot segments and percent-encoded dot segments collapse) and matches it exactly against an allowlist; every path check in `DenyByDefaultPolicy` goes through it. The policy denies a non-canonical path outright, so a grant binds only the canonical path, and when it is built with per-credential path allowlists a credential reaches only its own listed paths and a credential with no list reaches none. A policy built without allowlists keeps only the canonical-path check | **implemented** (in memory; allowlists are configured at construction) |
| Public broker API (A12, REQ-9): `PublicBrokerApi.RequestAsync` evaluates `DenyByDefaultPolicy` for the principal a registered agent acts for and issues only an allow (five-minute lifetime, use limit 1, audience bound to the agent), returning a `BrokerGrant` handle with no secret or credential reference, or null on any deny. `ExecuteAsync` refuses a URL, method or agent other than the granted one before the use, then atomically claims a per-grant execution record (`Executing`) before using the grant through the store (agent, principal, provider, port, exact method, expiry, single use) and hands only a released grant to the internal executor, which is never invoked if the grant already has a record; a completed call records `Executed`, and a timeout, cancellation or failure records `Indeterminate` and is never retried (A10). A failure carries no secret and, for a request that can never use the grant, consumes nothing. No member takes or returns a secret, the store, the capability or the internal grant; there is no public constructor (the host composes it) | **implemented** (in memory; no host or transport yet) |
| Trusted HTTP executor (A8, T4, T8): the internal `HttpProtectedExecutor` implements `IProtectedExecutor`. It sends exactly the grant's method to `https://{host}{path}` on port 443 -- no query, fragment, body or caller-chosen header -- through an injected `HttpMessageHandler`, and adds only the caller's `Idempotency-Key` and the credential's configured secret header, whose value it resolves from the grant's provider for the grant's principal (a grant for another provider, a credential with no configured header, or a secret with control characters is never sent). Exact-request enforcement: the URL is rebuilt from the grant and must parse back to the same canonical scope. Redirect refusal: any 3xx is a failure, a handler set to follow redirects is refused at construction, and a response for another request is refused; nothing is followed. Response redaction: response and content header values and the body have the secret (raw, URL-, JSON-, HTML-escaped, base64) replaced by `[REDACTED]`; a body over 1 MiB or a compressed body is refused rather than returned unredacted; a failure carries a fixed reason and nothing from the response, the transport or the vault (a vault error becomes "the credential could not be resolved"). The returned `ProtectedExecutionResult` (and its receipt) serializes with no secret. The executor writes no audit and never retries; at-most-once execution is enforced by the broker's execution record (the next row), not by the executor alone | **implemented** (fake handler and canary secret only; no real network, vault or host yet) |
| At-most-once execution (A10, R3): the internal `InMemoryExecutionRecordStore` holds one record per grant. `TryBeginAsync` atomically writes `Executing` before the executor runs and returns null for a grant that already has any record, so the broker refuses a second or concurrent attempt without invoking the executor. The record moves once to `Executed` (a response came back) or `Indeterminate` (a timeout, cancellation or executor failure) and never moves again. The key is a SHA-256 digest of the grant and the canonical request (stable for the same grant and request, different for another method, path, host or grant), the executor sends it as `Idempotency-Key` and never retries, and an unwritable record fails closed: nothing is sent and the grant is not spent. The record, key and error text carry no secret | **implemented** (in memory; broker and HTTP executor only; not durable across a process restart) |
| Private-address guard (C13): the internal `AddressGuard.CreateHandler` builds a `SocketsHttpHandler` with `AllowAutoRedirect` and `UseProxy` off whose `ConnectCallback` resolves the host once through an injected `IHostResolver`, refuses the connection if any returned address is not public (loopback, private, link-local, CGNAT, unspecified, multicast/broadcast, reserved and documentation ranges, IPv6 unique-local, and IPv4-mapped or IPv4-embedding forms judged by the IPv4 they carry), and connects only to the vetted IP; a mixed or empty answer is refused. `DenyByDefaultPolicy` denies an IP-literal host even when it is allowlisted | **implemented** (injected resolver and a fake connector, plus one real loopback listener that is never reached; the executor is not yet composed with this handler, and there is no host to do it) |
| Audit failure fails closed (A2): once the audit write may have happened the grant stays spent and the caller gets the error | **implemented** (in memory; not atomic with a durable store) |
| Audit sink (in-memory) with a fail-closed mode | **implemented** |
| Contract tests C01–C06, C15, F1/F2/F5/F7, R1/R2, A1/A2 boundary tests, T01–T09 grant binding tests, A6 method-binding attack tests, P01–P05 and P10–P15 path matcher tests, B01–B10 broker API tests, ExecutorTests (HTTP executor), X01–X10 at-most-once execution tests, G01–G10 address guard tests | **implemented** — 232 tests |

## Proposed, not implemented

| capability | state |
| --- | --- |
| Broker host and its authenticated transport | **not started** |
| Approval service on a separate authenticated channel | **interface only** |
| Agent-facing API beyond request and execute (list metadata, request approval, check, revoke own grant), and the transport that authenticates the agent | **not started** |
| Real OS vault adapter | **not started** |
| Terminal and browser adapters | **blocked by design** until there is an enforceable boundary |
| SQLite metadata/audit persistence; atomic audit + state (outbox) | **not started** |
| Optional-dimension semantics (A5) for body digest, content type and headers (these dimensions do not exist yet) | **not started** |

## Test status

Last verified 2026-12-06 on `feat/cus-07-private-address-guard`, branched from `origin/main` at 9d237c8: `dotnet build Custodia.slnx -warnaserror` succeeded with 0 warnings and 0 errors, and `dotnet test Custodia.slnx` passed 171 of 171 (0 failed, 0 skipped), including all 48 `AddressGuardTests` cases (16 test methods, some theories).

On 2026-12-07 `feat/cus-06-at-most-once` (merged with the newest `origin/main`) adds the 12 X01–X10 cases below. `dotnet build Custodia.slnx -warnaserror` succeeded with 0 warnings and 0 errors, and `dotnet test Custodia.slnx` passed 232 of 232 (0 failed, 0 skipped).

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
| P01 | `Normalize("/a/./b/../c")` is `/a/c` and `Normalize("/a/%2e%2e/b")` is `/b` | **PASS** |
| P02 | `IsAllowed` matches the allowlist exactly: `/v1/reports` in, `/v1/users` out | **PASS** |
| P03 | traversal out of the allowlist (`/v1/reports/../users`, `/v1/%2e%2e/users`) is refused | **PASS** |
| P04 | the policy allows `alice/reports-key` GET `https://api.example.test/v1/reports` and denies `/v1/users` | **PASS** |
| P05 | this page marks the path matcher and per-credential allowlist implemented and calls no proposal done | **PASS** |
| P10 | the policy refuses dot-segment, encoded, double-encoded, overlong-UTF-8, backslash, empty-segment, `..;`, query, fragment and case tricks, even when they normalize to an allowlisted path | **PASS** |
| P11 | the allowlist is per credential: another key has its own list, an unlisted key reaches nothing, ownership still applies | **PASS** |
| P12 | a match is exact: no prefix, no trailing slash, no case folding; empty or missing allowlist matches nothing | **PASS** |
| P13 | escapes the matcher does not decode (`%2f`, `%252e`, `%c0%ae`), backslashes, empty segments, queries, fragments and control characters are refused; a non-canonical allowlist entry never matches | **PASS** |
| P14 | `Normalize` keeps `..` above the root at the root, keeps trailing slashes, decodes only `%2e`, and refuses a null or relative path | **PASS** |
| P15 | the policy refuses a non-canonical allowlist entry or an unnamed credential, and copies the list so it cannot be widened later | **PASS** |
| B01 | `RequestAsync` for `build-bot` (acting for alice), `GET https://api.example.test/v1/reports`, `alice/reports-key` returns an `Available` grant with no secret, credential value or raw key | **PASS** |
| B02 | the same request for `mallory` (or an unregistered agent) returns null and adds no grant to the store | **PASS** |
| B03 | an execute with the exact agent, method and URL succeeds, marks the grant used exactly once, and the canary the executor applied is in no result or audit | **PASS** |
| B04 | a second execute, another agent (same or other principal), method, case, path, host, port, scheme or query, or an execute after expiry fails, does not execute and puts no secret in a result; an executor error leaks nothing and leaves the grant spent | **PASS** |
| B05 | reflection: `PublicBrokerApi` exposes only `RequestAsync`, `ExecuteAsync` and `GrantLifetime`, no public constructor, and no member takes or returns a `string`/`ReadOnlyMemory<char>` or names `Secret`/`CredentialValue`; neither do the types it hands out | **PASS** |
| B06 | no public member exposes the store, the capability, a policy decision, the internal grant or the executor; the handle and result cannot be built, copied or set | **PASS** |
| B07 | attack: 18 requests outside the policy (paths, methods, hosts, ports, encodings, other credentials, other agents, nulls) create no grant | **PASS** |
| B08 | attack: a forged or field-rewritten handle and another agent's own grant cannot reserve, widen or spend a grant; only the exact execute moves it from Available to Used | **PASS** |
| B09 | attack: a grant issued by another broker is not executable through this one | **PASS** |
| B10 | attack: 32 concurrent executes of one grant execute once | **PASS** |
| X01 | the execution record exists and is still `Executing` when the executor reads the store on entry; success then moves it to `Executed` | **PASS** |
| X02 | a second execution, sequential or 32 concurrent, is refused and the HTTP executor is called once | **PASS** |
| X03 | success records `Executed`, and the `Idempotency-Key` the handler receives is the record's key, equal to `ExecutionKey.For(grant, request)` | **PASS** |
| X04 | an executor timeout and a caller cancellation each record `Indeterminate`, call the handler once, and a later attempt is refused without another call | **PASS** |
| X05 | the key is stable for the same grant and request and differs for another grant, method, path or host; it is 64 lowercase hex characters carrying no canary | **PASS** |
| X06 | an unwritable record fails closed: the executor is never invoked, no record is written and the grant stays `Available` | **PASS** |
| X07 | the canary is absent from the record, the result, the reason and the receipt, for both a successful and a failing executor | **PASS** |
| X08 | attack: a failing executor leaves `Indeterminate`, is called once, and a second attempt is refused | **PASS** |
| X09 | attack: one record per grant, a terminal record is never overwritten or revived, and 64 concurrent claims have one winner | **PASS** |
| X10 | attack: a CR/LF or blank idempotency key is refused before sending; the real key is a digest, not the credential, and carries no canary | **PASS** |
| E01 | `ExecutorTests.Sends_Exact_Grant_Request`: a POST grant for `https://api.example.test/v1/reports` sends exactly one POST to that URL, with no query, fragment or body and no header but the idempotency key and the secret one | **PASS** |
| E02 | `ExecutorTests.Applies_Secret_Only_In_Configured_Header`: the canary appears once, in `X-Test-Secret`, and not in the URI, query or content | **PASS** |
| E03 | `ExecutorTests.Refuses_Redirect_Does_Not_Follow`: a 302 to `https://evil.example/steal` fails with an error naming `redirect`, after one handler call | **PASS** |
| E04 | `ExecutorTests.Redacts_Secret_From_Response_Headers_And_Body`: an echoed canary in `X-Echo` and in the JSON body comes back as `[REDACTED]` | **PASS** |
| E05 | `ExecutorTests.Returned_Result_Is_Audit_Safe`: the serialized `ProtectedExecutionResult` contains no canary | **PASS** |
| E06 | attack: every 3xx, a handler that followed a redirect itself, and a handler configured to follow redirects are refused; URL-, form-, JSON- (including the Python-style `\"` and `\/`), HTML- and base64-encoded echoes are redacted; a body in a charset that is not ASCII-compatible (UTF-16, UTF-32, UTF-7, ISO-2022-JP, unknown) is refused; a header-injecting secret, another provider's grant, an unconfigured credential, a transport error carrying the secret, a vault error carrying the secret (it becomes the fixed failure "the credential could not be resolved"; a cancelled vault call throws a fresh cancellation), an oversized or compressed body and a routing header as secret header leak nothing; through the broker a redirect spends the grant and leaks nothing | **PASS** |
| G01 | `AddressGuardTests.G01_*`: a resolver answering one public IP (and loopback on any later call) is called exactly once per connection, and the connect goes to that returned IP and port; the next connection's rebound loopback answer is refused | **PASS** |
| G02 | loopback (`127.0.0.1`, `127.255.255.254`, `::1`) is refused and no connect is attempted | **PASS** |
| G03 | private (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`) is refused and no connect is attempted | **PASS** |
| G04 | link-local (`169.254/16`, `fe80::/10`) and CGNAT (`100.64/10`) are refused and no connect is attempted | **PASS** |
| G05 | unspecified (`0.0.0.0`, `::`) is refused with the same failure | **PASS** |
| G06 | multicast (`224/4`, `ff00::/8`) and broadcast are refused with the same failure | **PASS** |
| G07 | IPv4-mapped (`::ffff:127.0.0.1`, `::ffff:10.0.0.1`, ...) and IPv4-embedding forms (IPv4-compatible, NAT64, 6to4, Teredo) are refused with the same failure | **PASS** |
| G08 | a resolver answer mixing public and non-public addresses (either order) is refused; no address in it is used | **PASS** |
| G09 | a real loopback listener: a host resolving to its `127.0.0.1` address is refused through the real socket connector and the listener records zero accepted connections (a control connection afterwards is recorded) | **PASS** |
| G10 | a 302 with a `Location` header comes back to the caller as-is after one request; the handler has `AllowAutoRedirect` false, `UseProxy` false and no proxy | **PASS** |
| G-policy | `DenyByDefaultPolicy` denies IP-literal hosts (`127.0.0.1`, `10.0.0.5`, `[::1]`, `::1`, `169.254.169.254`, a public IP, `2130706433`) even when allowlisted, and still allows the allowlisted DNS name | **PASS** |
| C07–C14, C16–C20 | replay, approval tampering, provider outage, crash artifacts, cancellation, restart, rotation, tenant separation, terminal/browser extraction | **NOT TESTED** — the code they exercise does not exist yet (redirects and echo are covered by E03, E04 and E06 above, not under these contract ids) |

