# Custodia

**Let an AI agent use a password, an API key or a login without ever seeing it.**

Custodia is a small .NET library (and, later, a service) that stands between agents and secrets. An agent
does not get the secret. It asks for **permission to do one thing with it**, for example "call
`GET https://api.example.test/v1/reports` with Alice's key". Custodia checks that request against rules,
may ask a person to approve it, and then does the call itself. The agent gets the result, never the key.

> **Status: early.** The rules, the one-use permissions and the audit trail work and are tested (26 tests).
> The service that runs the calls, the approval screen and real vaults do not exist yet. Nothing here is
> ready to hold a real secret. [What is built and what is not](docs/status.md).

## Why

Agents read secrets in the worst places: a `.env` file, a terminal's scrollback, a log, a prompt. Once an agent
has seen a key, you cannot take it back. Today the answer is "do not give agents keys", which also means a
person has to step in every time an agent needs to sign in somewhere.

Custodia makes the safe path the easy one. The key stays in a vault, and the agent gets a narrow, short-lived,
single-use permission that a person can approve from a phone.

## How it works, in one example

An agent, `build-bot`, needs to read a report from an API that uses Alice's API key.

1. **The agent asks.** "As `build-bot`, I want to `GET https://api.example.test/v1/reports` with the
   credential `alice/reports-key`." It names the credential by reference. It never has the key.
2. **The rules decide.** Everything is denied unless a rule allows it: HTTPS only, allowed hosts only, known
   methods, clean paths, and only credentials the agent may use.
3. **A person may approve.** For sensitive operations a person is asked on a separate, trusted channel (the
   approval service is designed, not built yet).
4. **Custodia gives a permission, not the key.** A grant is good for that exact request, for a few minutes,
   **once**. It cannot be copied, widened or used by another agent.
5. **Custodia makes the call.** The trusted executor takes the key out of the vault, makes the request and
   returns the response to the agent (planned; not built yet).
6. **Everything is written down.** Every request, approval, use and refusal goes to an audit log, which never
   contains the secret. If the log cannot be written, nothing is released: the system fails closed.

```mermaid
sequenceDiagram
    participant A as Agent
    participant C as Custodia
    participant P as Person (approval)
    participant V as Vault
    participant S as The API
    A->>C: "GET /v1/reports with alice/reports-key"
    C->>C: rules: deny unless allowed
    C-->>P: approve? (when the rule asks for it)
    P-->>C: yes
    C->>V: read the key (inside Custodia only)
    C->>S: the request, with the key
    S-->>C: response
    C-->>A: the response, never the key
    C->>C: audit: who, what, when, result
```

## What you can use today

The core works and is tested: the **rules** (deny by default), **one-use grants** that only the rules can
create (no code outside Custodia can build or widen one), the **states** a grant goes through (available,
reserved, used, revoked, expired), and an **audit trail that fails closed**. A **fake vault** with canary
secrets proves no secret leaks into logs or receipts.

What is missing before anyone should use it: the broker service and its secure connection, the executor
that makes the calls, the approval channel, a real vault adapter, persistence, and a few rule dimensions
(provider, port, how many uses, path rules). The full list, with the tests behind each item, is in
[docs/status.md](docs/status.md).

## Where it fits

Custodia is meant to be the place secrets live for these projects:

- [Vivarium](https://github.com/egarim/vivarium), the software factory: its build machines and its Supervisor
  could sign in to staging, call provider APIs or publish, without a person copying a password.
- [Sentiora Terminal](https://github.com/egarim/sentiora-terminal) and Sentiora Browser: an agent drives a
  terminal or a browser while Custodia supplies the login. These adapters stay **off** until there is a
  boundary that can be enforced, because a terminal or browser that holds a secret can show it.
- [Creatura](https://github.com/egarim/creatura) agents and [Telekinesis](https://github.com/egarim/telekinesis)
  automation: the same "permission, not the key" model.

## What it does not protect against

Custodia is not magic. Code running **inside** the Custodia process can reach the secrets (that is where the
calls are made), and an administrator of the machine can too. The real boundary will be a separate broker
process with an authenticated connection; until then, the design treats everything in-process as trusted.
The details are in [docs/threat-model.md](docs/threat-model.md). No absolute secrecy claim is made here or
anywhere.

## Run it

You need the .NET 10 SDK.

```bash
dotnet build -warnaserror
dotnet test
```

The factory runs the same two commands on its own computers (Linux, macOS, Windows) before every merge.
There is no GitHub Actions workflow.

## Read more

- [docs/status.md](docs/status.md): what is built, what is not, and the test for each.
- [docs/threat-model.md](docs/threat-model.md): what Custodia defends against, and what it does not.
- The independent reviews and the design decisions are in pull requests
  [#4](https://github.com/egarim/custodia/pull/4), [#5](https://github.com/egarim/custodia/pull/5),
  [#6](https://github.com/egarim/custodia/pull/6) and [#7](https://github.com/egarim/custodia/pull/7).

## Licence

See [LICENSE](LICENSE).
