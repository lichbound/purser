# Purser

**An authority gateway for AI agents.** Purser sits between agents and the tools that act for them. Each agent task gets explicit, bounded, expiring, revocable authority. The gateway performs every effect itself, so the authority holds when it's passed from agent to sub-agent to service, and every effect can be traced to whoever granted it.

A purser is a ship's officer who keeps the accounts and pays out only what's authorized. That's the job here.

**Bosun** (D21) is an agent orchestrator built on Purser as an ordinary, untrusted client, in [`Orchestrator/`](Orchestrator/README.md). Its first workload is a remote report (D22): two analyst agents, an assembler, and a sender, across two machines. Its plan is [note 64](docs/proposals/64-bosun-capabilities-and-purser-integration.md).

## Continue here

> **Handoff — replace this block each session; don't append.**
>
> - **Source state (2026-10-20):** gateway steps **34–36** are done, schema **5**. [Locker](gateway/reports/gateway-34-locker.md), [accounts](gateway/reports/gateway-35-accounts.md), [signed-root requests](gateway/reports/gateway-36-signed-roots.md). Claude will review after this session, as Matt requested.
> - **Person-signed roots:** an enrolled client requests exact bounded scope; the named person's device signs it; root, child, shared pool and consumed request commit atomically. Requests bind accounts, client session identity, budget, lifetime and displayed text. The helper lists live grants and signs whole-tree revocation. SDK methods are feature-gated and never silently adopt authority.
> - **Matt's rollout decision:** explicit `root_request_caps` configuration enables signed-root mode and disables operator root issuance/invitation. Existing grants retain expiry/revocation rules. A durable latch prevents configuration removal from reopening unsigned issuance; missing caps then disable new requests. Unconfigured services remain clearly interim. No live caps were chosen.
> - **Validation:** **885** gateway tests; **286** process tests three consecutive times; **339** Bosun tests, on unchanged code/test sources. **17** new planted bugs caught after a clean **96-test** baseline (plus 22 account and 9 Locker bugs in prior steps). Migrations 1–4 and saved-state provenance verified unchanged.
> - **D28 phase 4 is partial:** signed root requests and revocation are implemented; person-signed account management, macOS notifications and explicit MCP/client onboarding UX remain. Person account additions are still marked interim operator work. The person page polls.
> - **Locker/accounts:** credentials are encrypted, versioned and revocable; TPM wrapping was proved from WSL. Services default to TPM; labs explicitly select file wrapping. Legacy account pools use **9223372036854775807**, operator-adjustable; existing SMTP remains a marked service account until owner import. See [operator notes](gateway/locker/README.md) and [accounts guide](gateway/README.md#accounts-d30).
> - **Live service:** not touched, queried, restarted, migrated or cut over. No real credential/identity files were read. Existing real clients continue on their previous installation. Before a future upgrade, review the helper build, plaintext backup handling and caps; import/cutover are actions Matt runs deliberately.
> - **Bosun:** no implementation edits. Its suite uses the explicit disposable file profile: from Orchestrator, `PYTHONPATH=../gateway/testsupport python3 -m pytest -q -rf -p no:cacheprovider -p bosun_file_profile --basetemp=/tmp/bosun-tests`.
> - **Next:** Claude's review of steps 34–36, remaining D28 account actions/notifications, Locker recovery/rewrap, the real two-machine demonstration and outside review. OAuth, trusted time/display and certificate lifecycle remain separate work.
>
> Keep SPEC.md and gateway/protocol.md exact. Never read real credential/identity files or change the live service during tests.

## What Purser adds

Agent gateways that allow or deny each tool call, and log it, already exist. Purser adds:

- **Budgets shared across a whole delegation tree.** "One email" means one, across every sub-agent, retry, and crash.
- **Effect accounting.** A durable intent is recorded before anything leaves, there's a final check at the moment of handoff, and "uncertain" is a real outcome. An uncertain effect keeps its budget, is never resent blindly, and is settled only by the receiving side's answer.
- **Credentials the agent never holds.** For HTTP APIs, the gateway stores the key, adds it to requests within the agent's endpoints, and redacts it from responses. A compromised agent has no key to leak.
- **Effects built and checked by the gateway.** Agents supply structured fields. The effect (an email, say) is rendered by the gateway, or by an untrusted, sandboxed tool adapter, and the gateway reads every part back before sending. Neither an agent nor an adapter can smuggle in a recipient or change the content.
- **One-time approvals bound to the exact effect.** When an agent needs something outside its grant, the delegating person approves that exact request, once, signing with their own key. Changed content, another agent, or a second use is refused.
- **Attribution attached to every effect.** Each stored version and each delivered message names the decision that produced it, and that decision names the delegation chain behind it.

Identity and delegation follow existing designs. Remote agents connect over pinned TLS and sign every request with a session key, in the style of DPoP and UCAN ([prior art](docs/reviews/62-prior-art-delegated-authority.md)).

## Where it stands

A research implementation, not production software. Under sandboxed, hostile agents, with an independent observer checking every outcome:

- scope, replay, revocation, attribution, shared budgets, and crash recovery all hold;
- the mail tool holds against header injection;
- key-bound remote sessions hold against forged and replayed requests;
- parallel load leaves every guarantee intact.

On real hardware and services (2026-10-16):

- Matt approved real emails with Touch ID on his Mac.
- Purser delivered mail through iCloud from his custom domain.
- Gemini agents called the model through Purser's HTTP tool without ever holding the key.

Each protection has a deliberately broken build that the tests must catch. An outside model attacked for two rounds without reaching any goal. Details and limits are in [SPEC.md](SPEC.md) §7–8 and the [reports](gateway/reports/).

## Run it

Purser runs on Linux. On Windows, use WSL2 with Ubuntu 24.04:

```bash
wsl -d Ubuntu-24.04 -u root -- apt-get install -y bubblewrap python3-pytest python3-cryptography
```

```bash
wsl -d Ubuntu-24.04 -- sh -c "cd /mnt/e/Concepts/fourth-os/gateway && python3 -m pytest -q"
```

## Layout

| Path | What's there |
|---|---|
| [AGENTS.md](AGENTS.md) | How to work here: the ideas, invariants that must not regress, testing discipline, conventions |
| [SPEC.md](SPEC.md) | The specification: decisions, authority model, gateway, evidence, limits, open questions |
| [gateway/](gateway/README.md) | The code: the `purser` package, [wire protocol](gateway/protocol.md), test harness, red-team kit, and [reports](gateway/reports/) |
| [Orchestrator/](Orchestrator/README.md) | Bosun, the orchestrator: workers, the report workflow, the Mac worker, Gemini agents, and the one-command demo |
| [docs/decisions.md](docs/decisions.md) | Every decision, dated |
| [docs/](docs/README.md) | The numbered design notes, proposals, and reviews behind the spec |
| [archive/](archive/README.md) | Historical reviews |

## Background

Purser grew out of a design for an operating system in which every program and agent works this way ("Fourth OS"). That remains the long-term vision. The project chose to build an authority layer on an existing OS first (D1), and to make an agent gateway its first workload (D13). The design notes under `docs/` hold that reasoning.
