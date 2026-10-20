# Purser

**An authority gateway for AI agents.** Purser sits between agents and the tools that act for them. Each agent task gets explicit, bounded, expiring, revocable authority. The gateway performs every effect itself, so the authority holds when it's passed from agent to sub-agent to service, and every effect can be traced to whoever granted it.

A purser is a ship's officer who keeps the accounts and pays out only what's authorized. That's the job here.

**Bosun** (D21) is an agent orchestrator built on Purser as an ordinary, untrusted client, in [`Orchestrator/`](Orchestrator/README.md). Its first workload is a remote report (D22): two analyst agents, an assembler, and a sender, across two machines. Its plan is [note 64](docs/proposals/64-bosun-capabilities-and-purser-integration.md).

## Continue here

> **Handoff — replace this block each session; don't append.**
>
> - **Source state (2026-10-20):** gateway steps **34–37** are done, schema **6**. [Locker](gateway/reports/gateway-34-locker.md), [accounts](gateway/reports/gateway-35-accounts.md), [signed roots](gateway/reports/gateway-36-signed-roots.md), [signed accounts](gateway/reports/gateway-37-signed-accounts.md). Claude will review after this session, as Matt requested.
> - **Owner-signed accounts:** signed-mode add/import/rotate stage encrypted credentials for the owner's exact signature. The device also supports adoption and signed revocation. Active credentials do not change before approval. A revision counter binds pending changes to current state, including repeated emergency stops. Decision, installation, legacy-mail retirement and audit commit together. Agent SDK/MCP never gain credential-management tools.
> - **Matt's emergency-stop decision:** operator revocation stays immediate and explicitly audited; owners may also sign it. Additions/imports/rotations in signed mode need owner approval. Service accounts remain operator-managed. Existing interim accounts require explicit owner adoption.
> - **Rollout:** explicit `root_request_caps` config cuts over roots and person-account changes. A durable latch prevents removal from reopening unsigned operations. Missing caps then disable new root requests; signed account management remains. Existing grants retain expiry/revocation rules. No live caps were chosen.
> - **Validation:** **928** gateway tests; **293** process tests three consecutive times; **339** Bosun tests, on unchanged code/test sources. **19** new planted bugs caught after a clean **176-test** baseline. Released migrations 1–5 and historical fixture provenance verified. [Full changed-file list](gateway/reports/gateway-37-signed-accounts.md#files).
> - **Locker/accounts:** TPM wrapping was proved from WSL in step 34. Services default to TPM; disposable labs explicitly select file wrapping. Legacy pools use **9223372036854775807**, operator-adjustable. Legacy SMTP stays active until matching owner import is approved; source files remain for deliberate retirement.
> - **Live service:** not touched, queried, restarted, migrated or cut over. No real credential or private identity files were read. Review source, helper, plaintext copies and caps before a deliberate live upgrade.
> - **Bosun:** no implementation edits. Its suite uses the disposable file profile: from Orchestrator, `PYTHONPATH=../gateway/testsupport python3 -m pytest -q -rf -p no:cacheprovider -p bosun_file_profile --basetemp=/tmp/bosun-tests`.
> - **Remaining:** D28 macOS notifications and explicit MCP/client onboarding, Locker recovery/rewrap, the real two-machine demonstration and outside review. OAuth, trusted time/display and certificate lifecycle remain separate work.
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
