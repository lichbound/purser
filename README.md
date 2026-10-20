# Purser

**An authority gateway for AI agents.** Purser sits between agents and the tools that act for them. Each agent task gets explicit, bounded, expiring, revocable authority. The gateway performs every effect itself, so the authority holds when it's passed from agent to sub-agent to service, and every effect can be traced to whoever granted it.

A purser is a ship's officer who keeps the accounts and pays out only what's authorized. That's the job here.

**Bosun** (D21) is an agent orchestrator built on Purser as an ordinary, untrusted client, in [`Orchestrator/`](Orchestrator/README.md). Its first workload is a remote report (D22): two analyst agents, an assembler, and a sender, across two machines. Its plan is [note 64](docs/proposals/64-bosun-capabilities-and-purser-integration.md).

## Continue here

> **Handoff — replace this block each session; don't append.**
>
> - **Source state (2026-10-20):** gateway steps **34–35** are done, schema **4**. [Locker report](gateway/reports/gateway-34-locker.md), [accounts report](gateway/reports/gateway-35-accounts.md). TPM wrapping was proved from WSL before step 34; services default to TPM, labs explicitly select file wrapping.
> - **Accounts:** owner-bound named grants, service people/operation/endpoint policies and shared pools, account-bound approvals/replays, `purser-admin account ...`, per-account health, and a read-only Accounts pane. SDK/MCP accept optional account selection. All transmitted credential versions redact cached replies, including intermediate retries.
> - **Validation:** **825** gateway tests; **281** process tests three consecutive times; **339** Bosun tests against the result, on unchanged code/test sources. **22** planted account bugs and **9** Locker bugs caught. Released migrations and saved fixtures checked. Claude's review is next.
> - **Matt's compatibility decisions:** migrated legacy accounts use maximum SQLite pool **9223372036854775807**, operator-adjustable; existing SMTP remains a marked legacy service account until matching owner import. Person accounts require new roots/invites naming them after import. Operator additions remain explicitly interim until D28 phase 4.
> - **Live service:** not touched, queried, restarted or migrated. Previous real runs used Claude Code through MCP, Stripe test mode and iCloud mail. Build the [Windows helper](gateway/locker/README.md), review plaintext-backup handling and the [account CLI guide](gateway/README.md#accounts-d30) before an upgrade. Import is a command Matt runs; Purser keeps its source file for him to delete after verification.
> - **Bosun:** slice 9 remains in `Orchestrator/`; no source edits. From there, tests against disposable services use `PYTHONPATH=../gateway/testsupport python3 -m pytest -q -rf -p no:cacheprovider -p bosun_file_profile --basetemp=/tmp/bosun-tests` for an explicit file backend. This profile cannot target state outside the named test directory.
> - **Next:** Claude's isolated review (one suite, independent planted bugs), then D28 phase 4 person-signed root/account actions, the real two-machine report, and outside review. OAuth, TPM recovery/rewrap, trusted time/display, notifications and certificate lifecycle remain separate work.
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
