# Purser

**An authority gateway for AI agents.** Purser sits between agents and the tools that act for them. Each agent task gets explicit, bounded, expiring, revocable authority. The gateway performs every effect itself, so the authority holds when it's passed from agent to sub-agent to service, and every effect can be traced to whoever granted it.

A purser is a ship's officer who keeps the accounts and pays out only what's authorized. That's the job here.

**Bosun** (D21) is an agent orchestrator built on Purser as an ordinary, untrusted client, in [`Orchestrator/`](Orchestrator/README.md). Its first workload is a remote report (D22): two analyst agents, an assembler, and a sender, across two machines. Its plan is [note 64](docs/proposals/64-bosun-capabilities-and-purser-integration.md).

## Continue here

> **Handoff — replace this block each session; don't append.**
>
> - **State (2026-10-19):** Purser has 26 steps, 639 tests, and a vulnerable build for every protection. Bosun, an orchestrator built on it as an ordinary untrusted client, lives in [`Orchestrator/`](Orchestrator/README.md) (231 tests at slice 6); its local workers run confined.
>   - **For real, end to end (2026-10-16):** two Gemini agents on two machines, neither holding the key. Matt approved the out-of-grant email with Touch ID, and it was delivered through iCloud.
>   - **One command per machine:** `python3 -m bosun.easy` (WSL), `sh ~/Documents/Purser/kit/start.sh` (Mac).
> - **This session (2026-10-19):**
>   - **Bosun slice 6, confined local workers** ([report](Orchestrator/reports/slice-6.md)), moved in from ChatGPT's copy and finished.
>   - **Gateway step 25, mail's receipt and evidence (D26)** ([report](gateway/reports/gateway-25-mail-evidence.md)): the receipt is journaled. An uncertain send is settled only by the provider's copy to the sending account, found over IMAP and read back in full.
>   - **Gateway step 26, the agent SDK (D27)** ([report](gateway/reports/gateway-26-sdk.md)):
>     - `gateway/sdk/purser_client` gives typed outcomes, required stable IDs, no hidden resend, and a pinned certificate.
>     - Its second client, an expense filer, files and mails once across kills and reruns.
>     - The agent CLI and the lab's remote client moved onto it.
>   - **Bosun slice 7** ([brief](docs/bosun-chatgpt-prompt-7.md)): D26 evidence in Bosun, plus review 65's run metrics. ChatGPT was writing it directly in `Orchestrator/` at the end of the session; its files aren't committed or reviewed.
> - **Waiting on Matt:**
>   - Rerunning `python3 device/mail_config.py` in WSL turns mail evidence on (it adds iCloud's IMAP server). Optionally, add a Mail rule for the evidence copies; if it moves them, `imap_folder` must name that folder.
>   - Optional: `python3-pytest-xdist`; the folder rename; slice 6's request for a Unix-socket listener.
> - **Next session:**
>   1. Review Bosun slice 7 once ChatGPT hands it back: its suite once, isolated, against step 26; planted bugs; then commit.
>   2. When Matt is ready: a real two-machine rerun (`bosun.easy`), confined, with mail evidence on and slice 7's metrics.
>   3. Then review 65's next steps: a protocol frontend (a tool server such as MCP) over the SDK, and a frozen version for outside review. macOS confinement is proposed in the slice 6 report, not built.
>
>   Keep SPEC.md and protocol.md exact. Don't add proposal notes without a requested decision.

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
