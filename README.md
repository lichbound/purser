# Purser

**An authority gateway for AI agents.** Purser sits between agents and the tools that act for them. Each agent task gets explicit, bounded, expiring, revocable authority. The gateway performs every effect itself, so the authority holds when it's passed from agent to sub-agent to service, and every effect can be traced to whoever granted it.

A purser is a ship's officer who keeps the accounts and pays out only what's authorized. That's the job here.

**Bosun** (D21) is an agent orchestrator built on Purser as an ordinary, untrusted client, in [`Orchestrator/`](Orchestrator/README.md). Its first workload is a remote report (D22): two analyst agents, an assembler, and a sender, across two machines. [Note 64](archive/proposals/64-bosun-capabilities-and-purser-integration.md) records the original proposal; the shared [status register](STATUS.md) tracks current implementation and remaining integration.

## Continue here

> **Handoff — replace this block each session; don't append.**
>
> - **Decision (2026-11-24):** [D33](docs/decisions.md#d33), the Purser portal: a phone-reachable HTTPS person view over Tailscale; QR phone enrollment by the D20 add-device action; Web Push notices with generic payloads; operator actions stay localhost-only; a new passkey per device bound to the portal origin. Tracked as W10 in [STATUS.md](STATUS.md).
> - **Source state (2026-11-24):** [gateway step 47](gateway/reports/gateway-47-portal.md) adds the portal listener (`purser/portal.py`, a `portal` entry in `service.json`), passkey sign-in bound to the portal's origin, in-memory sessions, and read-only views of the person's own pending items, grants, accounts, documents and devices. No schema or wire change (schema **12**, protocol 1). Steps 40–46 as before; R2–R9 from the 2026-11-20 self-review remain low severity.
> - **Next:** step 48, enrolling a phone on the portal origin: an enrolled device shows a QR code with a one-time code (10 minutes, single use); the phone makes a discoverable passkey on the portal; the enrolled device shows its key fingerprint and signs the add-device action. Its sub-choices go to Matt first (D32 practice). Then steps 49 (Web Push), 50 (deciding from the phone) and 51 (operator tab). The hardware session (W02) and an independent review (W01) remain.
> - **Matt's part when testing on a phone:** install Tailscale on the gateway's machine and the phone, turn on MagicDNS and HTTPS certificates, run `tailscale cert`, and point `portal` at the certificate. Network settings are his to change.
> - **Live service:** not inspected, upgraded or configured with a portal. No real private files or system settings touched.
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
wsl -d Ubuntu-24.04 -- sh -c "cd /mnt/e/Concepts/fourth-os/gateway && python3 -m pytest -q -rf -p no:cacheprovider"
```

## Layout

| Path | What's there |
|---|---|
| [STATUS.md](STATUS.md) | Current status across both projects, evidence, pending reviews, work and integration requests |
| [AGENTS.md](AGENTS.md) | How to work here: the ideas, invariants that must not regress, testing discipline, conventions |
| [SPEC.md](SPEC.md) | The specification: decisions, authority model, gateway, evidence, limits, open questions |
| [gateway/](gateway/README.md) | The code: the `purser` package, [wire protocol](gateway/protocol.md), test harness, red-team kit, and [reports](gateway/reports/) |
| [Orchestrator/](Orchestrator/README.md) | Bosun, the orchestrator: workers, the report workflow, the Mac worker, Gemini agents, and the one-command demo |
| [docs/decisions.md](docs/decisions.md) | Every decision, dated |
| [docs/](docs/README.md) | The numbered design notes, proposals, and reviews behind the spec |
| [archive/](archive/README.md) | Historical reviews |

## Background

Purser grew out of a design for an operating system in which every program and agent works this way ("Fourth OS"). That remains the long-term vision. The project chose to build an authority layer on an existing OS first (D1), and to make an agent gateway its first workload (D13). The design notes under `docs/` hold that reasoning.
