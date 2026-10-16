# Purser

**An authority gateway for AI agents.** Purser sits between agents and the tools that act for them. Each agent task gets explicit, bounded, expiring, revocable authority. The gateway performs every effect itself, so the authority holds when it's passed from agent to sub-agent to service, and every effect can be traced to whoever granted it.

A purser is a ship's officer who keeps the accounts and pays out only what's authorized. That's the job here.

The planned agent orchestration service is named **Bosun** (D21). Its first implementation target is a remote report workflow (D22). [Note 64](docs/proposals/64-bosun-capabilities-and-purser-integration.md) proposes its capabilities, Purser integration, remote agents, and implementation milestones; architectural choices remain open.

## Continue here

> **Handoff — replace this block each session; don't append.**
>
> - **Last session (2026-10-16):** Matt requested Bosun planning and chose a remote report workflow as its first implementation target (D22; name D21). Wrote [note 64](docs/proposals/64-bosun-capabilities-and-purser-integration.md): capabilities, proposed broker-enforced workflow contract, remote agents and approvals, interface recommendations, recovery, milestones, and adversarial evidence. Architecture remains proposed. No gateway behavior changed; tests were not rerun for documentation-only work. Purser remains at step [13](gateway/reports/gateway-13-http-tool.md), whose report records 438 passing tests. [Review 63](docs/reviews/63-gateway-usefulness-and-orchestration-review-2026-10-16.md) is the broader assessment; the Mac Touch ID demo, durable devices/recovery, real clock, and invitations are already implemented.
> - **Waiting on Matt:** resolve note 64's trust-boundary and interface choices, then choose the first real service and remote-input privacy boundary. The Mac demo rerun and remote-client trials remain available; rename the top-level folder when convenient. Note 44's reader cards are on the back burner.
> - **Next session:** after Matt resolves the architecture choices, begin note 64's B0/B1 contracts and durable compute workflow. The report workload is decided; the remaining recommendations are not. Keep SPEC.md and protocol.md exact as implementation changes. Don't add further proposal notes without a requested decision.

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
| [docs/decisions.md](docs/decisions.md) | Every decision, dated |
| [docs/](docs/README.md) | The numbered design notes, proposals, and reviews behind the spec |
| [archive/](archive/README.md) | Historical reviews |

## Background

Purser grew out of a design for an operating system in which every program and agent works this way ("Fourth OS"). That remains the long-term vision. The project chose to build an authority layer on an existing OS first (D1), and to make an agent gateway its first workload (D13). The design notes under `docs/` hold that reasoning.
