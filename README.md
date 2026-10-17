# Purser

**An authority gateway for AI agents.** Purser sits between agents and the tools that act for them. Each agent task gets explicit, bounded, expiring, revocable authority. The gateway performs every effect itself, so the authority holds when it's passed from agent to sub-agent to service, and every effect can be traced to whoever granted it.

A purser is a ship's officer who keeps the accounts and pays out only what's authorized. That's the job here.

The planned agent orchestration service is named **Bosun** (D21). Its first implementation target is a remote report workflow (D22). [Note 64](docs/proposals/64-bosun-capabilities-and-purser-integration.md) proposes its capabilities, Purser integration, remote agents, and implementation milestones; architectural choices remain open.

## Continue here

> **Handoff — replace this block each session; don't append.**
>
> - **Last session (2026-10-16):** reviewed the Bosun plan ([note 64](docs/proposals/64-bosun-capabilities-and-purser-integration.md), [review 63](docs/reviews/63-gateway-usefulness-and-orchestration-review-2026-10-16.md)), then built the general gateway steps it pointed to. [14](gateway/reports/gateway-14-status-access.md): fixed a disclosure (`status.get` answered anyone). [15](gateway/reports/gateway-15-object-views.md): write scopes and pinned input versions. [16](gateway/reports/gateway-16-write-ids.md): operation IDs on writes. [17](gateway/reports/gateway-17-requester-pools.md): approved effects count against the requester's pools (D23, amends D19). [18](gateway/reports/gateway-18-http-outcome.md): HTTP results separate delivery from the service's answer. Then reviewed ChatGPT's Bosun slice 1 (`Orchestrator/`) and adopted its requests to Purser as [19](gateway/reports/gateway-19-recoverable-commands.md): recoverable commands. ChatGPT delivered Bosun slice 2 (enrolled local workers, person approvals, recoverable commands; 92 tests pass against step 19). Step 20 adds `--advertise`. Bosun slice 3 put a worker on Matt's Mac over Bosun's own channel, and the report completed. [Step 21](gateway/reports/gateway-21-real-mail.md): real mail; Matt's first send through iCloud from his custom domain arrived. Then **everything together, for real**: Gemini analysts (one on the Mac, no API key on any worker), Touch ID approval of the exact email, delivery through iCloud. The report arrived (Bosun `84d6b6a`, `13b2548`). Purser 536 tests, Bosun 156. ChatGPT has a slice 3 brief ([docs/bosun-chatgpt-prompt-3.md](docs/bosun-chatgpt-prompt-3.md)): role allowlists on workers, and a worker on the Mac over Bosun's own channel. ChatGPT has a prompt ([docs/bosun-chatgpt-prompt.md](docs/bosun-chatgpt-prompt.md)) to build Bosun's first slice as an untrusted client in `bosun/`.
> - **Waiting on Matt:** ChatGPT's Bosun slice 3, then running its Mac worker; the first real service. Decided: Bosun is an ordinary client, and cross-machine workers use Bosun's own channel, not Purser. The Mac demo rerun and remote-client trials remain available; rename the top-level folder when convenient. Note 44's reader cards are on the back burner.
> - **Next session:** review ChatGPT's `bosun/` against the real gateway (an integration test with the lab), then act on its requests to Purser. Keep SPEC.md and protocol.md exact. Don't add proposal notes without a requested decision.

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
