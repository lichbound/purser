# Purser

**An authority gateway for AI agents.** Purser sits between agents and the tools that act for them. Each agent task gets explicit, bounded, expiring, revocable authority. The gateway performs every effect itself, so the authority holds when it's passed from agent to sub-agent to service, and every effect can be traced to whoever granted it.

A purser is a ship's officer who keeps the accounts and pays out only what's authorized. That's the job here.

| If you want to | Go to |
|---|---|
| See why it exists and how it differs | [What Purser adds](#what-purser-adds), below |
| Try it | [Run it](#run-it), then the [Mac demo](gateway/device/README.md) or [`bosun golden`](Orchestrator/README.md) |
| Set up a new gateway | [One command](gateway/service/README.md#a-new-gateway), from `v0.64.0` |
| Run or upgrade a gateway | The [service README](gateway/service/README.md) and the [upgrade guide](gateway/service/UPGRADING.md) |
| Give a model access through it | [The MCP server](gateway/sdk/purser_mcp/README.md) or the [Python SDK](gateway/sdk/README.md) |
| Know what's proven, and what isn't | [SPEC.md §7](SPEC.md#7-evidence) and [§8](SPEC.md#8-known-limits) |
| Work on it | [AGENTS.md](AGENTS.md), then the handoff below |

**Bosun** is an agent orchestrator built on Purser as an ordinary, untrusted client, in [`Orchestrator/`](Orchestrator/README.md). Its first workload is a remote report: two analyst agents, an assembler, and a sender, across two machines.

## Continue here

> **Handoff — replace this block each session; don't append.** Details are in [STATUS.md](STATUS.md).
>
> - **Where things stand (2026-12-28):** gateway through [step 66](gateway/reports/gateway-66-people-and-agents.md), Bosun through [slice 13](Orchestrator/reports/slice-13.md); schema **14** (from step 68), wire protocol 1. Tagged through `v0.65.0` ([RELEASES.md](RELEASES.md)). Steps 63 to 65 are on `main`. Step 65 passed [on the VM](gateway/reports/gateway-65-confined-listeners.md#on-a-vm-2026-12-23) and in WSL. Step 66 (`v0.66.0`) is on the branch `d36-people-and-agents`, and step 67 (`v0.67.0`) on `step-67-approve-within-own-limits`, on top of it. Step 68 (`v0.68.0`) is on `d32-file-creation`, on both of those merged.
> - **Last session:** [step 68](gateway/reports/gateway-68-file-creation.md): agents add files to one folder a person signed for ([D32-C5](docs/decisions.md#d32-c5)), for a trial that works on a copy of Critter Cottage through Purser. Its planted bugs, Bosun run, WSL checkpoint and phone trial are still to do.
> - **Before that:** [step 67](gateway/reports/gateway-67-approve-own-limits.md): a one-time approval outside an agent's grant works, within the person's own limits ([D19-C1](docs/decisions.md#d19-c1)). Its planted bugs, WSL checkpoint and phone trial are still to do.
> - **Before it:** [step 66](gateway/reports/gateway-66-people-and-agents.md), D36 slice 2: one command gives a person access, one page connects an agent with the access they pick, and a person can remove their own agent ([D36-C1](docs/decisions.md#d36-c1)). Then an [outside review of it](docs/reviews/69-outside-review-of-step-66-2026-12-28.md): two defects, both fixed.
> - **Before it:** [step 65](gateway/reports/gateway-65-confined-listeners.md): the portal's web server and the agents' listener each run in a sandbox of their own ([D33-C6](docs/decisions.md#d33-c6), [D33-C7](docs/decisions.md#d33-c7)).
> - **Before it:** [D36](docs/decisions.md#d36), simple setup and access for end users, and its first slice: private networks only ([step 63](gateway/reports/gateway-63-private-networks.md)) and `purser-admin setup` ([step 64](gateway/reports/gateway-64-setup.md)). Then [review 68](docs/reviews/68-copilot-review-and-triage-2026-12-23.md), and step 65's design approved. Then the [clock after a restart](gateway/reports/followup-2026-12-23-clock.md): `purser-admin clock confirm`, found missing by the VM run, and going on without it when network time agrees ([D7-C2](docs/decisions.md#d7-c2)).
> - **Earlier:** [step 61](gateway/reports/gateway-61-envelope-change.md) and slice 13, W12(a): `purser-admin envelope show|change` on the running service and `python3 -m bosun.signed model NEW`, whose renewal the person approves. Then a review of the whole project and step 62: its five findings fixed, vulnerable controls out of the installed commands, a CI workflow, and SPEC §7 grouped by topic. Then the [small W12 fixes](gateway/reports/followup-2026-12-23.md), (c)–(e) and part of (b).
> - **On hold until Matt says go: the WSL test.** It was waiting for step 62. The record doesn't name it; the likely one is **W06**, the live upgrade in WSL, following [UPGRADING.md](gateway/service/UPGRADING.md) with `purser-admin check` before and after.
> - **Next, in order:**
>   1. **D36 slice 1 (W14):** the [VM trial](gateway/reports/gateway-64-setup.md#vm-trial-2026-12-23) passed; tagged `v0.64.0`.
>   2. **Step 65 (W13(c)):** on `main`, run on the VM and in WSL; tagged `v0.65.0`.
>   3. **D36 slice 2 (W14):** built as step 66; the phone's part of its VM trial, then `main`. Slice 3 is the terminal connector.
>   4. **W01:** an independent review of steps 52–66 and slices 10–13, best done before W06.
>   5. **On the VM (Matt's hands, or a session there):** nothing waiting: the clock [confirmed itself](gateway/reports/followup-2026-12-23-clock.md#on-a-real-vm-2026-12-23) after real reboots, and the W12(a) run [passed on 2026-12-23](Orchestrator/reports/slice-13.md#vm-results-2026-12-23).
>   6. **W11:** ask Matt to close it. **W10** and **W02**: the remaining phone and hardware checks. **W09:** an outside human review.
> - **Decisions:** [D32-C4](docs/decisions.md#d32-c4): step 62's two connection behaviours confirmed. [D35-C7](docs/decisions.md#d35-c7) and [D35-C8](docs/decisions.md#d35-c8): W12(a) is a gateway operator command, its design approved 2026-12-12. Matt has a domain if internet-facing tests are ever wanted; that would amend D33(2).
> - **Waiting on Matt:** the phone's part of step 66's trial; confirming [D36-C1](docs/decisions.md#d36-c1) and the details of [D19-C1](docs/decisions.md#d19-c1) and [D32-C5](docs/decisions.md#d32-c5).
> - **Live service:** not inspected, upgraded or configured with a portal. No real private files or system settings touched. The VM is disposable test state.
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
wsl -d Ubuntu-24.04 -- sh -c "cd /mnt/e/Concepts/Purser/gateway && python3 -m pytest -q -rf"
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

The project chose to build Purser as an authority layer on Linux (D1), and to make an agent gateway its first workload (D13). The design notes under `docs/` hold that reasoning.

## License

Apache License 2.0. See [LICENSE](LICENSE).
