# Purser

**An authority gateway for AI agents.** Purser sits between agents and the tools that act for them. Each agent task gets explicit, bounded, expiring, revocable authority. The gateway performs every effect itself, so the authority holds when it's passed from agent to sub-agent to service, and every effect can be traced to whoever granted it.

A purser is a ship's officer who keeps the accounts and pays out only what's authorized. That's the job here.

**Bosun** (D21) is an agent orchestrator built on Purser as an ordinary, untrusted client, in [`Orchestrator/`](Orchestrator/README.md). Its first workload is a remote report (D22): two analyst agents, an assembler, and a sender, across two machines. [Note 64](archive/proposals/64-bosun-capabilities-and-purser-integration.md) records the original proposal; the shared [status register](STATUS.md) tracks current implementation and remaining integration.

## Continue here

> **Handoff — replace this block each session; don't append.**
>
> - **Where things stand (2026-12-05):** gateway through [step 60](gateway/reports/gateway-60-linux-tpm-systemd-256.md), Bosun through [slice 12](Orchestrator/reports/slice-12.md); schema **13**, wire protocol 1. Releases `v0.58.0` to `v0.60.2` are tagged and on GitHub ([RELEASES.md](RELEASES.md); `v0.60.2` is `857e3a0`). The golden path ([D35(7)](docs/decisions.md#d35), [D34-C1](docs/decisions.md#d34-c1)) **passed end to end on a fresh Ubuntu 26.04 Hyper-V VM** ([VM results](Orchestrator/reports/slice-12.md#vm-results-2026-12-05)): the hermetic run, the upgrade rehearsal `v0.60.0`→`v0.60.1` with a restore through the fence, and a real report (4 Gemini calls through Purser on `gemini-3.5-flash-lite`, one iCloud email approved on the iPhone). Ubuntu 26.04 is a target beside 24.04 ([D35-C6](docs/decisions.md#d35-c6)); WSL Ubuntu 24.04 stays the development and test environment.
> - **Last session:** a [follow-up](gateway/reports/followup-2026-12-05.md) recorded the run's loose ends as **W12** in [STATUS.md](STATUS.md), fixed the cryptography-46 test (`test_newer_cryptography_uses_the_utc_fields`), named one of the two `test_init_service.py` tests that fail on a machine with a usable TPM, and corrected 24.04/26.04 and "no tag yet" drift. No gateway code changed.
> - **Next, in order:**
>   1. **On the VM (Matt's hands, or a session there):** `python3 -m pytest -rf tests/process/test_init_service.py` in `gateway/`, and `tests/test_bosun_worker_reconnect.py` in `Orchestrator/`, to name the second init failure and confirm the cryptography fix; then fix the init tests (W12(b)).
>   2. **W12(a), changing the model after setup:** Matt chose a gateway operator command for envelopes ([D35-C7](docs/decisions.md#d35-c7), 2026-12-11); propose the command's design choices to him, then build it. W12(c)–(e) are small fixes.
>   3. **W11:** its closure evidence is met; ask Matt to close it.
>   4. **W10 on the phone:** decline, revocation, the operator pane and certificate renewal (the VM's portal can host them).
>   5. **W02** hardware checks, **W01/W09** reviews (steps 52–60 and slices 10–12 have no independent review), then **W06**, the live upgrade, following [UPGRADING.md](gateway/service/UPGRADING.md) with `purser-admin check` before and after.
> - **Decisions:** [D35-C7](docs/decisions.md#d35-c7) (2026-12-11): W12(a) is a gateway operator command; its design choices are still to propose. Review I2 is [D33-C5](docs/decisions.md#d33-c5) (2026-11-26). Matt has a domain if internet-facing tests are ever wanted; that would amend D33(2).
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
