# Purser

**An authority gateway for AI agents.** Purser sits between agents and the tools that act for them. Each agent task gets explicit, bounded, expiring, revocable authority. The gateway performs every effect itself, so the authority holds when it's passed from agent to sub-agent to service, and every effect can be traced to whoever granted it.

A purser is a ship's officer who keeps the accounts and pays out only what's authorized. That's the job here.

**Bosun** (D21) is an agent orchestrator built on Purser as an ordinary, untrusted client, in [`Orchestrator/`](Orchestrator/README.md). Its first workload is a remote report (D22): two analyst agents, an assembler, and a sender, across two machines. Its plan is [note 64](docs/proposals/64-bosun-capabilities-and-purser-integration.md).

## Continue here

> **Handoff — replace this block each session; don't append.**
>
> - **State (2026-10-16):** Purser has 21 steps, 536 tests, a vulnerable build for every protection. Bosun, an orchestrator built on it as an ordinary untrusted client, lives in [`Orchestrator/`](Orchestrator/README.md) (162 tests). It is slices 1–3 by ChatGPT from Claude's briefs, then extended directly.
> - **What ran for real, end to end:**
>   - Two Gemini agents, one on the PC and one on Matt's Mac, each chose which documents to read through Purser and wrote a section. Neither held the API key: Purser added it to each call.
>   - Mailing Matt's inbox was outside the run's grant, so Purser asked him. He approved the exact email with Touch ID on the Mac.
>   - Purser delivered it through iCloud from his custom domain, once. The email arrived.
>   - It runs with one command per machine: `python3 -m bosun.easy` in WSL, `sh ~/Documents/Purser/kit/start.sh` on the Mac. Files pass through iCloud Drive.
> - **Last session:**
>   - Purser steps 9–21: passkeys, durable devices and D20 recovery, a real clock, invitations, the HTTP tool, `status.get` lineage, object views, write IDs, requester pools (D23), HTTP outcomes, recoverable commands, `--advertise`, and real mail over SMTP.
>   - Bosun: reviewed and committed ChatGPT's slices 1–3, then added real mail, the Touch ID flow, Gemini through Purser, an agent loop with function calling, and easy mode.
>   - The first real agent runs found three timing bugs, all fixed with tests that fail without the fix ([Bosun report](Orchestrator/reports/agents.md)). Gemini 3.6 Flash often answered 503 "high demand"; agents now retry within their call budget.
> - **[Review 65](docs/reviews/65-purser-bosun-deep-review-2026-10-17.md) (Codex, 2026-10-17)** found five gateway bugs, reproduced by its [probe script](docs/reviews/65-purser-review-probes.py). Claude confirmed all five in the code, and none is fixed yet:
>   1. HTTP reconciliation resends without checking current authority, so a resend after revocation can cause the first effect (`_http_reconcile`).
>   2. The final check comes before HTTP connect and TLS, and before the SMTP dialogue, so authority can expire in between. The connect also runs under the broker lock.
>   3. Responses are redacted with the origin's *current* credential, so rotating it mid-flight exposes the old one (`_http_result`).
>   4. `finish()` truncates before redacting, so a credential prefix leaks at the size boundary.
>   5. The HTTP branch of `reconcile` doesn't recheck status after its unlocked wait, so two reconcilers settle one intent twice.
> - **Waiting on Matt:** a decision for finding 1. Proposed **D24**: a resend requires the original grant chain to be live now; otherwise the effect stays uncertain with its budget held, and only a status query or the operator settles it. The folder rename (`fourth-os` → `purser`) is whenever convenient. Note 44's reader cards are on the back burner.
> - **Next session:**
>   1. **Gateway step 22: the five fixes.** Do them in the order 4, 3, 5, 1 (after D24), 2. Fix 3 stores which credential each exchange used, so recovery after a restart redacts correctly. Fix 2 connects outside the lock, then takes the lock for the final check and the write, with a new pause point after connect; SMTP too. Each fix gets a vulnerable switch, and the probes become regression tests. Then planted bugs and three full runs.
>   2. **Bosun:**
>      - check that an assignment fits its grant's remaining lifetime (600 s grants against sequential model turns), and say so when it doesn't;
>      - bounded recovery of a paused analyst through `Workflow.replace`, keeping effect identity separate from attempt identity;
>      - then a task inspector.
>   3. **Later:** confined Bosun workers, then one typed connector with an SDK, then a frozen version for outside review (the review's order).
>   4. **SPEC §8 should gain the review's limits:**
>      - an allowed POST doesn't bound what its body causes;
>      - model calls disclose documents to the provider;
>      - the file store doesn't fsync.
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
