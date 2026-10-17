# Purser

**An authority gateway for AI agents.** Purser sits between agents and the tools that act for them. Each agent task gets explicit, bounded, expiring, revocable authority. The gateway performs every effect itself, so the authority holds when it's passed from agent to sub-agent to service, and every effect can be traced to whoever granted it.

A purser is a ship's officer who keeps the accounts and pays out only what's authorized. That's the job here.

**Bosun** (D21) is an agent orchestrator built on Purser as an ordinary, untrusted client, in [`Orchestrator/`](Orchestrator/README.md). Its first workload is a remote report (D22): two analyst agents, an assembler, and a sender, across two machines. Its plan is [note 64](docs/proposals/64-bosun-capabilities-and-purser-integration.md).

## Continue here

> **Handoff — replace this block each session; don't append.**
>
> - **State (2026-10-17):** Purser has 23 steps, 574 tests, and a vulnerable build for every protection. Bosun, an orchestrator built on it as an ordinary untrusted client, lives in [`Orchestrator/`](Orchestrator/README.md) (181 tests).
>   - **For real, end to end (2026-10-16):** two Gemini agents on two machines, neither holding the key. Matt approved the out-of-grant email with Touch ID, and it was delivered through iCloud.
>   - **One command per machine:** `python3 -m bosun.easy` (WSL), `sh ~/Documents/Purser/kit/start.sh` (Mac).
> - **Last session:**
>   - [Review 65](docs/reviews/65-purser-bosun-deep-review-2026-10-17.md) (Codex) found five gateway bugs. [Step 22](gateway/reports/gateway-22-review-65-fixes.md) fixed them; a resend needs live authority (**D24**).
>   - [Step 23](gateway/reports/gateway-23-deadlines-durability-sender.md):
>     - HTTP and mail have real phase deadlines, and `hello` reports `effect_seconds`;
>     - versions are synced before they're recorded;
>     - the mail adapter renders from the configured sender.
>   - ChatGPT delivered **Bosun slice 4** (`6dd7d40`): work sized to its grants, one automatic replacement of a paused analyst on a shared model allowance (unresolved effects block it), and a read-only inspector. Claude reviewed it: the design holds, and it passes 181 tests against the step 23 gateway.
> - **Follow-ups from the slice 4 review (Bosun, small):**
>   - read `hello`'s `effect_seconds` instead of hard-coding 90 s;
>   - the analyst estimate should count 2 × the HTTP timeout per call, since connect and reply each get one;
>   - the worker's 180 s effect wait now equals the gateway's 180 s bound and needs a margin.
> - **Slice 4's requests to Purser** (decisions for Matt):
>   - a lineage-scoped, read-only `handle.describe` for an ancestor (the inspector can't describe worker-bound handles);
>   - lineage-scoped enumeration of effects (it can only query known operation IDs).
> - **Waiting on Matt:**
>   - whether to adopt the leaner test policy: three runs only for concurrency and process tests, one full run otherwise, and parallel runs if `python3-pytest-xdist` is installed;
>   - the two requests above;
>   - the folder rename, whenever convenient.
> - **Next session:**
>   1. The Bosun follow-ups, here or by ChatGPT.
>   2. Then, following review 65: confined Bosun workers; one typed connector with a status and receipt contract, then an SDK; a frozen version for outside review.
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
