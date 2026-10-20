# Purser

**An authority gateway for AI agents.** Purser sits between agents and the tools that act for them. Each agent task gets explicit, bounded, expiring, revocable authority. The gateway performs every effect itself, so the authority holds when it's passed from agent to sub-agent to service, and every effect can be traced to whoever granted it.

A purser is a ship's officer who keeps the accounts and pays out only what's authorized. That's the job here.

**Bosun** (D21) is an agent orchestrator built on Purser as an ordinary, untrusted client, in [`Orchestrator/`](Orchestrator/README.md). Its first workload is a remote report (D22): two analyst agents, an assembler, and a sender, across two machines. Its plan is [note 64](docs/proposals/64-bosun-capabilities-and-purser-integration.md).

## Continue here

> **Handoff — replace this block each session; don't append.**
>
> - **State (2026-10-19):** Purser has 33 steps and 746 tests, with a vulnerable build for every protection. It runs as a standing service in Matt's WSL (systemd, `~/.purser/service`, port 8753, mail through iCloud with evidence). It settles uncertain effects every minute and checks its tools every 5 minutes. Bosun, its untrusted orchestrator client, lives in [`Orchestrator/`](Orchestrator/README.md) (339 tests); since slice 8 it can run against the service, on a schedule.
>   - **Real runs on the service (2026-10-19):**
>     - Claude Code acted through `purser_mcp` (`.mcp.json`) and mailed Matt a summary.
>     - The expense filer created one Stripe test-mode invoice item; an identical rerun did nothing more.
>     - Matt confirmed both mails and the item.
>   - **Operating it:**
>     - `purser-admin status`;
>     - `purser-admin watch` (live feed);
>     - `purser-admin pane`, on localhost: Activity, Grants, Effects, Approvals, Agents and Denials, plus settle now, open pairing, emergency stop, and revoke a session;
>     - `journalctl --user -u purser -f`.
> - **This session (2026-10-19), in order:**
>   - Bosun slice 6.
>   - Steps 25–26: mail evidence (D26) and the SDK (D27).
>   - D28 and step 27: the service.
>   - The slice 7 review.
>   - D29 and steps 28–29: real-API idempotency and MCP.
>   - Real runs with Claude Code and Stripe.
>   - Step 30, D28 phase 2: views, watch, and the pane.
>   - [Step 31](gateway/reports/gateway-31-settling-health-buttons.md), D28 phase 3: settling, health, and the pane's buttons.
>   - [Step 32](gateway/reports/gateway-32-pane-token.md): the pane's token moved from a cookie to a header. Using it showed cookies are shared across localhost ports.
>   - **D30** (the Locker and accounts) and [step 33](gateway/reports/gateway-33-migrations.md): versioned schema migrations, tested on databases saved by steps 24, 27 and 32.
>   - **Bosun slice 9** ([report](Orchestrator/reports/slice-9.md)), built by ChatGPT and approved: versioned migrations for Bosun's ledger, worker and channel databases and its JSON state, tested on state saved by slices 5, 7 and 8. Reviewed with 4 added tests.
>   - **Bosun slice 8** ([report](Orchestrator/reports/slice-8.md)), Bosun on the standing service, built by ChatGPT, reviewed and approved:
>     - operator setup through `purser-admin`, and a client-only coordinator;
>     - scheduled runs with a durable output reservation, and a systemd user timer;
>     - `easy --service`;
>     - 274 tests, isolated against step 32, plus 4 review tests for when outputs may be released.
> - **Live agents on the service:** `claude-notes` (root `g-1`, about 24 h from 15:00 on 10-19) and `filer` (root `g-3`, 2 h). Both are interim, operator-issued roots.
> - **Waiting on Matt:**
>   - A Windows forwarder for 8753, and pairing the Mac with the service (`purser-admin pair open matt`, or the pane's button), so approvals work on the service.
>   - Optional: `sudo loginctl enable-linger mryan`; `python3-pytest-xdist`; the folder rename; committing `.mcp.json`.
> - **Next session:**
>   1. **D30 steps 34–35, the Locker and the account registry, are handed to ChatGPT** ([brief](docs/purser-chatgpt-prompt-34.md)). It's the first gateway work outside Claude: the brief carries the invariants, the discipline, and the choices D30 left open. Claude stays out of `gateway/` until it's handed back, then reviews: isolated suite, the invariants, and independent planted bugs.
>   2. The real two-machine report on the service: `bosun.service_setup`, then `bosun.easy --service ~/.purser/service`, with the 8753 forwarder and the Mac paired.
>   2. D28 phase 4: person-signed root grants (D28's caps: 7 days, fresh approval to renew), "the bridge" person pane on the Mac, and notifications; `issue_root` refused in service mode.
>   3. Then a frozen version for outside review.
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
