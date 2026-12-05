# Purser

**An authority gateway for AI agents.** Purser sits between agents and the tools that act for them. Each agent task gets explicit, bounded, expiring, revocable authority. The gateway performs every effect itself, so the authority holds when it's passed from agent to sub-agent to service, and every effect can be traced to whoever granted it.

A purser is a ship's officer who keeps the accounts and pays out only what's authorized. That's the job here.

**Bosun** (D21) is an agent orchestrator built on Purser as an ordinary, untrusted client, in [`Orchestrator/`](Orchestrator/README.md). Its first workload is a remote report (D22): two analyst agents, an assembler, and a sender, across two machines. [Note 64](archive/proposals/64-bosun-capabilities-and-purser-integration.md) records the original proposal; the shared [status register](STATUS.md) tracks current implementation and remaining integration.

## Continue here

> **Handoff — replace this block each session; don't append.**
>
> - **Decisions (2026-11-24):** [D33](docs/decisions.md#d33), the Purser portal, with [D33-C1](docs/decisions.md#d33-c1) (phone enrollment), [D33-C2](docs/decisions.md#d33-c2) (Web Push), [D33-C3](docs/decisions.md#d33-c3) (deciding and acting from the phone) and [D33-C4](docs/decisions.md#d33-c4) (the operator pane beside the portal). Tracked as W10 in [STATUS.md](STATUS.md).
> - **Source state (2026-11-24):** D33 is built: steps [47](gateway/reports/gateway-47-portal.md) (portal and sign-in), [48](gateway/reports/gateway-48-phone-enrollment.md) (enrollment by QR, confirmed on an enrolled device), [49](gateway/reports/gateway-49-push-notices.md) (Web Push notices, migration 13), [50](gateway/reports/gateway-50-phone-decisions.md) (decisions and actions from the phone) and [51](gateway/reports/gateway-51-operator-beside-portal.md) (operator views and portal sign-out in the pane). An [independent review of steps 40–51](gateway/reports/review-40-51-2026-11-24.md) (GitHub Copilot) found I1, fixed in [step 52](gateway/reports/gateway-52-push-delivery.md): a failed notice now stays due. The [real-iPhone trial](gateway/reports/w10-portal-trial-2026-11-24.md) passed enrollment, notice and approval. Schema **13**, wire protocol 1.
> - **Test environment:** `zbar-tools` is installed in WSL for the QR decode tests.
> - **New:** [step 53](gateway/reports/gateway-53-check.md) adds `purser-admin check`, a read-only setup check; run it before the live upgrade (W06).
> - **Golden path ([D34](docs/decisions.md#d34)):** [Bosun slice 10](Orchestrator/reports/slice-10.md) adds signed setup and renewal (`bosun.signed`). [Slice 11](Orchestrator/reports/slice-11.md) (2026-11-26) moves the analysts' model calls under a signed root to Purser's typed `gemini.generate`: one model, an 8192-token default ceiling, no raw endpoint. 381 Bosun tests; 17 of 17 planted bugs caught. Tests reach a stand-in Gemini through the test-only `gateway/testsupport/lab_origins.py`. [Slice 12](Orchestrator/reports/slice-12.md) (2026-12-02, [D34-C1](docs/decisions.md#d34-c1)) adds `python3 -m bosun.golden`: resumable, from a fresh install to one report and its one email, hermetic first (a loopback mailbox) and then `--real`, plus `--rehearse TAG` for the new [upgrade guide](gateway/service/UPGRADING.md). 405 Bosun tests; 19 of 20 planted bugs caught, a test added for the survivor. **Next, Matt's hands:** tag `v0.59.0` (at `e94f69c`) and `v0.59.1` (at the slice 12 commit), then run the VM steps in the slice 12 report.
> - **New (2026-12-05):** slice 12's VM run started on Matt's Hyper-V VM, Ubuntu **26.04** (systemd 259). It found two bugs: `bosun golden` wrote `init`'s answers with Bosun's `schema` field (fixed, `v0.60.1`), and step 59's Locker can't seal on systemd 256+. [Step 60](gateway/reports/gateway-60-linux-tpm-systemd-256.md) ([D35-C6](docs/decisions.md#d35-c6)) seals a user credential there, host key and TPM together, and checks every credential's key type includes the TPM. Two more golden fixes came out of the real run (`v0.60.2`). **The VM run passed** ([slice 12, VM results](Orchestrator/reports/slice-12.md#vm-results-2026-12-05)): hermetic, the upgrade rehearsal with a restore through the fence, and the real report (4 Gemini calls through Purser on `gemini-3.5-flash-lite`, one iCloud email approved on the iPhone). **Next, Matt's hands:** create and push `v0.60.0`, `v0.60.1` and `v0.60.2`.
> - [Step 59](gateway/reports/gateway-59-linux-tpm.md) adds the `linux-tpm` Locker ([D35-C5](docs/decisions.md#d35-c5)): plain Linux seals the data key with its TPM through `systemd-creds`, TPM only. **D35's gateway steps (54–59) are all built.** Its first real-TPM and real-systemd run is slice 12's VM run.
> - [Step 58](gateway/reports/gateway-58-upgrade.md) added `purser-admin upgrade TAG` and [RELEASES.md](RELEASES.md) ([D35-C4](docs/decisions.md#d35-c4)): check, snapshot, stop, checkout, start, check; a failed release puts the old code back, and a restore is only ever printed. `install.sh` adds the portal certificate's renewal timer. **Matt:** create and push `v0.58.0` (at `515dd5d`) and `v0.59.0` when ready.
> - [Step 57](gateway/reports/gateway-57-snapshot-restore.md) added `purser-admin snapshot` and `restore` ([D35-C3](docs/decisions.md#d35-c3)): a restore ends every grant and everything waiting from before it, and carries forward revocations made since. A `tpm` snapshot restores only on its own machine and state path.
> - [Step 56](gateway/reports/gateway-56-connect-agent.md) added "Connect an agent" in the portal ([D35-C2](docs/decisions.md#d35-c2)): one signed `invite_agent` gives a 10-minute, single-use, zero-operation invitation, shown once as JSON for `purser_agent.py enroll --invitation`; the agent then asks for its scope, signed separately.
> - [Step 55](gateway/reports/gateway-55-first-person.md) added `purser-admin person add`: a person's first passkey is made in the portal and becomes active only on the operator's yes to its fingerprint.
> - [Step 54](gateway/reports/gateway-54-init.md) added `purser-admin init`, a guided first configuration; `install.sh` runs it before the first start.
> - **Deployment ([D35](docs/decisions.md#d35), 2026-11-25):** `purser-admin init`, first-person onboarding in the portal, "Connect an agent", snapshot/restore with a fence, and `upgrade`, as gateway steps 54–58 (W11), plus step 59, a Linux TPM Locker backend ([D35-C1](docs/decisions.md#d35-c1)). The golden path now starts from a fresh install on a disposable VM (D35(7)); slice 12 follows steps 54–56 and 59. Slice 11 is independent.
> - **Next:** review I2 is accepted as D33-C5 (2026-11-26: a restart may repeat one generic notice; no change). The rest of W10 on the phone: decline, revocation, the pane, certificate renewal. Then the hardware session (W02), the outside human review (W09), and the live upgrade (W06). Matt has a domain available if internet-facing tests are ever wanted; that would amend D33(2).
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
