# Current project status

Updated **2026-12-02**, through gateway step 59 and Bosun slice 12 (built in WSL; its VM run is still to come).
The previous documentation reconciliation recorded source checkpoint `64416eb`.
This is the shared current-status register for Purser and Bosun. It records
repository evidence; it is not a live-service health check.

## Where to find the authoritative record

| Question | Record |
|---|---|
| What did Matt decide? | [Decision log](docs/decisions.md); dated choices and explicit amendments |
| What does the system promise, and where are its limits? | [SPEC.md](SPEC.md) |
| What do clients and stored formats mean? | [Gateway protocol](gateway/protocol.md), [Bosun protocol](Orchestrator/protocol.md) |
| What is implemented, reviewed, demonstrated or deployed now? | This file, with links to evidence |
| What happened in a particular step? | Dated [gateway reports](gateway/README.md#status) and [Bosun reports](Orchestrator/README.md#files-and-evidence) |
| How should contributors work? | [AGENTS.md](AGENTS.md) |

Decisions and implementation are separate. An accepted decision can have work
remaining. Tests do not establish independent review, hardware behavior or live
deployment. A recommendation in a report is not a decision by Matt.

## Implementation and verification

| Area | Implemented and tested | Independent review | Hardware / real-service evidence | Deployment knowledge |
|---|---|---|---|---|
| Purser foundation, SDK, MCP and panes | Gateway steps through 33; evidence in [SPEC §7](SPEC.md#7-evidence) | Earlier reviews/red-team evidence have their own scopes; they do not cover steps 34–39 | Real Mac Touch ID, iCloud mail, Gemini, [MCP with Claude Code](gateway/reports/gateway-29-mcp.md), [Stripe test-mode filing](gateway/reports/gateway-28-stripe-window.md), and [pane sign-in](gateway/reports/gateway-32-pane-token.md) are recorded | A live service has been used. Its current build, schema and configuration were not inspected for this register |
| Locker and accounts, steps 34–35 | Encrypted/versioned credentials, account ownership/policies/shared budgets; gateway schema advanced to 4 | [Claude review 2026-10-21](gateway/reports/review-34-39-claude-2026-10-21.md): approved with findings; F1, F3–F8 resolved in step 40, F2 open | [Actual TPM round trip from WSL](gateway/reports/gateway-34-locker.md); provider/account tests use synthetic state | No live upgrade performed in steps 34–38 |
| The portal, steps 47–51 (D33, D33-C1–C4) | HTTPS person view with origin-bound passkey sign-in and sessions; read-only; phone enrollment by QR link, pending until confirmed by fingerprint; generic encrypted Web Push notices; signed decisions and actions from the phone; operator views and sign-out beside it; schema 13 ([47](gateway/reports/gateway-47-portal.md), [48](gateway/reports/gateway-48-phone-enrollment.md), [49](gateway/reports/gateway-49-push-notices.md), [50](gateway/reports/gateway-50-phone-decisions.md), [51](gateway/reports/gateway-51-operator-beside-portal.md)) | Independent source review [2026-11-24](gateway/reports/review-40-51-2026-11-24.md) found I1, failed push delivery advances deduplication and can lose a waiting/recovery notice (fixed in [step 52](gateway/reports/gateway-52-push-delivery.md)); I2–I4 are low-severity design risks; I2 (restart may repeat one notice) accepted by Matt as [D33-C5](docs/decisions.md#d33-c5), 2026-11-26 (Claude wrote the steps) | [Real-device trial 2026-11-24](gateway/reports/w10-portal-trial-2026-11-24.md): iPhone (iOS 27.2.1) enrollment and confirmation, near-instant Apple Web Push and a passkey approval on a disposable service with a Tailscale certificate; decline, revocation, pane and renewal not yet reported | Not configured on the live service |
| Signed roots and person-account management, steps 36–37 | Exact signed requests, atomic issuance/activation, durable cutover, audited emergency stops; gateway schema **6** | Claude reviewed 2026-10-21 (W01); findings open | Software passkeys and disposable services; new signed-mode flow not demonstrated on real devices | Live caps, account adoption and cutover not performed in these steps |
| Device notices and PC passkeys, step 38 | Background monitoring, loopback-page protections and browser local/phone chooser | Claude reviewed 2026-10-21 (W01); findings open | Software passkeys, captured native adapter and JavaScript probe; Windows Hello, PC/iPhone QR and visible Mac notification delivery remain unverified | No PC enrolled or helper autostart installed by this step |
| Explicit SDK/MCP client onboarding, step 39 | Exact scope request/status/adopt, durable private per-task bindings, zero-operation invitations | Claude reviewed 2026-10-21 (W01); findings open | Software passkeys, real stdio process, independent synthetic-provider/SQLite evidence; native Windows state behavior not exercised | No live setup, enrollment or cutover performed |
| Review fixes and document ownership, steps 40–41 | Step 40: W01 findings F3–F8. Step 41 (D31): owners, owner-signed revocable shares with re-share permission, per-root basis rechecked at every use; gateway schema **7** | Covered by the [independent review of steps 40–51](gateway/reports/review-40-51-2026-11-24.md) (GitHub Copilot); also Claude's [self-review of 40–45](gateway/reports/review-40-45-claude-2026-11-20.md), whose R1 was fixed in step 46 | In-process and disposable signed-mode service with the device helper's software passkey; page controls not run in a browser | No live upgrade; `doc own --owner matt` not run on the live service |
| Recipient/endpoint envelopes, steps 42 and 46 | D31(4)/D31-C1: per-person envelopes, exact-domain patterns, public providers only when named, recheck at every use (including before an HTTP reconciliation resend, [step 46](gateway/reports/gateway-46-reconcile-envelope.md)), no envelope means none; gateway schema **8** | Covered by the [independent review of steps 40–51](gateway/reports/review-40-51-2026-11-24.md) (GitHub Copilot); also Claude's [self-review of 40–45](gateway/reports/review-40-45-claude-2026-11-20.md), whose R1 was fixed in step 46 | In-process and disposable signed-mode service processes; no real devices | No live upgrade; no envelope configured on the live service |
| Journal time, admission limits and read budgets, step 43 | D32-C1: indexed journal with elapsed/UTC time, limits on depth, pending approvals and root requests, and connections; optional shared read budgets; gateway schema **10** | Covered by the [independent review of steps 40–51](gateway/reports/review-40-51-2026-11-24.md) (GitHub Copilot); also Claude's [self-review of 40–45](gateway/reports/review-40-45-claude-2026-11-20.md), whose R1 was fixed in step 46 | In-process and a real service over TLS; no real devices | No live upgrade; live `limits` not configured (defaults apply) |
| Typed HTTP operations and spend pools, step 44 | D32-C2: Stripe invoice items and Gemini calls built from checked fields; per-currency spend pools; typed-only under signed roots; SDK and MCP support; gateway schema **11** | Covered by the [independent review of steps 40–51](gateway/reports/review-40-51-2026-11-24.md) (GitHub Copilot); also Claude's [self-review of 40–45](gateway/reports/review-40-45-claude-2026-11-20.md), whose R1 was fixed in step 46 | Lab web service standing in for Stripe and Gemini; not run against either | No live upgrade |
| Mapped directories and GitHub operations, step 45 | D32-C3: owned documents from a real directory, link-safe access, outside edits as versions, checked atomic writes with crash attribution; GitHub issue/comment/pull-request operations; `purser-admin mount`; gateway schema **12** | Covered by the [independent review of steps 40–51](gateway/reports/review-40-51-2026-11-24.md) (GitHub Copilot); also Claude's [self-review of 40–45](gateway/reports/review-40-45-claude-2026-11-20.md), whose R1 was fixed in step 46 | Real files on WSL ext4; lab web service for GitHub | No live upgrade; no directory mapped on the live service |
| Gateway follow-ups and deployment, steps 52–59 (review I1, D35) | [52](gateway/reports/gateway-52-push-delivery.md): a failed notice stays due (fixes I1); [53](gateway/reports/gateway-53-check.md): read-only `purser-admin check`; [54](gateway/reports/gateway-54-init.md): guided `purser-admin init`, run by `install.sh` before first start; [55](gateway/reports/gateway-55-first-person.md): `purser-admin person add`, a person's first passkey made in the portal and active only on the operator's yes to its fingerprint; [56](gateway/reports/gateway-56-connect-agent.md): "Connect an agent" in the portal, one signed `invite_agent` making a zero-operation invitation under a derive-only root that ends with it ([D35-C2](docs/decisions.md#d35-c2)); [57](gateway/reports/gateway-57-snapshot-restore.md): `purser-admin snapshot` and `restore` behind a fence that ends every grant from before and carries later revocations forward ([D35-C3](docs/decisions.md#d35-c3)); [58](gateway/reports/gateway-58-upgrade.md): `purser-admin upgrade TAG` to an annotated release listed in [RELEASES.md](RELEASES.md), and the portal certificate's renewal timer ([D35-C4](docs/decisions.md#d35-c4)); [59](gateway/reports/gateway-59-linux-tpm.md): the `linux-tpm` Locker through `systemd-creds`, TPM only ([D35-C5](docs/decisions.md#d35-c5)); [60](gateway/reports/gateway-60-linux-tpm-systemd-256.md): the same on systemd 256+ (Ubuntu 26.04) as a user credential, key type checked ([D35-C6](docs/decisions.md#d35-c6)); no schema change (still **13**) | Not independently reviewed (Claude wrote these steps) | Model and process tests with software passkeys and fake system tools (including stand-ins for `systemctl` and `systemd-creds`); not run on a real phone, a real Linux TPM or a fresh machine | Not run on the live service or under real systemd; no release tag exists yet (Matt makes them) |
| Bosun, through slice 12 | Confined local workers, remote report workflow, metrics, scheduling, durable reservations and versioned state; signed setup and renewal (`bosun.signed`, [slice 10](Orchestrator/reports/slice-10.md), D34); typed Gemini under signed roots ([slice 11](Orchestrator/reports/slice-11.md)); `bosun golden` from a fresh install, its hermetic mailbox, and the upgrade rehearsal ([slice 12](Orchestrator/reports/slice-12.md), D34-C1) | Claude approved slices 7–9; [slice 9 review](Orchestrator/reports/slice-9.md#review-claude-2026-10-19) added regression coverage; slices 10–12 not independently reviewed | [Earlier two-machine Gemini/report/Touch ID/iCloud run](Orchestrator/reports/agents.md); standing-service scheduled variant remains to be demonstrated | No timer, live state migration or standing-service setup performed by slices 8–9 |

W01's earlier source-review batch covers commits `8e1befe`, `e014651`, `c421792`,
`cc53218` and `64416eb` (range `5cbc75f..64416eb`). This documentation
reconciliation is a separate change and does not mark that review complete.
[Step 39](gateway/reports/gateway-39-client-onboarding.md) is in the same scope; the
[2026-10-21 Claude review](gateway/reports/review-34-39-claude-2026-10-21.md) covers `5cbc75f..fe13488`.

Latest gateway validation is recorded in [step 60](gateway/reports/gateway-60-linux-tpm-systemd-256.md#result)
(on the Hyper-V VM, Ubuntu 26.04): **1,600 gateway tests pass**, the four flake-prone process files three
consecutive times, and **12 of 12 planted bugs caught**; three tests fail there before and after the step
(they assume WSL without a TPM, or older cryptography). [Step 59](gateway/reports/gateway-59-linux-tpm.md#result):
1,594 tests in WSL. Latest Bosun validation is in [slice 12](Orchestrator/reports/slice-12.md):
**405 Bosun tests** and **19 of 20 planted bugs caught**, with a test added for the survivor ([slice 11](Orchestrator/reports/slice-11.md): 17 of 17); [slice 10](Orchestrator/reports/slice-10.md)
ran the signed and standing-service tests (43) three consecutive times. Review/hardware/live rollout remain separate.
Earlier [step 38](gateway/reports/gateway-38-device-notices.md#result) records the
JavaScript chooser probe and its hardware limits. The documentation-only
[reconciliation](gateway/reports/docs-reconciliation-2026-10-21.md) retains its own
dated validation; none of these runs establishes live deployment.

Bosun's three SQLite store kinds use `user_version=1`; its durable JSON contracts
use schema 1. Gateway storage schema 13 is separate from wire protocol 1 and
negotiated features. No client should infer wire compatibility from a database
schema number.

## Outstanding work and choices

IDs below identify work, not policy decisions. Owners name the component or person
responsible for the next step; they do not dispatch another agent or authorize a
live action. Priority describes the current recommendation, not a newly approved
roadmap. Matt remains the sole decision-maker.

| ID | Work / current state | Next owner | Evidence needed to close |
|---|---|---|---|
| W01 | **Reviewed; F2 implemented:** gateway steps 34–39; [Claude review 2026-10-21](gateway/reports/review-34-39-claude-2026-10-21.md). [Step 40](gateway/reports/gateway-40-review-fixes.md) fixed F3–F8; F1 became [D28-C2](docs/decisions.md#d28-c2), F4 [D30-C2](docs/decisions.md#d30-c2). F2 became [D31](docs/decisions.md#d31): document ownership done in [step 41](gateway/reports/gateway-41-object-ownership.md); the recipient/endpoint envelope D31(4) followed in [step 42](gateway/reports/gateway-42-envelopes.md). Steps 40–45 have a [self-review 2026-11-20](gateway/reports/review-40-45-claude-2026-11-20.md) (same model as the author, so not independent); its R1, an HTTP reconciliation resend that ignored a tightened envelope, is fixed in [step 46](gateway/reports/gateway-46-reconcile-envelope.md); R2–R9 are low severity, to schedule with W06. An independent review is still needed | Matt (choose reviewer) | A dated review scoped to the commits, with findings resolved or explicitly accepted; separate from the outside human review below |
| W02 | **Pending hardware checks:** PC local passkey (Windows Hello shown working with the helper in the [W10 trial](gateway/reports/w10-portal-trial-2026-11-24.md)), PC/iPhone browser QR and visible Mac notices; device/provider choice remains Matt's | Matt + device helper | A recorded disposable-service enrollment/approval/revocation smoke test and visible generic notice; see [step 38 limits](gateway/reports/gateway-38-device-notices.md#limits) |
| W03 | **Implemented/tested, reviewed with W01 (F7 fixed in step 40):** [step 39](gateway/reports/gateway-39-client-onboarding.md), request/status/adopt tools, durable retry bindings and zero-operation invitations | Gateway SDK/MCP | Synthetic-device/stdio/provider evidence covers adoption, reconnect, held work and revocation. Review remains W01; native hardware/live rollout W02/W06. Initial enrollment reply recovery remains X02 |
| W04 | **Open:** Locker recovery and key rewrapping; same-machine backup and rollback now exist ([step 57](gateway/reports/gateway-57-snapshot-restore.md), D35-C3) | Matt (policy), gateway Locker (implementation) | Agreed recovery semantics and verified recovery/rotation without reviving authority or exposing keys; [current limits](gateway/reports/gateway-34-locker.md#limits) |
| W05 | **Signed setup and renewal ([Bosun slice 10](Orchestrator/reports/slice-10.md), D34), typed Gemini ([slice 11](Orchestrator/reports/slice-11.md)) and `bosun golden` ([slice 12](Orchestrator/reports/slice-12.md), D34-C1) implemented and tested in WSL;** the fresh-VM run of `bosun golden` ([D35(7)](docs/decisions.md#d35)) and a scheduled two-machine demonstration remain | Bosun, building on step 39 | Coordinator obtains fresh finite authority through the signed flow; completed scheduled run and interrupted/held run retain their IDs and reservations. Earlier manual demo is not proof of this path |
| W06 | **Pending deliberate rollout, after steps 57–58 ([D35](docs/decisions.md#d35)):** live upgrade, credential import/adoption, configured caps, document owners (`doc own --owner matt`, step 41) and device enrollment; run `purser-admin check` ([step 53](gateway/reports/gateway-53-check.md)) before and after | Matt / operator | Explicit chosen configuration (including each person's envelope, step 42) and a recorded upgrade/smoke test. Do not infer installation state from repository commits or inspect live/private files during tests |
| W07 | **Open design work:** OAuth for mail or other accounts | Matt (scope), gateway accounts/Locker | Accepted provider/consent/token-lifecycle design before implementation; encrypted credential storage alone does not implement OAuth |
| W08 | **Open research/operations:** trusted time/display, offline recovery notice, certificate lifecycle (the portal certificate now renews on a timer, [step 58](gateway/reports/gateway-58-upgrade.md); the gateway's own self-signed certificate does not) and remote-code attestation | Matt (priorities), relevant components | Evidence for each specific claim; [SPEC §§8–9](SPEC.md#8-known-limits) remains the limits record |
| W09 | **Pending outside human security review** | Matt | A dated human review with explicit scope and disposition of findings; model/Claude review does not close this item |
| W10 | **Steps 47–51 built; [real-device trial 2026-11-24](gateway/reports/w10-portal-trial-2026-11-24.md) passed enrollment, notice and approval on an iPhone (two UX fixes followed); decline, revocation, the pane and renewal remain:** the Purser portal, [D33](docs/decisions.md#d33): HTTPS person view over Tailscale, QR phone enrollment via the D20 add-device action, Web Push notices, mobile approval cards, operator tab under D28(4). Per-step design choices still to be proposed | Gateway (implementation), Matt (Tailscale setup, sub-choices) | Each step tested with its vulnerable-build switches; a recorded iPhone enrollment, push notice and passkey approval against a disposable service |
| W11 | **Steps 54–59 built ([`purser-admin init`](gateway/reports/gateway-54-init.md), [first person in the portal](gateway/reports/gateway-55-first-person.md), [connect an agent](gateway/reports/gateway-56-connect-agent.md), [snapshot and restore](gateway/reports/gateway-57-snapshot-restore.md), [upgrade](gateway/reports/gateway-58-upgrade.md), [Linux TPM Locker](gateway/reports/gateway-59-linux-tpm.md)); the gateway side is built, `bosun golden` ([slice 12](Orchestrator/reports/slice-12.md)) and the [upgrade guide](gateway/service/UPGRADING.md) are built, and their run on the fresh VM is the evidence that remains:** deployment, initial configuration and onboarding, [D35](docs/decisions.md#d35). Gateway steps 54 (`purser-admin init`), 55 (first-person onboarding in the portal by a one-time operator code), 56 ("Connect an agent" in the portal), 57 (snapshot and restore with a fence; part of W04) 58 (`purser-admin upgrade`, release tags, certificate timer; X07 and part of W08) and 59 (a Linux TPM Locker backend, [D35-C1](docs/decisions.md#d35-c1), before slice 12) | Gateway (implementation), Matt (the disposable VM, TPM device access) | Each step tested with its vulnerable-build switches; `bosun golden` passing from a fresh install on a disposable Ubuntu 24.04 machine; a restore that revives no revoked authority |

## Bosun ↔ Purser integration requests

These entries reconcile existing requests; none grants Bosun operator access.
Requests for a new gateway contract remain proposals until Matt accepts them.

| ID | Request and source | Current disposition | Next owner / closure evidence |
|---|---|---|---|
| X08 | Typed operations for model calls (step 44): signed roots can't grant raw HTTP to Gemini's `generateContent`, so Bosun's analysts need `gemini.generate` via `op.call` before signed-mode use | New; raised by step 44 | Bosun; analysts call `gemini.generate` when `typed_operations` is advertised, keeping raw HTTP for interim roots |
| X01 | Finite signed root requests and renewal ([slice 8](Orchestrator/reports/slice-8.md#requests-to-purser)) | Gateway capability implemented in [step 36](gateway/reports/gateway-36-signed-roots.md); **Bosun side implemented in [slice 10](Orchestrator/reports/slice-10.md)**: `bosun.signed` admits by zero-operation invitation, requests the exact scope, adopts only an exact approval, and renews 24 hours before expiry between runs. Interim `service_setup` is unchanged | Bosun, using step 39's completed client pattern; test signed setup/renewal without operator issuance |
| X02 | Recoverable provisioning and lost enrollment reply ([slice 8](Orchestrator/reports/slice-8.md#requests-to-purser)) | Interim setup pauses after ambiguous mutations. Signed issuance alone does not prove recovery of Bosun's whole provisioning flow | Gateway client/Bosun; tests for each lost reply with stable identity and no duplicate root/work |
| X03 | Optional signed local Unix-socket listener ([slice 6](Orchestrator/reports/slice-6.md#requests-to-purser)) | Open simplification proposal; existing confined dialer works | Matt decides whether to prioritize; gateway transport/Bosun confinement tests if adopted |
| X04 | Lineage-scoped run export ([slice 8](Orchestrator/reports/slice-8.md#requests-to-purser)) | `handle.tree`/`effects.list` exist; Bosun metrics/run metadata remain local. No new shared pane/export contract accepted here | Matt + both components; agreed versioned export and access tests |
| X05 | Scoped mail-evidence lookup and advertised configuration ([slice 7](Orchestrator/reports/slice-7.md#requests-to-purser)) | Open; operator reconciliation remains separate; Bosun uses explicit unknown/unavailable labels | Gateway; lineage-scoped lookup with no resend and credential-free capability metadata |
| X06 | Durable gateway timestamps/source semantics and read accounting ([slice 7](Orchestrator/reports/slice-7.md#requests-to-purser)) | **Gateway part implemented in [step 43](gateway/reports/gateway-43-hardening.md):** journal entries carry elapsed time with certainty and host UTC; `reads_left` reports read budgets. Bosun has not consumed them | Bosun; consume `at` and `reads_left` where advertised (`journal_time`, `read_budgets`) |
| X07 | Wire/export compatibility and upgrade policy ([slice 9](Orchestrator/reports/slice-9.md#requests-to-purser)) | **Gateway policy documented in [RELEASES.md](RELEASES.md) ([step 58](gateway/reports/gateway-58-upgrade.md), D35-C4):** protocol 1 throughout `v0.x`, newer storage refuses to start, upgrades only forward, rollback is a restore; refusal tests across tagged releases. Bosun's own state/export compatibility remains | Gateway/Bosun; documented compatibility and refusal tests across supported releases; storage schema stays separate |

## Proposal disposition

The [2026-10-21 review](docs/proposals/README.md) accounts for all 38 proposal
packets: 23 filed in the archive and 15 retained with a suitability assessment.
This is document organization, not new policy or acceptance of deferred work.
Locker recovery/backup and service upgrade compatibility map to W04/W06/X07;
Bosun signed-service integration remains W05. Mixed historical notes retain
their unimplemented/unaccepted extensions explicitly. The [filing report](gateway/reports/proposal-review-2026-10-21.md) records preservation and link checks.

## Maintaining this register

- Update the affected row when implementation, review, hardware evidence or
  deployment changes; link a dated report or commit that supports the change.
- Record Matt's new choices in the decision log first. Keep original decisions
  and dates; append amendments and state what they supersede. Existing clarifications
  have stable IDs (for example [D30-C1](docs/decisions.md#d30-c1)); the
  [decision log](docs/decisions.md) lists them all.
- Keep the README handoff short: active work, next action and links here. Do not
  maintain competing current totals in contributor instructions or design indexes.
- Keep dated reports and their original test counts intact. Close work/request
  rows with evidence, or explicitly mark them deferred/superseded; do not silently
  delete them or treat recommendations as authorization.
