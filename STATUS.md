# Current project status

Reconciled **2026-10-21**, against source commit `64416eb` (gateway step 38).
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
| Purser foundation, SDK, MCP and panes | Gateway steps through 33; evidence in [SPEC §7](SPEC.md#7-evidence) | Earlier reviews/red-team evidence have their own scopes; they do not cover steps 34–38 | Real Mac Touch ID, iCloud mail, Gemini, [MCP with Claude Code](gateway/reports/gateway-29-mcp.md), [Stripe test-mode filing](gateway/reports/gateway-28-stripe-window.md), and [pane sign-in](gateway/reports/gateway-32-pane-token.md) are recorded | A live service has been used. Its current build, schema and configuration were not inspected for this register |
| Locker and accounts, steps 34–35 | Encrypted/versioned credentials, account ownership/policies/shared budgets; gateway schema advanced to 4 | Claude review pending for this session | [Actual TPM round trip from WSL](gateway/reports/gateway-34-locker.md); provider/account tests use synthetic state | No live upgrade performed in steps 34–38 |
| Signed roots and person-account management, steps 36–37 | Exact signed requests, atomic issuance/activation, durable cutover, audited emergency stops; gateway schema **6** | Claude review pending | Software passkeys and disposable services; new signed-mode flow not demonstrated on real devices | Live caps, account adoption and cutover not performed in these steps |
| Device notices and PC passkeys, step 38 | Background monitoring, loopback-page protections and browser local/phone chooser | Claude review pending | Software passkeys, captured native adapter and JavaScript probe; Windows Hello, PC/iPhone QR and visible Mac notification delivery remain unverified | No PC enrolled or helper autostart installed by this step |
| Bosun, through slice 9 | Confined local workers, remote report workflow, metrics, scheduling, durable reservations and versioned state | Claude approved slices 7–9; [slice 9 review](Orchestrator/reports/slice-9.md#review-claude-2026-10-19) added regression coverage | [Earlier two-machine Gemini/report/Touch ID/iCloud run](Orchestrator/reports/agents.md); standing-service scheduled variant remains to be demonstrated | No timer, live state migration or standing-service setup performed by slices 8–9 |

W01's pending source review covers commits `8e1befe`, `e014651`, `c421792`,
`cc53218` and `64416eb` (range `5cbc75f..64416eb`). This documentation
reconciliation is a separate change and does not mark that review complete.

Latest recorded common-source validation is [step 38](gateway/reports/gateway-38-device-notices.md#result):
**964 gateway tests**, **304 process tests three consecutive times**, **339 Bosun
tests**, an independent JavaScript probe, and **19 caught planted bugs** after
clean baselines. These are dated results, not a claim that tests were rerun whenever
this file is read. A documentation-only reconciliation has its own
[validation record](gateway/reports/docs-reconciliation-2026-10-21.md).

Bosun's three SQLite store kinds use `user_version=1`; its durable JSON contracts
use schema 1. Gateway storage schema 6 is separate from wire protocol 1 and
negotiated features. No client should infer wire compatibility from a database
schema number.

## Outstanding work and choices

IDs below identify work, not policy decisions. Owners name the component or person
responsible for the next step; they do not dispatch another agent or authorize a
live action. Priority describes the current recommendation, not a newly approved
roadmap. Matt remains the sole decision-maker.

| ID | Work / current state | Next owner | Evidence needed to close |
|---|---|---|---|
| W01 | **Pending review:** gateway steps 34–38; Matt requested Claude review after this session | Matt / Claude review | A dated review scoped to the commits, with findings resolved or explicitly accepted; separate from the outside human review below |
| W02 | **Pending hardware checks:** PC local passkey, PC/iPhone browser QR and visible Mac notices; device/provider choice remains Matt's | Matt + device helper | A recorded disposable-service enrollment/approval/revocation smoke test and visible generic notice; see [step 38 limits](gateway/reports/gateway-38-device-notices.md#limits) |
| W03 | **Recommended next coding slice:** explicit MCP/client access request, status and adoption flow | Gateway SDK/MCP | Exact person-signed scope, safe reconnect/recovery and revocation demonstrated through a client; preserve handle/key boundaries; detailed client UX still to be specified |
| W04 | **Open:** Locker recovery, backup and key rewrapping | Matt (policy), gateway Locker (implementation) | Agreed recovery semantics and verified recovery/rotation without reviving authority or exposing keys; [current limits](gateway/reports/gateway-34-locker.md#limits) |
| W05 | **Partly implemented:** Bosun standing-service scheduling exists; signed-root adoption/renewal and scheduled two-machine demonstration remain | Bosun, following W03 | Coordinator obtains fresh finite authority through the signed flow; completed scheduled run and interrupted/held run retain their IDs and reservations. Earlier manual demo is not proof of this path |
| W06 | **Pending deliberate rollout:** live upgrade, credential import/adoption, configured caps and device enrollment | Matt / operator | Explicit chosen configuration and a recorded upgrade/smoke test. Do not infer installation state from repository commits or inspect live/private files during tests |
| W07 | **Open design work:** OAuth for mail or other accounts | Matt (scope), gateway accounts/Locker | Accepted provider/consent/token-lifecycle design before implementation; encrypted credential storage alone does not implement OAuth |
| W08 | **Open research/operations:** trusted time/display, offline recovery notice, certificate lifecycle and remote-code attestation | Matt (priorities), relevant components | Evidence for each specific claim; [SPEC §§8–9](SPEC.md#8-known-limits) remains the limits record |
| W09 | **Pending outside human security review** | Matt | A dated human review with explicit scope and disposition of findings; model/Claude review does not close this item |

## Bosun ↔ Purser integration requests

These entries reconcile existing requests; none grants Bosun operator access.
Requests for a new gateway contract remain proposals until Matt accepts them.

| ID | Request and source | Current disposition | Next owner / closure evidence |
|---|---|---|---|
| X01 | Finite signed root requests and renewal ([slice 8](Orchestrator/reports/slice-8.md#requests-to-purser)) | Gateway capability implemented in [step 36](gateway/reports/gateway-36-signed-roots.md); Bosun adoption outstanding (W05). Current `service_setup` still uses interim operator issuance, which signed-mode cutover refuses | Bosun after client onboarding; test signed setup/renewal without operator issuance |
| X02 | Recoverable provisioning and lost enrollment reply ([slice 8](Orchestrator/reports/slice-8.md#requests-to-purser)) | Interim setup pauses after ambiguous mutations. Signed issuance alone does not prove recovery of Bosun's whole provisioning flow | Gateway client/Bosun; tests for each lost reply with stable identity and no duplicate root/work |
| X03 | Optional signed local Unix-socket listener ([slice 6](Orchestrator/reports/slice-6.md#requests-to-purser)) | Open simplification proposal; existing confined dialer works | Matt decides whether to prioritize; gateway transport/Bosun confinement tests if adopted |
| X04 | Lineage-scoped run export ([slice 8](Orchestrator/reports/slice-8.md#requests-to-purser)) | `handle.tree`/`effects.list` exist; Bosun metrics/run metadata remain local. No new shared pane/export contract accepted here | Matt + both components; agreed versioned export and access tests |
| X05 | Scoped mail-evidence lookup and advertised configuration ([slice 7](Orchestrator/reports/slice-7.md#requests-to-purser)) | Open; operator reconciliation remains separate; Bosun uses explicit unknown/unavailable labels | Gateway; lineage-scoped lookup with no resend and credential-free capability metadata |
| X06 | Durable gateway timestamps/source semantics and read accounting ([slice 7](Orchestrator/reports/slice-7.md#requests-to-purser)) | Open; Bosun reports host observations and partial/unavailable usage rather than inventing exact service totals | Gateway; explicit clock/uncertainty and scoped accounting contracts, then Bosun consumption |
| X07 | Wire/export compatibility and upgrade policy ([slice 9](Orchestrator/reports/slice-9.md#requests-to-purser)) | Protocol 1/features and storage-version refusal exist; a consolidated supported upgrade/rollback policy remains open | Gateway/Bosun; documented compatibility and refusal tests across supported releases; storage schema stays separate |

## Maintaining this register

- Update the affected row when implementation, review, hardware evidence or
  deployment changes; link a dated report or commit that supports the change.
- Record Matt's new choices in the decision log first. Keep original decisions
  and dates; append amendments and state what they supersede. Existing clarifications
  have stable IDs [D30-C1](docs/decisions.md#d30-c1),
  [D28-C1](docs/decisions.md#d28-c1) and
  [D28-D30-C1](docs/decisions.md#d28-d30-c1).
- Keep the README handoff short: active work, next action and links here. Do not
  maintain competing current totals in contributor instructions or design indexes.
- Keep dated reports and their original test counts intact. Close work/request
  rows with evidence, or explicitly mark them deferred/superseded; do not silently
  delete them or treat recommendations as authorization.
