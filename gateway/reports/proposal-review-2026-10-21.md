# Proposal review and archive filing

2026-10-21. Follows gateway step 39 (`fe13488`) and Bosun slice 9.
Matt requested that implemented/planned proposals move to the archive and the
remainder be assessed against the current project direction. This is document
organization and assessment; runtime behavior, schema and protocol are unchanged.

## What changed

- Reviewed all **38 numbered proposal documents** against dated decisions,
  accepted working-spec batches, SPEC, STATUS, code and implementation reports.
- Filed **23** in `archive/proposals/`: accepted/adopted contracts, the historical
  Bosun foundation, the decided service plan and the superseded naming shortlist.
  Added an index and a dated banner stating the basis and unimplemented limits.
- Retained **15** in `docs/proposals/`, each with a dated suitability pointer.
  The [review](../../docs/proposals/README.md) assesses every retained packet and
  maps applicable work to existing W/X entries, without creating new decisions.
- Kept original prose, note numbers, dates and status headers. Repaired relative
  links inside moved notes and all incoming tracked Markdown references.
  Historical reports, SPEC and decisions receive link-target repairs only.
- Updated root handoff/status and contributor/design/archive indexes to explain
  the filing. No historical test count or decision text was rewritten.

## Findings and recommendation

The closest fit is **Locker recovery and tested backup** (notes 22/26, W04),
followed by a **supported service upgrade/rollback contract** (25, W06/X07).
These still require Matt's scoped policy choices. The already accepted Bosun
signed-service integration remains W05/X01, with review/hardware work W01/W02.
Human-flow and reader-card notes 29/30/44 can inform that actual workflow.

Whole-machine ownership, app installation, console/hibernate sessions and
persistent private-output domains remain deferred. Their narrower principles
can be useful without importing an OS roadmap into a tool gateway.

Mixed cases remain explicit. D9 did not accept a retained-copy mechanism.
D21/D22 selected Bosun's name and first workload; they did not accept note 64's
gateway workflow validator, commissioning manifest, assignment mailbox or
cross-funding workflow slots. Archiving that foundation does not schedule those
extensions. D28's service plan still has hardware, Bosun adoption and rollout
work; its original phase/step numbers are historical.

## Validation

- **146 Markdown files / 822 local links and anchors** audited
  repository-wide; all resolve. LF, table columns and `git diff --check` pass.
- All 38 proposal documents are accounted for exactly once. Their content equals
  the saved baseline after only mechanical link rewriting and the dated banner.
  The 23 link-only repairs outside proposal/index prose preserve every other byte
  of text, including decisions, SPEC, historical reviews and step reports.
- All **202 runtime/test source fingerprints** match the just-verified step-39
  build. Its final runs completed immediately before this filing: **1,019 gateway
  tests**, **314 process tests three consecutive times**, **339 Bosun tests**.
  Those runs are recorded in [step 39](gateway-39-client-onboarding.md#result).
  They cover this unchanged runtime baseline; no redundant suite was started for
  Markdown moves. No new protection/risky runtime line requires a planted bug.
- Ignored audit evidence: `gateway/.runtime/archive_proposals.py`,
  `proposal-filing-manifest.json`, `audit_proposals.py` and
  `proposal-audit-results.json`. The manifest saves originals for preservation
  checks; the audit also verifies exact archive/retained membership and hashes.

## Limits and next work

This is a maintained review, not an automatic design inventory. Suitability
recommendations do not reopen a deferral or accept a mechanism. Link targets were
checked locally; historical external sources and naming/trademark screens were
not refreshed. Current evidence and limits remain in [SPEC](../../SPEC.md) and
[STATUS](../../STATUS.md).

No live service, real credential/identity file, device, enrollment, timer or
system/security setting was inspected or changed. User-owned `.mcp.json` and
`.obsidian/workspace.json` remain excluded. No gateway/Bosun implementation,
test, fixture, migration or protocol file changed in this filing.

## Changed and added files

### Moved documents

Each moved document retains its basename; source is `docs/proposals/`, destination
is `archive/proposals/`. All 23 basenames are listed here:

- `16-authority-matrix.md`
- `17-delegation-lifetimes.md`
- `18-policy-evaluation-contract.md`
- `19-capabilities-and-service-commits.md`
- `20-service-prototype-brief.md`
- `23-trusted-time.md`
- `24-name-shortlist.md`
- `31-adversarial-paper-traces.md`
- `32-action-vocabulary.md`
- `33-authority-state-and-freshness.md`
- `34-enforcement-and-evidence-map.md`
- `38-complete-service-transaction.md`
- `39-authority-state-transitions.md`
- `40-crash-and-consumption-contract.md`
- `41-authority-contexts-and-human-intent.md`
- `42-access-classes-and-composition.md`
- `45-recurring-work-and-renewal.md`
- `46-object-and-root-scope-semantics.md`
- `49-normalization-and-request-substitution.md`
- `50-local-authority-and-remote-work.md`
- `51-policy-rules-and-error-semantics.md`
- `64-bosun-capabilities-and-purser-integration.md`
- `66-running-purser-as-a-service.md`

### Retained documents with assessment pointers

- `docs/proposals/22-keys-and-recovery.md`
- `docs/proposals/25-updates-and-rollback.md`
- `docs/proposals/26-storage-pressure-and-backup.md`
- `docs/proposals/27-compatibility-and-escape-routes.md`
- `docs/proposals/28-retained-output-restrictions.md`
- `docs/proposals/29-everyday-workflows.md`
- `docs/proposals/30-trusted-input-and-lock.md`
- `docs/proposals/35-program-identity-and-app-storage.md`
- `docs/proposals/36-audit-and-selective-undo.md`
- `docs/proposals/44-paper-workflow-review.md`
- `docs/proposals/47-ownership-handoff-and-reset.md`
- `docs/proposals/52-private-output-in-the-human-interface.md`
- `docs/proposals/53-delegation-graphs-and-ratifier-independence.md`
- `docs/proposals/54-sessions-and-resume.md`
- `docs/proposals/55-private-output-backup-and-restore.md`

### Index, handoff and report changes

- `AGENTS.md`
- `README.md`
- `STATUS.md`
- `docs/README.md`
- `archive/README.md`
- `docs/proposals/README.md`
- `archive/proposals/README.md`
- `gateway/reports/proposal-review-2026-10-21.md`

### Link-target repairs only

- `SPEC.md`
- `archive/reviews/21-concept-assessment.md`
- `archive/reviews/37-research-focus-2026-10-03.md`
- `archive/reviews/43-concept-walkthrough.md`
- `docs/decisions.md`
- `docs/design/02-principals.md`
- `docs/design/03-authority-and-declaration.md`
- `docs/design/04-requests-leases-reversibility.md`
- `docs/design/05-agents-and-provenance.md`
- `docs/design/06-substrate.md`
- `docs/design/08-sessions.md`
- `docs/design/12-apps.md`
- `docs/design/13-threat-model.md`
- `docs/design/58-test-plan.md`
- `docs/design/59-service-experiment-results.md`
- `docs/reviews/48-enforcement-foundation-comparison.md`
- `docs/reviews/63-gateway-usefulness-and-orchestration-review-2026-10-16.md`
- `gateway/reports/gateway-1-mail.md`
- `gateway/reports/gateway-14-status-access.md`
- `gateway/reports/gateway-15-object-views.md`
- `gateway/reports/gateway-16-write-ids.md`
- `gateway/reports/gateway-17-requester-pools.md`
- `gateway/reports/gateway-18-http-outcome.md`
