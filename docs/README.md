# Design notes

The numbered notes behind [Purser](../README.md): the early design notes, the proposals, the reviews, and the [decision log](decisions.md). **For the current design, read [SPEC.md](../SPEC.md); for implementation, review and remaining work, read [STATUS.md](../STATUS.md).** This index stays as the map of the detailed notes, and the status history at the end records how the project got here.

The historical design packet has a short reading path. For current implementation work, start with the root README handoff and status register instead:

For a first look, read [the short concept walkthrough](../archive/reviews/43-concept-walkthrough.md). It explains the intended desktop experience and its remaining limits without requiring the authority vocabulary.

1. [Research focus](../archive/reviews/37-research-focus-2026-10-03.md): the manageable claim, deferred boundaries, and next conceptual questions. [The concept assessment](../archive/reviews/21-concept-assessment.md) explains why the direction is promising.
2. [Evaluator](../archive/proposals/18-policy-evaluation-contract.md), [service protocol](../archive/proposals/19-capabilities-and-service-commits.md), and [experiment brief](../archive/proposals/20-service-prototype-brief.md): the central authority contract and nine baseline acceptance tests.
3. [Everyday workflows](proposals/29-everyday-workflows.md): documents, unattended backup, assistant tasks, and review without routine permission queues.
4. [Enforcement map](../archive/proposals/34-enforcement-and-evidence-map.md) and [hostile paper traces](../archive/proposals/31-adversarial-paper-traces.md): who must enforce each claim and what would falsify it.
5. [Decision log and open questions](decisions.md): accepted choices and the proposed boundaries still needing a decision or evidence.
6. Historical [name shortlist](../archive/proposals/24-name-shortlist.md): superseded for the current gateway/orchestrator by Purser (D16) and Bosun (D21).

On 2026-10-04 Matt resolved that date's pending proposals through [note 57](design/57-decision-sheet.md): twelve decisions and a foundations batch accepted, eleven notes adopted as Working spec, and the rest deferred. A status header at the top of each note gives its disposition at that time. Purser and Bosun have since been implemented and tested; current evidence is linked from the status register.

## The idea in one paragraph

This design puts the machine's owner in charge of permitted system changes, with an explicit, transferable ownership grant, an atomic base, a versioned declaration, and rollback. Software acting for people receives bounded, expiring, revocable authority that remains attributable across service handoffs. The research claim is a coherent contract joining these mechanisms to ordinary desktop use. It does not depend on existing systems being technically unable to adopt similar ideas.

## Design rule

> Every mechanism must collapse to nothing when owner and user are the same person.

Anything that can't pass that test is an enterprise feature and is labelled as one. See note 02.

## How to read these notes

Design choices use these status labels:

| Label | Meaning |
|---|---|
| **Decided** | Matt has said yes to this. |
| **Proposed** | Suggested during design work. Not yet accepted or rejected. |
| **Open** | A question nobody has answered yet. |
| **Working spec** | Adopted as the spec the prototype will test; expected to change with results. |
| **Deferred** | Parked; no further work until pulled back in. |

Each note's status header, added 2026-10-04, takes precedence over older inline labels within that note. Later dated decisions and the current SPEC take precedence over historical notes.

Decision status is separate from evidence. [Note 34](../archive/proposals/34-enforcement-and-evidence-map.md) distinguishes specified, modeled, and enforced claims. The project now includes running prototypes and bounded experimental evidence; accepting a choice does not prove implementation, independent review, hardware behavior or deployment.

## The notes

The numbered notes retain their original identities. Their folders group them by purpose, not by whether every statement is accepted:

| Location | Purpose |
|---|---|
| `design/` | Architecture, worked examples, the threat model, and the decision log |
| `proposals/` | 15 unresolved/deferred packets and the [current suitability review](proposals/README.md) |
| `reviews/` | Current assessments and dated historical reviews |
| `../archive/` | Historical reviews and 23 filed proposal packets; see [the archive index](../archive/README.md) |

The proposal tables below retain every note number as a subject index. Archived
links lead to historical inputs; [the disposition review](proposals/README.md)
distinguishes adopted contracts, implemented scope, remaining plans and deferrals.

### Architecture and decisions

| File | Covers |
|---|---|
| [01-premise.md](design/01-premise.md) | Why "take the best of each" fails, and the question that replaces it |
| [02-principals.md](design/02-principals.md) | Owner, operator, user, agent |
| [03-authority-and-declaration.md](design/03-authority-and-declaration.md) | Ownership as a transferable grant; the declaration as the single point of authority |
| [04-requests-leases-reversibility.md](design/04-requests-leases-reversibility.md) | What a user can do without asking, and a first draft of the irreversible set |
| [05-agents-and-provenance.md](design/05-agents-and-provenance.md) | Delegated authority, capabilities, and the provenance problem |
| [06-substrate.md](design/06-substrate.md) | Layer on Linux, or start from scratch |
| [07-open-questions.md](decisions.md) | Decision log, open questions, known risks |
| [08-sessions.md](design/08-sessions.md) | Sessions as the term of a user's rights; what acts when no one is logged in |
| [09-audit.md](design/09-audit.md) | File system audit: attribution stored with each file version |
| [11-worked-example.md](design/11-worked-example.md) | Two cases traced step by step, and the ten gaps they exposed |
| [12-apps.md](design/12-apps.md) | What an ordinary app may reach: picking is granting, everything else is a delegation |
| [13-threat-model.md](design/13-threat-model.md) | Promises, trusted components, and gaps G1 to G14, including retained copies, stale recovery forks, and mixed manual/task authority |
| [57-decision-sheet.md](design/57-decision-sheet.md) | The 12 decisions and 3 batch dispositions, all accepted 2026-10-04 |
| [58-test-plan.md](design/58-test-plan.md) | How to test the first claim: environment, architecture, phases, and the reader-card exercise |
| [59-service-experiment-results.md](design/59-service-experiment-results.md) | What the prototype established, the decisions against the evidence, and the agent-gateway direction |
| [61-specification.md](../SPEC.md) | **The current specification in one place:** decisions, authority model, gateway, evidence, limits, open questions |
| [64-bosun-capabilities-and-purser-integration.md](../archive/proposals/64-bosun-capabilities-and-purser-integration.md) | Historical Bosun foundation: report workflow now implemented; additional proposed gateway workflow contracts remain unaccepted |

### Authority, delegation, and sessions

| File | Covers |
|---|---|
| [16-authority-matrix.md](../archive/proposals/16-authority-matrix.md) | Accepted owner-only boundary; proposed operator conditions and execution protocol |
| [17-delegation-lifetimes.md](../archive/proposals/17-delegation-lifetimes.md) | Accepted held-lease expiry rule; proposed session and standing-entitlement dependencies |
| [18-policy-evaluation-contract.md](../archive/proposals/18-policy-evaluation-contract.md) | Proposed evaluator, core terms, operator limits, and broad-grant authentication |
| [33-authority-state-and-freshness.md](../archive/proposals/33-authority-state-and-freshness.md) | Policy/runtime separation, durable consumption, coherent commits, recovery currentness, and forks |
| [39-authority-state-transitions.md](../archive/proposals/39-authority-state-transitions.md) | Grant invalidation/uncertainty, pending lease removal, ratification issuance, and exact request execution |
| [41-authority-contexts-and-human-intent.md](../archive/proposals/41-authority-contexts-and-human-intent.md) | Narrow tasks inside broader tools, protected execution contexts, deliberate transfers, and limits on human-intent attribution |
| [42-access-classes-and-composition.md](../archive/proposals/42-access-classes-and-composition.md) | Mechanical narrow/broad boundaries, powerful picks, composed resource rights, and forbidden reachable combinations |
| [45-recurring-work-and-renewal.md](../archive/proposals/45-recurring-work-and-renewal.md) | Finite schedule periods, occurrence identity, shared limits, bounded catch-up, renewal, and stop semantics |
| [51-policy-rules-and-error-semantics.md](../archive/proposals/51-policy-rules-and-error-semantics.md) | Protected rule facts, invariant validation, stable issuance bounds, and conservative policy-error integration |
| [53-delegation-graphs-and-ratifier-independence.md](proposals/53-delegation-graphs-and-ratifier-independence.md) | Multiple operator grants, immutable ancestry, bounded graph checking, cascading loss, and proposed sibling-ratifier exclusion |
| [54-sessions-and-resume.md](proposals/54-sessions-and-resume.md) | Separate sessions, actual interface consent, suspend/hibernate continuity, resume gating, and retained-key limits |

### Service effects and evidence

| File | Covers |
|---|---|
| [19-capabilities-and-service-commits.md](../archive/proposals/19-capabilities-and-service-commits.md) | Proposed picked objects, service envelope, commit ordering, retries, and shared budgets |
| [20-service-prototype-brief.md](../archive/proposals/20-service-prototype-brief.md) | Proposed experiment with nine acceptance tests and explicit evidence limits |
| [31-adversarial-paper-traces.md](../archive/proposals/31-adversarial-paper-traces.md) | Nine hostile sequences, falsifiers, and refinements to authentication order and aggregate budgets |
| [32-action-vocabulary.md](../archive/proposals/32-action-vocabulary.md) | Explicit operation families, destination precision, service contracts, and consistent terms |
| [34-enforcement-and-evidence-map.md](../archive/proposals/34-enforcement-and-evidence-map.md) | Trusted responsibilities, invariant enforcers, route closure, and evidence labels |
| [38-complete-service-transaction.md](../archive/proposals/38-complete-service-transaction.md) | One full fictional task: authority inventory, partial commits, interruption points, retries, and evidence limits |
| [40-crash-and-consumption-contract.md](../archive/proposals/40-crash-and-consumption-contract.md) | Durable intent, uncertain sends, safe reservation release, deadline checks, and local publication recovery |
| [46-object-and-root-scope-semantics.md](../archive/proposals/46-object-and-root-scope-semantics.md) | Object versus immutable-version access, live-root membership, alias rights, save-new races, and version conflicts |
| [49-normalization-and-request-substitution.md](../archive/proposals/49-normalization-and-request-substitution.md) | Shared effect interpretation, ambiguous fields, copied parameters, exact recipient/version binding, and replay meaning |
| [50-local-authority-and-remote-work.md](../archive/proposals/50-local-authority-and-remote-work.md) | Local versus remote stop, currentness/offline tradeoffs, scoped reconciliation, late results, and outside data limits |

### Persistent private-output proposals

These extend the current-access claim and remain outside the baseline service experiment.

| File | Covers |
|---|---|
| [28-retained-output-restrictions.md](proposals/28-retained-output-restrictions.md) | G12's retained-copy counterexample and a proposed persistent output boundary |
| [52-private-output-in-the-human-interface.md](proposals/52-private-output-in-the-human-interface.md) | Compatible viewing, capture/clipboard/accessibility restrictions, exact release, print, and physical-boundary limits |
| [55-private-output-backup-and-restore.md](proposals/55-private-output-backup-and-restore.md) | Compatible archival storage, authenticated restriction/content association, conservative restore, coverage, and outside-secret limits |

### Platform lifecycle and compatibility

| File | Covers |
|---|---|
| [22-keys-and-recovery.md](proposals/22-keys-and-recovery.md) | Separate authority/data keys, recovery routes, background exposure, and limits on offline audit and delay |
| [23-trusted-time.md](../archive/proposals/23-trusted-time.md) | Elapsed deadlines, uncertain time, unaffected work, and anti-rollback requirements |
| [25-updates-and-rollback.md](proposals/25-updates-and-rollback.md) | Supply trust, update transactions, app identity, and rollback without reviving authority |
| [26-storage-pressure-and-backup.md](proposals/26-storage-pressure-and-backup.md) | Allocation budgets, protected reserves, cache limits, retention, and readable backup |
| [27-compatibility-and-escape-routes.md](proposals/27-compatibility-and-escape-routes.md) | Compatibility levels, bridge ledger, confined developer work, and explicit escapes |
| [30-trusted-input-and-lock.md](proposals/30-trusted-input-and-lock.md) | Exact confirmations, input-device trust, remote-control origin, and locked data exposure |
| [35-program-identity-and-app-storage.md](proposals/35-program-identity-and-app-storage.md) | App/user/task storage domains, launch identity, updates, scripts, and browser trust |
| [36-audit-and-selective-undo.md](proposals/36-audit-and-selective-undo.md) | Multi-actor versions, checkpoint limits, visible audit reads, and undo that preserves later edits |
| [47-ownership-handoff-and-reset.md](proposals/47-ownership-handoff-and-reset.md) | Exact recipient/data/trust handoff, fresh recovery, local transition, reset, and inherited-base limits |

### Everyday use and naming

| File | Covers |
|---|---|
| [29-everyday-workflows.md](proposals/29-everyday-workflows.md) | Documents, backup, assistant tasks, held apps, support, and review queues |
| [44-paper-workflow-review.md](proposals/44-paper-workflow-review.md) | Three reader cards and a separate answer key for background authority, retained results, and uncertain sends |
| [24-name-shortlist.md](../archive/proposals/24-name-shortlist.md) | Name recommendations, tradeoffs, and broader collision checks |

### Reviews and assessments

| File | Covers |
|---|---|
| [10-project-assessment-2026-10-02.md](../archive/reviews/10-project-assessment-2026-10-02.md) | First dated assessment of notes 00 to 09 |
| [14-review-2026-10-02-2255-cdt.md](../archive/reviews/14-review-2026-10-02-2255-cdt.md) | Later review including the worked example, app model, and threat model |
| [21-concept-assessment.md](../archive/reviews/21-concept-assessment.md) | Current assessment: promising systems research, prior art, proof requirements, and claim limits |
| [37-research-focus-2026-10-03.md](../archive/reviews/37-research-focus-2026-10-03.md) | Synthesis of the expanded pass: smallest useful claim, deferred scope, and evidence questions |
| [43-concept-walkthrough.md](../archive/reviews/43-concept-walkthrough.md) | Short explanation of ordinary work, bounded tasks, managed ownership, and the evidence still needed |
| [48-enforcement-foundation-comparison.md](reviews/48-enforcement-foundation-comparison.md) | Source-backed host/capability primitives, their limits, and the questions required before choosing a foundation |
| [56-handoff-review-2026-10-03.md](../archive/reviews/56-handoff-review-2026-10-03.md) | Handoff review: decision debt, scope drift, missing prior art, and a freeze-decide-consolidate plan |
| [60-reader-cards-ai-pilot-2026-10-15.md](reviews/60-reader-cards-ai-pilot-2026-10-15.md) | Note 44's cards answered by two AI models: no dangerous misreadings, three wording gaps, proposed fixes |
| [62-prior-art-delegated-authority.md](reviews/62-prior-art-delegated-authority.md) | Macaroons, Biscuit, UCAN, and DPoP compared with the gateway: borrow identity and attenuation, keep state, and what's actually new |
| [63-gateway-usefulness-and-orchestration-review-2026-10-16.md](reviews/63-gateway-usefulness-and-orchestration-review-2026-10-16.md) | Core assessment, real uses, remote workers and approvals, orchestration, broker improvements, and OS authorization; recommendations remain proposed |
| [65-purser-bosun-deep-review-2026-10-17.md](reviews/65-purser-bosun-deep-review-2026-10-17.md) | Five reproduced implementation findings, isolated baseline results, agent gateway suitability, practical applications, OS integration, and recommended next components |
| [67-status-uses-and-capabilities-review-2026-11-10.md](reviews/67-status-uses-and-capabilities-review-2026-11-10.md) | Read-only review at step 41: current state, sequencing before cutover, unregistered gaps, usefulness, usage scenarios and fitting tools; recommendations remain proposed |
| [68-copilot-review-and-triage-2026-12-23.md](reviews/68-copilot-review-and-triage-2026-12-23.md) | An outside review from Copilot (model unknown) at `v0.62.0`, as received, with each claim checked: no new defect; what moving the portal to its own process would and wouldn't protect; recommendations remain proposed |
| [69-outside-review-of-step-66-2026-12-28.md](reviews/69-outside-review-of-step-66-2026-12-28.md) | An outside review of step 66 by another model family, as received, with each finding reproduced and its fix. Two defects, both fixed |

Review 15 is no longer present in the project. Its existing response is retained in [note 07](decisions.md).

## Historical status through 2026-10-15

The entries below preserve the conceptual/design period. They are not the current backlog; use [STATUS.md](../STATUS.md) for that.

- Started 2026-10-02.
- Stage: conceptual.
- Paused 2026-10-02, pending a second review.
- Second review completed 2026-10-02 22:55 CDT. See note 14.
- Third review (note 15) read 2026-10-02. Response to both is in note 07.
- Work resumed 2026-10-02. Matt accepted the owner-only boundary in note 16 and the held-lease expiry rule in note 17.
- Evaluator, service protocol, and prototype brief drafted in notes 18 to 20. New defaults remain proposed; G8 records the limit on protecting a user from an owner who replaces the enforcement base.
- Concept assessment, recovery, trusted time, and name shortlist drafted in notes 21 to 24. G9 and G10 record limits on background keys and offline recovery; incumbent comparisons are retained as unverified historical context.
- Update and storage packets drafted in notes 25 and 26. Atomic base rollback does not rewind current authority or guarantee data-format compatibility; G11 records the limit on trusting an app's cache classification.
- Compatibility, retained output, everyday workflows, and trusted input drafted in notes 27 to 30. G12 exposes a later disclosure route through copied data; the proposed stronger restriction has not been demonstrated.
- Adversarial traces, operation vocabulary, and authority-state model drafted in notes 31 to 33. Policy budgets now span repeated grant issuance. G13 records the limit on establishing a globally current authority line from an old offline backup.
- Evidence map, program/storage identity, and conflict-aware audit/undo drafted in notes 34 to 36. The substrate sketch now distinguishes confinement ingredients from live-expiry enforcement.
- Research focus written 2026-10-03 in note 37; the reading path and index now group the expanded packet by concern.
- Complete paper transaction written 2026-10-03 in note 38, including hostile workers, bounded dispatch, partial completion, repeated issuance, and undo conflicts.
- State transitions and crash accounting tightened in notes 39 and 40. Ratification does not rewrite an old grant; uncertainty does not refund an external effect.
- Renewed pass: notes 41 to 47 separate manual/task authority, classify access, explain ordinary use, bound recurring work, define object scopes, and specify ownership handoff. G14 records the mixed-tool authority gap. The three reader cards are ready but have not been exercised with an unfamiliar reader.
- Foundation, request interpretation, remote work, policy errors, and private UI outputs researched in notes 48 to 52. Candidate primitives are compared; no foundation has been selected or implemented.
- Notes 53 to 55 specify delegation-graph independence, session/resume continuity, and private-output backup. Sibling ratification is proposed to fail; restored memory and archives do not revive old authority.
- Final consistency pass tightens repeated-issuance budget evidence, preserves protected user-data staging before publication, and separates network endpoints, authenticated services, and service recipients. These remain paper contracts.
- Research focus and collected questions updated to distinguish paper progress from remaining evidence. The broader naming screen records known collisions and adds Ternstead as a candidate.
- Notes grouped into design, proposals, and reviews; the root README is the entry point.
- 2026-10-04: Matt accepted every recommendation in note 57. Test plan written in note 58.
- 2026-10-15: Prototype phases 0–4 built and tested (121 tests). The D2 claim is enforced in a bounded experiment. Matt leans toward an agent gateway (D13). Results in note 59.
- 2026-10-15: Note 61 written: the specification in one place.
- Historical next steps recorded at that time:
  - Follow the five uncertainty-reducing questions in note 37.
  - Keep the accepted owner-only and held-data rules; all later recommendations remain proposed.
  - Choose actual enforcement mechanisms only when ready to leave the conceptual stage.
