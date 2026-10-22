# Proposal review and disposition

Reviewed **2026-10-21**, after gateway step 39 and Bosun slice 9.
All **38 numbered proposal documents** were checked against the
[decision log](../decisions.md), [current specification](../../SPEC.md),
[work register](../../STATUS.md), implementation and dated reports.

**23 documents moved to [archive/proposals](../../archive/proposals/README.md);
15 remain here.** Accepted decisions, adopted working-spec packets and plans
already represented by implementation/current work are historical inputs rather
than competing active plans. Note 24 is superseded for current naming; note 64 is
a mixed historical foundation whose additional interfaces remain unaccepted.

Archiving is filing, not withdrawal, implementation evidence or approval of every
paragraph. Original text, dates, numbering and status headers remain, with a dated
filing banner and repaired links. Later decisions and SPEC take precedence. The
assessments below are recommendations, not new decisions or additions to the
approved roadmap. Deferred work stays deferred until Matt pulls it back in.

## Retained proposals

| Note | Fit with Purser/Bosun | Recommendation and boundary |
|---|---|---|
| [22: keys and recovery](22-keys-and-recovery.md) | Close fit: narrow to Locker recovery | Use W04 to decide recoverable key wrapping, independent backup coverage and loss-of-TPM recovery. Keep identity recovery (D20) distinct from decrypting stored credentials. Copied secrets cannot be recalled or universally audited. The full OS key hierarchy remains deferred. |
| [25: updates and rollback](25-updates-and-rollback.md) | Close fit after narrowing: service upgrades | Use W06/X07 for supported upgrade, rollback and compatibility rules. Existing migrations and pre-migration copies do not establish an end-to-end backup or safe downgrade. Firmware, boot-chain and app-lease updates remain outside this prototype. |
| [26: storage pressure and backup](26-storage-pressure-and-backup.md) | Close fit after narrowing: storage and backup | Keep allocation failure, capacity for revocation/outcomes, retention and tested restore in view for the running service and W04/W06. Logical counters do not prove physical disk reserves. A general snapshot filesystem or automatic backup service is not selected. |
| [27: compatibility and escape routes](27-compatibility-and-escape-routes.md) | Limited fit: explicit legacy adapters | Retain the rule that an unsupported bridge cannot silently bypass the gateway. Narrow semantic adapters may fit real workloads. Desktop guests, raw host escape routes, clipboard integration and device/DMA mediation are outside the current product scope. |
| [28: retained output restrictions](28-retained-output-restrictions.md) | Research only: persistent information-flow control | D9 accepted the current-access limit, not a retained-copy confinement mechanism. Keep the counterexample as a claim boundary. Do not schedule this as a small gateway feature: it requires persistent domains and closure of every relevant output route. |
| [29: everyday workflows](29-everyday-workflows.md) | Useful reference: simplify current human flows | Apply the distinctions between notice, approval, pause, stop and uncertainty to SDK/MCP/device/Bosun interactions. Review them through W02/W05. Desktop picking, departed-user takeover and managed app UX remain deferred; this paper example is not an accepted UI specification. |
| [30: trusted input and lock](30-trusted-input-and-lock.md) | Partial fit: exact approval display and input | Trusted display/input remains W08, with W02 covering actual passkey hardware. Passkey authentication binds an assertion; it does not prove display trust or comprehension. Secure-attention, compositor, lock and peripheral input enforcement remain OS research. |
| [35: program identity and app storage](35-program-identity-and-app-storage.md) | Partial fit: authenticated worker versus attested code | W08 retains remote-code attestation as a research question. Signed sessions establish peer identity, not the code or confinement on a remote host. Publisher/app-store identity, user-space storage classification and whole-platform install rules remain deferred. |
| [36: audit and selective undo](36-audit-and-selective-undo.md) | Partial fit: scoped evidence and explicit restoration | Scoped inspection/export can inform X04. Existing attribution and versioned writes do not supply arbitrary selective undo or independent tamper-proof checkpoints. A compensating external action needs fresh authority and cannot recall prior disclosure or delivery. |
| [44: paper workflow review](44-paper-workflow-review.md) | Close fit as an evaluation method | The reader-card exercise can test comprehension after the signed-root/device/Bosun flow settles. Historical paper/AI pilots are not a completed human study. Keep reader evaluation separate from W09 outside human security review; neither closes the other. |
| [47: ownership handoff and reset](47-ownership-handoff-and-reset.md) | Low immediate fit: whole-machine ownership transfer | The present product manages people, devices, accounts and grants, not machine ownership/reset. Preserve non-revival and separate data/authority principles as reference. Do not introduce a universal handoff ceremony or erase workflow without a new scoped decision. |
| [52: private output in the human interface](52-private-output-in-the-human-interface.md) | Research only: private output across the UI | Depends on note 28 plus trusted rendering, capture, clipboard, accessibility and export gates. Purser has no such route closure. Keep deferred; a passkey page or secret-redacted pane does not establish this stronger property. |
| [53: delegation graphs and ratifier independence](53-delegation-graphs-and-ratifier-independence.md) | Partial principles; ratifier extension outside current scope | Immutable ancestry, narrowing and cascading revocation already inform the gateway. Proposed multi-parent graphs and sibling-independent agent ratification remain deferred. D18/D19 require a person for Purser effect approval; agent review must not become an approval route. |
| [54: sessions and resume](54-sessions-and-resume.md) | Low immediate fit: OS sessions and restored memory | Service reconnect/crash recovery is implemented, but is distinct from human console sessions, suspend/hibernate continuity and key erasure. Keep the OS proposal deferred. Use W08 for elapsed-time uncertainty rather than treating restored process memory as authority. |
| [55: private output backup and restore](55-private-output-backup-and-restore.md) | Research only: private-output archival semantics | Depends on note 28 and compatible restricted restore domains. W04 should first address ordinary Locker backup/recovery and authority continuity. Encryption alone cannot preserve private-output labels across arbitrary machines or revoke copied recovery secrets. |

## Recommended focus

The closest operational work is **Locker recovery and tested backup** (22/26,
W04), then a **supported service upgrade/rollback contract** (25, W06/X07).
These need Matt's scoped choices before implementation. They do not reopen the
whole OS storage/key design. Complete the already accepted signed-service path
for Bosun (W05/X01), review W03 (W01), and exercise real approval devices (W02)
alongside those choices.

Notes 29/30/44 can improve and evaluate those actual workflows. Keep full desktop
ownership, app installation, console/hibernate sessions and persistent private
information-flow machinery deferred. A tool gateway cannot enforce every route
inside arbitrary apps or remote machines.

## Mixed historical Bosun plan

[Note 64](../../archive/proposals/64-bosun-capabilities-and-purser-integration.md)
now records Bosun's origin rather than its current specification. The report
workload, durable coordinator, remote workers, scheduling, metrics and migrations
have evidence in the [Bosun reports](../../Orchestrator/README.md#files-and-evidence).
The implemented boundary remains ordinary grants with an untrusted coordinator;
see [Bosun design](../../Orchestrator/design.md) and [SPEC](../../SPEC.md).

The proposed gateway workflow validator, signed commissioning manifests,
gateway-owned assignment mailbox/generation admission, cross-funding workflow
effect slots, generic A2A/compute/query/repository adapters and replicated
controllers are **not accepted merely by archiving that note**. They are future
options requiring a concrete workload and Matt's decision, rather than hidden
dependencies of W05. Existing integration requests stay X01–X07; this filing adds
none. Narrow MCP onboarding in step 39 is not the whole commissioning proposal.

## Archived disposition

| Note | Filing basis | Preserved limitation / current home |
|---|---|---|
| [16](../../archive/proposals/16-authority-matrix.md) | Accepted D4 | Owner-only boundary adopted; the full OS action matrix is not a gateway implementation claim. |
| [17](../../archive/proposals/17-delegation-lifetimes.md) | Accepted D6 | Finite delegation lifetimes adopted; OS installation leases and human sessions retain their separate scope. |
| [18](../../archive/proposals/18-policy-evaluation-contract.md) | Accepted D4/D5 | Evaluation principles adopted; SPEC and the gateway protocol describe the implemented subset. |
| [19](../../archive/proposals/19-capabilities-and-service-commits.md) | Accepted core D3; details Working spec | Live dependencies and commit checks adopted; desktop pickers and namespace operations are not all built. |
| [20](../../archive/proposals/20-service-prototype-brief.md) | Accepted test brief D2 | The service experiment became the gateway test programme; its broader cases retain explicit limits in SPEC. |
| [23](../../archive/proposals/23-trusted-time.md) | Accepted D7 | Elapsed-time safeguards exist; a trusted time source and hardware continuity remain W08. |
| [24](../../archive/proposals/24-name-shortlist.md) | Superseded for current project naming | Purser (D16) and Bosun (D21) name the current projects. No OS shortlist name was selected or trademark clearance established. |
| [31](../../archive/proposals/31-adversarial-paper-traces.md) | Working spec, Batch B | Adopted adversarial cases; paper traces are not additional passing test results. |
| [32](../../archive/proposals/32-action-vocabulary.md) | Working spec, Batch B | Adopted vocabulary principles; actual supported operations are in the gateway protocol. |
| [33](../../archive/proposals/33-authority-state-and-freshness.md) | Accepted D12/D8 | Durable authority/consumption separation adopted; global freshness and offline recovery forks remain limits. |
| [34](../../archive/proposals/34-enforcement-and-evidence-map.md) | Working spec, Batch B | Adopted enforcement/evidence framework; the historical evidence labels describe its original date. |
| [38](../../archive/proposals/38-complete-service-transaction.md) | Working spec, Batch B | Adopted paper transaction; its private-output and selective-undo extensions remain unimplemented. |
| [39](../../archive/proposals/39-authority-state-transitions.md) | Working spec, Batch B | Adopted authority transitions; OS installation-lease mechanics are not implied by gateway grant state. |
| [40](../../archive/proposals/40-crash-and-consumption-contract.md) | Working spec, Batch B | Durable intent, held reservations and recovery are implemented for supported effects; provider guarantees remain specific. |
| [41](../../archive/proposals/41-authority-contexts-and-human-intent.md) | Accepted D10 | Context separation adopted and tested in confined workloads; arbitrary editor plugins are not confined by this document. |
| [42](../../archive/proposals/42-access-classes-and-composition.md) | Accepted D5 | Composition principles adopted; the original desktop access taxonomy exceeds the current gateway surface. |
| [45](../../archive/proposals/45-recurring-work-and-renewal.md) | Accepted D6 | Finite recurrence adopted; Bosun scheduling exists, but signed-root adoption and the standing demonstration remain W05. |
| [46](../../archive/proposals/46-object-and-root-scope-semantics.md) | Working spec, Batch B | Object/version distinctions adopted; the gateway is not a general live-root filesystem implementation. |
| [49](../../archive/proposals/49-normalization-and-request-substitution.md) | Working spec, Batch B | Exact effect interpretation adopted; supported schemas and tests define the actual implementation. |
| [50](../../archive/proposals/50-local-authority-and-remote-work.md) | Working spec, Batch B | Local handoff and remote-stop limits adopted; revocation does not delete remote plaintext or stop outside compute. |
| [51](../../archive/proposals/51-policy-rules-and-error-semantics.md) | Working spec, Batch B | Conservative protected-rule principles adopted; no general Cedar or other policy engine is selected. |
| [64](../../archive/proposals/64-bosun-capabilities-and-purser-integration.md) | Historical Bosun foundation; core workload implemented | D21/D22 chose the name and report workload. The proposed Purser workflow validator, signed commissioning manifest, gateway mailbox and cross-funding effect slots were not thereby accepted or implemented. Current integration requests stay in STATUS. |
| [66](../../archive/proposals/66-running-purser-as-a-service.md) | Accepted service plan D28 | Service, panes, signed requests and notices have implementation evidence. W02/W05/W06 still track hardware, Bosun adoption and deliberate rollout; original phase numbers are historical. |
