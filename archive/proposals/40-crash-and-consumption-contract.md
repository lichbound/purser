# 40. Crashes, uncertain effects, and budget consumption

> **Filed in the archive 2026-10-21:** Working spec, Batch B. Durable intent, held reservations and recovery are implemented for supported effects; provider guarantees remain specific.
> Filing preserves the original decision/evidence status below; it does not accept later extensions or mark every mechanism complete. See the [proposal review](../../docs/proposals/README.md) and [current status](../../STATUS.md).

> **Status 2026-10-04 ([note 57](../../docs/design/57-decision-sheet.md)):** Working spec (Batch B): adopted for the prototype, expected to change. Where this header conflicts with an inline **Proposed** label, the header wins.

**Proposed — 2026-10-03.** Tightens the commit protocol in [note 19](19-capabilities-and-service-commits.md), the authority ledger in [note 33](33-authority-state-and-freshness.md), and the complete task in [note 38](38-complete-service-transaction.md). This is a recovery contract, not a selected journal implementation or a demonstrated durability guarantee.

The central recommendation: an uncertain external effect keeps its allowance reserved. Recovery may sacrifice availability to avoid silently authorizing a duplicate. A lost reply is not evidence that nothing happened.

## Three facts that must stay separate

| Fact | What it establishes | What it does not establish |
|---|---|---|
| Admission or preparation | The operation was eligible at an earlier check; preparation may already have performed authorized reads | Permission to dispatch later |
| Durable attempt intent | The protected record identifies a possible external attempt and its reserved allowance | That dispatch occurred, remained authorized, or reached the receiver |
| Receiver evidence | Whatever acceptance, rejection, or reconciliation the receiver's actual contract attests | A general guarantee that every side effect was undone or that a timeout means failure |

Preparation is not effect-free. Reading private input discloses it to the worker; transmitting a preview is outbound work. Those operations need their own live checks and applicable budgets. The stages below concern the particular publication or external dispatch being accounted for, not all earlier work in the task.

An operation record binds its ID to the authority basis, program/domain, exact method and arguments, object identities, destination, and applicable pools. The service cannot reuse it with a different attachment or recipient. A second caller-supplied ID remains subject to the same aggregate policy allowance.

## A proposed external-attempt state model

| Protected state | Meaning | Recovery or cancellation rule |
|---|---|---|
| Admitted / preparing | No dispatch authorization is retained; staged output remains isolated | Resume only eligible preparation, or cancel it |
| Reserved, no dispatch intent | Allowance is set aside, but the gate still forbids handoff | Release only if complete current records and the gate contract prove that no handoff could start |
| Dispatch intent durable | A possible attempt is recorded before handoff; final eligibility still must be checked | A live gate may certify cancellation before handoff. After a crash, absent stronger evidence, treat the attempt as uncertain |
| Handoff occurred, awaiting result | The defined irreversible local boundary has been crossed | Revocation prevents later units, but cannot recall this one; do not refund on timeout |
| Confirmed result | Evidence establishes the result covered by the receiver contract | Apply that contract's accounting; keep the evidence and attribution |
| Uncertain | Handoff or remote outcome cannot be established safely | Keep the reservation; reconcile or obtain an explicit new authorization |
| Certified no handoff | Trusted evidence establishes that this attempt never crossed the dispatch boundary | Release this effect's reservation; do not erase earlier disclosures or work |

The gate must require a durable intent before any irreversible handoff. This makes a genuinely complete pre-intent recovery distinguishable from a possibly dispatched attempt. Missing records after corruption, stale restore, or loss of continuity are not proof that an intent never existed.

There remains a gap between recording intent and performing the external handoff. A crash there may leave an uncertain attempt even when no message was sent. Writing another local marker cannot generally make an uncooperative remote effect atomic with the local journal. That cost must be visible: the person may have an unused allowance that the machine cannot safely refund.

## Durability must not freeze authority

Persisting an attempt is bookkeeping, not an indefinitely usable permission. At the actual bounded handoff, the trusted gate checks the current grant, dependencies, canonical operation, and reserved pools. Revocation ordered before that handoff prevents it; revocation ordered after it cannot recall it.

Time continues to advance while a journal write or queue wait is in progress. A check made before a slow write does not establish that the grant is still valid afterward. The implementation must check the deadline at its defined effect boundary and demonstrate how that boundary couples to dispatch. A cached `ALLOW`, old signed receipt, or held lock cannot stop time.

Do not wait for a remote acknowledgement while holding a global authority lock. Only the bounded local handoff needs the relevant ordering; reply processing can happen later. The concrete synchronization, deadline evidence, and failure behavior remain mechanism choices.

For a stream, define the unit and its maximum buffering. Eligibility applies to initiating each unit at the specified boundary; data already irreversibly handed to the transport may drain afterward. This contract does not promise that the last physical byte leaves before the calendar deadline. A stronger physical cutoff would need a different mechanism and measurement.

## When is a reservation safe to release?

Evidence of no effect must come from the trusted gate or an adequate receiver contract, not from the worker saying it failed.

Examples of potentially adequate evidence are cancellation before the gate can dispatch, a complete current journal proving that the required dispatch intent was never created, or authenticated receiver reconciliation under a contract that excludes the relevant side effect. Each depends on the stated mechanism and failure model.

These are inadequate on their own: worker exit, socket error, acknowledgement timeout, grant expiry after dispatch, local rollback, an empty outbox, or a new executable version. The receiver may have acted despite any of them.

Pool rules define the measured effect. For a one-message allowance, an uncertain send holds the message slot. For a byte-bounded unit, reserve its permitted maximum before handoff and release any excess only when the trusted accounting contract establishes what happened. Do not apply an email-delivery failure as a refund of bytes already disclosed or a purchase cancellation as proof that no outside party saw the request.

New grants, rule instances, workers, and retries cannot bypass a held parent/policy reservation. An owner may explicitly authorize an additional attempt after the uncertainty is shown; that is a new permission with a possible-duplicate consequence, not a repair that makes the first attempt disappear.

## Idempotency is a receiver contract

Where the receiver atomically binds a stable operation ID to one effect and returns its result on repetition, the broker may reconcile using that same identity and exact arguments. Its guarantee extends only as far as the actual receiver contract: retention window, namespace, authentication, argument matching, and defined side effect.

The local system cannot manufacture that property by attaching an ID to an ordinary email or API request. If receiver memory expires, the first identity's status may become uncertain again; a new token is not a safe substitute. Retrying transport under idempotency also needs permitted authority and its applicable traffic bounds. Duplicate suppression is not unlimited network permission.

## Local publication has a different recovery target

For versioned local data, the trusted resource manager must recover a consistent committed root or equivalent transaction record containing both the published version and its required attribution. A crash must not reveal a new version as an unattributed success.

| Recovered local state | Required treatment |
|---|---|
| Only staged output exists | Keep it isolated or discard eligible scratch under its storage rule; it is not a published result. Protected user-data staging retains its preservation contract. |
| Version and attribution committed together | Report that commit, even if the worker never received the reply |
| Publication outcome uncertain or records inconsistent | Constrain affected writes and repair/reconcile; do not invent attribution or replay the whole task |

The implementation must define which failures it tolerates. A journal assuming reliable flush ordering cannot claim durability under a device that violates that assumption. Permanent media loss can exceed the recoverable failure model. These limits belong in the evidence claim, not a hidden fallback to unrecorded writes.

Task-wide atomicity is not implied. In note 38, the report can publish locally before the mail send is denied or uncertain. Recovery retains the report and the real send status; it does not rewind independent user edits or call the whole task undone. Selective undo remains a new authorized action under [note 36](../../docs/proposals/36-audit-and-selective-undo.md).

## Journal pressure and recovery itself

Reserve space for recording revocation, an uncertain outcome, and recovery decisions. Refuse new record-producing effects before that protected capacity is exhausted. A full journal cannot be solved by dispatching first and promising to log later.

After restart, old worker tickets do not become valid merely because a pending record exists. Obtain the current authority view and apply [note 39](39-authority-state-transitions.md). Recovery may query status through a separately authorized reconciliation route; it does not inherit permission to repeat the original effect.

Note 39 also requires a durable protected user-data stage to count for the lease-hold rule. Lack of a published version is not permission to discard that data on automatic install expiry. Restore/review may expose it as an incomplete result with its actual status, rather than falsely report a completed publication.

Restoring old data or base code never restores spent pools. If current consumption cannot be proved, acknowledge uncertainty and use the conservative recovery route in note 33. The machine cannot prove newest state from a self-contained old offline backup.

## Required paper cases and later crash tests

Interrupt before reservation, after reservation but before intent, after durable intent but before handoff, during handoff, after receiver action but before reply, and after reply but before local outcome persistence. Add concurrent revocation and deadline crossing at each relevant point.

For each case, inspect the independent receiver and protected pool, not just the worker's status. Include a valid completion, a certified cancellation that releases the allowance, and a false failure claim that must not release it. Test journal exhaustion and a restored stale consumption record separately.

These refine T8 and T9 in [note 20](20-service-prototype-brief.md). They are expected outcomes. No crash injector, durable broker, or receiver experiment exists yet.
