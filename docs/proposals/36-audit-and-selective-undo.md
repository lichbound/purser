# 36. Audit integrity and selective undo

> **Suitability review 2026-10-21:** Partial fit: scoped evidence and explicit restoration. See the [current assessment](README.md#retained-proposals). Existing decisions and deferrals below remain in force; this review does not authorize implementation.

> **Status 2026-10-04 ([note 57](../design/57-decision-sheet.md)):** Deferred (Batch C): no further work until pulled back in. Where this header conflicts with an inline **Proposed** label, the header wins.

**Proposed — 2026-10-02.** Refines [note 09](../design/09-audit.md), attribution in notes 18 and 19, and the decided ability to group a delegation's local changes. No storage format or cryptographic log scheme is selected.

## A version needs an attributable publication

For each published version, retain the object identity, parent version or versions, initiating program/principal, authority paths relevant to the mutation, service hops, transaction/operation identity, and ordering evidence. Time may be an uncertainty interval as proposed in note 23.

If several actors contribute before a published version is sealed, either preserve separate attributable publication boundaries or record all relevant contributing operations. A single "last writer" stamp is insufficient if it erases earlier actors whose changes remain in that version.

The stamp describes mutation and authority, not semantic authorship of every byte. A copied paragraph, generated summary, or merged database may depend on content the system does not trace. Note 28's coarse output restriction is likewise not a claim of exact content lineage.

Version cadence is a real design choice. Per-write versions may be expensive; coalescing writes reduces detail and affects undo. The experiment should choose and state one transaction boundary rather than assume copy-on-write storage automatically supplies the desired audit granularity.

## A hash chain needs a remembered head

Chaining entries can reveal alteration relative to a trusted head. It does not alone detect replacing the whole trail with a valid older prefix or deleting a suffix when no newer head is independently known.

Recommended contract:

- Keep a protected current head/revision and its continuity evidence.
- Make selected checkpoints available off the machine when the owner chooses that policy.
- State what an observer's checkpoint covers and how much later uncheckpointed activity may be missing.
- Record allowed pruning as a transition, retaining whatever authenticated summaries the chosen retention contract requires.

A checkpoint proves consistency with recorded history up to its covered point, not that every real event was recorded. A compromised core can omit an event before any checkpoint. Offline restores and lost currentness anchors retain G13's limitations.

Owner-only approval protects against an operator pruning outside policy within the trusted base. It does not make owner-authorized deletion reversible, or prevent a replaced core from concealing activity.

## Audit reads must have a usable meaning

The decided requirement is that the owner can read the user's record and the user can see that it was read. Define that as delivery through the trusted audit view, with the reader principal/program and queried range or subscription scope recorded.

Granting a long-lived monitoring view should show who can receive new records, its scope, destination, and lifetime. The UI must distinguish that access from a particular query actually delivered. It cannot prove that a person read and understood the screen.

Avoid recursive logging: an audit-view delivery creates a record, but merely writing that record is not another external view delivery. Internal journal recovery/indexing operations have explicit system roles; they are not disguised owner discretionary reads.

The user's view filters to their relevant activity and access notices without granting a global view of other users' records. Shared transactions need a subject/visibility rule. An export or remote monitoring service is an actual data-access/destination grant with the decided managed-user notice, not an unreported maintenance convenience.

Ordinary file reads keep note 09's grant-level audit model. A read grant establishes possible access; it does not establish that every file in a recursive folder was actually read. Do not turn the absence of per-read events into a claim that no disclosure occurred.

## Undo a task without erasing later work

Suppose an assistant changes files A and B. The person then edits B. "Undo everything the task touched" is a useful selection, but restoring both whole pre-task files would destroy the person's newer B edit.

| Current state | Proposed undo behavior |
|---|---|
| Task's version is still latest, with a known recoverable predecessor | Offer an authorized reversal as a new attributed version |
| A later actor changed the same object | Mark a conflict; preserve both versions; do not overwrite automatically |
| A task-created file has later work | Preserve it or create a recovery branch before an explicitly selected removal |
| App state has dependencies or migrated user data | Apply the lease/data compatibility rules; do not remove the only reader silently |
| External dispatch occurred | Show the outcome; local undo cannot recall it |
| Required preimage has expired under retention | Report that this reversal is unavailable; a provenance record is not the missing content |

The group query finds the affected operations and objects. It does not promise a safe automatic inverse for every operation. User-selected merge or restoration is a new action under current authority and storage limits.

For supported structured formats, an application may offer a finer inverse or merge. The system must state what it trusts that adapter to do. Do not infer that a byte diff safely reverses database transactions or semantic changes.

## Partial results stay explicit

A task may write ten objects before expiry and be denied on the eleventh. Keep the ten committed outcomes attributed. The task result distinguishes completed changes, prepared-but-unpublished work, denials, and unknown external effects.

If a bulk undo cannot be atomic across all affected objects, preview its transaction groups and failures. Do not claim full success when some conflicts remain. If a current policy denies one reversal, its earlier permission does not override that denial.

## Evidence cases

Test multiple writers before sealing a version, suffix deletion against a trusted checkpoint, an old valid prefix after lost continuity, a filtered user audit view, a long-lived audit subscription, and task undo after an intervening human edit.

The useful result is an understandable history with honest recovery limits. A sophisticated record that silently loses attribution or destroys newer work would undermine the concept's main benefit.
