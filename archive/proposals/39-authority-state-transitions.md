# 39. Authority state transitions

> **Filed in the archive 2026-10-21:** Working spec, Batch B. Adopted authority transitions; OS installation-lease mechanics are not implied by gateway grant state.
> Filing preserves the original decision/evidence status below; it does not accept later extensions or mark every mechanism complete. See the [proposal review](../../docs/proposals/README.md) and [current status](../../STATUS.md).

> **Status 2026-10-04 ([note 57](../../docs/design/57-decision-sheet.md)):** Working spec (Batch B): adopted for the prototype, expected to change. Where this header conflicts with an inline **Proposed** label, the header wins.

**Proposed — 2026-10-03.** Makes the lifetimes in notes 17 to 19 explicit. A state label is not permission: the evaluator still derives current eligibility from protected facts at each relevant operation.

## Grants: invalidation is different from uncertainty

| Event/state | Future effect | Can this same grant become eligible again? |
|---|---|---|
| Issued, dependencies valid | May perform only its authorized operations within all bounds | Eligibility is rechecked, never frozen |
| Session locked | Fresh-authentication and new trusted-selection routes wait; otherwise valid running work may continue | Yes, where unlock supplies the required evidence |
| Time validity uncertain | Pause operations depending on that deadline/window | Only if later evidence establishes validity and no durable invalidation occurred |
| Expiry established | No further protected operations under this grant | No; renewal requires a new authorized grant |
| Revoked, or operational parent revoked | No further protected operations; revocation cascades | No; a later authorized permission has a new identity/basis |
| Session ends for a session-bound grant | No further operations; copied handles remain dead | No; a new session needs a new valid authority path |
| Background creation session ends | Creation history stays; valid continuation dependencies determine eligibility | Logout alone does not invalidate the independently approved continuation |
| Budget consumed | Cannot exceed this pool/window even through another descendant or rule instance | A new authorized window may permit further work; changing caller IDs does not |

Partial results and known plaintext remain. No invalidation event makes prior disclosure unknown to its recipient or recalls an external dispatch.

```mermaid
flowchart LR
    I[Issued grant] --> C[Check current dependencies and bounds]
    C -->|Evidence sufficient| E[Eligible for this operation]
    C -->|Time or currentness uncertain| P[Pause affected operation]
    P -->|Validity established| C
    C -->|Expired, revoked, or session ended| X[Invalidated grant]
    E -->|Next operation or commit| C
    X --> N[New authority requires a separate authorized issuance]
```

The arrows describe evaluation, not an agent editing its own status. An expired or revoked record is never reopened by a clock correction, app restart, or old snapshot.

## Leases: installed state and working authority are separate

The original review deadline remains fixed. A lease also records whether it has written new user data, its pending review/removal decision, and the event that permits physical reversion or removal.

| State | Installed/data treatment | Authority treatment |
|---|---|---|
| Live, unreviewed | Keep the authorized change and track its data consequences | Only independently valid grants; no ambient rights |
| Review deadline reached, new user data exists | Held; no automatic destructive revert | Original lease-bounded background grants end at their deadline |
| Review deadline reached, no new user data, removal awaits the session boundary | Proposed `revert pending` state with notice | No renewal of expired grants; permitted person-directed finishing work follows its valid session rights |
| New user data is written while an unreviewed revert is pending | Promote to held before destructive removal | Protection of data does not grant broader or longer autonomous reach |
| Ratified | Change becomes permitted retained installed state | Existing grant deadlines stay fixed; any post-ratification grant comes from a separately specified signed rule |
| Declined with notice | Retain data; remove app/change at the agreed notice/session boundary | Proposed default: end lease-dependent autonomous grants on the decision; other rights must be checked by their actual dependencies |
| Declined immediately as harmful | Block/remove the program with a recorded reason; keep data | Do not let an old recipient/instance continue using a disabled execution profile |
| Removed/reverted | Keep user data and history according to their independent contracts | Installation-dependent execution authority is unavailable |

The declined rows are proposed operational details beyond the accepted data/notice protections. An explicit decline is not undone merely because the program subsequently writes more data; preservation retains the data, not a right to keep declined software installed.

`Revert pending` closes a timing gap in the earlier vocabulary: the decided rule defers an ordinary revert to session end, so an expired review deadline does not instantly remove the installed bits. Record that authorized transition state rather than call it drift or silently extend background permission. No new broad grant rides on the pending state.

The user-data safety flag must not be cleared by the app claiming it deleted its work. Classification and retained versions are protected facts. A review/decline workflow may resolve the lease; automatic expiry alone cannot erase the protection.

**Proposed staging precision:** a durable write to a protected user-data staging object counts for this flag even before a result is published. Publication and data preservation are different facts. Explicit scratch/cache storage follows its own admitted rule; it cannot silently become the classification for an existing user-data stage merely to allow lease reversion. The resource/lease boundary must order the durable flag with that write before it can acknowledge protected data or perform automatic removal. Concrete storage mechanics remain unselected.

That flag follows the platform's protected storage classification. It does not infer unique user work hidden in a settings/cache namespace. G11 in note 13 remains the semantic classification limit; a trusted user-data save cannot be retargeted there by the app.

## Ratification must not edit an old grant's expiry

Recommended precision for note 17: if a signed policy already defines finite post-ratification authority, the trusted issuer may create that resulting grant when the ratification condition is met. Keep the original grant's identity/deadline unchanged.

Bind issuance to the lease transition and its policy cardinality. Repeating the ratification receipt cannot issue unlimited fresh grants. New and old grants share all applicable parent/policy pools. If no such prior rule exists, ratification does not authorize continuing background work beyond its existing bounds.

This keeps agent ratification of a reversible change separate from discretionary grant issuance. An agent may cause a permitted ratification transition, but cannot choose new scope, timing, or authority policy. A widened rule remains the normal owner-approved authority change.

## Requests and exact human execution

| Phase | Meaning | Forbidden shortcut |
|---|---|---|
| Prepared | Software or a person assembles an immutable candidate | Treating preparation as approval |
| Awaiting required authority | Correct owner/operator envelope and any affected-user consent are identified | Asking an operator to approve an owner-only effect |
| Exact confirmation pending | Mechanically eligible workflow waits for its required fresh human evidence | Asking for authentication before a scope/invariant failure is resolved |
| Approved for one effect | Protected workflow holds a bounded, single-use approval | Giving the preparing agent a reusable family of execution rights |
| Commit attempt | Trusted executor rechecks current dependencies, identity, freshness, and record capacity | Using the approval after substitution, replay, or loss of authority |
| Completed, cancelled, failed, or uncertain | Preserve actual outcome and consumption | Resending an uncertain irreversible effect to make the status look complete |

Group A execution originates in the trusted human workflow. Retain the agent's preparation provenance, the confirming human, and the trusted executor as distinct fields. Keeping preparation history does not mean the agent completed the reserved action; clearing preparation history would lose useful attribution.

## Events are ordered, not guessed from UI timing

The commit gate defines whether revocation ordered before or after a protected effect. The time someone clicked "stop" and the time a network packet arrived are useful observations, but do not substitute for that defined local ordering.

Expiry applies at the start/commit boundary of a specified bounded operation. Work already irreversibly handed to a transport may finish later. The implementation must state the maximum unit and buffering it admits, and check later units again. This is not a promise of a zero-byte physical cutoff at an exact calendar instant.

Clock uncertainty, journal failure, and queued work must not silently convert a bounded operation into an unbounded one. If the required boundary cannot be established, report the limitation and narrow the claim.

## Cases requiring a consistency test

Exercise data written just before physical revert, decline followed by another write, ratification before and after grant expiry, repeated ratification/issuance, session end while a request waits, and a confirmation replay after recovery changes the epoch.

The expected results preserve the accepted owner-only and user-data rules. These tables clarify proposed transitions; they do not demonstrate an implementation's race handling.
