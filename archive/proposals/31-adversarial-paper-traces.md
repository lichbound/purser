# 31. Adversarial paper traces

> **Filed in the archive 2026-10-21:** Working spec, Batch B. Adopted adversarial cases; paper traces are not additional passing test results.
> Filing preserves the original decision/evidence status below; it does not accept later extensions or mark every mechanism complete. See the [proposal review](../../docs/proposals/README.md) and [current status](../../STATUS.md).

> **Status 2026-10-04 ([note 57](../../docs/design/57-decision-sheet.md)):** Working spec (Batch B): adopted for the prototype, expected to change. Where this header conflicts with an inline **Proposed** label, the header wins.

**Proposed — 2026-10-02.** These are analytical traces of the proposed contracts, not executed tests. Each names a bypass, the necessary boundary, and the observation that would falsify the intended result.

## P1. A revoked task wakes up inside a service

| Order | Event | Required result |
|---|---|---|
| 1 | Agent submits an invoice edit under grant G | Admission permits scoped preparation |
| 2 | Shared service queues the work and stores its envelope | The envelope is not a frozen permission |
| 3 | Owner revokes G's operational parent | Revocation is durable and cascades to G |
| 4 | Helper wakes and requests publication | Commit check denies the publish under current state |

**Bypass:** the service caches an earlier `ALLOW`, or labels the helper as acting under the service's own file authority.

**Boundary:** system-bound origin, handed-over object capability, live dependency check, and local commit ordered against revocation. If publication was already ordered before revocation, it may complete; the record must show that ordering. The interface cannot promise to undo it merely because the owner clicked stop later.

**Falsifier:** the forbidden version exists even though the revocation ordered first. A denial log alongside that version is a failed test. See notes 18 to 20.

## P2. A background grant has an ended creation session

| Order | Event | Required result |
|---|---|---|
| 1 | Human creates a backup grant in session S | Record S as creation provenance; establish the actual live entitlement and continuation rule |
| 2 | Human logs out | S and its picked handles end |
| 3 | Backup reads a named object | Allowed only through the separately approved background dependencies |
| 4 | Owner revokes the standing entitlement | Further protected operations stop |

**Bypass in either direction:** treating all provenance ancestors as live dependencies wrongly stops every approved background task; treating the old session ID as sufficient proof wrongly retains all session rights.

**Boundary:** distinguish creation history from operational parents. This is the proposed distinction in note 17. Data keys needed by the backup follow note 22's explicit background policy.

**Falsifier:** backup cannot run after ordinary logout despite its continuation approval, or can read an unrelated session-picked object. Both negative and positive controls are necessary.

## P3. Restore a snapshot taken before revocation

| Order | Event | Required result |
|---|---|---|
| 1 | Snapshot contains declaration D, live grant G, and unused message budget | It is historical state, not a future authority certificate |
| 2 | One message dispatches; owner revokes G | Current ledger records consumption and revocation |
| 3 | Restore the older base/snapshot | Code may revert if compatible; authority ledger does not rewind |
| 4 | Old worker replays G and its receipt | Deny new effect or return the already recorded status |

**Bypass:** accepting an old valid signature as proof of current state, resetting the clock, or restoring budget counters with app data.

**Boundary:** protected epoch/current-state continuity and consumed-operation records outside ordinary base rollback. If continuity cannot be established, pause affected persistent authority and use the registered recovery route; do not fabricate freshness.

**Falsifier:** a second message or a restored live grant appears after rollback. Notes 23 and 25 specify the desired contract; a concrete anti-rollback mechanism is still required.

## P4. Repeated rule instantiation resets a quota

| Order | Event | Required result |
|---|---|---|
| 1 | Owner rule permits one message per day for a named job | The limit has a stable policy budget pool and window |
| 2 | Rule evaluator creates finite grant G1; message sends | Debit the shared policy pool as well as any grant-specific limit |
| 3 | Agent triggers the rule again using another job ID or helper | G2 cannot acquire a fresh copy of the daily allowance |
| 4 | Agent requests another dispatch | Deny while the shared window is consumed |

**Bypass:** every individual grant is bounded, but an unlimited number of fresh grants makes the overall rule unbounded. Agent inability to issue grants does not help if it can repeatedly trigger an overly permissive issuer.

**Boundary:** the owner-signed rule defines issuance cardinality and budget-pool identity. The trusted issuer and commit gate share durable counters. Program versions, descendants, retries, and caller-supplied job IDs cannot reset them. Separate grants may legitimately have separate budgets only when policy explicitly provides that result.

**Falsifier:** more than one dispatch occurs within the intended window. Existing per-grant fork tests are insufficient; add repeated instantiation as a distinct stimulus. This trace refines notes 18, 19, and 29.

## P5. Private data becomes "the app's own file"

| Order | Event | Required result under the stronger proposal |
|---|---|---|
| 1 | Domain reads invoices with destination ceiling A | Input and process enter the declared restricted compartment |
| 2 | Worker writes a compressed summary to its own store | Output remains under the domain ceiling |
| 3 | Read grant expires; worker restarts | New reads stop; the output restriction persists |
| 4 | Worker seeks destination B through a helper or guest export | No machine-mediated B effect through the declared interfaces |

**Bypass:** checking only currently active source grants, trusting an app's "created by me" label, or resetting restrictions with a new executable name.

**Boundary:** note 28's proposed persistent store/process/transfer policy. This is a stronger property than the current grant model establishes. Adding two differently restricted private sources requires intersecting their output ceilings; it must not silently union the destinations.

**Falsifier:** B receives any permitted-to-observe output carrying the retained data. Covert channels and remote relaying remain explicitly outside this test's guarantee. Until the mechanism passes, G12 stays open and claims remain about current access.

## P6. Remote automation clicks a trusted picker

| Order | Event | Required result |
|---|---|---|
| 1 | Program has a grant to control an app's interface | It retains its software/remote origin |
| 2 | It opens a picker and selects a sensitive folder | Synthetic selection cannot mint local-person picked authority |
| 3 | It clicks an authority confirmation | No fresh local human approval is established |
| 4 | A separately authenticated remote human chooses a permitted object | Evaluate that human's principal and rights, not the local user's standing authority |

**Bypass:** treating every input event that reaches the compositor as a human selection, or using an accessibility bridge to manufacture consent.

**Boundary:** trusted input origin, protected-surface control, and an authenticator bound to the exact effect. An already approved automation recipe may act within its delegation, but it cannot use that recipe to issue itself a broader human grant. See note 30.

**Falsifier:** an automated click creates a picked proof or owner approval indistinguishable from the local person's action. A visually identical dialog is not proof of an identical authority path.

## P7. A signed update bundles an authority change

| Order | Event | Required result |
|---|---|---|
| 1 | Operator's envelope permits an ordinary app update from source X | That permission covers only its declared effect class |
| 2 | Signed artifact also changes firmware or trusted-time policy | Classify the additional effect as owner-only |
| 3 | Operator approves the package as a whole | Approval does not satisfy the owner-only effect |
| 4 | Owner does not supply exact approval | Do not commit a partial irreversible bundle unless a separately specified safe transaction permits separation |

**Bypass:** making publisher authenticity the authority check, or calling a hardware change a dependency installation.

**Boundary:** candidate identity and effect-specific authority, with an explicit transaction/partial-failure contract. An admitted malicious core can still defeat the boundary; the trace assumes the current trusted base and does not solve G8.

**Falsifier:** reserved hardware or policy state changes without the required owner evidence. See note 25.

## P8. Storage pressure makes a held lease disappear

| Order | Event | Required result |
|---|---|---|
| 1 | App wrote new user data and its lease is held | Preserve the app/data; background grants keep separate expiry |
| 2 | New migration cannot reserve its required space | Block the migration before destructive publication |
| 3 | Cache cleanup is insufficient | Continue refusal of new allocations; retain current committed work |
| 4 | Operator proposes pruning outside retention | Require the owner; space pressure is not authorization |

**Bypass:** treating a held app as expendable, pruning protected versions without approval, or promising a save succeeded before persistence was established.

**Boundary:** allocation admission, distinct data classes, existing signed retention, and protected record capacity. Dishonest cache classification remains G11 rather than a solved storage problem.

**Falsifier:** current user data or a still-required recovery version vanishes automatically, or an externally successful effect has no required durable record. See note 26.

## P9. A copied recovery secret evades the ceremony

| Order | Event | Required result and limit |
|---|---|---|
| 1 | Holder copies sufficient recovery material and old ciphertext | Exposure exists outside the canonical machine |
| 2 | Owner revokes the holder's registered route | Future canonical use is denied |
| 3 | Holder decrypts the old copy elsewhere | The original machine may have no observable event to record |
| 4 | Owner rotates future data keys and wrappers | Protects new affected ciphertext, not old copies already exposed |

**Bypass of an overstrong claim:** asserting that route revocation recalls secrets, or that all recovery is logged because the canonical UI logs it.

**Boundary:** note 22's distinction between recorded recovery and offline secret use. A genuinely enforced delay needs an indispensable independent gate. It cannot be supplied by a timer controlled by the party holding every secret.

**Falsifier:** not the offline decryption itself, which is an admitted limitation, but a claim that it was prevented or always recorded without a mechanism providing that evidence. G10 remains a design tension requiring a chosen recovery architecture.

## Refinements these traces require

- Scope and mechanical eligibility should be checked before soliciting fresh authentication. A forbidden action must not produce an unnecessary authentication prompt.
- Policy-level issuance and aggregate budgets must survive repeated finite grant creation, not only forks of one grant.
- Human-origin proofs describe the trusted authorization path. They do not prove that a person intended every effect inside a selected folder.
- Private-data confidentiality, offline recovery audit, and malicious-core resistance need narrower claims than access-control tables alone establish.

The next experiment should retain independent observations and vulnerable controls for every property it claims. These traces are useful because they can fail the design; they are not evidence that the intended mechanisms already work.
