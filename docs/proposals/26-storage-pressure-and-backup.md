# 26. Storage pressure, retention, and backup

> **Suitability review 2026-10-21:** Close fit after narrowing: storage and backup. See the [current assessment](README.md#retained-proposals). Existing decisions and deferrals below remain in force; this review does not authorize implementation.

> **Status 2026-10-04 ([note 57](../design/57-decision-sheet.md)):** Deferred (Batch C): no further work until pulled back in. Where this header conflicts with an inline **Proposed** label, the header wins.

**Proposed — 2026-10-02.** Develops the space questions in [note 04](../design/04-requests-leases-reversibility.md) and G7 in [the threat model](../design/13-threat-model.md). The decided protections remain: no automatic revert of new user data, held leases preserve the app and its data, unclassified storage is user data, and retention changes or exceptional history deletion require the owner.

## Preservation needs admission limits

Finite storage cannot support unbounded writes while preserving every committed version. The recommendation is to admit work only within an explicit allocation budget and reserve the storage required for its promised transaction and recovery consequences.

When the budget cannot be met, fail the new allocation before publishing a partial result. Keep existing committed data. Show which operation is blocked and how much space or policy change it needs. This is a controlled loss of availability, not an automatic decision to destroy protected work.

The contract does not promise preservation of uncommitted process memory or recovery from dead hardware. An editor should reserve save space, autosave within its budget, and report failed persistence plainly. The OS cannot make an app's unsaved state durable without an agreed interface.

## Account for physical liability

| Allocation | Who carries it | Admission condition |
|---|---|---|
| Current user data | Its user or data domain | Available domain budget and transaction space |
| App cache | The app's bounded cache pool | Reclaimable by the declared cache contract |
| Settings and their retained versions | The app/user domain | Version budget within owner-signed retention |
| Held app and data needed to use it | Its lease/domain | Included from installation; holding is not a fresh unlimited allocation |
| Pre-migration versions and new output | The update transaction's domain | Reserve the required worst-case allocation before migration begins |
| Base fallback image and repair material | Platform pool | Protect the promised fallback while admitting a new base |
| Audit, revocation, and authority state | Protected platform pool | Reserve before an operation needing a durable record or authority transition |

Copy-on-write sharing makes a snapshot cheap initially, not free forever. Metadata still has a cost, and later rewrites may require separate blocks while old versions remain pinned. Logical file size and physical exclusive allocation must both be reported, along with the assumptions behind a reservation.

Shared blocks need a deterministic accounting policy. A new snapshot can increase future liability without allocating the whole file immediately. The first design should prefer understandable conservative reservations over optimistic overcommit that cannot honor the retention contract.

## Recommended pressure order

1. Stop speculative downloads and other expendable staging work. Cancel only transactions whose cancellation cannot discard a published user result.
2. Reclaim declared cache within its cache contract. Do not relabel user data as cache to obtain space.
3. Remove staging artifacts and unused base artifacts whose retention and fallback obligations are already satisfied.
4. Prune historical versions only when the existing owner-signed retention rule permits it. Keep references needed by still-valid recovery obligations until those obligations end under that same contract.
5. Refuse new allocations that still cannot be reserved. Offer exporting data, adding capacity, or an explicit owner decision about retention or exceptional deletion.

Never invent an emergency retention rule because space is low. Operators can manage allocations within their signed envelope; they cannot approve the reserved retention changes or exceptional deletion. A personal owner sees a concrete fresh-authentication confirmation when such a change is necessary.

The protected platform pool also needs limits and a reserved repair path. One noisy app must not consume it by emitting unlimited audit events. Admission can throttle or deny that app's record-producing operations. Required file commits and external dispatches must not proceed unrecorded merely because their log allocation failed.

Reserving space improves the designed failure behavior; it does not guarantee progress against every resource-exhaustion attack. CPU, memory, and device failures need separate policies.

## A full disk example

Suppose a held mail app has a 20 GB local archive, an update may rewrite all 20 GB, and its retention rule requires the pre-update archive for 30 days. The disk has 6 GB of unreserved space.

The update is blocked before migration. The app remains held and usable with otherwise valid rights. Existing data stays. If 2 GB of permitted cache can be reclaimed, the resulting 8 GB is still insufficient; the system does not pretend that snapshot creation alone solved the liability.

The owner may add capacity, export data, or approve a different retention contract with the consequences shown. A rule forbidding that change leaves the update blocked. The unresolved security risk of an unpatched app is displayed; it does not authorize silent archive deletion.

An update can use a less costly migration strategy if its actual allocation and rollback behavior can be established. A smaller app-declared estimate by itself is not that evidence.

## Retention is not latest-data deletion

Retained history may expire under a signed rule. That does not mean an app's current user data expires when its lease does. Removing the app also does not remove the current data.

If ordinary editing replaces or deletes a document, retain its prior version for the promised window and attribute the change. The window eventually closes under the standing rule. Exceptional secure erasure or destruction outside that rule keeps its owner-only classification.

Pins must have an owner, reason, space budget, and release condition. An app cannot declare every historical version permanently pinned and obtain unlimited storage. If an existing obligation cannot fit, new work stops; the system does not silently withdraw the obligation.

## Cache classification has a trust limit

The safe default catches missing classification. It does not catch a dishonest or buggy app that puts unique work in a declared cache location. File contents do not mechanically reveal whether they can be rebuilt.

Recommended platform behavior:

- Trusted picking and saving create user-data objects; an app cannot retarget those capabilities into a cache pool.
- A cache interface states that its contents may disappear without further consent. It has a separate bounded namespace and cannot erase the original objects from which a cache was derived.
- Developers should declare a rebuild source where practical. A missing or untrustworthy rebuild source prevents claiming that the platform has verified recoverability.
- The system shows cache storage separately and never automatically moves unclassified or user-data objects there.

This is G11: the platform can enforce storage classes and retention, but cannot guarantee the semantic honesty of an app's classification. A stronger promise would require restricted cache constructions or retaining all app output, with significant compatibility and space costs. Neither has been selected.

The same semantic limit affects settings. A program could put a unique archive in its settings namespace; reverting that namespace then hides or replaces work even though the platform followed the declared class. Versioned settings may preserve a recoverable prior/new version within retention, but do not prove that automatic revert was appropriate for the contents. Trusted save routes should continue creating user-data objects. The accepted settings/cache split remains; it must not be described as a semantic classifier for arbitrary app output.

## Backup is another bounded job

Rollback on the same disk is not backup. Recovery credentials restore access to available ciphertext; they do not reconstruct absent files.

A proposed backup grant names the data domains it may read, one approved backup destination, its schedule/lifetime, and an allocation or transfer budget. It does not need permission to edit source documents. Background key release follows note 22. Remote credentials should remain in the narrow backup service rather than being handed to arbitrary callers.

Separate adding backup versions from deleting them. Routine remote pruning follows an explicit retention rule; a backup job does not acquire permission to destroy all history because it can upload a new version. The destination's own enforcement and independence must be evaluated: a local rule alone cannot prevent a compromised remote account from deleting remote copies.

The permission screen must say that backup sends the named data to the named destination. Encryption can reduce what the destination learns about content; it does not remove traffic metadata or recall uploaded ciphertext.

Test restoration with a small synthetic file and the chosen recovery route. Later checks should confirm that a backup is recent, readable, and covers the intended stores. A green upload result is insufficient evidence of recovery. No backup product or service is selected by this concept note.

[Note 55](55-private-output-backup-and-restore.md) extends the stronger private-output proposal through archival storage and restore. Preserve restriction/content associations, quarantine unsupported restores, and report excluded stores. A readable outside backup cannot promise universal enforcement against a holder with enough copied secrets.

## Cases to carry into an experiment

Check storage exhaustion during a versioned write, audit reservation failure before dispatch, a migration whose estimate was too small, a held lease with expired background authority, cache reclamation during a rebuild, an app falsely labeling unique output as cache, and loss of the main disk with and without an independent readable backup.

For each, distinguish preserved committed data, failed new work, missing unsaved state, and unavailable recovery. Avoid the undifferentiated claim that "nothing is ever lost."
