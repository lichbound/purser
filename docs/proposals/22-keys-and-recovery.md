# 22. Keys and recovery

> **Suitability review 2026-10-21:** Close fit: narrow to Locker recovery. See the [current assessment](README.md#retained-proposals). Existing decisions and deferrals below remain in force; this review does not authorize implementation.

> **Status 2026-10-04 ([note 57](../design/57-decision-sheet.md)):** Recovery promise accepted (D8); mechanism details deferred. Where this header conflicts with an inline **Proposed** label, the header wins.

Drafted 2026-10-02. **Proposed design**, preserving the decided requirement that recovery restores authority and data access, and that a recovery holder is invited, visible, and revocable. This note defines key roles and recovery behavior; it does not select a cryptographic suite or supply a reviewed protocol.

The recommendation is to separate authority signing from data decryption. Recovering ownership creates a new authority key and authorizes rewrapping data keys. It need not recreate the private signing key that died with the old hardware.

## Key roles

| Role | Used for | Does not imply |
|---|---|---|
| Owner authority key | Sign declaration changes and owner-only approvals | Ability for every operator or app to decrypt user data |
| Device binding key | Identify an enrolled device and bind local protected material to an accepted enforcement state | Ownership of the machine or a generic recovery right |
| Data keys | Encrypt specific stores or key domains; used by the trusted storage service under valid access authority | Permission to disclose the raw keys to the requesting program |
| Recovery credentials and envelopes | Authorize a registered recovery route and recover access to the data-key hierarchy | A guarantee that a copied recovery secret can be recalled |
| Audit integrity key | Authenticate checkpoints and continuity of recorded history | Proof that the core recorded every action or that deleted data can be restored |

The roles may be implemented with a hierarchy of reviewed mechanisms, but they should remain separate in the policy model. Loss or rotation of one role must have an explicit consequence for the others. Old public verification material is retained so historical declarations and approvals remain interpretable after rotation.

## Session and background data access

Interactive authentication makes session-bound access available to the storage broker. Apps receive plaintext only for authorized objects; they do not receive the broker's data keys merely because they hold a file capability.

A background grant that explicitly survives logout authorizes the broker to continue accessing only that grant's data domains, operations, and lifetime. It can therefore require usable decryption material after the human session ends. At grant expiry or revocation, the broker stops further reads and publishes; plaintext already delivered to a process cannot be made unknown.

**Proposed correction to the security promise:** logout ends session authority and its session-only handles. It cannot promise that all data keys are absent while legitimate background work can read encrypted data. A stolen logged-out machine's protection depends on the key-release policy, accepted core and hardware, and the bounded background grants that remain. A powered-off device and an unattended device that boots approved services need separate analysis.

Where possible, separate data domains so a mail-sync grant does not require the same key access as the whole home folder. Actual key granularity, broker memory cleanup, crash dumps, suspend images, and already-delivered plaintext need a concrete design. Avoid claiming that revoking a handle erases information already learned.

## Recovery routes

| Route | Proposed behavior | Trust and availability limit |
|---|---|---|
| Owner's offline recovery material | Restore authority on a replacement device and unwrap the recoverable data-key hierarchy | Whoever obtains a sufficient copy may decrypt retained ciphertext outside the normal system |
| Owner's second enrolled device | Authenticate an exact recovery operation and transfer protected recovery material through a reviewed channel | Depends on that device and its credentials still being available |
| Invited recovery holder | Participate through a separately registered route with a stated grant, expiry, and optional waiting period | A holder with unrestricted decryption material may bypass software ceremony controls; a restricted route needs an independent enforcing gate |
| Reset without recovery proof | Create a new owner for a fresh system, destroying access to existing protected data | It cannot restore the old owner's data or silently inherit their grants |

Default recommendation: the owner keeps an offline route and may additionally register a second device. A third-party route is optional, as already decided. Test recovery during setup against a synthetic encrypted item so that the ceremony establishes a working route rather than merely asking the person to save a code.

## Recovery ceremony

1. **Identify the scope.** Select the machine identity, last available declaration, recovery route, and exact data stores. Recovering the authority record alone is not recovering the data.
2. **Verify recovery proof.** Use the registered mechanism. The previous authority key may be unavailable; that is the point of recovery. A normal operator grant or an unreachable owner is insufficient.
3. **Present consequences.** Name the replacement owner key, affected data access, grants to revoke or reconsider, and any waiting period. Do not transfer old interactive sessions.
4. **Enforce the route's conditions.** A waiting period needs a trusted timer and an enforcing party or device outside the recovering actor's control. If these are absent, report that the condition cannot be proved; do not claim it was enforced.
5. **Create a new authority epoch.** Generate a replacement owner key; record the recovery authorization and the predecessor identity. Old session handles and previously minted confirmation receipts do not survive the transition.
6. **Restore data access.** Rewrap surviving data keys for the new accepted device and owner context using a reviewed mechanism. Do not claim that this restores missing ciphertext.
7. **Review continuity.** Default to no autonomous old delegations until the recovered declaration and identities have been checked. A separately confirmed rule may restore specific services. A backup may contain a stale revocation state, so old capabilities are not imported as live proof.
8. **Record and notify.** The trusted recovery system records the transition and sends notice through the registered routes that remain available. An unavailable old device is not a promise of delivered notice.

These are requirements for a ceremony, not a claim that the cryptographic authorization, continuity, and rewrapping problems have been solved. A production protocol needs specialist review.

## Audit and waiting periods

The decided normal recovery path is always recorded by the trusted system. This does not establish that every use of copied recovery material is observable. Someone with a sufficient offline decryption secret can access copied ciphertext without importing a new owner into that system.

Likewise, a waiting-period setting cannot restrain someone who already holds all material required to decrypt or replace authority independently. A holder-assisted route that promises an enforced delay must keep some indispensable authorization or key-use step behind a separately trusted gate. The threat model must name that gate and what happens when it is unavailable or compromised.

**Proposed default:** immediate offline self-recovery; optional delayed holder-assisted recovery only where its independent gate can enforce the delay and record use. This preserves the decided optional waiting period while exposing its trust requirement. It does not impose a new service on a personal machine that chose only offline recovery.

## Revocation and transfer

Revoking a recovery holder stops future authorized use of its route. If the holder ever obtained reusable decryption material, revocation cannot make that material unknown. Protect future data by rotating affected data keys and removing the holder's wrappers. Older ciphertext or plaintext copies remain exposed to whoever retained their corresponding keys.

Ownership transfer therefore needs a data disposition choice. A clean transfer can erase old data access and start a new key hierarchy. A transfer that carries data forward requires an explicit authorized handoff; it cannot promise that the old owner forgot what they could previously read. Key deletion and exceptional history loss remain owner-only under note 16.

[Note 47](47-ownership-handoff-and-reset.md) supplies a proposed ceremony and failure cases. Fresh recovery, local epoch change, selected data access, and trust in the inherited core are separate obligations. A correct handoff record alone cannot establish that the old owner's firmware is trustworthy.

## Failure cases to check

| Case | Expected outcome |
|---|---|
| Main security chip dies, owner kept working recovery material and ciphertext backup | New authority key and recovered data access; old interactive sessions remain dead |
| Disk dies, recovery material survives, but no data backup exists | Authority can be recreated; missing data cannot be reconstructed |
| A recovery holder is revoked after it copied a sufficient offline secret | Registered route is denied; old copied ciphertext is still at risk; do not claim retroactive secrecy |
| Holder recovery requests a delay but has no independent gate | Refuse the claim of an enforced delay; choose or redesign the route explicitly |
| A stolen machine is reset without recovery proof | Fresh system only; no access to old protected data |
| A recovered snapshot contains a grant that had been revoked later | Do not treat the snapshot's grant as live; the new authority epoch requires review |
| An unattended grant expires after reading a file | Further protected operations stop; information already delivered is not erased by policy |

## Remaining specification

Choose the key hierarchy, authenticated envelope format, chip and boot assumptions, recovery proof, revocation continuity, backup format, and audit checkpoint mechanism. Define what a compromised new device can learn during recovery. Separate these from the owner/user consent problem: a hostile owner replacing the core remains G8.

This draft exposes two additional gaps for note 13: G9, session key release versus approved unattended data access; and G10, recorded recovery versus offline copies of sufficient recovery secrets.

[Note 33](../../archive/proposals/33-authority-state-and-freshness.md) adds G13's currentness limit. The promise that a revoked registered route is denied assumes a current authority view. An old offline backup on replacement hardware cannot independently prove a later revocation. Recovery suspends old autonomous grants and creates a new local epoch, but globally current ownership requires an additional continuity source if that property is required.
