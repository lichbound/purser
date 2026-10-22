# 47. Ownership handoff and reset

> **Suitability review 2026-10-21:** Low immediate fit: whole-machine ownership transfer. See the [current assessment](README.md#retained-proposals). Existing decisions and deferrals below remain in force; this review does not authorize implementation.

> **Status 2026-10-04 ([note 57](../design/57-decision-sheet.md)):** Deferred (Batch C): no further work until pulled back in. Where this header conflicts with an inline **Proposed** label, the header wins.

**Proposed — 2026-10-03.** Develops transferable ownership in [note 03](../design/03-authority-and-declaration.md) and data/key disposition in [note 22](22-keys-and-recovery.md). It preserves the accepted owner-only transfer/key boundary, the separate registered recovery route, and the rule that an unauthenticated ownership reset must not reveal old protected data.

The recommendation is an exact handoff with three explicit choices: who becomes owner, which data carries forward, and which enforcement base the recipient trusts. Changing the owner name or wrapping a key does not settle all three.

## Distinct transitions

| Transition | Required authority | Intended result |
|---|---|---|
| Current-owner handoff | Current owner confirms the exact recipient and effects; proposed recipient possession/acceptance check | New registered authority line on this device, with stated data and trust choices |
| Registered recovery | Previously established recovery mechanism under its actual conditions | Replacement authority/data access, with currentness limits from note 33 |
| Fresh reset without old recovery proof | Declared reset mechanism and fresh provisioning | New system only; no inherited protected data, sessions, grants, or claim of old-owner authorization |

A normal operator grant cannot substitute for the owner's transfer approval. An agent can prepare the inventory and proposed handoff, but the trusted human workflow completes it. Recovery proof is not automatically proof that the actor represents the legally rightful owner; the OS records its enforcement role and route.

## Data disposition must be part of the confirmation

| Choice | Consequence |
|---|---|
| Clean handoff | Start a fresh data-key hierarchy and expose none of the old protected stores to the new owner |
| Carry selected stores | Identify the exact stores/versions and new access; preserve their historical attribution as history, not live grants |
| Carry applications/configuration | Review admitted code, sources, and policy separately; copying installed bits does not inherit their old runtime authority |
| Keep an old backup elsewhere | Its old data/key exposure remains; it is not made secret by the local handoff |

An old owner or recovery holder who retained plaintext or sufficient keys cannot be made to forget it. Rewrapping the same data key for a new owner does not revoke the old key copy. Protecting future new data from that former party requires the chosen new key/domain policy and a trusted base; it cannot erase the past exposure.

Clean handoff is an access claim about the newly provisioned hierarchy. It is not proof that every old plaintext remnant, backup, peripheral, or outside copy has been physically sanitized. Any requested destruction of keys, protected history, or nonversioned storage retains its actual approval/effect classification.

On a managed machine, handoff of stored work data uses the owner-with-notice contract. It does not carry human-interface consent into the new ownership/session context. A departing person's notice access still needs the route discussed in [note 29](29-everyday-workflows.md#departed-user-takeover).

## Proposed handoff sequence

1. **Inventory the effect.** Identify current owner/epoch, intended recipient, stores and applications to retain, destruction/recovery consequences, and any outside accounts involved. Preparation remains within its authorized scope.
2. **Establish the recipient.** Use a reviewed possession-binding and acceptance mechanism for the recipient's new authority key. A typed display name or unchecked payload is insufficient. The cryptographic mechanism is unselected.
3. **Establish the recipient's recovery route.** Verify the required new recovery setup against a synthetic item. Do not carry an old invited holder forward silently. The accepted personal setup exception still applies.
4. **Prepare data and trusted state.** Make the retained data available under the chosen new hierarchy, preserve required history, and establish the recipient's approved code/source choices. Preparation does not activate the new owner or erase the old route.
5. **Confirm the exact transition.** The current owner authenticates afresh through the protected surface; bind recipient, data/trust choices, revisions, and irreversible consequences. Recheck current authority and required record capacity at commit.
6. **Commit the local authority transition.** Publish the new epoch/owner and end old operative sessions, approvals, grants, and inherited operator/recovery routes as specified. Existing installed data alone supplies no continuing rights.
7. **Verify and record the result.** The recipient establishes a fresh session and checks the intended data/recovery access. Preserve the actual transition and any failed or uncertain component; do not show complete success based only on a renamed profile.

The exact local transaction and crash recovery require a mechanism. An in-place authority ledger can define a local transition order; that does not imply a general atomic ownership transaction between several disconnected devices or outside accounts.

A failure before commit should retain the original live authority and staged state within its contract. A failure around commit must recover which local authority line was published or enter constrained recovery. It must not silently activate both sets of live local grants.

Do not delete the sole working data/recovery route merely because a proposed successor key exists. Admission and final verification must demonstrate the promised access for the chosen test scope. Hardware loss or dishonest storage can exceed the supported failure model; no paper sequence alone proves recoverability.

## The recipient needs its own trust decision

The previous owner could authorize core or firmware changes. A correct transfer record does not prove that this inherited base is honest. The recipient needs a justified provisioning/verification route for the code, boot chain, firmware, and hardware it will rely on.

Where a trusted base cannot be established, report that limit. A factory-reset label is not evidence against every malicious inherited firmware state. This is the handoff consequence of G8, not a reason to give an operator ownership power.

The project has not selected a hardware reset, measured-boot, firmware recovery, or supplier-attestation mechanism. Those need concrete assumptions and evidence. Owner-held policy cannot independently verify the component enforcing that policy merely by asking it whether it is trustworthy.

## External accounts are separate authority

Transferring the local machine does not transfer a mail account, cloud backup, subscription, remote repository, or a provider's recovery identity. Each outside service applies its own account and continuity contract.

The local handoff should remove obsolete local credentials/routes under their authorized contracts and require deliberate setup of continuing outside access. It cannot claim to revoke secrets copied by the former owner or force a remote provider to recognize the new local owner.

Outstanding external attempts keep their real outcome and consumption. A new local epoch does not make an uncertain payment, upload, or message disappear. Reconcile using an adequate receiver contract or show the possible duplicate consequence before new authorization.

## Reset and stale copies

A fresh reset does not present an old declaration as current authority. It creates fresh provisioning state without granting access to protected old stores. The existing owner-only control applies to ordinary authorized key/history changes; someone physically destroying storage remains outside the machine's ability to prevent loss.

On the functioning device, a chosen protected currentness anchor may reject an older owner state. On another restored device, an old self-contained backup and sufficient material can still form a separate local instance or reveal old data. The handoff cannot prove that no such copy exists. G13 remains the limit on globally unique/current authority.

## Paper cases and evidence questions

Test an operator-only transfer attempt, recipient-key substitution, a declined recipient, lost acknowledgement around the local transition, a stale old-owner snapshot, old background grants after handoff, and retained data under a new key hierarchy.

Also test an old recovery holder with copied material and an inherited untrusted core. Their continued old-data exposure or ability to bypass a compromised base must not be mislabeled as protection supplied by the transfer ceremony.

The desired evidence distinguishes local authority change, readable selected data, fresh recovery, and trust establishment. Those are separate results. This remains a conceptual contract, not a working ownership protocol.
