# 16. Authority matrix

> **Filed in the archive 2026-10-21:** Accepted D4. Owner-only boundary adopted; the full OS action matrix is not a gateway implementation claim.
> Filing preserves the original decision/evidence status below; it does not accept later extensions or mark every mechanism complete. See the [proposal review](../../docs/proposals/README.md) and [current status](../../STATUS.md).

> **Status 2026-10-04 ([note 57](../../docs/design/57-decision-sheet.md)):** Accepted (D4). Where this header conflicts with an inline **Proposed** label, the header wins.

Drafted 2026-10-02. This note proposes an answer to threat-model gap G1: which requests an operator may approve, and which need the owner. It covers all eight group A actions from [note 04](../../docs/design/04-requests-leases-reversibility.md), plus the related requests introduced in [note 12](../../docs/design/12-apps.md).

**Status: partly Decided.** Matt accepted the owner-only boundary below on 2026-10-02. All other new approval conditions and mechanisms remain **Proposed**. The accepted boundary narrows the earlier owner-or-operator request rule.

## Decided authority boundary

**Decided** (2026-10-02, Matt): ownership changes, key changes, audit deletion and rollback-history destruction outside retention, retention-rule changes, trusted-time controls, firmware changes, and kiosk designation are owner-only. Operators cannot be delegated approval of these actions. Previously registered recovery remains a separate route, as already decided in note 03.

**Proposed:** operators could approve other requests only inside an envelope the owner has already signed. [Note 18](18-policy-evaluation-contract.md) makes this the recommended default, specifies broad-delegation authentication, and defines the evaluation order. Those new choices remain proposed.

## Existing decisions this draft preserves

- **Decided:** group A actions need a request. An agent may prepare one but cannot complete it; a human confirms through the trusted path ([notes 04](../../docs/design/04-requests-leases-reversibility.md) and [05](../../docs/design/05-agents-and-provenance.md)).
- **Decided:** on a personal machine an irreversible request becomes a confirmation with fresh authentication ([note 02](../../docs/design/02-principals.md)).
- **Decided:** user space requires notice; human interface objects require the user's grant as well as the owner's permission ([notes 02](../../docs/design/02-principals.md) and [12](../../docs/design/12-apps.md)).
- **Decided:** using recovery is recorded, replaces the owner's key, and restores authority and data access. The key design remains open ([note 03](../../docs/design/03-authority-and-declaration.md)).
- **Decided:** a kiosk has no user principal or user space, is visibly designated, and changing the designation is a request-list action that does not expose existing user data ([note 12](../../docs/design/12-apps.md)).

## Approval and execution

**Proposed.** Four steps have different authority:

| Step | Meaning | Who may do it |
|---|---|---|
| Prepare | Describe the action, targets, consequences, and recovery available | A person or a scoped agent |
| Approve | Decide that this particular request may proceed | The owner, or an operator where the matrix permits |
| Confirm | Authenticate through the trusted path against the exact action being approved | The approving human; a separate user grant is also needed for human interface objects |
| Execute | Apply the confirmed operation through the system | The trusted system mechanism, recording both the approving principal and any initiating program |

Owner-only means that an operator cannot substitute its approval for the owner's. It does not mean the owner must perform every mechanical step. The confirmed operation may be carried out by the system, but confirmation gives no agent a reusable right to complete group A actions.

An operator may prepare any row only where its existing grant permits preparation. For an owner-only row it may submit the prepared request to the owner. An owner-signed operator grant alone is insufficient to execute that row: the particular operation still needs the owner's confirmation.

## Request authority

A1 to A8 retain the numbering in note 04. A8 is split into its distinct effects so that a harmless description cannot hide a change to authority. Approval cells marked **Decided** implement Matt's choice above. Other approval cells and the detailed conditions remain **Proposed**. Related requests retain their own scope; listing a broad delegation here does not decide that every delegation belongs to group A.

| Reference | Action | Who may approve | Conditions |
|---|---|---|---|
| A1 | Destroy or replace owner key material | **Decided:** owner only; registered recovery is a separate route | Confirm the exact key and consequence for authority and data access |
| A2 | Transfer ownership | **Decided:** current owner only; registered recovery is a separate route | Name the new owner and disposition of existing grants and data |
| A3 | Delete or truncate audit records outside retention | **Decided:** owner only | Name the exact records; preserve evidence that deletion was authorized |
| A4 | Discard rollback history outside retention | **Decided:** owner only | Name the versions and affected recovery options |
| A5 | Secure erase, reformat, or repartition storage outside the versioned store | Owner or an explicitly authorized operator | Operator scope must name the storage; exclude anything that destroys keys, protected records, rollback history, or trusted system state |
| A6 | Re-key or destroy disk encryption keys | **Decided:** owner only | Even a re-key that preserves data can change who can recover it |
| A7 | Change firmware, boot-chain, security-chip, or peripheral firmware state | **Decided:** owner only | Hardware changes can undermine enforcement; operator approval is excluded for firmware updates |
| A8 | Create authority that outlives its creating lease before ratification | Owner or an explicitly authorized operator | Scope and maximum duration must fit an existing owner-signed envelope; no self-extension by software |
| A8 | Widen the lease-eligible set or change rules that create authority | Owner only | An operator cannot make an initially forbidden request approvable by changing its own envelope |
| A8 | Add an operator or enlarge an operator's grant | Owner only | Name the principal, operations, scope, and expiry |
| A8 | Roll back trusted time or alter the basis for expiry checks | **Decided:** owner only | Existing grants must not regain life as an accidental consequence; display-clock changes are a separate operation |
| Related | Add, replace, or revoke recovery key material | **Decided:** owner only | Recovery keys can restore authority and data access |
| Related | Add, replace, or revoke a recovery holder | Owner only | Holder-management details remain proposed; inviting one is already the owner's choice in note 03 |
| Related | Change retention rules for audit or rollback history | **Decided:** owner only | An operator must not erase evidence by first shortening retention |
| Related | Change kiosk designation | **Decided:** owner only | Preserve all three decided guards; setting the designation alone cannot expose old user data |
| Related | Take over a departed user's space | Owner or an explicitly authorized operator | Name the user space, purpose, and resulting access; record and notify; no inherited human interface consent |
| Related | Grant broad access to data or control of programs | Owner or an explicitly authorized operator | Stay inside an existing envelope; disclose the program, scope, expiry, and revocation route; announce access to user space |
| Related | Grant access to human interface objects | Owner permission or an authorized operator, plus the user's grant | A rule may permit access but cannot supply the user's consent; the user may refuse or revoke |

For rows permitting an operator, **Proposed:** require fresh authentication from the approving operator. For broad delegations on a personal machine, require fresh authentication from the owner as proposed in gap G3. These authentication requirements are proposals, not a claim that G3 is already settled.

The request envelope is also **Proposed**: an operator can approve only the operations, resources, and bounds named in its owner-signed grant. An unmatched request goes to the owner. Ratifying a reversible change does not confer authority to approve these requests.

## Rules for every request

**Proposed.** These checks keep the table from being bypassed through another action name.

1. **Classify by effect as well as operation.** If formatting a disk also deletes protected audit records or destroys encryption keys, every applicable row must pass. The most restrictive required approval applies. If the effects cannot be established, require owner review rather than operator approval.
2. **Bind confirmation to the operation.** Include the resource identities, program, parameters, declaration revision, and relevant grant revisions. Changed targets or parameters require a new confirmation. A pathname alone is not a stable resource identity.
3. **Recheck before committing.** An operator's grant, request approval, and any required user consent must still be valid when the effect becomes irreversible. Queueing work reserves no authority. Revocation or a policy change stops it before that point.
4. **Reject replay.** A confirmed request authorizes one recorded operation. It cannot be reused as a grant or repeated for a different target. A retry needs to reconcile whether the first operation already committed.
5. **Record approval and outcome.** Keep the initiating principal and program, approver, trusted confirmation, applicable rule, affected resources, and success, failure, or cancellation. An agent's preparation remains attributed to the agent.
6. **An unavailable owner does not enlarge an operator's grant.** There is no emergency bypass in this draft. A registered recovery route has its own requirements; an unreachable owner is insufficient to invoke it.

These are requirements for the proposed policy evaluator, not implemented guarantees. The exact atomic commit protocol is still to be specified.

## Retention and recovery limits

**Proposed.** Routine pruning under an unchanged, owner-signed retention rule remains the group B case in note 04. A retention worker may carry out that rule; it cannot choose a younger cutoff, shrink the rule, or delete a different class of records. Audit export and deletion of exported copies need separately bounded authority.

Before exceptional audit deletion, retain a minimal authorization record outside the range being removed, stating who approved which deletion. That record must itself have a declared retention rule. This establishes that a deletion was authorized, not the contents of the deleted history. Where an independently held checkpoint exists, reference it; this draft does not require an always-connected external witness.

The owner remains able to authorize loss of evidence or recovery options. The proposed protection is against an operator doing so independently. A compromised core can still suppress evidence; gap G5 and the limits in [note 09](../../docs/design/09-audit.md) remain.

Recovery availability depends on the action:

| Action class | Available route or limit |
|---|---|
| Key loss or ownership lockout | Previously registered recovery, subject to a key design that is not yet specified |
| Destruction of data, keys, or history | Only retained independent material can help; recording approval does not undo destruction |
| Firmware or boot changes | A separate boot or hardware recovery path, if supported; ordinary file rollback cannot be assumed |
| Revoking a grant or changing policy | Restore a permitted configuration with new approval; this cannot undo data already disclosed or an external commitment |

## Cases that test the matrix

**Proposed outcomes.** These are paper checks for the draft, not passing implementation tests.

| Attempt | Outcome | Reason |
|---|---|---|
| A compromised operator approves deletion of the last week of audit | Refuse operator approval; require the owner | A3 |
| The operator changes retention from 30 days to zero, then requests routine pruning | Refuse the retention change | Changing the rule is owner-only, even if pruning under a valid rule is routine |
| A storage operator formats an approved USB drive | Permit after its scoped request and fresh confirmation | A5; target is outside protected system storage |
| The same operator formats the disk holding the audit and owner keys | Refuse operator approval | Effects invoke A1, A3, and potentially A6 as well as A5 |
| An agent prepares an owner-approved key replacement, then tries to reuse the approval | Reject reuse | The system performs one confirmed operation; the agent gains no key-management authority |
| A remote-support operator has permission for screen access but the user declines | Refuse access | Owner permission does not replace the user's grant |
| The owner confirms a kiosk conversion on a machine with existing user data | Do not expose that data through the designation change | The decided kiosk guards still apply; treatment of existing space needs its own authorized transition |

## Decisions still needed

1. Decide the remaining proposed approval rows: changing the lease envelope, operator grants, recovery-holder management, and requests that may be approved by an operator. The owner-only set above is accepted.
2. Accept or reject operator approval only within an explicit owner-signed envelope. This answers the operator-envelope question in note 02.
3. Decide whether recurring firmware maintenance needs a separate bounded rule. The existing ban on agents completing group A actions prevents silently treating it as ordinary automatic updating.
4. Review the proposed evaluator and commit protocol in [notes 18](18-policy-evaluation-contract.md) and [19](19-capabilities-and-service-commits.md). The recovery ceremony and concrete enforcement mechanisms are still to be specified.

The session-lifetime proposal is developed separately in [note 17](17-delegation-lifetimes.md). The proposed policy-evaluation contract now uses this matrix to select the approver for a request; its new default choices are explicitly marked.

[Note 29](../../docs/proposals/29-everyday-workflows.md#departed-user-takeover) now specifies a proposed takeover sequence: exact data domain, explicit end of former operational entitlements, new service authority rather than old-user impersonation, and no inherited human-interface consent. Access to the departed person's notice history remains a separate unresolved delivery question.
