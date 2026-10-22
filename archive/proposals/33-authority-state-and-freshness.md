# 33. One authority model, several kinds of state

> **Filed in the archive 2026-10-21:** Accepted D12/D8. Durable authority/consumption separation adopted; global freshness and offline recovery forks remain limits.
> Filing preserves the original decision/evidence status below; it does not accept later extensions or mark every mechanism complete. See the [proposal review](../../docs/proposals/README.md) and [current status](../../STATUS.md).

> **Status 2026-10-04 ([note 57](../../docs/design/57-decision-sheet.md)):** Accepted (D12, D8). Where this header conflicts with an inline **Proposed** label, the header wins.

**Proposed — 2026-10-02.** Refines the declaration in [note 03](../../docs/design/03-authority-and-declaration.md) and the current-state inputs in [note 18](18-policy-evaluation-contract.md). The recommendation is one logical authority model, with separate durable state for policy, live grants, consumption, and recorded effects.

## A signed declaration is not the whole runtime

The decided permitted-state rule is the signed declaration plus live or held leases. The declaration can authorize deterministic grant issuance and runtime transitions. It need not contain a newly owner-signed document for every read, queued call, quota debit, or expiry event.

Those runtime facts nevertheless affect authority. They must be protected, current, and interpreted under the signed policy. "One point of authority" should mean one coherent derivation of permission, not one snapshot file that can rewind every consequence.

| State | Contains | Who may cause a transition |
|---|---|---|
| Signed policy/declaration | Permitted installed state, principal roles, lease rules, approved sources, grant templates, retention and trust choices | Owner, or a tightly specified existing signed rule where permitted |
| Lease state | Live/held/ratified/declined change, authorized pending removal, original deadline, data consequences | Evaluator and authorized ratification/decline workflow |
| Grant/dependency state | Issuer basis, scope, recipient, parents, lifetime, continuation rule, revocations | Trusted issuer under a rule or valid human approval; never an agent's discretion |
| Consumption ledger | Operation IDs, issuance cardinality, budget-pool debits, pending/unknown external attempts | Commit/issuance gates under the applicable policy |
| Authority continuity | Epoch, current revisions, anti-rollback evidence, recovery transition | Protected authority manager and registered recovery workflow |
| Data/version state | Committed contents and retained versions | Authorized resource operations under their storage contract |
| Audit evidence | Origins, decisions, effects, uncertainty, and checkpoint continuity | Trusted recording components, with service outcomes separately attributed |

Separating these roles does not imply seven independent permission systems. The evaluator consumes them as one current view. A field's authoritative source is explicit; caller payloads cannot supply a newer revocation revision or an older budget balance.

[Note 39](39-authority-state-transitions.md) specifies pending removal and separate post-ratification issuance. Retained installed state and eligibility for an operation are different facts. A transition cannot silently change an old grant's deadline or erase its consumption.

## Derived authority carries its basis

Each issued grant records the policy revision and rule or exact approval that allowed its creation. Its operations, recipient, resource scope, lifetime, and operational parents are fixed by that basis. The issuer supplies a protected reference; the caller cannot edit the record.

A rule may let an agent trigger evaluation, but the agent cannot choose the resulting bounds or mint an alternative proof. Rules also specify issuance cardinality and shared budget pools so repeated triggers remain bounded.

An old policy revision can explain why a grant was created. It does not make a grant live after the current policy revokes that basis. Conversely, an unrelated policy edit should not revoke every grant accidentally: define which dependency revisions actually matter.

The key/receipt format and continuity mechanism remain open. A new issuer signature can establish integrity of a record, but not that the issuer correctly enforced policy. The issuer is part of the trusted base and needs a small, testable contract.

## Get a coherent current view

Admission records the evaluated revisions. Commit obtains a coherent view of the relevant current dependencies, not an arbitrary mixture of "old grant is live" and "new quota is unused."

Couple the final check, required budget reservation, and effect boundary to one defined ordering. A concurrent policy edit or revocation either orders before that effect and blocks/reclassifies it, or orders after it and cannot retroactively prevent it.

Local publication must recover its relationship to attribution after a crash. External dispatch needs a durable attempt before the irreversible handoff and may recover as unknown. There is no general transaction spanning an uncooperative remote party.

For a streamed action, each bounded unit follows the same rule. A long-lived `ALLOW` cannot freeze a policy view while later units continue.

## Policy editing versus policy rollback

Restoring an old base is not automatically restoring an old authority decision. A request to return policy to an earlier configuration is a new change evaluated against the current owner boundary. It carries a new revision and preserves the history of intervening revocations and actions.

This does not mean that every old revocation must forbid a deliberate new grant forever. A fresh authorized grant may restore a desired permission. It gets a new identity and basis; it cannot pretend the revoked grant never ended or erase its consumed effects.

Changing a rule's display name or executable version does not create a fresh budget pool. If a policy change intentionally replenishes an allowance, record that consequence and apply the appropriate authority-change approval. Ordinary base rollback never does it implicitly.

## Freshness has a physical boundary

An authenticated old state can be internally consistent and still be stale. A purely self-contained backup cannot prove that nobody revoked its grants or used its counters after the backup was made.

On the same functioning device, a protected currentness anchor can detect a restored older view if the implementation actually provides that property. After destruction of the anchor or recovery onto new hardware, the system needs another current source or must acknowledge uncertainty.

Recommended recovery default: old sessions, approvals, and autonomous grants do not reactivate from a recovered snapshot. Establish a new authority epoch and review desired continuing authority. For unknown external consumption, reconcile with a trustworthy receiver when possible; otherwise treat the old allowance conservatively and require an explicit new authorization to start a new one.

This prevents silent revival of old activity. It does not prove that the recovery actor has the newest membership state. A holder with an old valid route and sufficient copied material may establish a separate restored instance without knowing a later revocation. That extends G10's offline-secret limit and exposes G13: authority can fork when currentness is unavailable.

## What can be called canonical

| Environment | Defensible claim |
|---|---|
| Existing device with protected current state | Its registered live authority line, within the hardware/core trust assumptions |
| New device with a fresh independently established checkpoint or indispensable recovery gate | Continuity under that checkpoint/gate's trust and availability assumptions |
| Offline recovery from an old backup and self-contained secrets | A restored local instance and data access; no proof that it is globally the newest authority line |
| Several disconnected restored instances | Possible forks; one machine's record cannot prove that no other instance exists |

A personal machine may reasonably choose independent offline recovery and accept that limit. A managed deployment needing one globally current ownership line may require an external registry, quorum, or recovery gate. That is an enterprise feature unless it can disappear on the personal path; no such service is mandatory in this proposal.

Remote services must decide what device/authority continuity they require. Possession of an old local declaration cannot by itself force a remote account to recognize a replacement owner. The project has not specified a universal cross-device ownership protocol.

## The ledger must not become a repair trap

Reserve capacity for revocation, owner recovery, and recording a failed operation. Deny new record-producing work before it exhausts that reserve. The exact journal and recovery guarantees require crash and storage-fault tests; ordinary free-space estimates do not prove durability.

If the ledger cannot establish currentness, report the affected uncertainty. Do not grant more authority merely to keep a status page green, and do not permanently destroy user data as a repair shortcut. An owner may make an explicit new recovery choice with the loss of continuity shown.

## Tests that distinguish the claims

Use a restored pre-revocation snapshot on the same device, a lost currentness anchor, a recovery on new hardware, two disconnected restores, a repeated rule trigger, and an external send with unknown consumption. Observe which authority is actually live and what each participant can prove.

The small service experiment only needs one protected authority manager and a reproducible crash model. It cannot establish globally unique ownership or production anti-rollback protection. Those remain separate mechanism and trust decisions.
