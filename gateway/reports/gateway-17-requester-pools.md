# Gateway step 17 report — approved effects count against the requester's limits too (D23)

**2026-10-16.** Under D19, an approved send was paid from the approver's budget only. [Note 64](../../archive/proposals/64-bosun-capabilities-and-purser-integration.md) pointed out what follows from that. A worker allowed exactly one send could collect any number of separately approved sends, and its own limit never saw them. For Bosun's report workflow, "deliver once" couldn't be held by the sender's own pool.

## The change (D23, amending D19)

An approved effect is now charged to **every pool on both grants**:

- the approver's pools, as before: the approver still pays;
- the requester's own pools.

A pool the two share is charged once. If any of those pools has no room, the effect is `budget_exhausted` and the approval stays unused. Reserving, settling, cancelling, and later reconciliation all apply to the same set of pools. That covers mail, plain sends, and HTTP requests, since all approved effects share one commit path.

## Result

- **488 tests pass** on three consecutive full runs; 8 are new.
- **6 planted bugs, all caught:**
  - the requester's pools not charged;
  - availability checked on the approver's pools only;
  - only the approver's pools reserved;
  - later settlement forgetting the requester's pools;
  - a shared pool charged twice;
  - the final settlement using only the approver's pools.
- **New vulnerable build, `approver_pays_alone`** (the D19 behavior): a worker allowed one send delivers two separately approved messages.

| Test | Result |
|---|---|
| A one-send worker gets two approvals and uses both | The second is `budget_exhausted`; one message delivered |
| One approved send | The approver's pool and the requester's own pool each spend one |
| The requester already used its own send | An approved send is refused too; the approval stays unused |
| The two grants share a pool | It's charged once |
| The receiver refuses | Both pools are released |
| The acknowledgment is lost | Both stay reserved; reconciliation spends both |
| The requester is revoked between intent and handoff | Cancelled; both pools are released |

## What it changes for people

A person approving an exception still pays for it from their own budget. But an agent's own limits are now a ceiling that approvals can't get past. To let an agent send more, give it a wider grant; approvals no longer do it.
