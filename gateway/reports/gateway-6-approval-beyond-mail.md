# Gateway step 6 report — approvals beyond mail

**2026-10-16.** Approvals ([step 4](gateway-4-approval.md)) covered only mail. They now cover **plain sends** (`dispatch.send`) and **document writes** (`obj.write`) as well, through one shared mechanism. Writes are the new kind of case: an agent asks to update a document it wasn't given.

## Result

264 tests pass, on three consecutive full runs. 16 are new.

## Three rules, now explicit

1. **An approval widens what an operation reaches, never which operations a task has.** An agent that can send may ask to send to someone new. An agent that can't write can't ask to write (`op_not_granted`).
2. **An approval is one effect, never standing authority.** Only single effects are approvable. Delegations, reads, and decisions are refused (`not_approvable`). After an approved write, the agent still can't touch that document without a new approval.
3. **The person sees the exact content.** `approval.show` now includes a preview: the full mail body, or the text of a send or write. Content too large to show (over 4,000 bytes) is marked incomplete, with its full size and fingerprint. Before this step, a mail approval showed the body only as a hash.

## How it works

One table lists the approvable effects, each with its fields and the operation the requester must hold. For each effect, the broker produces:

- an exact **fingerprint**, binding recipient and body for a send, or object, expected version, and data for a write;
- a **summary** for the records;
- a **preview** for the person.

Using an approval checks three things: **the requester, the operation, and the fingerprint**. The approver's grant authorizes and pays, and the approval is marked used inside the commit transaction. A stored version written under an approval records the approval and the requesting chain.

## What was tested (new)

| Case | Result |
|---|---|
| Plain send to a recipient outside the grant, approved | Delivered |
| Its body or recipient swapped | `approval_mismatch` |
| Write to a document outside the grant, approved | Lands as the next version; attribution names the approval and the requesting chain |
| Writing again afterward, with or without the old approval | Refused |
| Approved write with swapped data | `approval_mismatch` |
| The document changed after approval | `conflict` |
| A send approval used for a mail | `approval_mismatch` |
| A send approval crafted to look like a write (below) | `approval_mismatch` |
| A read-only agent asks to write | `op_not_granted` |
| Asking to approve a delegation, read, or decision | `not_approvable` |
| A person approves a write beyond their own scope | `out_of_scope` |
| A large write's preview | Marked incomplete, with size and fingerprint |
| Racing uses of one approved write | One lands |
| Approved write over the wire | Lands; attribution recorded |

## What the planted bugs turned up

Seven bugs were planted. Five were caught at once:

- the requester not required to hold the operation;
- the approver's scope for writes not checked;
- the send fingerprint ignoring the body;
- the preview hiding that it's partial;
- delegation made approvable.

The other two led somewhere useful:

1. **A latent fingerprint collision.** Removing the operation binding went unnoticed, because different operations' fingerprints already differ, *except* in one crafted case. Plain-send fingerprints had no prefix (`recipient:hash`), while writes start with `write:`. So a send to a recipient named `write:obj-budget:1` produced exactly the fingerprint of a write to the budget. The operation binding already blocked using such a send approval as a write. **Send fingerprints now carry their own prefix too**, making this two independent protections. A new test sets up exactly that collision, and fails only when both protections are removed.
2. **"Approved write not marked used" is caught by nothing, because it can't cause harm.** An approved write is pinned to an expected version, and versions only increase. After it lands, the same approval can never match again. Marking it used is a second layer that versioning already provides. That's stated here, rather than covered by a contrived test.

## Limits

- **Three effects so far.** Each new effect needs its own fingerprint, summary, preview, and approver check, which is a small amount of trusted code per effect.
- **A preview isn't a review.** Showing 4,000 bytes of a large document, plus a fingerprint, tells a person what they *aren't* seeing. It doesn't make a large change easy to judge. A real interface would show a diff.
- **A person's surface is still only a registration** (note 30, deferred). *(Addressed in [step 7](gateway-7-signed-approvals.md).)*
