# Gateway step 4 report — the human approval step

**2026-10-16.** What happens when an agent needs something its grant doesn't cover. Before this step, the only answer was "denied". Now an agent can ask the person who delegated to it to approve **one exact effect**. This follows the discharge pattern from [review 62](../../docs/reviews/62-prior-art-delegated-authority.md): an approval bound to one request, issued by someone other than the requester.

## Result

236 tests pass, on three consecutive full runs. 24 are new (`tests/test_approval.py`, `tests/process/test_approval_wire.py`).

## How it works

1. **The agent asks** (`approval.request`) with the mail's fields. The gateway interprets and pins the request exactly as it would send it: normalized recipients, and attachments at exact versions. It records a pending approval that expires after 5 minutes of elapsed time.
2. **The person sees the gateway's record, not the agent's description** (`approval.show`). Only a peer registered as a person's surface **and** holding an ancestor of the requester's grant can see or decide. A person can approve only what their own grant could do.
3. **The agent sends** with the approval ID. The send goes through only if it comes from the requester's own grant **and** the request is exactly what was approved, attachment versions included. The approver's grant authorizes and pays for it. The record names the approver and the full requesting chain.
4. **Single use.** The approval is marked used inside the commit transaction, so even racing uses send once. A retry with the same operation ID returns the original status. Both grants must stay live through commit and handoff, so revoking either the person's or the agent's grant stops the send.

## What was tested

| Attack or case | Result | Control |
|---|---|---|
| The delegating *agent* approves its worker's request | `not_a_person`; nothing sent | `self_approval`: **the mail goes out** |
| Content swapped after approval | `approval_mismatch`; nothing sent | `approval_unbound`: **the swapped mail goes out** |
| A sibling agent uses another agent's approval | `approval_mismatch` | — |
| Attachment edited after approval | Refused; the approved version can still go, exactly as approved | — |
| A second use; racing uses | Refused; exactly one delivery | — |
| A person who isn't the delegator | `not_delegator`, for both seeing and deciding | — |
| A person approves beyond their own authority | `out_of_scope` | — |
| Declined; deciding twice | `not_approved`; `approval_closed` | — |
| An expired request or approval | Refused | — |
| Either grant revoked, before or during the send | Refused; nothing reserved | — |

**Planted bugs.** Six were planted in the approval logic:

- the approval never marked used;
- any person allowed to approve, not just the delegator;
- expiry not checked at use;
- the approver's scope not checked;
- the requester's liveness ignored;
- the fingerprint ignoring attachments.

**The requester-liveness bug was missed at first.** Revoking the requester was caught on arrival, so no test exercised the later checks. A new test revokes the agent's grant *while its approved send is in flight*, at both pause points. All six are now caught.

## A bug the tests found

**A retry of an approved send was refused** as `not_approved`. The approval was checked before the retry check, and by then it was marked used. That would have broken exactly what retries are for, such as recovering from a lost acknowledgment. Now the approval is checked under the lock just before commit, after the retry check, so a retry returns its original status.

## Defaults, confirmed by Matt (D18, D19)

These follow the accepted rules (agents never grant authority; human interface actions come from a person). Matt confirmed all five on 2026-10-16:

1. **Who may approve:** a person's surface holding an *ancestor* of the requester's grant. That's the person who delegated, directly or through agents. Not any person, and never an agent. A parent agent that wants its worker to do something within its own scope delegates a narrow handle instead (D18).
2. **Scope:** an approver can approve only what their own grant could do. The approval doesn't create authority.
3. **Who pays:** the approver's budget, because the approval is the approver's authority applied once.
4. **Lifetime:** 5 minutes from the request, measured in elapsed time.
5. **A stopped task can't use its approval:** both grants must stay live through the send.

## Limits

- **Mail only.** Other effects would need the same pinning and binding for their own fields.
- **A person's surface is a registration, not an authenticated human interface.** *(Addressed in [step 7](gateway-7-signed-approvals.md): decisions are now signed with the person's key.)* The prototype trusts the launcher to mark which peer is the person. Real separation between a person's approval screen and the agents on the same machine is note 30's trusted-input problem, which is deferred.
- **What the person sees is a record, not a rendered preview.** Showing exactly what will be sent, in a way a person reads correctly, is a user-interface question. The [reader-card pilot](../../docs/reviews/60-reader-cards-ai-pilot-2026-10-15.md) suggests the wording matters.
- **Approvals don't survive a person's absence.** If nobody decides within 5 minutes, the request lapses and the agent has to ask again.
