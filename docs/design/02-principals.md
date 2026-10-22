# 02. Principals

> **Status 2026-10-04 ([note 57](57-decision-sheet.md)):** Accepted (Batch A). Where this header conflicts with an inline **Proposed** label, the header wins.

A principal is anything the system will attribute an action to.

## The problem with existing models

**Proposed framing:** make ownership, operation, human use, and delegated software authority explicit in one model. Conventional process identities are useful, but a process's account alone does not explain its current task scope or the delegation carried through a shared service.

Existing systems have richer authorization and confinement mechanisms than the initial admin/user comparison suggested. The project should demonstrate its integrated contract rather than assume those systems have no way to represent software authority. See [the concept assessment](../../archive/reviews/21-concept-assessment.md).

## Four principals

**Proposed.** The roles are explicit and are never collapsed in the system's own model, even when one human fills more than one of them.

| Principal | Holds | Cannot |
|---|---|---|
| **Owner** | Break-authority. Decides what the machine is permitted to be, and consents to changes that can break it. | Reach human interface objects without the user's grant, or reach user space without the user being told. See "Limits on the owner." |
| **Operator** | The right to act within what the owner permits: patch, deploy, remediate, read telemetry. | Expand its own grant. Hide its actions from the owner. |
| **User** | The right to work within what has been granted. | Change what the machine is permitted to be, except through leases and requests (note 04). |
| **Agent** | Delegated authority with a scope, an expiry, and a named delegator. | Hold ambient authority. Act without provenance. Outlive its grant. |

## Rules that follow

**Proposed.**

1. **One human can hold several roles.** On a personal machine, owner and user are the same person and the distinction is invisible.
2. **The roles can be different humans, and the system says so.** On a managed machine the system is honest that the user is not the owner.
3. **An operator's grant is visible and revocable.** The owner can see every operator action and revoke the whole grant in one step.
4. **An agent is not an account.** It is a delegation: a record that says who delegated, what scope, and until when. See note 05.

## Limits on the owner

**Decided** (2026-10-02). The owner is not unrestricted. When owner and user are different people, what the owner can do alone depends on what is being reached.

| Level | Applies to | What the user gets |
|---|---|---|
| Owner alone | System state | Nothing needed |
| Owner, with notice | User space | Nothing is silent. The user can always see which of the owner's programs can reach their data. |
| Owner and user both | Human interface objects: camera, microphone, screen, input, clipboard | The user grants, and can revoke at any time |

A machine designated a kiosk has no user principal, so only the owner's grant is needed. The reasoning and the guards on that designation are in note 12.

## The collapse rule

**Decided** (2026-10-02).

> Every mechanism must collapse to nothing when owner and user are the same person.

On a personal machine there are no governance prompts, no dials that must be set, and no visible management. A feature that can't pass this test is an enterprise feature and is labelled as one.

The rule exists because the design drifts toward managed-machine thinking. It began as a consumer desktop.

### Applying it

**Proposed.** First pass over the mechanisms so far.

| Mechanism | When owner and user are the same person | Passes? |
|---|---|---|
| Operator | Absent unless the owner invites one | Yes |
| Leases | Every reversible change is ratified automatically. What remains is undo history. | Yes |
| Maximum session age | Off by default | Yes |
| Lock suspends some authority | Same as a lock screen today | Yes |
| Audit | Becomes file history: what touched this, and put it back | Yes |
| Signing the declaration | Standing rules cover everyday changes. Reserved authority changes are signed as part of their exact owner confirmation, not merely because a session is open. | Proposed trusted path; see notes 03 and 30 |
| Requests for irreversible actions | Becomes a confirmation with fresh authentication | **Accepted exception.** See below. |

### The one thing that doesn't collapse

**Decided** (2026-10-02). A request to yourself can't vanish entirely. Destroying key material or erasing rollback history should still stop and ask, even when there is nobody else to ask.

The reason is different, though. On a managed machine a request protects the owner from the user. On a personal machine it protects the owner from software acting in their name. So what survives is a confirmation that needs fresh authentication, for the short irreversible list only (note 04).

### A second exception: recovery

**Decided** (2026-10-02). The owner sets up recovery for their key once, at first setup (note 03). That is one visible step on a personal machine, accepted because losing the key with no way back is worse.

### What the rule doesn't cover

**Decided** (2026-10-02). Granting scope to an agent stays visible on a personal machine. That isn't governance between people. It is the user deciding what software may do, which is the point of the design.

## Who wins a conflict

**Decided:** When the owner's declaration forbids something the user needs, the user makes a request. The owner or the operator must grant it, subject to the owner-only boundary below.

**Decided** (2026-10-02): ownership, keys, exceptional audit or rollback deletion, retention changes, trusted time, firmware, and kiosk designation require the owner. Operators cannot be delegated approval of those actions. The detailed matrix and remaining proposed operator rules are in [note 16](../../archive/proposals/16-authority-matrix.md).

Note 04 covers the problems with applying that rule to everything, and the proposed refinement.

## Open

[Note 53](../proposals/53-delegation-graphs-and-ratifier-independence.md) proposes multiple independent operator grants, bounded immutable delegation graphs, and a common-agent-ancestor test for ratifier independence. Those answers remain proposed; supplier trust remains separate from runtime role assignment.

- Operator approval outside a pre-approved envelope: the recommended answer is no, as specified in [note 18](../../archive/proposals/18-policy-evaluation-contract.md). It remains proposed.
- Can there be more than one operator on a machine, and how do their grants interact?
- Can an agent delegate to another agent? If so, the sub-agent's scope should never exceed its parent's. Is depth limited?
- Is "vendor" (whoever ships the base system) a fifth principal, or just an operator the owner chose to trust?
