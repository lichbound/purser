# 03. Authority and the declaration

> **Status 2026-10-04 ([note 57](57-decision-sheet.md)):** Accepted (Batch A, D12). Where this header conflicts with an inline **Proposed** label, the header wins.

## Ownership is a transferable grant

**Proposed.** Ownership is a grant that can be handed over and handed back. It is not a fact about the hardware.

Why this wording matters:

- "The user owns their computer" is false on most managed machines, so a system built on it ends up misrepresenting who is in charge.
- Vendor product governance is different from the local owner role; supplying the core does create a trust relationship, developed in note 25.
- An ecosystem without one governing party can still have an owner administering each machine. The project seeks a coherent local authority model, not a claim that other machines have no owners.

"Owner" here is an enforcement role, not a determination of legal title. The system records who is permitted to authorize the reserved changes; it cannot settle a dispute about who ought to hold that role.

How it plays out:

| Situation | Who is owner |
|---|---|
| Fresh personal machine | The person who provisions it |
| Personal machine with outside help | Same person. An MSP or a relative holds a scoped operator grant. |
| Company machine | The organization, from enrollment until offboarding |
| Machine handed back or resold | Ownership transfers. The previous owner's grants end. |

## The declaration

**Proposed.** The machine's entire permitted state lives in one declarative artifact: packages, policy, grants, compatibility tiers, everything.

That makes two questions identical:

> Who can break this machine?
> Who can change the declaration?

There is no separate permission system for breakage. Configuration management, governance, and authority are one artifact with one signature chain.

| Principal | Relationship to the declaration |
|---|---|
| Owner | Signs it |
| Operator | Proposes changes. The owner's policy decides which proposals apply automatically. |
| User | Applies reversible changes under a lease, or files a request (note 04) |
| Agent | Proposes only with a valid delegation chain attached. Otherwise rejected. |

Prior art for the pieces:

- **Group Policy** has the right concept: a machine-readable, hierarchical, auditable statement of what a machine may be. Its implementation is registry edits.
- **Nix / NixOS** has the right substrate: a declarative description that the system is built from, with versioned generations.

## What this buys

**Proposed.**

- **Drift is a detectable state, not something to scan for.** **Decided** (2026-10-02, finding F1): the permitted state is the signed declaration plus every live or held lease. Anything else is drift.
- **Rollback is an ordinary operation.** The declaration is versioned and the base is atomic, so reverting a change is reverting a commit.
- **Authority is auditable in one place.** Every change to what the machine may be has a signer.

**Proposed refinement:** a declaration's history is reviewable, but effective authority cannot simply be reverted to an old signed version. Current revocations, consumed budgets, completed approvals, and authority epochs survive a base rollback. A desired policy reversal is evaluated as a new authorized change. See [note 23](../../archive/proposals/23-trusted-time.md) and [note 25](../proposals/25-updates-and-rollback.md).

[Note 33](../../archive/proposals/33-authority-state-and-freshness.md) recommends one logical authority model with separately protected runtime facts: derived grants, leases, counters, and currentness evidence. The declaration specifies permitted transitions; it is not a snapshot that rewinds all of them. It also distinguishes a restored local instance from proof of globally current ownership after offline recovery.

**Proposed timing precision:** "live or held" must account for an authorized removal awaiting its decided session boundary. [Note 39](../../archive/proposals/39-authority-state-transitions.md) records that pending transition explicitly. Its retained installed bits are permitted by the transition rule; this supplies no continuing autonomous authority and does not redefine an expired grant as live.

## Signing without a ceremony

**Proposed.** The collapse rule (note 02) says signing must be invisible on a personal machine. A way to get there:

1. **The owner's key is created at first setup and held in the machine's security chip.** It never leaves the chip.
2. **Everyday changes don't need a fresh signature.** They run under a standing rule the owner signed once, for example "ratify my own reversible changes automatically."
3. **Authority changes do need one.** Those are group A, item 8 (note 04), which already requires a confirmation with fresh authentication. The chip signs when the owner confirms.
4. **The confirmation goes to the chip directly**, through a path software in the session can't fake. Otherwise anything running in the session could ask for a signature.

So on a personal machine the owner signs at setup and on changes requiring owner approval, and the signature is a side effect of that exact confirmation. An open session is not standing permission for software to request arbitrary owner signatures. How often protected changes arise depends on the actual update profile; note 25 leaves that frequency open.

[Note 30](../proposals/30-trusted-input-and-lock.md) develops the protected presentation, input origin, and exact-effect binding required here. A chip holding a key does not alone establish that the person saw and approved the effect.

Prior art: passkeys, and platform sign-in keys held in a security chip.

### The cost: losing the key

A key that lives only in one chip is lost when the hardware fails. Three things are wanted, and only two can be had:

| Want | Meaning |
|---|---|
| **No ceremony** | Nothing for the owner to write down or store at setup |
| **No third party** | Nobody else holds a way in |
| **Recoverable** | A dead board or forgotten PIN doesn't end ownership |

| Choice | Gives up | Looks like |
|---|---|---|
| No ceremony, no third party | Recovery | Hardware dies, ownership and encrypted data die with it |
| No ceremony, recoverable | Independence | A copy is held by a vendor or service, which becomes a principal |
| No third party, recoverable | Invisibility | A recovery code or second device, set up by the owner |

### The choice

**Decided** (2026-10-02). Recovery is required. Losing ownership and data to a hardware failure is not acceptable.

On a personal machine the owner sets up their own recovery at first setup: a recovery code or a second device. No third party is needed. This is a second accepted exception to the collapse rule, limited to one step at setup.

**Decided** (2026-10-02). A third party can hold recovery, and only if the owner invites it. That makes a recovery holder a kind of grant, like an operator: absent by default, visible, and revocable. On a managed machine the organization is the owner and holds recovery itself.

**Decided** (2026-10-02). Rules for the recovery path, since whoever holds it can become the owner:

- Using it replaces the owner's key, which is group A, item 1 (note 04). Recovery through the system is always recorded; copied recovery material can be used outside it, unrecorded (D8, amended 2026-10-04).
- It restores access to data as well as authority.
- It can carry a waiting period, so the current owner can object before it takes effect.

A related trap: an "ownership reset" for locked-out owners is also the path a thief would use. So a reset has to destroy access to the existing data.

### Concrete recovery proposal and its limits

[Note 22](../proposals/22-keys-and-recovery.md) recommends separate authority-signing and data-protection keys. Recovery replaces a lost chip-bound authority key and restores access to the data-key hierarchy; it need not copy that private signing key out of its chip.

[Note 47](../proposals/47-ownership-handoff-and-reset.md) now proposes an ownership handoff with exact recipient, data disposition, fresh recovery, and a separate decision about the inherited enforcement base. It distinguishes local transfer from outside-account ownership and cannot make copied old secrets unknown.

The decided audit and waiting-period requirements apply to the canonical recovery ceremony. The proposal identifies a limit still requiring resolution: someone with sufficient copied recovery material may decrypt copied ciphertext outside that ceremony. The machine cannot record every such offline use. Likewise, a delay requires an indispensable gate; it cannot be enforced against someone who already holds all the material needed to bypass it. G10 in note 13 records this tension rather than claiming the accepted goal is automatically satisfied.

## Open

- Does recovery carry a waiting period, and who can cancel it?
- What does the setup step look like, so that people actually keep the recovery code?
- Review the proposed separation of authority and data keys in note 22.
- How is ownership transferred without the previous owner retaining a copy of the keys?
- What is in the declaration and what is user data outside it? The boundary decides what rollback can and can't undo.
- Hierarchy: can an organization's declaration include a section the user controls, and vice versa?
- How does a machine with no reachable owner (lost keys, dissolved company) get recovered, and does that recovery path become the weakest link?
