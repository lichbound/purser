# 05. Agents and provenance

> **Status 2026-10-04 ([note 57](57-decision-sheet.md)):** Accepted (D3). Where this header conflicts with an inline **Proposed** label, the header wins.

## Why this is the centre of the design

**Proposed refinement — 2026-10-02.** The central research question is whether delegated authority can remain explicit and enforceable across processes and services. Existing platforms have capability and sandbox mechanisms; the opportunity is a consistent contract joining those mechanisms to expiry, revocation, human approval, and provenance. Incumbents being unable to follow is not an established premise. See [the concept assessment](../../archive/reviews/21-concept-assessment.md).

Historical contrast from the initial draft, not independently verified in the resumed work:

- **Windows** gives each agent a separate standard account and a contained workspace with scoped folder access. It is a serious design, built on a model that only ever distinguished admin from user.
- **macOS** routes its assistant through system search into apps such as Mail and Photos, with little governance surface for whoever manages the machine.
- **Linux** has no shared answer.

## What an agent is

**Proposed.** An agent is a delegation, not an account.

**Decided** (2026-10-02): agents are granted rights the same way users are, bounded by action type, scope, and time (note 04).

A delegation is a record with five fields:

| Field | Meaning |
|---|---|
| **Agent** | Which software is acting |
| **Delegator** | Which principal it is acting for |
| **Action type** | What kind of thing it may do |
| **Scope** | Exactly what it may do it to |
| **Expiry** | When the delegation ends |

**Decided** (2026-10-02): an agent never grants a lease or a request. An owner may delegate ratification of reversible changes to an agent, and nothing beyond that (note 04).

Rules:

- **No ambient authority.** An agent can reach what its grant names and nothing else. It does not inherit everything its delegator can reach.
- **Expiry by default.** A delegation ends on its own. Nobody has to remember to clean it up.
- **Revocable at any time** by the delegator or by anyone above the delegator.
- **Scope can only narrow** when authority is passed on.

## What an agent may never do

**Decided** (2026-10-02): items 1 to 7. These hold regardless of what a grant says.

The "kind" column follows the assessment in note 10: an invariant is enforced by the structure of the system and has no setting; a bound is enforced by the grant and depends on how well the grant is written.

| # | An agent may never | Kind | Why |
|---|---|---|---|
| 1 | Complete a group A action (note 04). It can prepare one; a human confirms through the trusted path. | Invariant | Those need fresh authentication, which only a person can give. |
| 2 | Grant authority: no leases, no requests, no holding recovery. | Invariant | An arguable authority is no authority. |
| 3 | Widen its own scope or extend its own expiry. | Invariant | It can ask. It cannot decide. |
| 4 | Pass on more than it holds. | Invariant | Scope only narrows. |
| 5 | Keep a right its delegator has lost. | Invariant | Revocation cascades down the chain. |
| 6 | Act as a human. Its actions are never recorded as the person's own. | Invariant | Otherwise provenance is worthless. |
| 7 | Hold open-ended outbound access together with a standing delegation over user data it didn't create. (Revised 2026-10-02; see below.) | Bound | See below. |

### Why item 7 matters most

Group C actions (sending data out, commitments to outside parties, disclosure) are bounded by scope, not by request. For an agent that is where the damage happens.

The dangerous combination is an agent that can read private data, takes in content from outside, and can send anywhere. Outside content can then instruct it to send the private data out. No policy inside the agent reliably prevents that, because the agent can be argued with.

Naming destinations bounds where data can go. It does not prevent misuse of a destination the grant does name: an agent allowed to reach one service can still send that service something it shouldn't. The guarantee is "nowhere else," not "nothing harmful."

**Decided** (2026-10-02): item 7 was narrowed. The first version barred open-ended outbound access outright, which would have made a browser impossible. The danger is the combination of private data and unlimited destinations, so the rule now bars the combination. A browser can reach anywhere and holds only what the person hands it. A program with a standing delegation over the person's documents must have its destinations named.

**New limit — Proposed assessment:** that simultaneous-grant rule does not by itself constrain a private copy retained after source access ends. A program could later obtain a looser output grant and disclose the copy. G12 and [note 28](../proposals/28-retained-output-restrictions.md) propose persistent output restrictions for a confined private task. Until those are established, "nowhere else" applies to currently enforced destinations, not a complete lifetime guarantee for every derived copy.

### Item 8: agents ratifying agents

**Decided** (2026-10-02): the three-case answer below. The first draft said an agent may never ratify a change made by another agent. That was too blunt. It mixes an invariant with a policy choice, and it conflicts with the decision that an owner may delegate ratification to an agent (note 04).

Two distinctions separate the cases.

**Who ratifies: a rule or an agent.** A signed rule ("keep eligible reversible updates that come from the signed update channel") is deterministic and can't be argued with. It can ratify an eligible change without an agent's discretionary approval. That does not prove the update is safe, and it does not waive an owner-only effect. Automatic ratification of eligible reversible updates is this case. When the ratifier is itself an agent, one arguable party is judging another, and the first can influence the second through its own output.

**Whose change: its own or someone else's.** An agent approving its own change is no check at all.

| Case | Answer | Kind |
|---|---|---|
| A signed rule ratifies an agent's change | Allowed | The default |
| An agent ratifies its own change, or a change made anywhere in its own delegation chain | Never | Invariant |
| An independent agent ratifies another agent's reversible change | Off by default. The owner can turn it on. | Policy |

Conditions when the owner turns the third case on:

1. The ratifying agent judges the recorded change and its provenance, not the other agent's description of what it did.
2. The record marks the change as agent-ratified, so a person can review those in bulk later.
3. It applies to reversible changes only, as already decided.

**Proposed graph precision:** [note 53](../proposals/53-delegation-graphs-and-ratifier-independence.md) recommends also excluding ratifiers that share an agent ancestor with a contributor to the change. It distinguishes this extra guard from the accepted chain ban, and distinguishes structural independence from sound or non-colluding judgment.

Why not simply forbid it: every agent-made change would then need a rule or a person. Where no rule can be written, the person's queue grows, and a long queue turns review into a reflex. That is failure mode 2 from note 04.

Why not simply allow it: a change could then be made, kept, and eventually made permanent by history pruning, with no person or fixed rule involved at any step.

## Changes made under a delegation

**Decided** (2026-10-02, findings F7 and F10).

- On a personal machine, the grant was the approval. Changes made under it are kept, marked as made by that program under that delegation, and can be undone as a set.
- On a managed machine they are leases like anyone else's.
- If a delegation expires mid-task, the changes so far stay, stamped, and can be undone as a set. The program can ask for more time before expiry. It cannot grant it.

**Proposed execution detail:** grouping changes for undo does not guarantee that restoring whole old files is safe after later edits. [Note 36](../proposals/36-audit-and-selective-undo.md) preserves intervening work, detects conflicts, and records reversals as new authorized changes. External effects remain outside local undo.

## Capabilities instead of accounts

**Proposed.** The mechanism is capability-based security: a process holds unforgeable handles to specific resources, and holding the handle is the permission.

**Proposed runtime precision:** holding a handle supplies an authority path, not an exemption from its current expiry, revocation, recipient-context, and policy checks. [Note 19](../../archive/proposals/19-capabilities-and-service-commits.md) specifies those checks; [note 41](../../archive/proposals/41-authority-contexts-and-human-intent.md) prevents a narrow task from borrowing an unrelated tool context's genuine handles.

Contrast with the account model, where a process runs as an identity and can touch anything that identity can touch.

This is also the answer to the external-effects problem in note 04. Network destinations and data sources are things a grant either names or doesn't.

## Provenance

**Proposed.** Every recorded action carries who did it and on whose authority:

> agent X, delegated by user Y, under grant Z, expiring at T

Provenance is a first-class field in every log line and every file operation, not something reconstructed afterward.

It serves three purposes:

1. **Attribution.** Logs distinguish what a human did from what software did on their behalf.
2. **Ratification.** A lease can be reviewed because the record says who made the change and why they were allowed to.
3. **Cleanup.** "Everything this grant touched" is a query.

## The hard problem

**Proposed.** The policy model is the easy part. The research problem is making provenance survive as work moves between processes.

A single request can pass through a spawn, a pipe, and a handoff to a long-running background service. If that service does the actual file write, the record has to say the write happened on behalf of the original agent and grant, not on behalf of the service.

The background-service handoff is the difficult case. The service is a different process with its own authority, serving many callers at once. Unless the request itself carries the delegation, provenance is lost at that boundary.

If provenance can't survive that handoff, the agent model has a hole. This is the first thing a prototype should test.

## Services acting for a caller

Finding F8 (note 11). A grant can name a destination finer than a network address, such as one mail recipient. Only the service that sends the mail can enforce that.

**Decided** (2026-10-02): the system enforces network-level destinations. Services enforce finer ones and are trusted to.

**Decided** (2026-10-02): rules S1 to S7 below. (Matt wrote "yes to s1 and s7," read here as S1 through S7.) The other parts of this section are still **Proposed**.

### The risk

A service holds authority of its own: the mail account, the search index, the printer. A caller with less authority asks it to act. If the service doesn't check who is asking, the caller borrows the service's authority. This is the same problem as provenance through a service handoff (above), seen from the enforcement side: the delegation has to travel with the request so the service can enforce against it.

### What the system can still enforce

The trust needed in a service can be cut down to the service's own resources.

| # | Rule | Enforced by |
|---|---|---|
| S1 | Every request to a service carries the caller's identity and delegation, attached by the system. The caller cannot forge or omit it. | System |
| S2 | For files and other system-level things, the caller hands over the thing itself, not its name. The service gets nothing of the caller's beyond what was handed over, and cannot be talked into opening something the caller couldn't. | System |
| S3 | For the service's own resources, the service checks the caller's scope. | Service |
| S4 | What a request may do is the overlap of the service's authority and the caller's delegation. Never more than either. | Both |
| S5 | Fail closed. An agent can call only services that declare they enforce delegations. A service that doesn't is limited to calls a person directed. | System |
| S6 | A service's own grant is the ceiling on what any caller can make it do. Services are kept narrow: one account, one device, one index. | System |
| S7 | Both ends record. The system records that the caller reached the service under which delegation. The service records what it did. | Both |

### What a service must declare

The scope kinds a service enforces (a recipient, a calendar, an amount) are its own vocabulary. It declares them, and the system shows them when a person approves a grant. This extends the action taxonomy beyond the system itself (note 04).

Becoming a delegation-enforcing service is a broad delegation: a request, tied to a signed identity (note 12).

### The dangerous case

A narrow service that misbehaves can only misuse its one resource. The services to worry about are the ones that hold a broad delegation themselves: a search index, a backup service, a sync service. An agent scoped to one folder that asks the index for "tax" must get results from that folder only. If the index doesn't filter by the caller's scope, every scope on the machine leaks through it.

### What remains

A service that is compromised or wrong can misuse its own resources on behalf of any caller, and the system underneath cannot tell. S6 bounds the damage. S7 gives a record, though a lying service can lie in its own half. This cannot be removed, only kept small.

The things the design must trust are now: the system core (handles, and attaching identity to requests), the system surfaces (note 12), and each delegation-enforcing service for its own resources.

## Open

The proposed evaluator, service protocol, and prototype brief are in [notes 18](../../archive/proposals/18-policy-evaluation-contract.md), [19](../../archive/proposals/19-capabilities-and-service-commits.md), and [20](../../archive/proposals/20-service-prototype-brief.md). They specify caller propagation, shared limits, and checks before commit; those requirements are not yet implementation evidence.

- Can an agent hold a lease, so that its reversible changes revert unless ratified like a person's?
- For each invariant: which trusted component enforces it, and what happens if that component is compromised? (Raised in note 10.)
- Item 7: how fine-grained is a "destination"? A domain, an account at a service, a single address?
- How is scope expressed so that a person can read and approve it?
- What happens to an agent's in-flight work when its grant expires or is revoked?
- How does provenance apply to actions with external effects once the data has left the machine?
