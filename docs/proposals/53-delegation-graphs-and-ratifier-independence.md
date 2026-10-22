# 53. Delegation graphs and independent ratifiers

> **Suitability review 2026-10-21:** Partial principles; ratifier extension outside current scope. See the [current assessment](README.md#retained-proposals). Existing decisions and deferrals below remain in force; this review does not authorize implementation.

> **Status 2026-10-04 ([note 57](../design/57-decision-sheet.md)):** Deferred (Batch C): no further work until pulled back in. Where this header conflicts with an inline **Proposed** label, the header wins.

**Proposed — 2026-10-03.** This packet gives a concrete answer to the remaining principal-graph questions in note 02. The accepted narrowing, cascading-loss, owner-only, and ratification rules remain in force. The additional common-agent-ancestor condition below is a recommendation, not a new accepted invariant.

## Several operators do not create another owner

Allow multiple invited operators, each with a distinct, visible, revocable grant. Each approval must fit one current owner-authorized approval envelope. Combining two operators' unrelated permissions must not synthesize approval power neither holds. None can approve the accepted owner-only actions.

Revoking operator O1 ends authority derived from O1's grant. It need not end an independently authorized O2 grant. A shared upstream dependency still affects both. Records distinguish these cases so that “remove this operator” has a concrete consequence rather than changing a role name.

An operator's telemetry or managed-data route retains the accepted notice/consent boundaries. Giving a second operator the same access does not make the first access disappear or satisfy the notice obligation for a new recipient automatically. Applicable owner-policy pools span both operators where the policy defines an aggregate ceiling; a new operator identity is not a budget reset.

The number of operators is a policy/admission limit, not a selected default. On a personal machine this feature stays absent unless the owner invites someone.

## Passing a right is attenuation under existing authority

An agent may pass a narrower right to a verified recipient through the trusted transfer/issuance route. It cannot approve a request, choose a new approval envelope, or mint a lease. The recipient is bound to its actual protected execution context, not merely an app name.

The derived grant retains the actual parent dependencies, remaining lifetime, applicable pools, permitted operations, and output restrictions. A helper may use less. It cannot trade a shorter scope for a longer expiry or replace the delegator with the ultimate human's broader session.

The trusted issuer records new immutable graph edges. It rejects cycles, self-parenting, invalid parents, and unsupported combinations. “A delegates to B, then B delegates back to A” must not create a fresh independent authority root. A returned handle can remain an attenuated descendant with the same live dependencies; it does not refresh the task.

An authority dependency graph may have several parents where a contract requires them all. For example, a background task can depend on both a standing entitlement and a finite continuation rule. The required dependencies are conjunctive. A service that needs read and send authority checks each resource's actual basis; it does not merge them into a new general-purpose grant.

Grant ancestry is distinct from the service route used by an operation. An operation may pass through several services, or encounter a service again. That does not alter its authority parents. Bound route length, graph depth/width, live descendants, and record allocation at admission so an attacker cannot make verification or auditing unbounded. Exact limits remain open. On reaching a limit, reject or pause new work with an explanation; do not truncate ancestry and then allow it.

## Loss cascades along the basis that actually supplied the right

Consider these fictional grants:

```mermaid
flowchart LR
    H[Human Alice's valid task authority] --> A[Agent task A]
    A --> B[Agent helper B]
    A --> C[Agent helper C]
    H --> D[Separately created agent task D]
```

Revoking A ends B and C's A-derived rights. Replacing B's display name, restarting it, or transferring its handle through D does not remove that dependency. D's separate authority can remain valid within its own scope.

If B also has an independently approved grant, that separate grant can still authorize its own operations. B's old A-derived grant stays invalid. Every effect must name the basis it actually used; the issuer cannot silently reparent the old grant, combine scopes from unrelated roots, or charge the old attempt to a new pool.

This distinction makes “cascading revocation” meaningful without promising that every program possessing some other legitimate authority disappears when one task stops. Persistent private-output restrictions still travel with retained input/output under note 28; independent future authority does not erase them.

## Recommended meaning of independent ratifier

The accepted rule prohibits an agent from ratifying its own change or a change anywhere in its own delegation chain. Self, ancestor, and descendant cases fail. The ambiguity is whether siblings B and C above count as independent.

**Proposed additional guard:** B and C are not independent ratifiers of each other because their authority has a common agent ancestor A. Otherwise A could arrange both the change and its purported independent review by creating two children. Moving one child through an unrelated service or a new app identity must not disguise that ancestry.

By contrast, A and D sharing the human root H does not alone disqualify them. Almost all tasks on a personal machine ultimately trace to the same human. The extra guard tests common **agent** ancestry and actual contributing agents in the recorded change, not the mere existence of a common owner, user, install rule, or policy pool.

| Relationship to an agent that contributed the change | Eligibility under this proposal |
|---|---|
| Same agent, ancestor, or descendant | Denied under the accepted chain prohibition |
| Sibling or cousin under a common agent ancestor | Denied under the proposed additional guard |
| Separately human/rule-created task sharing only a human or policy root | Structurally eligible; all other conditions still apply |
| Different app name, process, model, or publisher with disqualifying ancestry | Denied; labels do not change the graph |

Eligibility is not authority to ratify. Independent agent ratification stays off by default, owner-enabled, limited to reversible changes, and explicitly recorded as agent-ratified. It judges actual change records rather than the other agent's summary. It cannot ratify an owner-only effect, grant a new lifetime, release an uncertain external reservation, or relabel an agent action as human.

Structural independence also does not establish independent judgment. Separately created agents may use the same model, share malicious inputs, or collude. The system can enforce graph conditions and effect limits; it cannot prove good reasoning from the existence of two software instances.

## Suppliers are a trust relationship, not an automatic operator grant

A base-system supplier is not automatically an invited operator, an owner, or a ratifier. An update signature establishes an artifact's source under the configured trust rule; effect approval follows note 25's separate contract.

Supplier code can nevertheless become part of the trusted enforcement base and affect what guarantees hold. Treat that as an explicit platform-trust assumption, including G8, rather than hide the power behind a new role label. Whether a later platform needs an additional supplier-governance model remains open; this packet adds no fifth runtime principal or enterprise approval hierarchy.

## Paper falsifiers

Try sibling ratification after renaming, a returned descendant handle, a cycle request, revocation with one independent grant remaining, and many new helpers sharing one budget. The expected outcomes above must be visible in actual issuer/effect records. A UI showing the intended graph is insufficient if a worker can use a broader manual context or choose different parents at execution.

No graph engine or ratification test has been run. The proposal closes a definition gap; notes 34 and 41 still require protected graph identity, recipient isolation, and route closure.
