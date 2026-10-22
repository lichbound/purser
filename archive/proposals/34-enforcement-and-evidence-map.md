# 34. Which component must enforce each promise?

> **Filed in the archive 2026-10-21:** Working spec, Batch B. Adopted enforcement/evidence framework; the historical evidence labels describe its original date.
> Filing preserves the original decision/evidence status below; it does not accept later extensions or mark every mechanism complete. See the [proposal review](../../docs/proposals/README.md) and [current status](../../STATUS.md).

> **Status 2026-10-04 ([note 57](../../docs/design/57-decision-sheet.md)):** Working spec (Batch B): adopted for the prototype, expected to change. Where this header conflicts with an inline **Proposed** label, the header wins.

**Proposed — 2026-10-02.** A proof-obligation map for the concept. It gives logical responsibilities, not a selected process layout or a claim of formal verification. New components should earn their place by enforcing a named property.

## Logical trusted components

| Component | Minimum responsibility | Must not be delegated to an arguable agent |
|---|---|---|
| Principal and session authority | Establish identity, freshness, session state, and operational parents | Deciding whether software input is a human approval |
| Policy evaluator and grant issuer | Apply signed policy, fixed invariants, attenuation, and issuance limits | Choosing grant bounds or approving requests |
| Resource manager | Resolve stable objects, enforce live capabilities, publish local versions | Accepting paths as substitute authority |
| Call and dispatch boundary | Attach origin, preserve dependencies, enforce measurable limits and dispatch order | Trusting a service's cached `ALLOW` |
| Authority/consumption ledger | Preserve currentness, revocations, operation IDs, and aggregate counters | Resetting facts based on caller-supplied state |
| Trusted surfaces/input path | Present exact effects, observe permitted human choice, and retain input origin | Letting synthetic input manufacture human consent |
| Storage/recovery manager | Key release, allocation obligations, registered recovery, and compatible restoration | Guessing that a cache or old backup is safe |
| Service-specific enforcer | Interpret its account/recipient/amount or other finer vocabulary | Claiming a generic command adapter supplies semantic bounds |

These responsibilities may share an implementation if that reduces complexity without weakening isolation. Splitting them into processes does not itself make them trustworthy. Each interface must state which participant can forge or bypass which evidence.

## The agent invariants

| Decided rule from note 05 | Enforcer and boundary | Evidence needed | Residual limit |
|---|---|---|---|
| Cannot complete group A | Principal authority, protected confirmation, and exact-effect executor | Software cannot obtain a completion path without permitted fresh human evidence; replay/substitution fails | A malicious core or authenticator path defeats the assumption |
| Cannot grant leases, requests, or hold recovery | Policy issuer and recovery registry | All issuance routes reject agent discretion; signed-rule instantiation remains within its template | A bad owner-signed template may still authorize harmful activity |
| Cannot widen scope or extend expiry | Issuer plus every resource/commit check | Attempts to edit, replace, renew, or replay the grant are rejected | Known information and already dispatched effects remain |
| Cannot pass more than it holds | Transfer/resource boundary and helper launch | Every transferred capability retains effective parent restrictions and recipient binding | Unmediated IPC or ambient handles would invalidate the result |
| Cannot retain a lost parent right | Live dependency evaluation at protected operations and commits | Both revocation orderings, descendants, queued work, and restart are exercised | Remote effects after irrevocable dispatch cannot be recalled |
| Cannot act as a human | Trusted input origin, protected execution context, and system-generated provenance | Automated input cannot mint human evidence; a task cannot substitute an unrelated manual context | Tool authorization does not establish semantic human intent; mixed authority needs G14's isolation |
| Cannot combine standing private-data access with unlimited outbound | Grant-combination check and output routes | Forbidden current combination and service laundering are denied | Retained copies require G12's stronger persistent restriction |
| Cannot ratify its own chain | Ratification evaluator over the actual delegation graph | Self/ancestor/descendant chain ratification fails even after renaming or helper handoff | An allowed independent ratifier can still be wrong or collude |

Item 8 summarizes the later decided ratification distinction rather than adding a new absolute ban. Owner-enabled independent agent ratification remains a policy choice, confined to reversible changes.

[Note 53](../../docs/proposals/53-delegation-graphs-and-ratifier-independence.md) adds a proposed guard against sibling ratification under a common agent ancestor and bounds graph verification at admission. It does not upgrade structural independence into proof of good judgment.

## Additional promises

| Promise | Necessary boundary | Useful test | What the test cannot prove |
|---|---|---|---|
| Service cannot borrow broader host objects | Caller handles, no service path upgrade, confinement of all host routes | Invoice caller asks for taxes via path, link, alternate method, and helper | Honest behavior for the service's separately held account |
| One allowance survives forks and repeated grants | Atomic grant/parent/policy counters and bounded issuance | Competing services plus repeated rule triggers | Correct remote billing or semantic amount interpretation without trusting the service |
| Required records accompany effects | Durable decision/attempt and publication relationship | Crash before/after persistence, quota reservation, publish, and acknowledgment | An uncompromised recorder after the core is replaced |
| Held data survives ordinary expiry and pressure | Lease state, storage class, allocation admission, retention | Expire held lease during full-disk migration | Survival of dead hardware or dishonest cache labeling |
| Expiry survives clock correction | Trusted deadline evidence and durable invalidation | Power-off, uncertain interval, backwards display clock, replayed anchor | Real hardware drift or a source's truth from a model alone |
| Rollback does not restore revoked authority | Protected currentness and consumption state | Restore old base and old snapshot after a send/revocation | Global freshness after destruction of the continuity anchor |
| Canonical recovery restores data access | Reviewed recovery/key hierarchy and available ciphertext | Dead-chip/new-device restore with a synthetic backup | Recovery of absent data or recording every offline use of copied secrets |
| Human-interface consent is required | Current owner policy plus affected-user proof at device/surface access | Operator grant, user switch, lock, remote input, and capture routes | Protection after a hostile owner replaces the trusted base |

## Route closure is part of the proof

The later route packets include [resume and several sessions](../../docs/proposals/54-sessions-and-resume.md), [private human-interface outputs](../../docs/proposals/52-private-output-in-the-human-interface.md), and [private backup/restore](../../docs/proposals/55-private-output-backup-and-restore.md). The latter two belong to the stronger G12 claim. Their appearance in a route inventory is not evidence that they have been closed.

For a worker to be confined, enumerate inherited descriptors, filesystem views, process-control rights, shared memory, IPC endpoints, device access, networking, dynamic loading, and helper launch. Denying the intended API while leaving an equivalent raw route available is not confinement.

For provenance to survive, bind the actor at process/channel creation and retain it through the mediated operation. A string saying "grant G" is correlation data until the receiving boundary can establish that this peer may use G for this route.

For revocation to work, distinguish an object capability from plaintext already delivered. A broker can deny another read or publish. It cannot make bytes disappear from a process's prior memory. Raw host handles whose operations cannot be rechecked need a different contract or confinement mechanism.

For semantic services, keep the trust limit explicit. The OS can bind origin and constrain measurable host resources. A mail service's interpretation of recipient or a purchase service's amount remains trusted unless that interpretation moves into another trusted enforcer. Renaming the service does not eliminate that code.

## Evidence labels

| Label | Meaning |
|---|---|
| Specified | A contract and expected result exist on paper |
| Modeled | A controlled state model satisfies the contract and catches intentional violations |
| Enforced in a bounded experiment | A hostile process cannot bypass the tested effect boundary, with independent observations and detected vulnerable controls |
| Integrated for a workload | Every required route for that workload preserves the tested property |
| Production assurance | Reviewed mechanisms, lifecycle/fault analysis, supported configurations, and ongoing maintenance justify the stated scope |

These are evidence labels, separate from **Decided/Proposed/Open**. Matt accepting a design choice does not make its mechanism demonstrated. The current project is at **Specified** for these contracts; no model or isolated-process experiment has been run.

## Keep the first claim small

The first useful evidence target remains one shared-service path with scoped objects, live dependencies, one aggregate budget, durable outcomes, and a confined hostile worker. This can fail decisively without requiring a desktop shell, firmware stack, full recovery service, or general information-flow system.

If that path cannot be closed on the chosen host, record the exact missing mechanism. If it can, extend one workload at a time. The expanding list of trusted components is a reason to bound the claim, not a reason to count a policy document as enforcement.
