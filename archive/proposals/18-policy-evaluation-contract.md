# 18. Policy evaluation contract

> **Filed in the archive 2026-10-21:** Accepted D4/D5. Evaluation principles adopted; SPEC and the gateway protocol describe the implemented subset.
> Filing preserves the original decision/evidence status below; it does not accept later extensions or mark every mechanism complete. See the [proposal review](../../docs/proposals/README.md) and [current status](../../STATUS.md).

> **Status 2026-10-04 ([note 57](../../docs/design/57-decision-sheet.md)):** Accepted (D4, D5). Where this header conflicts with an inline **Proposed** label, the header wins.

Drafted 2026-10-02. **Proposed**, built on the decided authority boundary in [note 16](16-authority-matrix.md), the held-lease rule in [note 17](17-delegation-lifetimes.md), and service rules S1 to S7 in [note 05](../../docs/design/05-agents-and-provenance.md).

This is the common contract for deciding whether an action may run. The recommendation is four outcomes, with authority and lease effects recorded separately. An agent's write on a managed machine can both use a delegation and create a lease; those are not competing answers.

## Terms used by the evaluator

| Term | Meaning |
|---|---|
| Grant | Permission bounded by operation, resource scope, and time |
| Delegation | A grant under which software chooses actions for a named delegator |
| Lease | Bounded permission for a reversible local change, with a review lifetime and separate protection for its user-data consequences |
| Capability | A system-issued handle enforcing specific access to a resource; checked against its grant dependencies |
| Request | An approval workflow; being in the queue grants no authority |
| Ratification | Retaining a leased state change; not a generic renewal of runtime grants |
| Held | Installed state retained pending review, without extending background grants |

The earlier notes retain their decision status. This table makes those terms operational for this proposed evaluator.

## Recommended policy choices

These are **Proposed defaults**, chosen for this design pass under Matt's invitation to work through outstanding issues. They are not recorded as decisions Matt individually confirmed.

| Issue | Recommended rule | Reason |
|---|---|---|
| Operator approvals | An operator may approve only within an explicit owner-signed envelope. Missing or out-of-envelope authority goes to the owner. | Otherwise an operator can expand policy by approving an exception. |
| Changing approval power | Lease-envelope changes, operator membership or grant expansion, and recovery-holder management are owner-only. | Authority to approve work must not include authority to enlarge the approver's role. |
| Broad delegations and G3 | A human approving a new or widened broad delegation authenticates afresh against the exact grant. Existing owner-signed rules may instantiate only their named, bounded grants. | An unlocked session is insufficient to mint persistent broad access; routine policy deployment need not prompt again. |
| Human interface objects | Owner policy permits the operation; the affected user's trusted consent remains separate and revocable. | Fresh operator authentication cannot replace the person's consent. |
| Locked sessions | Continue already authorized work; do not accept new picks, user consent, or fresh confirmations from the locked session. | Lock preserves work without becoming a source of new human intent. |
| Unknown authority | An invalid, revoked, expired, or unprovable grant authorizes no action. Uncertain time pauses affected operations rather than permanently marking every grant expired. | Later reliable evidence may resolve uncertainty; authentication alone cannot repair an expiry proof. |

For a request requiring human approval, fresh authentication is bound to that request. A recent login is not a reusable approval token. Authentication need not recur for every use of an already approved, valid delegation.

An owner-signed rule is instantiated by the trusted rule evaluator. Its program identity, operations, scope, lifetime, and continuation dependencies must already be specified. An agent may trigger evaluation of that rule but cannot supply a discretionary approval or choose wider bounds. A human-interface rule still cannot manufacture the affected user's consent.

[Note 51](51-policy-rules-and-error-semantics.md) requires protected rule inputs, validation against invariants, stable outer issuance bounds, and conservative handling of evaluation errors. A general engine's Allow result cannot substitute for unprovable guards, budget reservation, or the actual commit gate.

## Inputs

The caller supplies an intended operation and arguments. The trusted system constructs the authoritative attempt. Caller-supplied identity, clock readings, provenance, or claims of human intent are never proof.

[Note 49](49-normalization-and-request-substitution.md) requires authorization, trusted presentation, and the final enforcer to share one defined effect interpretation. Reject ambiguous/duplicate fields and preserve exact targets/versions; authenticated raw bytes alone cannot cure parser disagreement.

| Input | Contents |
|---|---|
| Attempt | System-issued ID, retry association, phase: admission or commit |
| Actor | Principal, verified running program and protected execution-context identities, and initiating context/program if different |
| Authority | Handles to applicable grants, picked capabilities, signed rules, or the trusted confirmed-request workflow; each resource has a specified authority path |
| Targets | Stable object identities and permitted operations; for services, method, destination, and vocabulary version |
| Bounds | Time limit, quantity or amount, rate window, applicable grant/parent/policy budget pools, session-survival permission, and dependencies where relevant |
| Current state | Declaration revision, grant and revocation revisions, lease status, service grant, session state, and trustworthy time evidence |
| Human evidence | Trusted picking, consent, or confirmation receipt bound to the exact resource and operation |
| Effect | Versioned system state, settings, user data, cache, external or hardware state, and the mechanically known recovery behavior |

Current state is read by the system. The caller cannot request evaluation against an older declaration. Missing effect classification does not make an action reversible; unclassified app storage remains user data as decided in note 04.

## Results

| Outcome | Meaning | May an effect happen now |
|---|---|---|
| `DENY` | Invalid proof, forbidden effect, lost authority, or a failed invariant | No |
| `NEED_APPROVAL` | An identified human must approve a defined request or policy change | No; preparation and queueing only |
| `NEED_AUTH` | An otherwise permitted human workflow needs fresh authentication or trusted user consent | No |
| `ALLOW` | This attempt meets the applicable checks at this phase | Only within the returned resource and effect bounds |

Every result includes a stable reason code, current policy revision, relevant grant revisions, and the next responsible principal if applicable. `ALLOW` also includes the authority basis for each resource, effective bounds, lease treatment, provenance to record, and the next required check.

Lease treatment is one of: no new lease, join a specified live or held lease, or create a bounded lease. It cannot extend an existing lease or delegation. A held app gains no new broad delegation, as already decided. Keeping user data is distinct from allowing another action against it.

`NEED_AUTH` does not mean that authentication can make a forbidden action permitted. `NEED_APPROVAL` is available only to a permitted request workflow. A failed file read cannot change its own outcome by claiming it is asking for more scope; a separate preparation workflow can request that scope.

## Evaluation order

1. **Validate the attempt.** Resolve program and resource identity, verify the authority paths, and reject forged, missing, or replayed evidence. A service route must carry system-attached provenance.
2. **Apply invariants.** Reject agent completion of group A, agent approval of requests, self-extension, widening on inheritance, and the forbidden combination of standing user-data access with open-ended outbound access. Policy cannot override these.
3. **Check current dependencies.** Evaluate grant expiry, revocation, operational parents, session dependence, and held-lease limits. A valid background grant can outlive its creation session only through the explicit continuation rule in note 17. Admission does not freeze these checks.
4. **Select required authority by effect.** Compose all applicable rows of note 16. Owner-only approval and required user consent are independent requirements. Out-of-envelope operator requests require the owner. A software initiator may prepare group A, but execution originates in the trusted human confirmation workflow, not in a resumed agent holding a token.
5. **Intersect scope and limits.** Each operation must fit its resource authority and, for a service, the service's ceiling and caller's authorized use of that service. Check applicable grant, parent, and policy budget pools together; forks or repeated rule instantiation cannot each receive a fresh quota. Rules do not union several narrow grants into a broader one. A preparation/approval workflow is checked within its allowed envelope; a denied ordinary operation cannot switch itself into that workflow.
6. **Check human evidence.** Only after mechanical eligibility passes, if the selected workflow lacks required exact confirmation or consent, return `NEED_AUTH`. A forbidden effect does not solicit authentication. On a personal machine the owner need not queue a request to themselves.
7. **Determine state treatment.** Use the signed lease rules where the operation is mechanically eligible. Versioned storage is necessary for local rollback, but does not undo external effects or guarantee a usable old data format. Migrations need their own recoverable transaction or review route.
8. **Produce the decision.** Mutating and external commits require capacity to preserve their required decision and outcome records. File reads do not gain a mandatory per-read log: the decided/proposed grant-level audit model in note 09 remains.

For identical normalized inputs and state, the result is identical. No judgment from an agent sits inside this evaluation. A proposed change to the declaration is a separate action evaluated against the current declaration.

[Note 42](42-access-classes-and-composition.md) clarifies narrow/broad classification and composed resource requirements. The simultaneous-grant prohibition also applies when authority becomes reachable by a context; inspecting only the grant selected for one call can miss a forbidden combination. Applicable effect budgets remain separate: an exhausted send allowance does not itself deny a valid local edit.

## Admission and commit

Admission permits preparation within scope. Immediately before a local publish or irrevocable external dispatch, the system evaluates again using current state. It atomically orders that local commit authorization against revocation and reserves any shared budget. A changed revision requires a fresh result.

`ALLOW` is not a bearer token that can be kept, copied, or replayed after the check. The implementation must couple the check to the effect; a check followed by an uncontrolled service call is insufficient. [Note 19](19-capabilities-and-service-commits.md) defines the proposed boundary and the limits after external dispatch.

[Note 41](41-authority-contexts-and-human-intent.md) requires a delegated task to be isolated from unrelated manual permissions when claiming task confinement. The system records the actual protected context and authority route; an app-supplied mode or task ID cannot relabel an action as human.

## Paper checks

These are expected outcomes for a future implementation, not executed security tests.

| Attempt | Result |
|---|---|
| Catalogue install inside the declared reversible envelope | `ALLOW`, create a lease; no approval prompt |
| Agent writes in scope on a managed machine | `ALLOW` under its delegation, with the applicable lease treatment |
| Operator approves deletion of audit outside retention | `NEED_APPROVAL` from the owner through a valid preparation workflow; the operator cannot execute it |
| Agent tries to spend a human key-replacement confirmation | `DENY`; the trusted workflow executes the confirmed action |
| New broad grant on an unlocked personal machine without exact fresh confirmation | `NEED_AUTH` |
| Previously admitted write whose grant is revoked before commit | `DENY` at commit; no published write |
| Background indexer reaches its original lease deadline while the app is held | `DENY` for further indexer actions; the app and data remain |
| Service cannot understand the caller's scope vocabulary | `DENY` for delegated work |

## Remaining design limits

The cryptographic identity and receipt formats, trusted-time evidence, recovery ceremony, and full action taxonomy remain open. This contract specifies their required behavior without claiming they exist. The system core and any service enforcing its own finer vocabulary remain trusted as described in note 13.

[Note 28](../../docs/proposals/28-retained-output-restrictions.md) exposes a further limit: the simultaneous-grant invariant does not constrain all later disclosure of copied private data. A stronger contract would add a system-supplied persistent output restriction to the attempt and intersect it with current grants at every relevant transfer or dispatch. That extension is proposed and unproven; the present evaluator must not be presented as complete information-flow enforcement.

In particular, owner/user consent restrictions hold only while that trusted enforcement base holds. An owner who replaces the core or firmware can potentially replace its checks. The new G8 in note 13 makes that limit explicit; a policy evaluator cannot enforce a promise against whoever can replace the evaluator itself.
