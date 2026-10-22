# 19. Capabilities and service commits

> **Filed in the archive 2026-10-21:** Accepted core D3; details Working spec. Live dependencies and commit checks adopted; desktop pickers and namespace operations are not all built.
> Filing preserves the original decision/evidence status below; it does not accept later extensions or mark every mechanism complete. See the [proposal review](../../docs/proposals/README.md) and [current status](../../STATUS.md).

> **Status 2026-10-04 ([note 57](../../docs/design/57-decision-sheet.md)):** Core accepted (D3); details are Working spec. Where this header conflicts with an inline **Proposed** label, the header wins.

Drafted 2026-10-02. **Proposed.** This note gives the evaluator in [note 18](18-policy-evaluation-contract.md) a resource and service-call protocol. It develops the decided picking model in note 12 and service rules S1 to S7 in note 05.

The recommendation is to carry object handles and live authority dependencies through every handoff, then recheck at the effect boundary. A logged delegation ID without enforcement is insufficient.

## Picked objects

A trusted picking surface issues an opaque capability whose system record contains:

| Field | Purpose |
|---|---|
| Object identity and generation | Bind access to the selected object or creation slot, rather than whatever later occupies a pathname |
| Operations | Read, write, append, create, enumerate, rename, or delete, granted explicitly |
| Recipient identity | Bind access to the receiving program, protected execution context, and any permitted narrower helper route |
| Origin | Record the person, session, and trusted picking event |
| Dependencies | Session, grant, lease, revocation revision, and expiry that limit continued use |
| Transfer bounds | Whether a named helper or service may receive narrower access |

The handle does not contain authority the app can edit. Having a handle does not bypass expiry or revocation. Resource operations are checked by the trusted resource manager, including uses of an already-open handle.

### Picking and transfer rules

| Case | Proposed rule |
|---|---|
| Open to view | Grant read access to the object |
| Open to edit | Grant read and write access, with the edit intent shown by the trusted picker; do not imply rename or delete |
| Save a new file | Grant creation at the chosen destination slot; do not imply directory enumeration or access to siblings |
| Pick a folder | State whether access is recursive and which operations are allowed. Scope remains rooted at that object. |
| Link traversal | Do not follow symbolic links by default. Explicit traversal must still resolve inside the authorized scope; selecting a link does not authorize its external target. |
| Hard links and aliases | Access follows the selected object, including its underlying shared content, without granting access to other pathnames or their directories. The UI must explain aliasing when known. |
| Path replaced after picking | The handle stays bound to the original object or fails stale. It does not retarget the replacement. |
| Atomic document save | Publish a new version of the authorized object, or consume the authorized creation slot. This does not become permission to replace an arbitrary name. |
| Rename, move, or delete | Require the corresponding object and directory-entry rights. A read/write file handle alone is insufficient. |
| Hand to a helper or service | Use a declared route and bind the narrower handle to that recipient and call. Preserve origin, expiry, and revocation dependencies. |
| Hand to another independent app | Require a trusted sharing action or a rule permitting that specific transfer. An arbitrary app cannot declare itself a helper. |
| Recent files | Retain a visible entry under the kept-access rules; never reuse a dead session handle. Any later access needs a valid grant and session or background basis. |

Read access may reveal the selected object's contents; it does not automatically reveal parent listings or siblings. A recursive folder grant intentionally authorizes more. This distinction should be visible in the picker, without adding a separate prompt to every ordinary open.

Creating an alias requires authority over the target as well as the destination entry. Directory-write access cannot be used to manufacture a link to an object the caller cannot reach.

[Note 46](46-object-and-root-scope-semantics.md) refines this to explicit target-link authority and distinguishes object identity/generation from content version. Normal object access, immutable release, and live-root membership have different change semantics. Root-derived access must recheck membership; save-new cannot silently overwrite a newly occupied slot.

Kept-access lifetime and the narrow/broad boundary remain open. The protocol above prevents old handles from silently becoming standing grants; it does not yet decide how many prompts a recent-files feature needs.

## Service call envelope

The system attaches the envelope when dispatching a call. The service cannot substitute the caller, remove a dependency, or treat an arbitrary payload as evidence of consent.

| Envelope field | Contents |
|---|---|
| Call identity | Unique attempt ID, retry association, dispatch phase, and intended service identity |
| Provenance | Initiating principal, program and protected context, delegator, grant chain, authority origin, and each service hop |
| Effective authority | Operations, object handles, destination bounds, quantity limits and budget-pool identities, expiry, session-survival rule, and live dependencies |
| Service contract | Method and version of the scope vocabulary it must enforce |
| Arguments | Canonical parameters bound to the request; attachments refer to supplied handles |
| Current revisions | Declaration and relevant grant/revocation revisions used for admission; rechecked at commit |
| Audit association | System decision record and the service's corresponding outcome record |

Call IDs correlate records; they are not proof by themselves. Peer binding, integrity, and replay resistance must come from the system's channel and authority mechanism. The concrete encoding and cryptography remain to be designed.

[Note 41](41-authority-contexts-and-human-intent.md) specifies why the context matters when one app has both manual and delegated work. Identical app identity does not let a hostile task use another context's handles or choose its provenance. Any such transfer needs its own admitted route.

### What the service may use

For system objects, the service receives the caller's attenuated handles. It cannot exchange a filename for broader access from its service identity. A declared helper route preserves those dependencies through further service hops.

For a service-owned resource, the intersection in S4 is semantic: the service may operate its one mail account, for example, only through the caller's authorized send method, recipient, and quantity. The caller does not receive the mail credentials. Enforcing that vocabulary remains the service's trusted responsibility under S3; a declaration that it understands grants is not proof that it does.

A service with an independent autonomous grant can misuse its own resource outside a caller request. The system cannot infer that an apparently independent action was secretly prompted by the caller. S6 therefore remains essential: keep the service's own resources narrow. This protocol promises enforcement of system objects and mediated calls, not honesty from a compromised mail service.

## Commit and cancellation

The service may queue or prepare work after admission. Preparation itself must stay within valid authority; reading a file or transmitting a preview is already an effect requiring a check. Private local output may be staged before publication while its grant remains valid.

| Phase | Required behavior |
|---|---|
| Admit | Evaluate current authority; record the call and accepted bounds |
| Queue | Store the dependencies, not a durable permission to act later |
| Prepare | Check authority before each protected operation; keep unpublished local output isolated |
| Authorize commit | Recheck current authority, order against revocation, reserve shared budget, and preserve the required decision record |
| Commit | Publish the local transaction or make the irrevocable external dispatch through the mediated boundary |
| Record outcome | Distinguish confirmed success, failure, cancellation before commit, and an external outcome that is still unknown |

For a local transaction, the resource manager must serialize publication against revocation. A revoke ordered before publication stops it; a completed publication remains attributed and may be undone as a later authorized action. The implementation must recover a consistent relationship between the file version and its attribution after a crash.

For an external effect, the relevant local boundary is the point at which the broker irrevocably dispatches it. Revocation ordered before that boundary stops dispatch. Revocation after it cannot promise cancellation or recall, even when remote acceptance happens later. Commit authorization alone must not leave an indefinitely usable dispatch ticket in a service queue; the recheck and irreversible handoff must be coupled.

[Note 50](50-local-authority-and-remote-work.md) scopes the claim for remote jobs and helpers. A dispatched outside job may continue from prior input. Remote currentness/cancellation requires a separate contract; a signed offline token alone cannot reveal unseen revocations.

Streaming work is split into bounded dispatch units. Each unit checks the still-live grant and remaining budget. Revocation stops later units; units already handed to the transport, including buffered data, may finish. The bound includes that buffering. This does not recover data already disclosed.

All paths to the effect must pass through the boundary. If a service can bypass it using raw sockets, an unrelated storage handle, or a helper with ambient authority, this cancellation guarantee does not hold. Independent misuse of a service-owned resource remains the separate trusted-service limitation above.

## Retries and shared limits

An operation ID is consumed once. A repeated call for that operation returns its recorded status or resumes only an uncommitted preparation step; it cannot initiate a second irreversible effect. IDs are bound to the caller, grant, service, method, targets, and canonical arguments.

Where a remote receiver provides an idempotency contract, use the same operation ID for reconciliation. Without such a contract, a timeout after dispatch is **unknown**, not proof of failure. Record that state and do not automatically retry an irreversible effect. The person can inspect or reconcile it before choosing another action.

[Note 40](40-crash-and-consumption-contract.md) separates reservation, durable dispatch intent, actual handoff, and receiver evidence. A crash after intent but before handoff may conservatively leave an uncertain attempt. Release a reservation only with trusted no-effect evidence; journal persistence never freezes grant validity while time advances.

Amount, quantity, and rate limits may belong to a grant, an operational parent, or an owner-signed policy pool. Enforce every applicable pool, shared across forks, retries, services, and new grant instances covered by that policy. Reserve the required debits atomically at dispatch. An unknown external outcome keeps its reservation; refunding it without evidence could permit a duplicate effect. Rate windows require trusted time; unprovable windows pause the affected dispatch.

A rule that issues finite grants must also define issuance cardinality and aggregate limits. "One message per day" requires a stable policy-pool identity and window, not a new one-message allowance on every instantiation. The trusted issuer derives those identities from policy; caller-supplied job IDs, executable versions, and new workers cannot choose fresh pools. Intentionally independent budgets require explicit policy. [Paper trace P4](31-adversarial-paper-traces.md) shows the bypass this prevents.

The system enforces quantities it can measure and the destinations it knows. A service that interprets semantic amounts or recipients remains trusted for those fields. A limit of one email to the accountant prevents a second send through this grant; it does not establish that the first email has appropriate contents.

## Adversarial traces

These are expected outcomes, not passing implementation tests.

| Trace | Expected outcome |
|---|---|
| A file worker receives a read handle for invoices, then opens taxes by name | The resource manager refuses the substituted access |
| A selected file is replaced before the worker uses the handle | Access remains with the original object or fails stale; the replacement is not silently authorized |
| A write is queued, its grant is revoked, then the worker resumes | Commit check denies publication; preserve completed earlier work and cancellation evidence |
| A narrow indexer reaches the original lease deadline while the app is held | Further reads and commits stop; holding preserves the app and data only |
| A one-email grant is forked into two services | At most one dispatch consumes the shared budget |
| A one-message-per-day rule is triggered repeatedly with new grant/job IDs | Its aggregate policy pool permits at most the intended daily allowance |
| A send times out after the broker dispatches it | Record unknown delivery; no blind retry and no automatic budget refund |
| A helper replays the original envelope under another program identity | Deny the substituted route or return the original operation status; do not execute it again |
| A legacy service accepts only a pathname and no delegation vocabulary | Reject autonomous delegated calls, as required by S5 |

## Boundaries still to prove

The trusted resource manager, protected channel, atomic publication, and mediated dispatch are requirements for the prototype in [note 20](20-service-prototype-brief.md). They are not supplied by a written envelope. Program identity across updates, the full kept-access protocol, key recovery, and trustworthy time across reboot remain open.

[Note 28](../../docs/proposals/28-retained-output-restrictions.md) proposes a stronger persistent output policy, which would add system-bound domain restrictions to this envelope and every relevant transfer route. Current grant enforcement alone does not establish that property.
