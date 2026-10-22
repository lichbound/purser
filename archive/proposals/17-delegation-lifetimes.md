# 17. Delegation lifetimes

> **Filed in the archive 2026-10-21:** Accepted D6. Finite delegation lifetimes adopted; OS installation leases and human sessions retain their separate scope.
> Filing preserves the original decision/evidence status below; it does not accept later extensions or mark every mechanism complete. See the [proposal review](../../docs/proposals/README.md) and [current status](../../STATUS.md).

> **Status 2026-10-04 ([note 57](../../docs/design/57-decision-sheet.md)):** Accepted (D6). Where this header conflicts with an inline **Proposed** label, the header wins.

Drafted 2026-10-02. This note develops the session-lifetime rule in [note 07](../../docs/decisions.md) into concrete cases, including held leases. **Status: partly Decided.** Matt accepted the held-lease recommendation on 2026-10-02; other new rules remain **Proposed**.

The distinction is between the lifetime of a person's session, the lifetime of installed state, and the lifetime of a delegation. Keeping an app installed to preserve the person's work should not silently keep an autonomous grant alive.

## Existing decisions

- **Decided:** logout and shutdown end the human session; lock does not. Outside sessions, agents can operate within their grants ([note 08](../../docs/design/08-sessions.md)).
- **Decided:** picked access lasts for the session. Kept access is visible, revocable, and lapses when unused ([note 12](../../docs/design/12-apps.md)).
- **Decided:** narrow delegations ride on the installation lease; broad delegations need a request or an owner-signed rule ([note 12](../../docs/design/12-apps.md)).
- **Decided:** grants are scoped and time-bound; an agent cannot extend its own expiry or retain authority its delegator has lost ([notes 04](../../docs/design/04-requests-leases-reversibility.md) and [05](../../docs/design/05-agents-and-provenance.md)).
- **Decided:** an app lease with new user data is held rather than silently reverted; the app keeps working with its existing access and gains no new broad delegation ([note 04](../../docs/design/04-requests-leases-reversibility.md)).

**Decided** (2026-10-02, Matt): holding an app lease preserves the app and its data but does not extend background authority. Each delegation retains its own expiry and revocation conditions. A delegation bounded by the original installation-lease deadline ends at that deadline even when the app is held. Note 04 now includes this clarification.

## Proposed lifetime rules

| Access or delegation | Creation | At logout | Limit |
|---|---|---|---|
| Picked access | The person chooses an object through a trusted system surface | Ends | That session; copying the handle cannot extend it |
| Delegation intended only for a session | Created under a permitted envelope, with visible scope | Ends | The earlier of session end, explicit expiry, or loss of upstream authority |
| Narrow background delegation over the app's own storage | Created as part of an authorized install under the signed lease rules | Continues | Its fixed declared deadline, bounded by the original installation lease; a separate post-ratification grant requires a previously signed rule |
| Broad background delegation | Approved by the appropriate human, or by an existing owner-signed rule that explicitly permits it | Continues only if the approval explicitly permits operation outside sessions | Its declared time limit and upstream grant limits; a personal-machine confirmation requires fresh authentication as proposed in G3 |
| Kept access for recent files | The person asks to retain specified access under a declared rule | Does not, by itself, authorize background work | The rule's time and inactivity bounds; the protocol remains to be specified |
| Delegation created while nobody is logged in | Only through an existing owner-signed rule naming the program, scope, and lifetime | No human session is required for that rule to run | The rule's limits; an existing agent grant alone does not authorize minting a new grant |

An install rule may authorize narrow background work without another prompt. It must say so explicitly, name the permitted operations and destinations, and supply a lifetime bound. A program choosing to run later is insufficient. Any rights tied to a parent grant continue to depend on that parent; permission to survive session end must be established when the delegation is created.

[Note 45](45-recurring-work-and-renewal.md) recommends a finite outer authorization period for recurring work. Each issued run is bounded by that period, shared policy pools, and its own deadline; indefinitely repeated short grants must not masquerade as a finite overall permission.

**Proposed.** Scope and time are separate checks. A delegation may be narrow yet survive logout, or broad yet end at logout. Neither narrow scope nor ratification implies unlimited duration.

### Session end and revocation

**Proposed.** The session that authenticated a grant's creation is part of its provenance. A separate dependency determines whether the grant can continue acting. A session-only delegation depends on that session. An approved background delegation instead depends on a standing entitlement and an owner-authorized continuation rule, established while the grant is created.

Logout ends session handles; it does not, by itself, revoke that standing entitlement. Revoking the entitlement, the continuation rule, or an operational parent grant ends the dependent background grant. A picked handle cannot be turned into background authority merely by copying it or remembering the old session ID. This distinguishes the decided permission to act outside sessions from the decided rule that revocation cascades.

## Ratification and held leases

**Proposed.** Ratification does not edit an existing grant's deadline or remove its dependencies. Where a previously signed rule defines finite post-ratification authority, the trusted issuer creates a separate grant under that rule. Bind issuance to the lease transition and its permitted cardinality; repeating a receipt cannot mint more grants. Applicable parent and policy budgets remain shared. Without that prior rule, renewal needs the normal approval route.

[Note 39](39-authority-state-transitions.md) makes these transitions explicit. An agent authorized to ratify a reversible change may satisfy a fixed rule's condition; it cannot choose new grant bounds, issue the grant itself, or revive an invalidated grant.

**Decided** (2026-10-02): a held lease retains the app, settings, and user data. Its delegations remain subject to their existing expiry and revocation conditions. Holding is not ratification, so a background grant bounded by the original lease deadline ends at that deadline. Person-directed work can continue in a live session using access valid for that session.

This is a deliberate trade-off: silence preserves the user's ability to open their work, but does not renew autonomous authority. A background feature may stop until review. If that is unacceptable for an approved category of apps, the owner can define a ratification rule in advance rather than rely on holding as an implicit extension.

## Worked cases

**Proposed outcomes.** Durations are examples, not defaults.

| Event | Narrow indexer on a managed machine | Broad invoice assistant on a personal machine |
|---|---|---|
| Creation | An authorized 7-day app lease permits an indexer over only the app's data and cache, with no outbound access | A fresh confirmation grants invoice-folder access and mail to one recipient for one hour; the grant explicitly permits background work |
| Logout | Indexing continues within that explicit delegation | The assistant continues under its delegation; picked handles and other session-only rights end |
| Lease held | The app remains usable in a new session; the indexer's grant still ends at the original 7-day deadline | No held installation lease is involved |
| Ratification before expiry | A previously signed rule may issue a separate finite post-ratification grant; the original grant and applicable shared budgets stay unchanged | Not applicable; installation ratification is not renewal of the task grant |
| Expiry or revocation | No new indexer actions; files already written remain attributed and available | No new task actions; completed local work remains attributed, and a sent email cannot be recalled by local rollback |
| Request after logout to add a new target or more time | Queue it for an authorized person unless an existing signed rule already covers it | Queue it for the person; the assistant cannot extend itself |

## Relationship to the earlier findings

**Proposed reconciliation:** the possible answer to F3 in [note 11](../../docs/design/11-worked-example.md) requiring confirmation for every delegation that outlives a session is too broad. The later decided narrow/broad distinction in note 12 supplies the approval rule. Surviving logout is a declared property of a delegation, not an automatic consequence of its existence.

Group A item 8 remains relevant where a delegation would outlive an unratified installation lease. Holding does not waive it. A finite delegation created under an existing approved envelope need not change that envelope, but widening the envelope remains an authority change as proposed in [note 16](16-authority-matrix.md).

The proposed rule in note 07 says a delegation cannot be created without a person in a session **or a rule the owner signed**. This draft makes the second route explicit for boot services and scheduled work. It grants no free-standing authority to agents to issue requests or leases.

## Limits still open

- The narrow/broad boundary, especially kept access and data shared by several apps, still needs a capability protocol.
- Renewal under inactivity rules must have a finite bound; the exact combination of inactivity and maximum lifetime is undecided.
- Session-end behavior for queued or partly committed external work needs the evaluator and service commit protocol. Continuing completed work and starting a new action are different cases; the table does not promise recall of an external effect.
- An owner-signed rule must be distinguishable from an agent deciding to create authority. The system component that instantiates the rule needs specification.
- Sleep, hibernate, and loss of trusted time remain open; this draft does not choose their treatment.

The held-lease choice is accepted. The next proposals to review are the standing-entitlement dependency above and the checks for queued work in [note 19](19-capabilities-and-service-commits.md).
