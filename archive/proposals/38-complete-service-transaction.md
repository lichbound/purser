# 38. One complete service transaction

> **Filed in the archive 2026-10-21:** Working spec, Batch B. Adopted paper transaction; its private-output and selective-undo extensions remain unimplemented.
> Filing preserves the original decision/evidence status below; it does not accept later extensions or mark every mechanism complete. See the [proposal review](../../docs/proposals/README.md) and [current status](../../STATUS.md).

> **Status 2026-10-04 ([note 57](../../docs/design/57-decision-sheet.md)):** Working spec (Batch B): adopted for the prototype, expected to change. Where this header conflicts with an inline **Proposed** label, the header wins.

**Proposed paper example — 2026-10-03.** Instantiates notes 18, 19, 28, 33, and 36 with fictional identifiers and a controlled clock. It is not an executed test or a selected wire format.

## The task

Alice is both owner and user of a personal machine. She grants Invoice Assistant 30 minutes to read one invoice workspace, save a summary, and send at most one bounded message to her accountant. The approval explicitly allows continuation after logout. No human-interface observation or control is included.

The machine's self-ratification rule covers the app's installation. The task grant is separate, visible, finite, and revocable. Installation ratification does not supply its document or send authority.

The message fixture fits within one explicitly bounded dispatch unit. Larger streaming messages need the separate unit-by-unit contract in note 19; this example does not establish cancellation for every mail transport.

## Authority and resource inventory

| Identifier | Meaning and bound |
|---|---|
| U | Alice's human principal; distinct from the assistant program |
| S | Session that authenticated task creation; provenance, not the background dependency |
| E | Current standing entitlement that lets Alice authorize this task |
| R | Owner-signed continuation rule with the permitted recipient, actions, lifetime, and issuance limits |
| G | Issued task grant: read workspace F; write result store D; send through M to recipient A; expires at `T + 30 minutes` |
| F | Stable invoice-workspace identity with explicit recursive read scope and no outside-link traversal |
| D | This task's private result domain, within Alice's app/data context; persistent output ceiling A under note 28's stronger proposal |
| M | Mail service for one account; its trusted semantic enforcer interprets recipient and method |
| B | Shared policy budget: at most one dispatch in the configured day/window, across this rule's grant instances |
| O | System-issued operation ID bound to this initiator, grant, service, method, recipient, and canonical payload |

G depends operationally on E, R, its fixed expiry, current revocation state, and B. It records S as creation history. Logout ends S's picked handles but does not end this explicitly approved continuation. Revoking E or R does end G.

The assistant's running instance is bound to its admitted code generation and D. A helper cannot become an unrelated public app by changing its executable name. The service receives attenuated object references, not a pathname that it can reopen using broader authority.

## What is trusted in this example

The policy issuer, resource manager, channel/dispatch boundary, current ledger, and M's fine-scope enforcer are trusted. The assistant, queue, and application worker may be hostile.

The hostile worker has no raw route to protected files, the ledger, another process's handles, or the external receiver. An implementation must actually establish that confinement. A provenance variable in the worker's own memory would not do so.

If M's semantic enforcer is compromised, the recipient guarantee can fail within M's independent resource ceiling. That is the admitted S3/S6 limit, tested separately from hostile argument handling.

## Successful path

| Phase | Effect and evidence |
|---|---|
| Create | Trusted human workflow establishes the exact grant basis. Issuer fixes G's scope, expiry, dependencies, domain, and pool B. |
| Admit read | Resolve an authorized invoice object inside F. Current dependencies pass. Do not accept a substituted outside path. |
| Read | Resource manager delivers permitted plaintext. This disclosure to the assistant cannot be undone by later revocation. |
| Prepare | Worker builds a summary in D and a canonical message candidate. Its own output cannot become an unrestricted public file. |
| Publish result | Recheck G and allocation/record capacity. Publish summary version V1 with its initiator, authority paths, service hops, and transaction identity. |
| Queue send | Retain immutable candidate identity and live references. Queueing does not reserve permanent permission to dispatch. |
| Authorize and dispatch | Recheck G, E, R, expiry evidence, D's ceiling, M's semantic scope, and pool B. Atomically order the final gate and debit against revocation at the irreversible local handoff. |
| Outcome | Record confirmed success, confirmed no-effect failure, or unknown after dispatch. Correlate the independent receiver's event to O where its contract supports that association. |

The local summary and remote message are separate commits. There is no transaction that can promise both happen or neither happens against an uncooperative remote service.

## Required decision content

The authoritative record identifies Invoice Assistant under G for U, G's actual dependency paths, F's selected input objects, D/V1, M and recipient A, effective quantity and output ceilings, pool B, relevant current revisions, operation O, and the local commit/dispatch ordering.

Its authority origin distinguishes the delegation from a human-directed upload. Alice's earlier grant does not make each assistant-selected sentence a human action. The record also does not prove that a particular sentence derived from a particular input invoice.

The normalized candidate includes the actual recipient and immutable payload/attachment versions. The worker cannot show a harmless preview and substitute another object after approval. No signature or caller-supplied field can replace these current checks.

## Four interruption points

| Interruption | Required behavior |
|---|---|
| G revoked before input read | No new protected plaintext delivery. Existing app/private data remains subject to its separate rights. |
| G revoked after read but before summary publication | No publication under G. Already delivered plaintext cannot be unlearned; retained work stays confined by D's proposal. |
| G revoked after V1 publication but before dispatch | V1 stays attributed and available to Alice. No message dispatch. Show partial completion. |
| Revocation orders after irreversible dispatch | Stop later protected work, but the message may still arrive. Retain consumed budget and the actual/unknown outcome. |

An expiry has the same future-authority effect. A time interval crossing the deadline pauses the time-dependent operation until validity is established; it does not extend G. Reauthentication does not automatically renew the grant or repair uncertain time.

## Race and retry variants

**Two workers race.** Both may prepare within scope. Only one can debit B and perform the permitted irreversible handoff. Denying the loser is insufficient evidence unless the independent receiver confirms there was no second effect.

**Repeated rule triggers.** A new job label or grant G2 still uses the applicable pool B. The issuer's cardinality rule and aggregate window prevent an unlimited series of one-message grants.

**Acknowledgment is lost.** O remains dispatched with an unknown outcome and its reservation. The assistant does not blindly resend or refund. A receiver-supported idempotency/status contract can reconcile it; otherwise a human sees the uncertainty before explicitly authorizing another effect.

**Worker restarts.** Rebind the new running instance under current authority. Old receipts are status references, not fresh authority. The domain restriction and budget survive. Replay of a completed O cannot create another message.

**Base rolls back.** Compatible code may return, but current revocations, O, and B do not rewind. If authority continuity cannot be proved, pause restored autonomous work and use the recovery contract rather than guessing that an old signed snapshot is current.

## Wrong-target and data-laundering variants

The worker asks for a tax object outside F: deny at the resource boundary. M cannot turn its own service identity into authority over that host object.

The worker changes recipient A to B: the normalized request fails D's output ceiling and M's declared scope. No authentication prompt should be solicited for an ineligible effect.

The worker copies the summary into another file, compresses it, or asks an unrestricted helper to send it later: under note 28's stronger proposal, the persistent domain/transfer restriction remains. Under the current live-grant-only baseline, this later-copy property is not established. Report which model the experiment actually implements.

Alice may intentionally release an exact retained result through a trusted human operation under current policy. That is a new authority path, not the assistant approving its own exit from D. The details of that release remain open.

## Undo with later human work

After V1, Alice edits the result into V2. A task-group undo finds V1 but must not replace V2 automatically. Preserve both and show the conflict. Any chosen restoration is a new version under current authority.

If the message dispatched, local restoration does not recall it. If the pre-task content has expired under the retention rule, the audit can explain the change without supplying the missing preimage.

## Passing evidence and boundaries

Observe actual object versions and receiver events, using synthetic inputs. Capture current dependency state, decision records, pool debits, queue ordering, and outcomes. Include valid positive controls and intentionally broken gates that make the forbidden effects observable.

A passing result would support this confined transaction and its tested interfaces. It would not establish real trusted-clock hardware, protected human input, globally unique recovery authority, or all compatibility routes. The transaction is complete on paper; its peer binding, isolation, durability, and cryptographic formats still need chosen mechanisms.
