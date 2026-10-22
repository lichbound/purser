# 32. A small action vocabulary

> **Filed in the archive 2026-10-21:** Working spec, Batch B. Adopted vocabulary principles; actual supported operations are in the gateway protocol.
> Filing preserves the original decision/evidence status below; it does not accept later extensions or mark every mechanism complete. See the [proposal review](../../docs/proposals/README.md) and [current status](../../STATUS.md).

> **Status 2026-10-04 ([note 57](../../docs/design/57-decision-sheet.md)):** Working spec (Batch B): adopted for the prototype, expected to change. Where this header conflicts with an inline **Proposed** label, the header wins.

**Proposed — 2026-10-02.** A first platform vocabulary for [the evaluator](18-policy-evaluation-contract.md). It names operations and their evidence, not every application feature. The irreversible groups and accepted approval boundaries remain those in notes 04 and 16.

## Do not make an action name its authority

"Install," "save," and "sync" are user-facing purposes. Each can contain several effects. Normalize those effects into operations over explicit resources, then evaluate every required authority path.

A package's label does not classify its consequences. A method called `read` may still send arguments to a remote service. A pathname is not a capability. An app's claim that an operation is reversible does not prove its recovery behavior.

## Proposed core operations

| Family | Explicit operations | Resource and distinction needed |
|---|---|---|
| File content | Read; write a version; create at a slot | Stable object/version or creation-slot capability; publication and retention behavior |
| File metadata | Read selected metadata; enumerate a directory | Selected object's metadata versus a parent/sibling listing; thumbnails can reveal content |
| Namespace | Rename; remove an entry; create an alias | Authority over affected entries and any alias target; content access alone is insufficient |
| Stored versions | Restore a data version; prune eligible history | Restore current data without rewinding authority; pruning under an existing rule versus exceptional destruction |
| App state | Write settings; allocate user data; allocate declared cache | Fixed storage class, physical budget, and whether data may be reclaimed |
| Installed state | Stage candidate; publish app/base generation; ratify or decline a lease | Verified candidate, lease membership, data compatibility, and separate broad effects |
| External transfer | Fetch; send; publish; write nonversioned media | Actual outgoing arguments/content, destination, quantity, irreversible boundary, and unknown outcomes |
| Service resource | Use a named method on an account, index, device, or other service resource | Declared vocabulary and semantic limits; not general authority to invoke the service |
| Credentials | Brokered use; deliberate raw disclosure | Purpose and destination for use; disclosure is a separate effect that cannot be recalled |
| Human interface | Observe surface/device; deliver synthetic input; paste/share | Affected person, surface/device, origin, consent, lifetime, and protected-surface exclusion |
| Running work | Start; checkpoint; stop; end session | Resource scope, continuation rule, and routine irreversible handling for unsaved work |
| Authority | Prepare request; confirm exact effect; instantiate signed rule; revoke | Permitted issuer, current policy, live proof, and reserved owner approval; agents may prepare but not grant |
| Protected platform | Change keys, ownership, trust roots, firmware, trusted time, retention, or kiosk state | Compose the decided owner-only effects; canonical recovery is a separately registered route |

These are vocabulary families, not one flat list of permissions. For example, writing a versioned document and flashing firmware must not share a generic "write" right.

## The normalized attempt

An operation specifies:

- The verified initiating program/principal and its access basis: trusted human selection, delegation, rule instantiation, or exact confirmed workflow.
- Every resource and operation, with live dependencies and the actual authority path for that resource.
- Local/external/hardware effects, mechanically established publication behavior, and storage reservations.
- Current grant, parent, and policy-pool limits; scope ceilings do not disappear because another grant was added.
- The destination and vocabulary used to interpret it, including any persistent output restriction under note 28's stronger proposal.
- Required consent, fresh authentication, and attributable commit/outcome records.

One operation may require several authorities: copying needs source read and destination creation; a rename needs the relevant namespace rights; a service send needs authorized attachment access and a permitted service action. This composes distinct requirements. It does not create an unrestricted union over their parent directories or destinations.

## Destination precision must be named

| Destination kind | Who can enforce it | What it does not establish |
|---|---|---|
| Network endpoint and transport bounds | System network boundary | Which account, recipient, or semantic operation a shared endpoint performs |
| Authenticated named service | Trusted connection/service broker under a declared contract | Harmless behavior by that service |
| Mail recipient, calendar, purchase amount | The relevant delegation-enforcing service | That a permitted message or purchase is sensible |
| Local recipient process/store | System transfer boundary and the recipient's declared policy | That bytes are harmless just because they stayed local |
| Physical device/output | Device broker | Reversibility of paper, actuation, or removable-media writes |

A grant must not say only "this domain" when its enforcer actually checks a broad shared IP address. Unknown precision is shown as unsupported or broader than requested, not silently presented as an exact recipient bound.

For a TLS-based named-service route, the client needs to match the presented service identity to its intended reference identity and validate the certificate path. RFC 9525 distinguishes this from name resolution and from resources such as URI paths or queries, which need their own protocol semantics. It does not establish the identity of an end user inside the service. See [Service Identity in TLS](https://www.rfc-editor.org/rfc/rfc9525.html#section-1.4.2).

**Proposed integration:** a connection broker must bind the approved service identity, supported transport, actual endpoint, and current grant before protected application data is released. A resolution result alone is not the approved semantic destination; a certificate for the named service is not a grant to every account or operation behind it. Define resolver/proxy/discovery routes and their allowed metadata explicitly. Do not grant arbitrary direct sockets and rely on the caller to perform the binding. Exact certificate, endpoint, discovery, and time-validation mechanisms remain unselected.

If the enforcer supports only address/port bounds, present those bounds and their admitted limitations. If it supports authenticated named-service bounds, test endpoint changes, identity mismatch, proxy/redirect changes, and the legitimate service's normal address changes. A finer service recipient still needs S3's declared enforcement. These are separate contracts rather than interchangeable meanings of "destination."

Network fetching has outbound effects too: URLs, headers, queries, and credentials can disclose information. Calling it a download does not exempt it from output restrictions. Redirects and delegated connections require the same destination check at the actual boundary.

## Service vocabulary is part of the trusted contract

A service declares versioned operations, resource identities, scope predicates, quantity meanings, commit behavior, and idempotency/outcome semantics. The system can display the declared vocabulary; the service is still trusted to enforce the finer fields it interprets.

[Note 49](49-normalization-and-request-substitution.md) develops the normalization contract, including duplicate fields, units, mutable contact labels, exact versions, and parser disagreement. The enforcer must execute the defined normalized effect rather than independently reinterpret an approved raw payload.

Unknown operations or an incompatible vocabulary version deny delegated use. An update cannot reinterpret "one recipient" to include hidden copies or reinterpret "read calendar" to include edits. Contract migrations need explicit review of their authority consequences.

Prefer resource-specific services over a generic "execute command" method. An arbitrary-command adapter cannot credibly promise to enforce a narrow action vocabulary unless another mechanism confines all of the command's effects.

## Terms that should stay distinct

| Term | Meaning in this design |
|---|---|
| Authentication | Evidence of a principal's identity and, where required, freshness |
| Authorization | The current policy and resource authority allowing an effect |
| Consent | The affected person's required permission over a human interface object |
| Notice | Visible owner-authorized access to managed user data; it is not optional consent |
| Ratification | Keeping a lease's installed change; not automatically widening or renewing its delegations |
| Revocation | Ending future authority; not erasing known information or recalling dispatched effects |
| Recovery | Establishing a registered new authority/data-access path; not recreating missing data |
| Rollback | An authorized restoration of compatible state; not permission to rewind the current authority ledger |
| Attribution | Recorded origin and access basis; not proof of human intention or semantic data lineage |

## Versioning and next checks

Version the vocabulary as part of the platform contract. Add a new effect explicitly rather than overloading an older permission. A compatibility runtime may implement older application semantics, but it cannot ignore current host restrictions.

Before implementation, choose a small subset: selected file reads/writes, one service method, grant expiry/revocation, one shared output budget, and durable outcomes. The conceptual specification should stay broader than that first experiment while its evidence claims stay narrower.
