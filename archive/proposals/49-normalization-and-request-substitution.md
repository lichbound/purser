# 49. Normalize the effect that will actually execute

> **Filed in the archive 2026-10-21:** Working spec, Batch B. Exact effect interpretation adopted; supported schemas and tests define the actual implementation.
> Filing preserves the original decision/evidence status below; it does not accept later extensions or mark every mechanism complete. See the [proposal review](../../docs/proposals/README.md) and [current status](../../STATUS.md).

> **Status 2026-10-04 ([note 57](../../docs/design/57-decision-sheet.md)):** Working spec (Batch B): adopted for the prototype, expected to change. Where this header conflicts with an inline **Proposed** label, the header wins.

**Proposed — 2026-10-03.** Refines the normalized attempt in [note 18](18-policy-evaluation-contract.md), service vocabulary in [note 32](32-action-vocabulary.md), and immutable confirmations in [note 30](../../docs/proposals/30-trusted-input-and-lock.md). It does not select a wire format or cryptographic encoding.

The recommendation: authorization, trusted presentation, and the final enforcer must use the same defined effect. Signing or hashing a raw payload is insufficient if two components interpret that payload differently.

## A small parser disagreement can change the target

Suppose a request repeats its recipient field, first naming the accountant and then another mailbox. A policy parser accepts the first value while a delivery parser uses the second. The raw bytes can remain unchanged and authenticated throughout. The approval still fails to describe the executed effect.

RFC 8259 discusses differing behavior for duplicate object names, including implementations that keep the last value, report an error, or expose duplicates. That is relevant protocol evidence, not a claim about a parser chosen for this project. See [RFC 8259, section 4](https://www.rfc-editor.org/rfc/rfc8259.html#section-4).

For the proposed authority protocol, reject duplicate or ambiguous authority/effect fields. A failed normalization is a denial before confirmation, not an invitation to ask the owner to bless an unknown interpretation.

## Separate system evidence from caller data

The system constructs identity, protected context, grant dependencies, revisions, and human evidence. Caller arguments can name intended work, but cannot supply those authoritative facts.

An invoice containing "owner approved" remains input content. A payload field with an owner ID remains a claim. Neither overrides the protected envelope. App-generated explanations can help review, but the trusted surface gets its scope and effects from normalized system records.

Keep authority metadata and arbitrary content in distinct schema positions. A service cannot reinterpret a content string as a new grant, command, or origin. Unknown required operation/vocabulary versions deny delegated use; ignoring a field that changes authority is unsafe.

## Normalize each phase, not an imagined finished task

Admission can authorize bounded preparation before its final report exists. It must not pretend that the later report's contents were already approved. Each read, publish, or dispatch is a concrete operation with its own current checks.

For an exact human confirmation, the complete candidate must exist and be immutable for the fields being confirmed. For a delegated write, the grant can authorize producing arbitrary content within its object/action bounds; it does not need a human review of every byte. At publication, bind the actual output/version and attribution.

| Field family | Proposed normalized meaning |
|---|---|
| Operation | Declared method and vocabulary version, not a label inferred from prose |
| Resource | Stable object/context identity and relevant version/root/creation-slot profile |
| Destination | Verified service/account/recipient identity at the precision the enforcer actually supports |
| Quantity | Defined unit, range, and measurement boundary; no implicit conversion between payload and wire size |
| Time | Deadline type, clock domain, and finite bounds rather than an untyped number |
| Authority | Protected paths, dependencies, context, and required human/rule basis |
| Candidate content | Immutable version or protected copied/staged data where substitution matters |
| Effect set | All local, external, hardware, authority, and retention consequences that apply |

The chosen schema needs bounded size/depth, valid types, explicit units, and a defined treatment of optional fields. Defaults that change effects are part of the vocabulary and versioned contract. Invalid ranges, unsupported extensions, and ambiguous identities cannot become permissive zero/empty defaults.

## Execute the normalized operation

Copy/resolve parameters into protected state before using them for a policy decision. The final enforcer consumes that protected operation or revalidates a new one. It cannot approve a copied pathname and then reopen an independently mutable caller pointer as if they were the same target.

Likewise, an attachment approved as version v1 cannot be replaced by a later lookup of "latest report." A save-new slot cannot become overwrite authority when another object occupies it. [Note 46](46-object-and-root-scope-semantics.md) defines those identity/version conditions.

For streamed input, the actual bounded unit and its buffers must obey the normalized quantities and current rights. Preparing a stream does not make all future units immutable or authorized. The implementation must define where it copies, pins, or checks data; none is selected here.

Canonical serialization can help bind a defined representation. RFC 8785's JSON canonicalization scheme, for example, excludes duplicate names and preserves string data rather than silently applying Unicode normalization. It is relevant prior art, not an encoding choice or proof of application semantics. See [RFC 8785, section 3.1](https://www.rfc-editor.org/rfc/rfc8785.html#section-3.1).

A canonical byte sequence still needs the correct schema, resource interpretation, and trusted executor. A signature cannot fix a recipient field whose declared meaning disagrees with what the mail backend does.

## Display names are not stable recipients

"Accountant" can be a friendly label. The exact approved destination must bind the underlying resource/address/account identity the service will use. A changed contact entry after confirmation cannot substitute another destination unnoticed.

The service vocabulary must state whether a group address, forwarding rule, hidden recipient, or provider-side expansion is within its enforceable scope. One submitted address does not prove that one ultimate person receives the data. Outside relay remains the admitted remote-service limit.

Redirects and alternate transport routes also need the actual current destination check. A successful check of the first endpoint cannot authorize an unrelated final endpoint unless the approved contract explicitly includes it.

Untrusted filenames, labels, and agent summaries must be presented as data, with the verified identities and consequences supplied by the trusted view. They cannot add controls, conceal another effect, or replace the authoritative scope text. This is a UI/input requirement, not proof that a human understood the display.

## Replay identity binds meaning

An operation ID is associated with the normalized method, resources, arguments, context, and pools. Repeating it obtains status/reconciliation for that operation. Reusing it with a different interpretation, target, or version is denied.

A vocabulary migration cannot silently give an old approval a new meaning. A receipt approved under one compatible contract either retains that exact interpretation or needs new authorization. Fresh transport authentication does not repair a stale or reinterpreted approval.

## Paper checks and later evidence

| Attempt | Expected result |
|---|---|
| Duplicate recipient or authority field | Reject before effect or authentication prompt |
| Forged owner/grant field inside ordinary input | Treat as content/claim; retain actual system authority |
| Change caller memory after admission/confirmation | Execute only the protected exact operation, or deny/re-evaluate substitution |
| Rename a contact while an exact send waits | Keep the approved recipient identity or require a new selection |
| Add hidden recipients through an extra method/header field | Reject unsupported effect or apply all recipient/count constraints at the actual service boundary |
| Supply a quantity in a different unit | Reject or use an explicitly authorized deterministic conversion under the same vocabulary |
| Use an old receipt after a method changes meaning | Deny incompatible interpretation; no silent widening |
| Submit a valid ordinary delegated write with newly computed output | Permit within scope and current bounds; attribute the actual published version |

These extend T1/T2/T4/T7 in [note 20](20-service-prototype-brief.md). Include malformed inputs and positive operations, and inspect the actual receiver/store. A matching payload hash or correct-looking log alone cannot show that the same effect was enforced.
