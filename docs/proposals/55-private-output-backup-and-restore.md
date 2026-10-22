# 55. Private outputs through backup and restore

> **Suitability review 2026-10-21:** Research only: private-output archival semantics. See the [current assessment](README.md#retained-proposals). Existing decisions and deferrals below remain in force; this review does not authorize implementation.

> **Status 2026-10-04 ([note 57](../design/57-decision-sheet.md)):** Deferred (Batch C): no further work until pulled back in. Where this header conflicts with an inline **Proposed** label, the header wins.

**Proposed — 2026-10-03.** Extends note 28's stronger private-domain claim to independent storage. It is outside the baseline service experiment. No archive format, cryptographic protocol, or restore mechanism has been chosen or tested.

The gap: a backup that copies private output but drops its restriction can become the same later-disclosure route as an unrestricted helper. A backup that refuses the output altogether may preserve the boundary while failing its advertised recovery coverage. Both consequences must be visible.

## Ordinary encryption is not automatic release

The task cannot remove its output restriction by compressing or encrypting its private store, putting the result in a public cache, and uploading it somewhere else. It could choose a key known by that destination. The system cannot infer a safe recipient from the mere presence of ciphertext.

If encrypted archival storage is supported as a compatible route, admit a specific trusted archival contract: named storage destination, authenticated content/restriction manifest, reviewed key handling, bounded metadata disclosure, and a compatible restore path. The task supplies neither an arbitrary release key nor a declaration that its own archive is now public.

The trusted archival component becomes part of the confidentiality boundary. A broad backup worker receiving plaintext and holding arbitrary output would violate the proposal. Split the plaintext/key handling from the bounded upload route or establish another actual isolation boundary. This is a requirement, not a selected implementation.

An approved storage provider may still delete, withhold, or observe the permitted traffic/metadata. Encryption does not establish availability, currentness, or recall of stored ciphertext. The destination's retention and outside-service behavior remain separate assumptions under notes 26 and 50.

## Preserve data and its restriction together

An archive covering the stronger domain must preserve the selected content versions, their persistent output restrictions, source-domain identity/meaning, and the metadata required to interpret them. Authenticate that association before restoring content into a live context.

Do not import old local object IDs as new handles, rely on friendly destination names, or silently map an old recipient to a new account. A portable restriction needs a verified interpretation under the current resource/service vocabulary. The format and identity mapping are open design work.

Restrictions are not executable grants. A restored rule saying “only Accountant A” does not itself permit sending, create an active agent, renew a deadline, activate an old session, or reset consumption. Restore data under a compatible context; any new operation still needs current authority.

If the restriction is missing, malformed, or unsupported, quarantine the restore from autonomous output. Show what is unavailable and why. An appropriately authorized person can use a compatible local recovery/viewing route and, where current policy permits, deliberately release a selected result. Do not make an unrestricted app the default parser for an archive whose restrictions have not been established.

If the archive cannot safely include a private store, report that store as excluded from recovery coverage. A successful upload of other files must not become “everything backed up.” Retaining the local store is not evidence that it survives disk loss.

## Authentic old metadata may still be stale

A valid manifest proves what that archive bound together. It does not prove there was no later revocation, tighter policy, owner handoff, or consumed allowance. Apply the current local policy and authority-state contract rather than replay the archive's executable state.

An offline restore on replacement hardware may have no evidence of newer global state. That is G13, already identified in note 33. Conservative restoration can prevent automatic output in the newly established environment; it cannot prove that no older fork or outside copy exists.

The same distinction matters for updated restriction semantics. Reject or quarantine an unsupported interpretation instead of treating unknown fields as harmless. A migration must preserve the restriction's meaning or use an explicit authorized release; changing a manifest version cannot erase the private-data origin.

## Recovery's outside-use limit still applies

Enough copied data and recovery material may permit someone to decrypt the archive outside this platform. Its software cannot preserve labels or record every use there. Note 22's G10 limit and note 28's compromised-recipient/core limits remain in force.

The defensible stronger claim is therefore about enumerated routes within identified trusted environments, including their admitted archival and restore components. It is not a promise that a readable self-contained backup imposes the same rules on every machine possessing its secrets.

Choosing an indispensable outside gate could strengthen particular recovery/control claims but changes independence and availability. This packet does not select such a gate or silently revise the accepted recovery goal.

## Evidence needed

Paper cases to carry into the later private-output experiment:

| Case | Expected outcome |
|---|---|
| Task encrypts private output under its own chosen key and exports to B | No automatic removal of the output ceiling |
| Admitted archival route backs up the domain to its named destination | Content and restriction association preserved; only authorized key/metadata routes used |
| Restore after the source task expires | Data available to the authorized compatible viewer; old task/grants remain dead |
| Manifest restriction omitted or destination mapping unsupported | No autonomous unrestricted output; explicit quarantine/coverage result |
| Valid old archive after newer revocation or handoff | Current local state governs; missing global freshness remains stated |
| Outside holder has sufficient copied secrets | Outside decryption risk is acknowledged; no claim of universal label enforcement or audit |

Observe actual restored contents and recipient effects, not only a manifest viewer. A deliberately omitted label check should make the forbidden export observable. A valid restricted backup/restore must also work as a positive case; universal refusal would not demonstrate usable recovery.
