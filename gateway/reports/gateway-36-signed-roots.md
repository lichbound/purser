# Gateway step 36: person-signed root requests (D28 phase 4)

2026-10-20. This slice implements request, exact display, signature, issuance and
revocation of account-bound roots. Matt deferred independent review until this
session finishes. No live service, real credential or private identity was read
or changed. No Bosun implementation was edited.

## What changed

An enrolled client requests scope for a named person, without an existing effect
handle. Requests bind the authenticated requester, its session-key fingerprint,
the person, every scope field and a caller-supplied operation ID. They expire in
five minutes. Reusing an ID returns the original request; changed content is a
conflict. A revoked/replaced client session cannot collect earlier authority or
receive a pending request's grant after its identity changes.

The gateway builds an exact, escaped scope display: client identity, operations,
objects, write scope, pins, recipients, recipient cap, endpoints, named accounts,
lifetime and finite shared external-effect budget. A separate `purser-root-v1`
signature covers request ID, scope fingerprint, displayed-text digest and decision.
Only the named person's active Ed25519 key or verified passkey can decide. Effect
approval signatures cannot authorize roots. Caps, account policy, client identity,
clock certainty, expiry and audit capacity are checked before issuance.

One transaction creates the person's root, a child for a different requesting
client, their shared pool, the recorded proof and the consumed decision. It never
extends or widens an existing grant. Both grants carry exactly the signed scope;
the owner gets no implicit extra operation. Repeating a decision cannot create a
second pool. A failed transaction restores both durable state and journal cache.

The person helper handles requests before its first effect grant exists, refreshes
“Your grants”, and signs root revocation through the existing person-action flow.
It selects the correct ancestor handle when effect approvals span multiple roots.
The operator pane observes requests through its Approvals area and shows the
root-authority mode. It cannot decide them. The SDK gains feature-gated
`request_root`/`root_status`; it never silently adopts a new handle.

## Cutover and caps

Matt approved explicit configured cutover. Before it, `status.root_authority.mode`
is `interim`, preserving existing setups. Configuring `root_request_caps` enables
signed mode and refuses operator `root.issue` and `root.invite`. A durable latch
keeps that refusal after configuration removal; requests then refuse until caps
return. Existing grants are not rewritten or revoked. Operator stop/revoke remains.

Caps explicitly list allowed operations, maximum lifetime (never over seven days)
and finite limits for each requested external kind, `send`/`http`. Requests use
the gateway's existing **one shared pool**, whose limit must satisfy every
requested kind's cap. These are effect counts, not currency. Reads and document
writes retain existing object/version scope and do not spend external-effect
budgets. Values in documentation are examples for Matt to choose, not defaults.

## Migration and saved state

Schema **5** appends only `root_requests`. Released migrations 1–4 stay unchanged.
The `signed_roots` metadata is set only by explicit configured cutover, not by
migration. State saved using archived step 35 (`e014651`) includes person accounts,
a completed and a held HTTP effect, original IDs/reservations and public session
keys. Migration preserves these and repeating either effect issues nothing. Saved
steps 24, 27, 32, 33 and 34 remain covered. The fixture's wrapping key is explicitly
**public synthetic test material**.

## Result

**885 gateway tests passed** (430.82 s), followed by **286 process tests
three consecutive times** (294.09, 292.95, 301.60 s), then **339 Bosun tests**
(552.57 s). Code/test source hashes stayed unchanged throughout.

A clean **96-test** baseline preceded mutation. All **17 planted bugs** were
caught: signature, exact display, named person, expiry, caps, final recheck,
metadata privacy, handle privacy, one issuance, atomic transaction, signed
revocation, client binding, unsigned operator issuance, cutover persistence,
account scope, request fingerprint and audit room. Each ran alone against
the relevant file with `-x`, then original source bytes were restored.

The source/fixture audit checked released migrations 1–4, saved-state hashes
and original schema versions, unique test basenames and no Bosun source edits.

Named vulnerable controls cover signatures, displayed text, the named person,
expiry, admission caps, decision-time rechecks, metadata privacy, handle privacy,
single issuance, transactional state, signed revocation, client-session binding,
operator issuance after cutover and persistence of cutover.

Independent service tests pair a software passkey with the real standalone
device helper, approve a first grant with no prior authority, enroll an SDK
client, approve its account-bound scope, observe the provider's effect and SQLite
pool counts, restart without caps, then sign revocation and observe no second
provider effect. Existing device, service, pane and migration tests are run too.

## Limits

- D28 phase 4 remains **partial**: person account additions/rotation remain
  interim operator actions; macOS notifications and a friendly client request UI
  beyond the SDK/device page are later slices. MCP still uses its existing grant.
- No implicit bootstrap effect grant is needed: a paired person can review and
  sign roots directly. The lab's trusted `issue_root` is unchanged.
- The trusted device must show the text it signs; a passkey alone cannot prove
  that display. Operator configuration and state files remain trusted.
- Unconfigured installations remain explicitly interim until Matt sets caps.
  The live installation has not been cut over or migrated.

## Open choices for Matt

- Initial caps and which live clients to move first. No values are chosen for
  the live service in this slice.
- Future separate per-operation pools, read/write quotas or currency limits need
  their own decision; the existing shared external-effect budget is preserved.

## Requests

Next phase-4 slices: person-signed account changes, macOS notifications, and
explicit MCP/client enrollment and authority-request UX. Locker recovery/rewrap,
OAuth, live upgrade, real two-machine demonstration and outside review remain
separate work.
