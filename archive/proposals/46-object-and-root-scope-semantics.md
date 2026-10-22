# 46. Object identity, versions, and rooted scopes

> **Filed in the archive 2026-10-21:** Working spec, Batch B. Object/version distinctions adopted; the gateway is not a general live-root filesystem implementation.
> Filing preserves the original decision/evidence status below; it does not accept later extensions or mark every mechanism complete. See the [proposal review](../../docs/proposals/README.md) and [current status](../../STATUS.md).

> **Status 2026-10-04 ([note 57](../../docs/design/57-decision-sheet.md)):** Working spec (Batch B): adopted for the prototype, expected to change. Where this header conflicts with an inline **Proposed** label, the header wins.

**Proposed — 2026-10-03.** Clarifies the object handles in [note 19](19-capabilities-and-service-commits.md) and resource predicates in [note 42](42-access-classes-and-composition.md). This chooses conceptual meanings for review, not a filesystem implementation.

The recommendation is to distinguish a selected object, a selected immutable version, and a live rooted folder scope. They behave differently when contents or names change. A generic "file access" label conceals those differences.

## Three scope profiles

| Profile | What is authorized | Meaning of later change |
|---|---|---|
| Selected object | This stable object, with specified operations and current dependencies | Renaming does not automatically select another object; later versions can be accessed where the grant permits current content |
| Selected immutable version | These fixed contents/version, for the specified operation | Later edits do not substitute new bytes into the approved preview or release |
| Live rooted scope | Eligible objects currently reachable within this selected root under the declared traversal rules | New eligible members may enter scope; removed members no longer qualify through this root |

A frozen manifest of individually selected objects is another possible profile. It must say whether it names objects or immutable versions. It is not interchangeable with a live recursive folder and has not been selected as the ordinary default.

For a normal open/edit, the object profile is useful: saving a new version does not make the editor's handle stale merely because the content changed. For an exact send, the immutable-version profile is required. For a declared folder indexer, the proposed default is a live root, with its expansion and traversal shown at setup.

## Identity and generation are not the content version

An object has a stable identity. Its generation distinguishes an identity's valid incarnation where the implementation could otherwise reuse a reference. A content version identifies a particular committed state of that object.

Do not increment the identity generation for every ordinary save if that would invalidate the intended open/edit contract. Conversely, recycling an object number must not let a dead handle reach a new file. The exact encoding is open; these are required logical distinctions.

A pathname identifies a namespace entry at a moment. Replacing that entry cannot retarget a selected-object handle to the replacement. An authorized object can move while a handle still identifies it, subject to current policy and its actual dependency conditions.

Object selection does not exempt later operations from an applicable restrictive policy/domain transition. A valid old pick cannot override an explicit current revocation or use another context's rights.

## Live roots need live membership

A handle derived only from a rooted grant retains that root condition. At each protected use/publication, the resource manager must establish that the target is still an eligible member under the current traversal and object-policy rules.

If a file moves outside the root, a cached enumeration result or open reference cannot keep authorizing it through that root. If the root itself moves, its identity remains the selected root; another folder taking its old pathname is not selected.

Membership, object identity, and the operation must be checked under a defined ordering with concurrent namespace changes. A check followed by an uncontrolled pathname reopen reintroduces substitution. The mechanism must demonstrate that ordering, including already-open uses; the paper predicate does not supply it.

Moving one file out of the root does not revoke the entire still-valid folder grant. Other eligible members remain accessible. If that file later re-enters, the current rooted rule can authorize a fresh eligible access. This does not revive an explicitly expired/revoked grant or erase a prior operation's outcome.

Nor does moving input out recall a summary already produced from it. Future source reads may stop while a separately authorized saved result or dispatch remains eligible. To end all dependent task activity, revoke the relevant task/schedule authority. Persistent private-output protection remains note 28's separate claim.

## Links and aliases

Symbolic links do not automatically import their external targets into a rooted grant. Follow only the explicitly permitted traversal and establish the final object's eligibility. A link's name inside the root is insufficient evidence for an outside target.

Hard links require a different explanation: two entries can name the same underlying object. Granting that object can reveal or modify its shared content, without granting operations over the other entry or its parent directory. A folder scope containing a legitimate alias may intentionally include that object's content; it is not necessarily an unauthorized read merely because another alias exists elsewhere.

Creating an alias requires an explicit permitted target-link operation as well as destination-entry creation, under the current object/domain policy. A plain read handle does not imply link creation. An alias cannot manufacture a new independent lifetime or turn another context's private object into unrestricted app-owned storage.

Deleting a cache entry that aliases a protected object cannot become authority to erase the underlying protected object or its other entries. Reclassification, transfer, and retention need their actual effects checked. The chosen filesystem/adapter must state which alias operations it can represent safely.

These rules do not supply semantic data lineage for ordinary copies. A copied file gets its own identity; restrictions on copied private data require the persistent domain contract rather than guessing identity from matching content.

## Save-new and replace are different grants

A save-new capability binds a chosen destination slot and its expected occupancy/generation conditions. If an unrelated object appears there before publication, the program cannot quietly overwrite it because the pathname matches.

Replacing an existing document requires the appropriate write/publication authority for that object and the expected conflict contract. It need not confer general parent-directory powers. A trusted adapter can translate a legacy temporary-file/rename save pattern into the authorized object operation only if it confines all actual effects.

Current-version write permission also does not imply that silently overwriting intervening edits is correct. The conflict/version contract in [note 36](../../docs/proposals/36-audit-and-selective-undo.md) should protect later work or require a visible resolution. Authority to write and safe concurrency behavior are separate conditions.

## Paper traces

| Sequence | Expected result |
|---|---|
| Pick object A; replace its pathname with B; use the handle | Reach A under its valid rights or fail stale; never inherit access to B |
| Pick A for edit; publish A's next version | Retain valid object access; attribution/versioning accompany publication |
| Confirm immutable A-v1; edit A to v2; send | Send only the approved v1 or request a new exact selection; no silent substitution |
| Derive access from root R; move A outside R; use old derived handle | Deny A through that root condition |
| Move selected root R; put different root Q at R's old path | Access remains bound to R, not Q |
| Save-new into an empty slot; another object occupies it before commit | Fail conflict/stale condition; do not overwrite the newcomer |
| Create a hard link to a protected object with only a destination write right | Deny missing target-link/transfer authority |
| Enumerate a legitimate same-object alias within an authorized live root | Apply the actual object/domain predicate; do not confuse an allowed alias with a symlink escape |

These refine T1 and T3 in [note 20](20-service-prototype-brief.md). Include both legitimate object-following behavior and hostile substitution. A test that rejects every rename or alias would fail the intended positive cases.

The remaining proof obligation is an enforcer that binds these meanings to actual operations, namespace changes, and current authority. A raw handle whose subsequent uses bypass the required checks cannot claim this contract.
