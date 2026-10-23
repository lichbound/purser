# Gateway step 41: document owners and shares (D31)

2026-10-23. Implements D31(1)–(3) and (5): documents have owners, people grant
only what they own or were shared, and shares are owner-signed and revocable.
D31(4), the per-person recipient/endpoint envelope with domain patterns, is the
next step. No live service, private file, credential or setting was touched.
Bosun is unchanged.

## What changed

**Owners.** The new `purser/objects.py` holds owners, shares and each signed
root's per-object basis. The operator names an owner when creating a document
(`store.create ... owner`, `purser-admin doc add --owner`). After signed-root
cutover a new document without an owner is refused. Existing documents get an
owner through one explicit, audited step: `purser-admin doc own --owner matt`
assigns every unowned object, or only the ones listed. An owned document is never
reassigned. `doc list` (`object.list`) shows owners and shares, never content.
Matt asked for existing documents to go to `matt` "at migration". The store
lives outside SQLite, so the schema migration can't see the documents. The
assignment is therefore this operator step, run once after the upgrade.

**Shares** are two new person actions, signed on the grantor's device through the
existing one-use nonce flow:

- `share_object` names an object, a person, a level (`read`, or `write` for read
  and write) and `reshare`. The gateway canonicalizes the target before it is
  signed, so the signature covers one exact spelling.
- Only the owner, or a holder of a live share with `reshare` and at least the
  requested level, can share. A re-share records its parent and is never wider.
- `revoke_share` is available to the share's grantor or the object's owner.
- A share stays live only while it isn't revoked, its root grantor still owns the
  object, and every ancestor is live, permits re-sharing and is at least as wide.
  So revoking a share ends everything below it.

**Signed roots.**

- A request or decision whose scope names an object the person neither owns nor
  holds a live share of, at `write` for writable objects, is `out_of_scope`. That
  is the same answer as for an unknown object.
- Issuance records each object's basis: ownership, or the exact share relied on.
- Every use rechecks that recorded basis:
  - admission of reads, writes and mail attachments;
  - write commit;
  - the final check before mail handoff;
  - the approver's coverage check in `approval.decide`.
- A new share never revives a root issued under a revoked one.
- Roots with no recorded basis keep the earlier object rules. These are roots
  from interim operator issuance, and roots signed before this step (at most
  7 days).

**Approvals** inherit the rule. An approver can approve a write or attachment only
inside their own grant, and that grant's basis must still reach the object.

**Person helper.** `object.mine` lists owned, received and granted shares. The
helper page gains "Your documents" with Share (person, edit or read-only,
re-share or not) and Revoke share. Both go through the existing passkey
person-action flow. The page shows the gateway's own display text before the
person signs.

## Migration and saved state

Migration **7** appends `object_owners`, `object_shares` and `root_object_basis`.
Migrations 1–6 are unchanged. `tests/fixtures/state-step40` is schema-6 state
written by step 40's own archived code (`bd1914f`) from `state-step36`. It adds a
signed root over a document, made before owners existed. It migrates with every
earlier era's guarantees (journal, clock, spent budgets, replays, revocations),
and that root keeps its signed scope as documented. The fixture's `locker.kek` is
the same public synthetic test key.

## Result

- Full gateway suite: **1074 passed** in 471.91 s (1,037 before, plus 37 new tests).
- Process suite, **three consecutive times**: **315 passed** (316.76 s, 316.94 s, 317.65 s).
- Bosun against this gateway, disposable file profile: **339 passed** (508.97 s).
- **20 of 21 planted bugs caught** after a clean 87-test baseline (the ownership, ownership-migration and
  root-request unit files, plus the new service process test), each restored byte for byte. The first
  round caught 14; the seven survivors led to two tests:
  - a read-only share can't back a writable root;
  - every recorded basis is rechecked against current owner, level and re-share state. Rows are
    edited directly, since no current operation changes them; this includes refusal at admission,
    not only at commit.
  The remaining survivor is equivalent: a signed-root grant's objects are always a subset of its
  root's recorded basis, so the "object not in basis" branch is unreachable.

**Service stop fix.** The first two process-suite rounds each had one teardown
error: `test_the_operator_socket_is_the_owners_alone` timed out stopping a
service just after start. The SIGTERM handler set a `threading.Event` that the
main thread was waiting on. A signal handled while that thread holds the Event's
non-reentrant internal lock deadlocks. The code predates this step; it was not
reproduced in 40 isolated start/stop cycles, so the diagnosis rests on the code
and the timing. The handler now sets a plain flag, and the main thread polls it
every 0.1 s. The three consecutive clean rounds above ran after the fix.

## Limits

- Recipients and HTTP endpoints are still bounded only by caps and exact listed
  scope until the D31(4) envelope lands.
- Ownership can't be transferred (note 47). Several liveness checks, such as the
  owner still owning the object, matter only once a transfer exists. Tests
  exercise them by editing stored rows.
- Interim operator roots and pre-step-41 signed roots aren't constrained by
  ownership until they end. After cutover the operator can no longer issue roots.
- The helper page's new controls were exercised through its Python endpoints,
  not run in a browser; this machine has no Node for the page probe.
- `doc own` must be run once after the upgrade. Until then, signed roots can't
  name existing documents. It refuses rather than guesses.
