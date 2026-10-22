# Gateway step 15 report — object views: write scopes and pinned versions

**2026-10-16.** Two gaps [note 64](../../archive/proposals/64-bosun-capabilities-and-purser-integration.md) found, both needed by the report workflow (D22):

- **Read and write covered the same objects.** A grant's operations applied to its whole object set. To let an analyst read its input and write its draft, both objects had to be in one grant with both operations, so the analyst could also rewrite its input. Two separate handles avoided that, but nothing made it the easy path.
- **Reads took any version.** `obj.read` returned whichever version the caller asked for, or the newest. An analyst meant to work on the input the person commissioned would see later edits instead.

## What changed

A grant can now carry an **object view**:

| Field | Meaning |
|---|---|
| `writes` | Which of its objects `obj.write` may change. Absent means all of them, as before |
| `pins` | `{object: version}`: that object is readable only at that version, and never writable |

- **Reads:** a read of a pinned object without a version gets the pinned version. Any other version is `out_of_scope`, the same answer as an object outside the grant.
- **Mail attachments** follow the pin too.
- **Narrowing:**
  - A child inherits its parent's pins on the objects it keeps, and can't change them.
  - A child that names no write scope inherits what the parent may write among its objects.
  - An explicit write scope must lie within what the parent may write.
  - A child can add pins and narrow its write scope.
- **Approvals:** an approver must be able to write the object, and must agree with any pinned attachment version.
- **Where views can be set:** `issue_root`, `handle.derive`, and `agent.invite` take `writes` and `pins`, and `handle.describe` shows them. Views are stored with the grant and survive a restart.

## Result

- **470 tests pass** on three consecutive full runs; 21 are new.
- **14 planted bugs:**
  - 13 caught, one of them after a test was added (below);
  - one equivalent (below);
  - the caught ones: pinned objects writable; the write scope ignored; pins ignored; a pinned object read at another version on request; a child repinning; an explicit write scope outside the parent's; pins not inherited; the write scope not inherited; attachments ignoring pins; the approver's write scope ignored; an invitation dropping its pins; pins not persisted; pins outside the objects.
- **Two new vulnerable builds:**
  - **`flat_writes`:** the analyst rewrites its own input;
  - **`unpinned_reads`:** the analyst reads the edited version 2 instead of the commissioned version 1.

**Found by the tests:** a child could list the pinned input in its write scope and be accepted as narrower. The pin still blocked the write, so nothing could happen, but the grant claimed more than its parent had. An explicit write scope must now lie within what the parent can actually write.

**The one that survived at first:** an unpinned object that the parent may only read. My inheritance test used a pinned input, which hid the difference. A test now covers it.

**The equivalent one:** a check that the child's writable set lies within the parent's. Given inheritance and the explicit-scope check, it can never fail. It stays as a backstop.

## Limits

- **Pins are per object version, not per byte range or field.** A worker that may read a document reads all of it.
- **Objects are still created by the harness.** There's no workspace allocation for drafts yet; Bosun's first slice preallocates them.
