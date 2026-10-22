# Gateway step 16 report — operation IDs on writes

**2026-10-16.** Sends have had operation IDs since phase 2, but writes didn't, so a writer whose reply was lost couldn't tell what happened:

- its retry got `conflict`/`version`, which is what it would also see if someone else had written;
- a naive client would then re-read and write again, publishing the same change twice.

[Note 64](../../archive/proposals/64-bosun-capabilities-and-purser-integration.md) named this as a blocker for Bosun's result submission.

## What changed

`obj.write` takes an optional `idem`:

- **Same ID, same request:** returns the version that write published, from any connection and after a restart. The request counts as the same if it has the same object, expected version, and data.
- **Same ID, different request:** `conflict`/`replay_mismatch`.
- **Scope:** IDs belong to the grant's root lineage, as for sends.
- **The ID is recorded with the write's durable intent,** in the same transaction, and marked published with the outcome.
- **After a crash, recovery decides.**
  - If the version was published, the retry returns it. Recovery now records that version in the outcome; before, it recorded only "published".
  - If it was never published, nothing happened, so the retry runs.
  - Until recovery settles it, a retry gets `conflict`/`in_progress` rather than a guess.

Writes without `idem` behave as before.

## Result

- **480 tests pass** on three consecutive full runs; 10 are new.
- **8 planted bugs:**
  - 7 caught:
    - other content accepted under the same ID;
    - an unsettled write running again;
    - a never-published write reported as done;
    - the ID not recorded with the intent;
    - IDs not scoped to the lineage;
    - recovery losing the version;
    - the wire dropping the ID.
  - One equivalent: removing the fast path for an already-published write. The lookup falls through to the journal's outcome and returns the same version.
- **New vulnerable build, `no_write_idem`:** the retry conflicts, the client re-reads and writes again, and the store holds the same change twice.

**Found by the tests:** recovery recorded a published write's outcome without its version. A retry after a crash had nothing to return. The outcome now carries the version.

| Test | Result |
|---|---|
| Write, lose the reply, retry | The first version comes back; one new version in the store |
| The gateway process is killed after the write; the worker retries | `{"version": 2}`; the observer sees one new version |
| A crash after publishing, before the outcome | The retry is `in_progress` until recovery, then returns the version |
| A crash after the intent, before publishing | Recovery records it as never published; the retry writes |
| Same ID under another root | Independent |
