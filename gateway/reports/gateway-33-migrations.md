# Gateway step 33 report: versioned schema migrations (D30)

**2026-10-19.** D30's first step, before the Locker and the account registry, which both change stored tables. Until now, `broker.db` had no record of its schema. New tables appeared through `CREATE TABLE IF NOT EXISTS`, and step 28 added two columns with an ad hoc check on open. Matt's live service holds real grants, sessions and journal entries, so the next changes needed a proper mechanism first.

## What changed

- **`purser/migrations.py`:**
  - **A version in the database.** It's kept in SQLite's `user_version`; databases from before this step are version 0.
  - **Ordered migrations.** On open, each migration above the database's version runs in order, in its own transaction together with its version bump. A failure leaves the database exactly as it was.
  - **A copy first.** Before the first migration of an existing database, a copy is saved beside it, `broker.db.v<N>-<time>.bak` (owner-only), with SQLite's online backup.
  - **Newer state refused.** A database at a version above this code's latest is refused at startup, with a message saying to run the newer Purser or restore a matching backup. Old code misreading new state could misread a grant.
  - **The migrations so far:**
    - **1:** the baseline tables as of step 27, created where missing;
    - **2:** D29's `idem_window` and `sent_at`, added only where step 28's own open didn't already add them.

    Migrations only add. None drops a grant, rewrites a status, or resets a budget, so none can revive revoked authority (invariant 8).
- **The broker** opens through `migrations.migrate()`, and its result is `broker.schema`. The `SCHEMA` constant and `_add_columns()` are gone; the baseline lives in the migrations.
- **The service** reports `schema` in `status`, and logs at start when it migrated and where the copy is.
- **Saved older databases** in `tests/fixtures/`, each written by that step's own code (`git archive` of the commit, run with its own `purser`):
  - `state-step24` (`ea19e4f`): before mail evidence and the service;
  - `state-step27` (`5df2b72`): the first service;
  - `state-step32` (`5470228`): the last before versioning. It's version 0 but already has step 28's columns, as Matt's live database does.

  Each holds a root grant, an agent's grant, a revoked grant, one accepted send, a stored HTTP credential, and the journal.
- **Convention** (`AGENTS.md`): schema changes are appended migrations, never edited or reordered once released, and only add.

**Vulnerable switches:**
- `ignore_newer_schema`: newer state is opened anyway;
- `migrate_without_transaction`: a migration that fails partway leaves its changes;
- `migrate_without_backup`: no copy before migrating.

## Result

- **746 tests pass** (15 new). One full run (339 s), and the process tests three more times (273 each). Bosun's suite passes against it: 278.
- **New tests** (`tests/test_migrations.py`, 14, plus one process test):
  - **Each of the three eras is brought up to date.** The version, the new columns, and the mail evidence table are all present.
  - **Nothing old is lost or revived:**
    - the journal and the clock carry over;
    - the spent budget stays spent;
    - the old send replays as accepted with nothing sent again;
    - the agent's grant still sends;
    - the revoked grant stays revoked;
    - the credential survives with no window;
    - journal IDs stay unique.
  - **Backups:** a copy is saved before migrating, owner-only and still at version 0; reopening makes no second copy; a new database gets none.
  - **Refusals and rollback:** newer state is refused; a migration that fails partway changes nothing; migrations are numbered in order.
  - **The process test:** a step 27 state directory opens under today's service, which migrates it, saves the copy, and logs it.
- **Planted bugs: 8, all caught:**
  - adding a column that's already there (Matt's live case);
  - the newer-schema check off by one;
  - backing up a new database;
  - backing up after migrating;
  - a world-readable backup;
  - the version not bumped;
  - the baseline missing a table;
  - a failed migration swallowed.

## Limits

- **Additions only, so far.** A future change that must reshape stored state needs its own reversible procedure; none exists yet.
- **No downgrade.** Going back means restoring the copy saved before migrating. Anything done since is lost, so it's for recovery, not routine.
- **Bosun's ledger isn't covered.** Its databases are versioned separately (Bosun slice 9).
- **Fixtures are in git** (about 160 KB each). New eras are added only when a migration needs one.
