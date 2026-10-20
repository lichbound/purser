# Prompt for ChatGPT: Bosun slice 9, versioned migrations for Bosun's own state

Attach these files from the repository:

- `AGENTS.md` (the testing policy is step 4 of "How work is done"; the schema-change convention under "Conventions")
- `gateway/purser/migrations.py`, `gateway/tests/test_migrations.py` and `gateway/reports/gateway-33-migrations.md` (**for reference only**: the pattern; Bosun must not import it)
- the D30 row in `docs/decisions.md`
- everything under `Orchestrator/`

Then paste everything below the line.

---

This is Bosun slice 9. Claude reviewed and approved slice 8 (`896ea36`), adding four unit tests on when the schedule may release its outputs. Bosun's suite is 278 tests.

Purser just did for its own state what this slice asks of Bosun's. **Gateway step 33** gave `broker.db` a schema version, ordered migrations each in a transaction, a copy saved before migrating, and a refusal of state from a newer gateway, tested against databases written by older steps' own code. Matt's Bosun state now lasts across runs (slice 8's scheduled runs and enrolled coordinator), so Bosun's databases need the same before their next schema change.

Keep working only in `Orchestrator/`. Claude is changing `gateway/` at the same time (D30: the Locker, then the account registry), so don't edit anything under `gateway/`.

**How to hand back.** Finish everything before you stop:
- the report;
- one full run, then the subprocess-heavy files three times in a row;
- planted bugs on the risky lines.

Then list every file you changed or added. Commit only when all of that passes, with explicit paths.

## Ground rules

- Never touch Matt's live service or his Bosun state under `~/.purser`; tests use temporary directories.
- Never read or print credential or identity files you didn't create in a test.
- Bosun imports no gateway code; write Bosun's own migrations module.

## What to build

1. **Find every database Bosun keeps.** At least:
   - the coordinator ledger (`bosun/ledger.py`: runs, steps, attempts, outbox, artifacts, pauses, artifact evidence, events);
   - each worker's state (`bosun/assignments.py`: current assignment, commands, audit; and the identity file);
   - the schedule's state (`schedule.json`);
   - the metrics export (`metrics.json`).

   For each, say what it holds and who opens it.
2. **SQLite databases:** version each in SQLite's `user_version` (0 for databases from before this slice). Then:
   - **ordered migrations,** each in a transaction with its version bump, appended only, never edited or reordered once released, and adding only;
   - **a copy first:** an owner-only copy saved beside the database before the first migration of an existing one;
   - **newer state refused,** with a clear message.

   Migration 1 is each database's baseline as of slice 8, created where missing.
3. **JSON files** (`schedule.json`, `metrics.json`, the coordinator configuration): a `schema` field. An unknown newer schema is refused, and older ones are read or upgraded explicitly. `metrics.json` already has `schema: 1`; document what each version promises in `Orchestrator/protocol.md`, since a future operator pane will read it.
4. **Read-only openers** (the inspector, metrics, `Ledger(read_only=True)`) never migrate. On an older database they read what they understand, or say plainly that a migration is needed; on a newer one they refuse.
5. **Saved older state.** Generate fixtures with the older slices' own code (`git archive` of the commit, run with its own `bosun`, as `gateway/tests/test_migrations.py` describes), at least:
   - a slice 4 or 5 ledger;
   - a slice 7 ledger with event history;
   - a slice 8 scheduled run with its `schedule.json` and worker state.

   Each should hold a completed run and an unfinished one with a held effect.

## Tests

- **Each fixture era opens under today's Bosun, migrated, with nothing lost or changed in meaning:**
  - the completed run stays complete;
  - the unfinished one resumes under its original run and effect IDs, never re-issuing work;
  - a held effect stays held, and the reservation stays;
  - workers keep their identities.
- **A copy is saved before migrating, and only then.**
- **A failed migration changes nothing.**
- **Newer state is refused** by both the writer and the read-only tools.
- **Read-only openers never write:** check the file's bytes before and after.
- **Named vulnerable controls** for each protection (ignoring newer state, no transaction, no copy, a read-only opener that migrates), each caught.

## Also

- Write `reports/slice-9.md` with the same sections as before, and update `README.md`, `design.md`, and `protocol.md` in `Orchestrator/`.
- **Requests to Purser:** anything Bosun needs from the gateway's versions. One example: should `hello` advertise the gateway's schema or protocol version, so a client can refuse a gateway it's too old for?
