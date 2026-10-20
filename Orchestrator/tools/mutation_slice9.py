"""Slice 9: clean affected-file baseline before one risky-line bug at a time."""

from pathlib import Path
import mutation_slice5 as runner

runner.OUTPUT = Path(__file__).resolve().parents[1] / ".runtime/mutations-slice-9"
runner.TEST = "tests/test_bosun_migrations.py"
runner.CASES = [
    ("accept_newer_sqlite", "bosun/migrations.py",
     'if current > latest and "ignore_newer_state" not in vulnerabilities:',
     'if False:', 'test_newer_state_refused_before_writer_changes[False-ledger]'),
    ("lose_transaction", "bosun/migrations.py",
     'transactional = "migrate_without_transaction" not in vulnerabilities',
     'transactional = False', 'test_failed_migration_rolls_back_schema_rows_and_version[False-ledger]'),
    ("omit_copy", "bosun/migrations.py",
     'if existing and result["backup"] is None and "migrate_without_copy" not in vulnerabilities:',
     'if False:', 'test_copy_before_migration_only_once[ledger]'),
    ("act_before_copy", "bosun/migrations.py", 'result["backup"] = backup(db, path, current)\n                action(db)',
     'action(db)\n                    result["backup"] = backup(db, path, current)',
     'test_copy_contains_committed_wal_and_precedes_action'),
    ("read_only_migrates", "bosun/migrations.py", 'if "read_only_migrates" in vulnerabilities:',
     'if True:', 'test_named_read_only_control[False]'),
    ("bump_after_commit", "bosun/migrations.py", 'db.execute(f"PRAGMA user_version={number}")',
     'db.execute("COMMIT")\n                db.execute("BEGIN IMMEDIATE")\n                db.execute(f"PRAGMA user_version={number}")',
     'test_failure_at_version_bump_rolls_back_action'),
    ("erase_ledger_outbox", "bosun/migrations.py", 'statements(db, LEDGER_SQL)',
     'statements(db, LEDGER_SQL)\n    db.execute("DELETE FROM outbox")',
     'test_saved_runs_resume_without_reissuance[held-7]'),
    ("erase_worker_receipts", "bosun/migrations.py", 'statements(db, WORKER_SQL)',
     'statements(db, WORKER_SQL)\n    db.execute("DELETE FROM commands")',
     'test_saved_runs_resume_without_reissuance[complete-8]'),
    ("accept_newer_json", "bosun/state_json.py", 'if version > SCHEMA and "ignore_newer_state" not in vulnerabilities:',
     'if False:', 'test_json_versions_explicit_and_future_refused[metrics]'),
    ("schema_changes_schedule_fingerprint", "bosun/service_run.py", 'config.pop("schema", None)',
     'config.get("schema")', 'test_saved_schedule_keeps_reservation_and_configuration_fingerprint'),
    ("overwrite_future_metrics", "bosun/service_run.py", 'if Path(path).exists():',
     'if False:', 'test_export_does_not_overwrite_newer_metrics'),
    ("reset_worker_identity", "bosun/worker.py", 'saved = state_json.read(path, "worker identity")',
     'saved = state_json.read(path, "worker identity")\n        saved["key"] = encode(bytes(32))',
     'test_saved_worker_identity_and_channel_registry_survive[8]'),
]

if __name__ == "__main__":
    runner.main()
