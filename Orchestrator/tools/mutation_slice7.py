"""Require a clean baseline, plant one risky-line bug, test with -x, restore."""

from pathlib import Path
import mutation_slice5 as runner

runner.OUTPUT = Path(__file__).resolve().parents[1] / ".runtime" / "mutations-slice-7"
runner.TEST = "tests/test_bosun_slice7.py"
runner.CASES = [
    ("drop_receipt", "bosun/mail_evidence.py", 'if answers and isinstance(answers[-1].get("receipt"), str):',
     "if False:", "test_normal_receipt_and_metrics_read_only"),
    ("mislabel_copy_as_reply", "bosun/mail_evidence.py", 'if outcome.get("evidence") == "mailbox_copy":',
     "if False:", "test_held_send_and_operator_evidence[drop_reply]"),
    ("retry_new_id", "bosun/recovery.py", 'if "uncertain_mail_retry" in self.vulnerabilities:',
     "if True:", "test_uncertain_mail_never_gets_new_id[False]"),
    ("trust_worker_receipt", "bosun/workflow.py", 'if ("effect_receipt" not in self.vulnerabilities and',
     "if (False and", "test_worker_claimed_receipt_is_not_evidence[False]"),
    ("worker_corroborates_itself", "bosun/recovery.py", "if self.observer is not None:",
     "if False:", "test_worker_claimed_receipt_is_not_evidence[False]"),
    ("generic_uncertainty", "bosun/mail_evidence.py", 'return "waiting for the provider\'s copy"',
     'return "uncertain"', "test_held_send_and_operator_evidence[drop_reply]"),
    ("omit_initial_grants", "bosun/workflow.py", '"grants": [g for g in tree["grants"] if g["holder"] == client.peer]',
     '"grants": []', "test_metrics_replacement_and_model_scope"),
    ("omit_model_usage", "bosun/metrics.py", '"model_calls": sum(e.get("op") == "http.send" for e in used)',
     '"model_calls": 0', "test_metrics_replacement_and_model_scope"),
    ("metrics_mutate", "bosun/metrics.py", 'snapshot = inspect_run(ledger, coordinator, run)',
     'ledger.record(run, "metrics", run)\n    snapshot = inspect_run(ledger, coordinator, run)', "test_normal_receipt_and_metrics_read_only"),
    ("manual_counted_automatic", "bosun/workflow.py", '"automatic" if automatic else "manual"',
     '"automatic"', "test_metrics_manual_replacement_and_stop_midway"),
    ("omit_publication_recovery", "bosun/workflow.py", 'self.ledger.record(run, "recovery", recovered_command, "publication")',
     "pass", "test_metrics_records_recovered_publication"),
    ("stop_uses_live_effects", "bosun/metrics.py", '"still_held_at_stop": saved["effects"]["unresolved"]',
     '"still_held_at_stop": evidence["unresolved"]', "test_stop_snapshot_keeps_held_state_after_later_settlement"),
    ("forget_uncertain_start", "bosun/metrics.py", 'first = next((at for at, status in observations if status == "uncertain"), None)',
     "first = None", "test_held_send_and_operator_evidence[drop_reply]"),
    ("guess_legacy_totals", "bosun/metrics.py", 'enumeration_complete = coordinator.features.lineage_view and not evidence["unavailable"]',
     "enumeration_complete = True", "test_metrics_legacy_history_and_missing_features_are_unavailable"),
    ("denial_counted_as_approval", "bosun/metrics.py", '"denied": statuses["declined"]',
     '"denied": 0', "test_metrics_person_approval[person_approval-deny]"),
    ("worker_invents_settlement_time", "bosun/metrics.py",
     'if event["detail"].get("method") != "status" or event["detail"].get("peer") != coordinator_peer:',
     "if False:", "test_worker_cannot_invent_settlement_time"),
    ("worker_invents_approval_time", "bosun/metrics.py", 'and e["detail"].get("peer") == coordinator.peer',
     "and True", "test_metrics_expired_approval"),
    ("reject_legacy_display_default", "bosun/workflow.py",
     'if canonical(asdict(Report(**json.loads(old["config"])))) != canonical(asdict(report)):',
     'if old["config"] != canonical(asdict(report)):', "test_metrics_legacy_history_and_missing_features_are_unavailable"),
]


if __name__ == "__main__":
    runner.main()
