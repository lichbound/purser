"""Slice 8: clean affected-file baseline, then risky-line bugs one at a time."""

from pathlib import Path
import mutation_slice5 as runner

runner.OUTPUT = Path(__file__).resolve().parents[1] / ".runtime/mutations-slice-8"
runner.TEST = "tests/test_bosun_slice8.py"
runner.CASES = [
    ("leak_operator_socket", "bosun/service_setup.py", 'if "coordinator_operator_socket" in vulnerabilities:',
     "if True:", "test_coordinator_does_not_receive_operator_socket[real]"),
    ("overlap_unfinished", "bosun/schedule.py", 'if active and "overlapping_runs" not in vulnerabilities:',
     "if False:", "test_schedule_never_overlaps_unfinished_outputs[real]"),
    ("reserve_after_dispatch", "bosun/schedule.py", 'secret_file(state_path, state)\n        result = runner',
     'pass\n        result = runner', "test_schedule_never_overlaps_unfinished_outputs[real]"),
    ("allow_config_drift", "bosun/schedule.py", 'if active["configuration"] != fingerprint:',
     "if False:", "test_schedule_locks_names_and_config_drift"),
    ("leave_previous_workers_live", "bosun/service_run.py", 'workflow.stop(run)',
     "pass", "test_service_enrollment_and_four_confined_workers"),
    ("omit_metrics", "bosun/service_run.py", 'export_metrics(ledger, client, run, directory / "controller" / "metrics.json")',
     "pass", "test_service_enrollment_and_four_confined_workers"),
    ("root_over_seven_days", "bosun/service_setup.py", 'if not math.isfinite(lifetime) or not 60 < lifetime <= MAX_LIFETIME:',
     'if not math.isfinite(lifetime):', "test_setup_lifetime_and_unconfirmed_mail_fail_before_operator"),
    ("unconfirmed_unattended_mail", "bosun/service_setup.py", 'if recipient == grant_recipient and not confirmed_send:',
     "if False:", "test_setup_lifetime_and_unconfirmed_mail_fail_before_operator"),
    ("release_without_metrics", "bosun/schedule.py", 'if terminal and sample.get("available") and evidence.get("complete") and not any(',
     'if result["state"] == "complete" or any(', "test_missing_metrics_never_releases_outputs_and_later_sample_recovers"),
    ("replace_mac_certificate", "mac/mac_easy.py", 'if saved.get("certificate") != pem:',
     "if False:", "test_mac_reuses_own_device_without_repairing"),
    ("skip_lan_check", "bosun/service_easy.py", 'require_reachable(address, status["certificate_sha256"])',
     'pass', "test_easy_service_prints_forwarder_and_refuses_before_publishing"),
]


if __name__ == "__main__":
    runner.main()
