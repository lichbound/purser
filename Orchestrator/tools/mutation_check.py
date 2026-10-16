"""Run the baseline, plant one bug, require an assertion failure, restore."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / ".runtime" / "mutations"
TEMP = "/tmp/bosun-orchestrator-01a14694-mutations"
CASES = [
    ("unchecked_result", "bosun/workflow.py", 'if "result_check" not in self.vulnerabilities:',
     "if False:", "test_bosun_workflow.py::test_bosun_done_without_writing_is_not_accepted[False]"),
    ("stale_generation", "bosun/workflow.py",
     'if "generation" not in self.vulnerabilities and step["generation"] != generation:',
     "if False:", "test_bosun_workflow.py::test_bosun_stale_attempt_is_rejected[False]"),
    ("no_outbox", "bosun/workflow.py", 'if "durable_outbox" in self.vulnerabilities:',
     "if True:", "test_bosun_workflow.py::test_bosun_outbox_control_is_observable[False]"),
    ("uncertain_as_accepted", "bosun/workflow.py", 'status = result["status"]',
     'status = "accepted"', "test_bosun_workflow.py::test_bosun_uncertain_send_is_not_a_failure"),
    ("wider_write_scope", "bosun/workflow.py",
     'roles["write"] = {**common, "ops": ["write"], "objects": [output]}',
     'roles["write"] = {**common, "ops": ["write"], "objects": [output, inputs[0][0]]}',
     "test_bosun_workflow.py::test_bosun_workflow_issued_write_scopes"),
    ("new_send_id_on_retry", "bosun/workflow.py",
     'args["idem"] = f"{run}:sender:{generation}:mail"',
     'args["idem"] = f"{run}:sender:{generation}:mail-" + __import__("secrets").token_hex(4)',
     "test_bosun_workflow.py::test_bosun_lost_mail_reply_replays_without_resending"),
    ("stop_without_revoke", "bosun/workflow.py",
     'self._call(run, "run", 0, "stop", self.coordinator, "revoke", root, {})',
     "pass", "test_bosun_workflow.py::test_bosun_stop_revokes_before_recording_stopped"),
    ("approval_without_budget_contract", "bosun/workflow.py",
     "if not client.features.requester_budget:", "if False:",
     "test_bosun_workflow.py::test_bosun_baseline_will_not_assume_upcoming_approval_budget"),
    ("unchecked_digest", "bosun/workflow.py",
     'if len(data) > MAX_BYTES or digest(data) != artifact["digest"]:',
     "if len(data) > MAX_BYTES:", "test_bosun_workflow.py::test_bosun_digest_mismatch_does_not_advance"),
    ("wrong_certificate", "bosun/client.py", "if seen != expected:", "if False:",
     "test_bosun_wire.py::test_bosun_wrong_certificate_pin_sends_no_request"),
    ("replay_unsafe_derive", "bosun/recovery.py", "if unknown and not replayable:",
     "if False:", "test_bosun_workflow.py::test_bosun_crash_after_gateway_acts_before_receipt[derive-features0-False]"),
    ("forget_known_uncertainty", "bosun/recovery.py",
     'if row["reply"] and json.loads(row["reply"]).get("status") == "uncertain":',
     "if False:", "test_bosun_workflow.py::test_bosun_acknowledged_uncertainty_survives_revocation"),
]


def run(target=()):
    return subprocess.run([sys.executable, "-m", "pytest", "-q", "--tb=short",
                           "--basetemp=" + TEMP, *target], cwd=ROOT,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def invalidate(path):
    cache = Path(importlib.util.cache_from_source(str(path)))
    if not cache.resolve().is_relative_to(ROOT):
        raise ValueError("cache outside Orchestrator")
    cache.unlink(missing_ok=True)


def main():
    OUTPUT.mkdir(parents=True, exist_ok=True)
    baseline = run()
    (OUTPUT / "baseline.log").write_text(baseline.stdout, encoding="utf-8", newline="\n")
    if baseline.returncode:
        print(baseline.stdout)
        raise SystemExit("Baseline failed; no bugs planted.")
    print(baseline.stdout.strip(), flush=True)
    results = []
    for name, filename, old, new, test in CASES:
        path = ROOT / filename
        original = path.read_text(encoding="utf-8")
        if original.count(old) != 1:
            raise ValueError(f"{name}: expected exactly one edit location")
        try:
            path.write_text(original.replace(old, new), encoding="utf-8", newline="\n")
            invalidate(path)
            result = run(["tests/" + test])
            caught = result.returncode == 1 and "FAILED" in result.stdout and "ERROR collecting" not in result.stdout
            (OUTPUT / f"{name}.log").write_text(result.stdout, encoding="utf-8", newline="\n")
            results.append({"bug": name, "caught": caught, "test": test})
            print(f"{name}: {'caught' if caught else 'SURVIVED OR INVALID'}", flush=True)
        finally:
            path.write_text(original, encoding="utf-8", newline="\n")
            invalidate(path)
    (OUTPUT / "results.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8", newline="\n")
    if not all(item["caught"] for item in results):
        raise SystemExit("A planted bug survived or produced an invalid test result.")


if __name__ == "__main__":
    main()
