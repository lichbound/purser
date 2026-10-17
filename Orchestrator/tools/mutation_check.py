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
     "if not self.coordinator.features.requester_budget:", "if False:",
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
    ("assume_unlisted_features", "bosun/client.py", 'if "assumed_features" in vulnerabilities:',
     "if True:", "test_bosun_slice2.py::test_bosun_unlisted_features_never_authorize_new_shapes[False]"),
    ("ignore_writer", "bosun/workflow.py",
     'self.coordinator.features.read_attribution and "attribution" not in self.vulnerabilities',
     'False', "test_bosun_slice2.py::test_bosun_same_bytes_from_wrong_writer_are_rejected[False]"),
    ("retain_worker_keys", "bosun/workflow.py", 'if "worker_keys" not in self.vulnerabilities and any(isinstance(c, WireClient) for c in workers.values()):',
     'if False:', "test_bosun_slice2.py::test_bosun_parent_refuses_private_worker_clients[False]"),
    ("send_before_approval_status", "bosun/workflow.py",
     'client.features.approval_status and not dispatched and "approval_poll" not in self.vulnerabilities',
     'False', "test_bosun_slice2.py::test_bosun_pending_approval_is_polled_without_effect_attempt[False]"),
    ("missing_command_idem", "bosun/recovery.py", 'args["idem"] = cid',
     'pass', "test_bosun_slice2.py::test_bosun_new_commands_recover_after_lost_reply[handle.derive]"),
    ("lose_enrollment_key", "bosun/worker.py", 'key_bytes=decode(saved["key"]))',
     'key_bytes=None)', "test_bosun_wire.py::test_bosun_worker_recovers_its_own_lost_enrollment_reply"),
    ("inherit_operator_credentials", "bosun/transport.py",
     'env = {n: os.environ[n] for n in ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ") if n in os.environ}',
     'env = dict(os.environ)', "test_bosun_wire.py::test_bosun_worker_recovers_its_own_lost_enrollment_reply"),
    ("compute_in_coordinator", "bosun/workflow.py", 'if getattr(client, "process_worker", False):\n            self._assign_worker(run, role, generation, inputs, output, base["version"], handles)',
     'if False:\n            self._assign_worker(run, role, generation, inputs, output, base["version"], handles)', "test_bosun_real_gateway.py::test_bosun_report_against_real_gateway_process[baseline]"),
    ("recheck_used_approval", "bosun/workflow.py", 'client.features.approval_status and not dispatched and "approval_poll" not in self.vulnerabilities',
     'client.features.approval_status and "approval_poll" not in self.vulnerabilities',
     "test_bosun_slice2.py::test_bosun_used_approval_does_not_block_outcome_recovery[False]"),
    ("resend_instead_of_lookup", "bosun/recovery.py", 'if unknown and method == "mail" and (client.features.status_by_idem or',
     'if False and (client.features.status_by_idem or',
     "test_bosun_slice2.py::test_bosun_status_idem_recovers_after_lost_send_and_revocation"),
    ("accept_stale_pipe_reply", "bosun/transport.py",
     'if "pipe_correlation" not in self.vulnerabilities and reply.get("re") != rid:',
     'if False:', "test_bosun_slice2.py::test_bosun_delayed_pipe_reply_cannot_settle_another_command[False]"),
    ("trust_worker_delivery_receipt", "bosun/workflow.py",
     '"effect_receipt" not in self.vulnerabilities and',
     'False and', "test_bosun_slice2.py::test_bosun_worker_cannot_invent_a_delivery_receipt"),
]

# Each rule is disabled alone, against the normal (non-vulnerable) assertion.
for switch, test in [
    ("foreign_handle", "test_bosun_worker_foreign_handle[False]"),
    ("role_ops", "test_bosun_worker_disallowed_operation[False]"),
    ("generation", "test_bosun_worker_stale_generation"),
    ("grant_width", "test_bosun_worker_overbroad_grant[False]"),
    ("analyst_send", "test_bosun_analyst_induced_to_send[False]"),
    ("audit", "test_bosun_worker_audit[False]"),
    ("operation_bounds", "test_bosun_worker_restricts_versions_on_baseline[False]"),
    ("assignment_persistence", "test_bosun_worker_remembers_generation_after_restart[False]"),
    ("command_replay", "test_bosun_worker_command_content_is_immutable[False]"),
]:
    CASES.append(("worker_" + switch, "bosun/assignments.py",
        'self.client, self.vulnerabilities = client, set(vulnerabilities)',
        'self.client, self.vulnerabilities = client, set(vulnerabilities) | {' + repr(switch) + '}',
        "test_bosun_assignments.py::" + test))

CASES += [
    ("skip_assignment_lifetime", "bosun/workflow.py", 'if "assignment_lifetime" in self.vulnerabilities:',
     'if True:', "test_bosun_slice4.py::test_assignment_lifetime[False]"),
    ("fresh_model_allowance", "bosun/workflow.py", 'if "model_allowance" not in self.vulnerabilities:',
     'if False:', "test_bosun_slice4.py::test_model_allowance_across_replacements[False]"),
    ("replace_uncertain_effect", "bosun/workflow.py", 'if "recovery_uncertain" not in self.vulnerabilities:',
     'if False:', "test_bosun_slice4.py::test_recovery_uncertain[False]"),
    ("repeat_automatic_recovery", "bosun/workflow.py", 'if used and "automatic_limit" not in self.vulnerabilities:',
     'if False:', "test_bosun_slice4.py::test_automatic_limit[False]"),
    ("unbounded_attempts", "bosun/workflow.py", 'step["generation"] >= MAX_ATTEMPTS and "attempt_limit" not in self.vulnerabilities',
     'False', "test_bosun_slice4.py::test_replacement_rules[False-attempt_limit]"),
    ("replace_sender", "bosun/workflow.py", 'role == "sender" and "effect_identity" not in self.vulnerabilities',
     'False', "test_bosun_slice4.py::test_replacement_rules[False-effect_identity]"),
    ("replace_consumed_artifact", "bosun/workflow.py", 'state not in {"blocked", "ready"} and "consumed_result" not in self.vulnerabilities',
     'False', "test_bosun_slice4.py::test_replacement_rules[False-consumed_result]"),
    ("reuse_channel_token", "bosun/channel.py", '(used or not hmac.compare_digest',
     '(False or not hmac.compare_digest', "test_bosun_channel.py::test_bosun_channel_token_is_single_use[False]"),
    ("guess_channel_token", "bosun/channel.py", 'not hmac.compare_digest(token_hash, hashlib.sha256(proof["token"].encode()).hexdigest())',
     'False', "test_bosun_channel.py::test_bosun_channel_wrong_token[False]"),
    ("expired_channel_token", "bosun/channel.py", 'if "channel_expiry" not in self.vulnerabilities and time.time() >= expires:',
     'if False:', "test_bosun_channel.py::test_bosun_channel_expired_token[False]"),
    ("replay_channel_challenge", "bosun/channel.py", 'if "channel_challenge" not in self.vulnerabilities and proof["challenge"] != challenge:',
     'if False:', "test_bosun_channel.py::test_bosun_channel_challenge_replay[False]"),
    ("forge_channel_signature", "bosun/channel.py", 'if "channel_signature" not in self.vulnerabilities:',
     'if False:', "test_bosun_channel.py::test_bosun_channel_wrong_signing_key[False]"),
    ("replay_channel_sequence", "bosun/channel.py", 'if "channel_sequence" not in self.vulnerabilities and frame["seq"] != self.seen + 1:',
     'if False:', "test_bosun_channel.py::test_bosun_channel_message_sequence"),
    ("reuse_purser_channel_key", "bosun/channel.py", 'if "channel_key_separation" not in vulnerabilities and',
     'if False and', "test_bosun_channel.py::test_bosun_channel_key_is_separate[False]"),
    ("public_bootstrap_bundle", "bosun/channel.py", 'if "bundle_mode" not in vulnerabilities and path.stat().st_mode & 0o077:',
     'if False:', "test_bosun_channel.py::test_bosun_bundle_permissions[False]"),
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
