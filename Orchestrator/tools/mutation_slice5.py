"""Slice 5's risky lines: affected-file baseline, one bug at a time, -x."""

import importlib.util
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / ".runtime" / "mutations-slice-5"
TEST = "tests/test_bosun_slice5.py"
CASES = [
    ("ignore_advertised_bound", "bosun/timing.py", "if advertised:", "if False:", "test_advertised_timing_and_fallback"),
    ("one_http_phase", "bosun/lab.py", "2 * (HTTP_SECONDS if model else 5)", "(HTTP_SECONDS if model else 5)",
     "test_model_lab_declares_full_phase_bounds_and_rejects_eight_calls"),
    ("fixed_effect_wait", "bosun/client.py", "self.timing.effect_wait(op) if op in self.timing.bounds else SOCKET_TIMEOUT",
     "180 if op in self.timing.bounds else SOCKET_TIMEOUT", "test_wire_effect_wait_follows_hello"),
    ("ignore_queue_margin", "bosun/timing.py", "if not 0 < bound + QUEUE_MARGIN < effect < worker:", "if False:",
     "test_wait_order_requires_the_queue_margin"),
    ("ignore_assignment_calls", "bosun/transport.py", 'calls = ((self.assignment or {}).get("model") or {}).get("calls", 0) if op == "compute" else 0',
     "calls = 0", "test_coordinator_wait_covers_whole_negotiated_assignment[compute-False]"),
    ("ignore_direct_effect_wait", "bosun/transport.py", "if op in self.timing.bounds:", "if False:",
     "test_coordinator_wait_covers_whole_negotiated_assignment[http.send-False]"),
    ("ignore_run_cap", "bosun/timing.py", "if seconds > RUN_CAP:", "if False:", "test_work_cap_uses_both_phases_and_client_margins"),
    ("known_ids_only", "bosun/inspect.py", 'if coordinator.features.lineage_view and "known_effects_only" not in vulnerabilities:',
     "if False:", "test_lineage_unassigned_uncertainty_blocks_replacement[False]"),
    ("first_page_only", "bosun/inspect.py", "if cursor is None:", "if True:", "test_lineage_live_limits_pagination_and_revoked_access"),
    ("missing_live_worker_limits", "bosun/inspect.py", "if live_tree:", "if False:", "test_lineage_live_limits_pagination_and_revoked_access"),
]


def run(target):
    parallel = ["-n", "auto"] if importlib.util.find_spec("xdist") else []
    return subprocess.run([sys.executable, "-m", "pytest", "-q", "-rf", "-x", "-p", "no:cacheprovider",
        "--tb=short", "--basetemp=/tmp/bosun-slice5-mutations", *parallel, target], cwd=ROOT,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def invalidate(path):
    cache = Path(importlib.util.cache_from_source(str(path)))
    if not cache.resolve().is_relative_to(ROOT):
        raise ValueError("cache outside Orchestrator")
    cache.unlink(missing_ok=True)


def main():
    OUTPUT.mkdir(parents=True, exist_ok=True)
    baseline = run(TEST)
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
            got = run(TEST + "::" + test)
            caught = got.returncode == 1 and "FAILED" in got.stdout and "ERROR collecting" not in got.stdout
            (OUTPUT / (name + ".log")).write_text(got.stdout, encoding="utf-8", newline="\n")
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
