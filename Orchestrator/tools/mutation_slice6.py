"""Slice 6's risky lines: affected-file baseline, one bug at a time, -x."""

import importlib.util
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / ".runtime" / "mutations-slice-6"
CONFINE, TRANSPORT, WORKER = "bosun/confine.py", "bosun/transport.py", "bosun/worker.py"
TEST = "tests/test_bosun_confine.py"
REPORT = "test_all_four_confined_workers_report_retry_replace_and_restart"
# (name, [(file, old, new), ...], pytest target). Close_fds=False is not a case:
# subprocess forces close_fds=True whenever pass_fds is given, so it's equivalent.
CASES = [
    ("seccomp_allows_connect", [(CONFINE, "(42, 425, 426, 427)", "(425, 426, 427)")],
     TEST + "::test_passed_host_socket_cannot_be_reconnected"),
    ("dialer_takes_address", [(CONFINE, 'if "open_dialer" not in self.vulnerabilities or flags:', "if flags:")],
     TEST + "::test_address_bearing_dialer_requests_never_reach_canary"),
    ("shares_network", [(CONFINE, '"--unshare-all", "--die-with-parent"', '"--unshare-all", "--share-net", "--die-with-parent"')],
     TEST + "::test_direct_network_observed_at_model_loopback_and_outside"),
    ("root_writable", [(CONFINE, 'argv += ["--remount-ro", "/", "--", ', 'argv += ["--", ')],
     TEST + "::test_only_own_state_is_host_writable"),
    ("code_writable", [(CONFINE, '"--ro-bind", str(package), "/opt/bosun/bosun"', '"--bind", str(package), "/opt/bosun/bosun"')],
     TEST + "::test_only_own_state_is_host_writable"),
    ("home_bound", [(CONFINE, '"--bind", str(state), "/state", ',
                     '"--bind", str(state), "/state", "--ro-bind", str(Path.home()), str(Path.home()), ')],
     TEST + "::" + REPORT),
    ("no_process_limit", [(CONFINE, "(resource.RLIMIT_NPROC, values.processes),\n", "")],
     TEST + "::test_forks_are_capped_and_host_remains_responsive"),
    ("no_file_limit", [(CONFINE, "(resource.RLIMIT_NOFILE, values.files),\n", "")],
     TEST + "::test_hard_limits_are_visible_from_host_and_cannot_be_raised"),
    ("fds_leaked_unchecked", [(CONFINE, 'if "leaked_fds" in vulnerabilities:\n                preserved += list(extra_fds)',
                               "if True:\n                preserved += list(extra_fds)"),
                              (CONFINE, "if actual != expected:", "if False:")],
     TEST + "::test_host_descriptor_is_closed_before_exec"),
    ("invitation_in_argv", [(CONFINE, 'argv += ["--remount-ro", "/", "--", ',
                             'argv += ["--setenv", "BOSUN_BOOTSTRAP", environment["BOSUN_BOOTSTRAP"], "--remount-ro", "/", "--", ')],
     TEST + "::" + REPORT),
    ("host_environment_passed", [(TRANSPORT, 'env = {"BOSUN_BOOTSTRAP": json.dumps(config)}',
                                  "env = dict(os.environ, BOSUN_BOOTSTRAP=json.dumps(config))")],
     TEST + "::" + REPORT),
    ("unconfined_by_default", [(TRANSPORT, "roles=STEPS, *, unconfined=False)", "roles=STEPS, *, unconfined=True)")],
     TEST + "::" + REPORT),
    ("worker_dials_directly", [(WORKER, "connector = lambda: dial(dialer)", "connector = None")],
     TEST + "::" + REPORT),
    ("proxy_holds_worker_key", [(TRANSPORT, "        ready = receive(parent)\n",
                                 "        ready = receive(parent)\n"
                                 "        proxy.leak = (Path(state_directory) / 'identity.json').read_text()\n")],
     "tests/test_bosun_real_gateway.py"),
]


def run(target):
    parallel = ["-n", "auto"] if importlib.util.find_spec("xdist") else []
    return subprocess.run([sys.executable, "-m", "pytest", "-q", "-rf", "-x", "-p", "no:cacheprovider",
        "--tb=short", "--basetemp=/tmp/bosun-slice6-mutations", *parallel, target], cwd=ROOT,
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
    print(baseline.stdout.strip().splitlines()[-1], flush=True)
    results = []
    for name, edits, test in CASES:
        originals = {}
        try:
            for filename, old, new in edits:
                path = ROOT / filename
                current = path.read_text(encoding="utf-8")
                originals.setdefault(path, current)
                if current.count(old) != 1:
                    raise ValueError(f"{name}: expected exactly one edit location")
                path.write_text(current.replace(old, new), encoding="utf-8", newline="\n")
                invalidate(path)
            got = run(test)
            caught = got.returncode == 1 and "FAILED" in got.stdout and "ERROR collecting" not in got.stdout
            (OUTPUT / (name + ".log")).write_text(got.stdout, encoding="utf-8", newline="\n")
            results.append({"bug": name, "caught": caught, "test": test})
            print(f"{name}: {'caught' if caught else 'SURVIVED OR INVALID'}", flush=True)
        finally:
            for path, original in originals.items():
                path.write_text(original, encoding="utf-8", newline="\n")
                invalidate(path)
    (OUTPUT / "results.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8", newline="\n")
    if not all(item["caught"] for item in results):
        raise SystemExit("A planted bug survived or produced an invalid test result.")


if __name__ == "__main__":
    main()
