"""One full suite followed by three consecutive subprocess-heavy suites."""

import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / ".runtime" / "validation-slice-7"
FILES = ["channel", "cli", "confine", "model", "real_gateway", "remote_demo", "remote_report",
         "slice2", "slice4", "slice5", "slice7", "wire", "worker_reconnect"]


def hashes():
    paths = sorted([*ROOT.glob("bosun/*.py"), *ROOT.glob("tests/**/*.py"), *ROOT.glob("tools/*slice7.py"),
                    *(ROOT.parent / "gateway" / "purser").glob("*.py")])
    return {str(p.relative_to(ROOT.parent)): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}


def main():
    OUTPUT.mkdir(parents=True, exist_ok=True)
    before = hashes()
    parallel = ["-n", "auto"] if importlib.util.find_spec("xdist") else []
    results = []
    for name, targets in [("full", []), *[(f"subprocess-{i}", [f"tests/test_bosun_{f}.py" for f in FILES]) for i in range(1, 4)]]:
        if hashes() != before:
            raise SystemExit("Sources changed during validation")
        started = time.monotonic()
        with (OUTPUT / (name + ".log")).open("w") as stream:
            code = subprocess.call([sys.executable, "-m", "pytest", "-q", "-rf", "-p", "no:cacheprovider",
                f"--basetemp=/tmp/bosun-slice7-{name}", *parallel, *targets], cwd=ROOT, stdout=stream, stderr=subprocess.STDOUT)
        summary = (OUTPUT / (name + ".log")).read_text().strip().splitlines()[-1]
        result = {"suite": name, "exit": code, "seconds": time.monotonic() - started, "summary": summary}
        results.append(result)
        print(json.dumps(result), flush=True)
        (OUTPUT / "results.json").write_text(json.dumps({"runs": results, "hashes": before, "xdist": bool(parallel)}, indent=2) + "\n")
        if code or hashes() != before:
            raise SystemExit("Validation failed or sources changed")


if __name__ == "__main__":
    main()
