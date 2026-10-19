"""One full run and three subprocess runs on one immutable source snapshot.

Gateway work proceeds concurrently, so snapshot both projects, verify the copy
against source hashes, then run all four suites against that same gateway.
Never opens a live service, user configuration or identity.
"""

import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / ".runtime/validation-slice-8"
FILES = ["channel", "cli", "confine", "model", "real_gateway", "remote_demo", "remote_report",
         "slice2", "slice4", "slice5", "slice7", "slice8", "wire", "worker_reconnect"]


def sources(root):
    result = {}
    for project in ("Orchestrator", "gateway"):
        for p in (root / project).rglob("*"):
            if any(part in {".runtime", "__pycache__", ".pytest_cache", ".venv", ".git"} for part in p.parts):
                continue
            if p.is_file() and p.suffix in {".py", ".sh", ".ps1", ".toml"}:
                result[str(p.relative_to(root))] = hashlib.sha256(p.read_bytes()).hexdigest()
    return dict(sorted(result.items()))


def main():
    OUTPUT.mkdir(parents=True, exist_ok=True)
    source = ROOT.parent
    snapshot = Path(tempfile.mkdtemp(prefix="bosun-slice8-validation-"))
    before = sources(source)
    for relative in before:
        destination = snapshot / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source / relative, destination)
    if sources(source) != before or sources(snapshot) != before:
        raise SystemExit("Source changed during snapshot; rerun before testing")
    print(f"Verified source snapshot: {snapshot}", flush=True)
    root = snapshot / "Orchestrator"
    parallel = ["-n", "auto"] if importlib.util.find_spec("xdist") else []
    results = []
    manifest = {"snapshot": str(snapshot), "hashes": before, "runs": results, "xdist": bool(parallel)}
    for name, targets in [("full", []), *[(f"subprocess-{i}", [f"tests/test_bosun_{f}.py" for f in FILES]) for i in range(1, 4)]]:
        if sources(snapshot) != before:
            raise SystemExit("Snapshot changed during validation")
        started = time.monotonic()
        with (OUTPUT / (name + ".log")).open("w") as stream:
            code = subprocess.call([sys.executable, "-m", "pytest", "-q", "-rf", "-p", "no:cacheprovider",
                f"--basetemp=/tmp/bosun-slice8-{name}", *parallel, *targets], cwd=root, stdout=stream, stderr=subprocess.STDOUT)
        summary = (OUTPUT / (name + ".log")).read_text().strip().splitlines()[-1]
        item = {"suite": name, "exit": code, "seconds": time.monotonic() - started, "summary": summary}
        results.append(item)
        print(json.dumps(item), flush=True)
        (OUTPUT / "results.json").write_text(json.dumps(manifest, indent=2) + "\n")
        if code or sources(snapshot) != before:
            raise SystemExit("Validation failed or snapshot sources changed")
    current = sources(source)
    changed_bosun = [p for p in set(current) | set(before) if p.startswith("Orchestrator/") and current.get(p) != before.get(p)]
    if changed_bosun:
        raise SystemExit(f"Bosun source changed during validation: {changed_bosun}")
    manifest["concurrent_gateway_changes"] = [p for p in set(current) | set(before)
                                              if p.startswith("gateway/") and current.get(p) != before.get(p)]
    (OUTPUT / "results.json").write_text(json.dumps(manifest, indent=2) + "\n")


if __name__ == "__main__":
    main()
