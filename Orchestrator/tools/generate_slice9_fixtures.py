"""Generate synthetic persisted state using each historical slice's own code.

Run from WSL. git archive extracts only Orchestrator into a fresh /tmp directory;
no live state, gateway code or external service is opened.
"""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
ERAS = {"5": "813c33d", "7": "20e9f4c", "8": "896ea36"}


def main():
    destination = ROOT / "tests/fixtures"
    destination.mkdir(exist_ok=True)
    for era, ref in ERAS.items():
        target = destination / f"slice-{era}"
        if target.exists():
            raise ValueError(f"refusing to overwrite {target}")
        with tempfile.TemporaryDirectory(prefix="bosun-old-slice-") as temp:
            temp = Path(temp)
            archive = temp / "source.tar"
            with archive.open("wb") as stream:
                subprocess.run(["git", "archive", ref, "Orchestrator/"], cwd=ROOT.parent, stdout=stream, check=True)
            with tarfile.open(archive) as saved:
                saved.extractall(temp, filter="data")
            env = {**os.environ, "PYTHONPATH": str(temp / "Orchestrator")}
            generated = temp / "state"
            subprocess.run([sys.executable, str(ROOT / "tests/saved_state_driver.py"), str(generated), era],
                           cwd=temp, env=env, check=True)
            shutil.copytree(generated, target)
            hashes = {str(p.relative_to(target)): hashlib.sha256(p.read_bytes()).hexdigest()
                      for p in sorted(target.rglob("*")) if p.is_file()}
            (target / "provenance.json").write_text(json.dumps({"commit": subprocess.check_output(
                ["git", "rev-parse", ref], cwd=ROOT.parent, text=True).strip(),
                "backend": "explicit simulator; synthetic identities; no real mail", "files": hashes}, indent=2) + "\n")
            print(f"slice {era}: generated {len(hashes)} files", flush=True)


if __name__ == "__main__":
    main()
