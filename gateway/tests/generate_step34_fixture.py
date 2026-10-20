"""Save schema 3 and pre-account HTTP operation IDs using step 34's own code."""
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
COMMIT = "8e1befe"

if __name__ == "__main__":
    destination = ROOT / "tests/fixtures/state-step34"
    if destination.exists():
        raise ValueError("refusing to overwrite released state-step34")
    with tempfile.TemporaryDirectory(prefix="purser-step34-source-") as directory:
        temp = Path(directory)
        archive = temp / "source.tar"
        with archive.open("wb") as stream:
            subprocess.run(["git", "archive", COMMIT, "gateway/"], cwd=ROOT.parent, stdout=stream, check=True)
        with tarfile.open(archive) as saved:
            saved.extractall(temp, filter="data")
        state = temp / "state"
        shutil.copytree(ROOT / "tests/fixtures/state-step33", state)
        subprocess.run([sys.executable, str(ROOT / "tests/make_step34_fixture.py"), str(state)], cwd=temp,
                       env={**os.environ, "PYTHONPATH": str(temp / "gateway")}, check=True)
        shutil.copytree(state, destination)
        provenance = {"commit": subprocess.check_output(["git", "rev-parse", COMMIT], cwd=ROOT.parent, text=True).strip(),
                      "source_state": "state-step33", "synthetic_key": "locker.kek is a PUBLIC TEST KEY, never use outside fixtures",
                      "files": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in destination.iterdir() if p.is_file() and p.name != "provenance.json"}}
        (destination / "provenance.json").write_text(json.dumps(provenance, indent=2) + "\n", newline="\n")
