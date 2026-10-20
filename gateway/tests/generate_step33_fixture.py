"""Append step 33 once, using git archive and that release's own code."""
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
if __name__ == "__main__":
    target = ROOT / "tests/fixtures/state-step33"
    if target.exists():
        raise ValueError("refusing to overwrite released state-step33")
    with tempfile.TemporaryDirectory(prefix="purser-step33-source-") as temp:
        temp = Path(temp)
        archive = temp / "old.tar"
        with archive.open("wb") as stream:
            subprocess.run(["git", "archive", "699510a", "gateway/"], cwd=ROOT.parent, stdout=stream, check=True)
        with tarfile.open(archive) as saved:
            saved.extractall(temp, filter="data")
        state = temp / "state"
        shutil.copytree(ROOT / "tests/fixtures/state-step32", state)
        subprocess.run([sys.executable, str(ROOT / "tests/make_step33_fixture.py"), str(state)],
                       cwd=temp, env={**os.environ, "PYTHONPATH": str(temp / "gateway")}, check=True)
        shutil.copytree(state, target)
        provenance = {"commit": subprocess.check_output(["git", "rev-parse", "699510a"],
            cwd=ROOT.parent, text=True).strip(), "source_state": "state-step32",
            "files": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in target.iterdir() if p.is_file()}}
        (target / "provenance.json").write_text(json.dumps(provenance, indent=2) + "\n")
