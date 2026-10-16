import json
from pathlib import Path
import subprocess
import sys


def test_bosun_cli_run_status_resume_stop(tmp_path):
    root = Path(__file__).resolve().parents[1]

    def run(*args):
        result = subprocess.run([sys.executable, "-m", "bosun.cli", "--directory", str(tmp_path), *args],
                                cwd=root, text=True, capture_output=True, timeout=60)
        assert result.returncode == 0, result.stderr + result.stdout
        return json.loads(result.stdout)

    assert run("run", "--demo")["state"] == "complete"
    assert run("status", "report-demo")["state"] == "complete"
    assert run("resume", "report-demo")["state"] == "complete"
    assert run("stop", "report-demo")["state"] == "stopped"
    snapshot = json.loads((tmp_path / "fake-service.json").read_text())
    assert len(snapshot["deliveries"]) == 1
    assert all("handle" not in row for row in run("status", "report-demo")["commands"])
