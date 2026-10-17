"""The actual operator-lab, coordinator CLI and remote-worker CLI path."""

import json
from pathlib import Path
import subprocess
import sys
import time

from bosun.lab import DemoLab


def test_bosun_remote_demo_commands_deliver_report(tmp_path):
    root = Path(__file__).resolve().parents[1]
    lab = DemoLab(tmp_path / "lab", root.parent / "gateway", port=0)
    coordinator = worker = None
    try:
        config = json.loads(lab.config_path.read_text())
        port = config["address"].rsplit(":", 1)[1]
        runtime = tmp_path / "coordinator"
        coordinator = subprocess.Popen([sys.executable, "-m", "bosun.remote_demo", "coordinator",
            "--config", str(lab.config_path), "--directory", str(runtime), "--port", "0",
            "--gateway-public-port", port, "--channel-public-port", "0", "--timeout", "30"],
            cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        bundle = runtime / "analyst-b-bundle.json"
        deadline = time.monotonic() + 15
        while not bundle.exists() and coordinator.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        assert bundle.exists()
        worker = subprocess.Popen([sys.executable, "-m", "bosun.worker", "--remote", "--bundle", str(bundle),
            "--state", str(tmp_path / "mac-worker")], cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        stdout, stderr = coordinator.communicate(timeout=40)
        assert coordinator.returncode == 0, stderr.decode()
        assert b"Report state: complete" in stdout
        assert b"Verified artifacts: 3" in stdout
        secret = json.loads(bundle.read_text())
        assert secret["channel_token"].encode() not in stdout + stderr
        assert secret["invitation_code"].encode() not in stdout + stderr
        arguments = Path(f"/proc/{worker.pid}/cmdline").read_bytes()
        assert secret["channel_token"].encode() not in arguments
        assert secret["invitation_code"].encode() not in arguments
        assert len((tmp_path / "lab" / "receiver.jsonl").read_text().splitlines()) == 1
        assert (tmp_path / "lab" / "purser" / "store" / "objects" / "report" / "2.data").read_bytes() == b"# Analyst A\nFIRST INPUT\n# Analyst B\nSECOND INPUT"
    finally:
        for process in (worker, coordinator):
            if process and process.poll() is None:
                process.terminate()
            if process:
                process.communicate(timeout=5)
        lab.close()
