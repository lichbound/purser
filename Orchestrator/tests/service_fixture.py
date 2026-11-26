"""Temporary standing service, driven only through its executable/operator CLI."""

from pathlib import Path
import signal
import subprocess
import sys
import time

from bosun.service_setup import Admin, setup
from mail_provider import Provider

ORCH = Path(__file__).resolve().parents[1]
GATEWAY = ORCH.parent / "gateway"


class Service:
    def __init__(self, directory):
        self.directory = directory
        self.state = directory / "service"
        self.provider = Provider(directory / "provider")
        self.port, self.process = 0, None
        self.admin = Admin(self.state)
        self.start()

    # Typed operations allowed to reach a lab stand-in: {"gemini.generate": "http://127.0.0.1:PORT"}.
    # The service is then started through the gateway's test-only launcher (testsupport/lab_origins.py).
    lab_origins = {}

    def launcher(self):
        if not self.lab_origins:
            return [sys.executable, "-m", "purser.service"]
        return [sys.executable, str(GATEWAY / "testsupport" / "lab_origins.py"),
                *(f"--origin={op}={origin}" for op, origin in self.lab_origins.items()), "purser.service"]

    def start(self):
        self.process = subprocess.Popen([*self.launcher(), "--state", str(self.state),
            "--remote-host", "127.0.0.1", "--remote-port", str(self.port),
            "--smtp-config", str(self.provider.config)], cwd=GATEWAY,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise AssertionError(self.process.stderr.read().decode())
            if (self.state / "operator.sock").exists():
                status = self.admin("status")
                self.port = int(status["remote"].rsplit(":", 1)[1])
                return self
            time.sleep(0.05)
        self.stop()
        raise AssertionError("temporary service did not start")

    def enroll(self, **kwargs):
        return setup(self.state, self.directory / "bosun", person="test-person",
                     recipient="accountant@example.test", grant_recipient="accountant@example.test",
                     reports=4, confirmed_send=True, **kwargs)

    def effects(self):
        return self.admin("effects")["effects"]

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.send_signal(signal.SIGTERM)
            self.process.wait(20)
            assert self.process.returncode == 0
        if self.process and self.process.stderr:
            self.process.stderr.close()

    def close(self):
        self.stop()
        self.provider.close()
