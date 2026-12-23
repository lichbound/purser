"""`purser-admin setup` (step 64, D36) as a person runs it, on a machine made of stand-ins.

`sudo`, `apt-get`, `tailscale`, `systemctl` and the rest are fakes first on PATH. Each logs
its arguments, and the ones setup asks for leave a marker, which is what the pinned probe
reads: a change counts only if its command really ran. `systemctl --user enable --now purser`
starts the real service. The phone is a software passkey on the portal's origin. Outcomes are
read from the command log, the state directory and the running service.
"""

import json
import os
import re
import signal
import socket
import stat
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path

import pytest

from harness.portal_lab import Browser, b64url, unb64url
from test_first_person import shows
from test_phone_enrollment import phone
from test_service import GATEWAY, recv_frame, send_frame

FAKE = textwrap.dedent('''\
    #!{python}
    import os, signal, subprocess, sys
    from pathlib import Path
    machine, name, args = Path(os.environ["FAKE_MACHINE"]), Path(sys.argv[0]).name, sys.argv[1:]
    with open(machine / "commands.log", "a") as log:
        log.write(" ".join([name, *args]) + "\\n")
    if name == "sudo":
        done = {{"install -y python3": "packages", "usermod": "group", "install -y tailscale": "tailscale",
                "tailscale up": "up", "enable-linger": "linger"}}
        for text, marker in done.items():
            if text in " ".join(args):
                if (machine / ("broken-" + marker)).exists():
                    sys.exit("E: no")
                (machine / marker).touch()
    elif name == "tailscale" and args[0] == "cert":
        if (machine / "broken-certificate").exists():
            sys.exit("500 Internal Server Error: your Tailscale account does not support getting TLS certs")
        (machine / "certificate").touch()
    elif name == "systemctl" and args == ["--user", "enable", "--now", "purser"]:
        pid = machine / "service.pid"
        if not pid.exists():
            out = open(machine / "service.log", "a")
            unit = (Path.home() / ".config/systemd/user/purser.service").read_text()
            command = next(l for l in unit.splitlines() if l.startswith("ExecStart="))
            command = command.replace("%h", str(Path.home())).split()
            command = [sys.executable, *command[1:]]
            where = next(l for l in unit.splitlines() if l.startswith("WorkingDirectory=")).split("=", 1)[1]
            p = subprocess.Popen(command, cwd=where, stdin=subprocess.DEVNULL, stdout=out, stderr=out,
                                 start_new_session=True)
            pid.write_text(str(p.pid))
''')

# The machine as the probe sees it: finished except for what no marker says was done.
PINNED = textwrap.dedent("""
    import os, sys
    from pathlib import Path
    from purser import init, setup
    from purser.admin import main
    machine = Path(os.environ["FAKE_MACHINE"])
    done = lambda name: (machine / name).exists()

    def probe(self):
        up = done("up")
        return init.Host(platform="linux", user="matt", systemd=True, linger=done("linger"), tpm_helper=False,
                         linux_tpm="absent" if done("no-tpm") else "service" if done("systemd-256") else
                         "openable" if done("group") and done("restarted") else "present",
                         tpm2_stack=done("packages"), bwrap="ok" if done("packages") else "missing",
                         tailscale={"state": "Running" if up else "NeedsLogin",
                                    "name": "portal.test" if up else None} if done("tailscale") else None,
                         cryptography=(41, 0) if done("packages") else ())

    setup.Setup.probe = probe
    setup.in_tss = lambda user: done("group")
    setup.cert_ready = lambda name, home: done("certificate")
    setup.manager_has_group = lambda: True
    setup.bwrap_restricted = lambda: False
    LAB = {"ubuntu": "26.04", "locker": "file", "poll": 0.1, "approval_seconds": 20,
           "portal": {"lab": "portal.test", "listen": "127.0.0.1", "port": 0},
           "answers": {"remote_host": "127.0.0.1", "remote_port": 0}}
    vulns = [v for v in sys.argv[1].split(",") if v]
    if "setup_file_without_tpm" in vulns:
        del LAB["locker"]
    state = Path.home() / ".purser" / "service"
    sys.exit(setup.main(state, vulns=vulns, lab=LAB))
""")


class Machine:
    """A home directory, a PATH of stand-ins, and setup run in it as often as needed."""

    def __init__(self, tmp_path):
        self.home, self.dir, bin_dir = tmp_path / "home", tmp_path / "machine", tmp_path / "bin"
        for d in (self.home, self.dir, bin_dir):
            d.mkdir()
        for name in ("sudo", "tailscale", "systemctl", "loginctl"):
            (bin_dir / name).write_text(FAKE.format(python=sys.executable))
            (bin_dir / name).chmod(0o755)
        self.state = self.home / ".purser" / "service"
        self.env = {**os.environ, "HOME": str(self.home), "FAKE_MACHINE": str(self.dir), "PYTHONUNBUFFERED": "1",
                    "PATH": f"{bin_dir}:{os.environ['PATH']}"}
        self.runs = []

    def mark(self, *names):
        for name in names:
            (self.dir / name).touch()

    def finished(self):
        self.mark("packages", "group", "restarted", "tailscale", "up", "certificate", "linger")

    def log(self) -> list[str]:
        path = self.dir / "commands.log"
        return path.read_text().splitlines() if path.exists() else []

    def changes(self) -> list[str]:
        return [line for line in self.log() if line.startswith(("sudo ", "tailscale cert"))]

    def setup(self, *vulns):
        run = Run(self, vulns)
        self.runs.append(run)
        return run

    def op(self, op, **args):
        with socket.socket(socket.AF_UNIX) as sock:
            sock.connect(str(self.state / "operator.sock"))
            send_frame(sock, {"id": "t", "op": op, "args": args})
            reply = recv_frame(sock)
        assert reply["ok"], reply
        return reply["result"]

    def browser(self):
        return Browser(self.op("status")["portal"]["port"], self.state / "portal-tls" / "cert.pem")

    def close(self):
        for run in self.runs:
            run.proc.kill()
            run.proc.wait()
        pid = self.dir / "service.pid"
        if pid.exists():
            try:
                os.kill(int(pid.read_text()), signal.SIGTERM)
            except ProcessLookupError:
                pass


class Run:
    """Setup in a terminal: wait for a prompt, type an answer."""

    def __init__(self, machine, vulns):
        # A session of its own has no terminal, so getpass reads the pipe, as it does here for every answer.
        self.proc = subprocess.Popen([sys.executable, "-c", PINNED, ",".join(vulns)], cwd=GATEWAY, env=machine.env,
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                     start_new_session=True)
        self.text, self.read = "", 0
        threading.Thread(target=self._listen, daemon=True).start()

    def _listen(self):
        while chunk := os.read(self.proc.stdout.fileno(), 65536):
            self.text += chunk.decode(errors="replace")

    def until(self, marker: str, timeout=40) -> str:
        deadline = time.monotonic() + timeout
        while marker not in self.text[self.read:]:
            assert time.monotonic() < deadline and (self.proc.poll() is None or marker in self.text[self.read:]), \
                f"no {marker!r} in:\n{self.text[self.read:]}"
            time.sleep(0.02)
        start = self.read
        self.read = self.text.index(marker, start) + len(marker)
        return self.text[start:self.read]

    def answer(self, marker: str, text: str) -> str:
        shown = self.until(marker)
        self.proc.stdin.write((text + "\n").encode())
        self.proc.stdin.flush()
        return shown

    def end(self) -> tuple[int, str]:
        code = self.proc.wait(60)
        time.sleep(0.1)
        return code, self.text


@pytest.fixture
def machine(tmp_path):
    m = Machine(tmp_path)
    yield m
    m.close()


def questions(run):
    run.answer("Your name", "Matt")
    run.answer("Who may your agents email", "matt@example.test")
    run.answer("Use these?", "yes")


def sign_in(machine, run, answer="y"):
    link = re.search(r"https://portal\.test:8755/#enroll=(\S+)", run.until("Waiting for the passkey")).group(1)
    p = phone()
    r = machine.browser().enroll(p, link)
    assert r.status == 200, r.body
    assert shows(p) in run.answer("Same on the phone?", answer)
    return p


# ---- from a fresh machine to a working gateway ----

def test_a_fresh_machine_becomes_a_checked_gateway(machine):
    # One yes makes every change, and nothing ran before it.
    run = machine.setup()
    plain = run.answer("Make these changes?", "show")  # what, in words; the commands only when asked for
    assert "sudo" not in plain and "MACHINE-NAME" not in plain and "needs one restart" in plain
    shown = run.until("Make these changes?")
    assert "becomes this machine's Tailscale name" in shown
    assert machine.log() == [] and not machine.state.exists()
    listed = [line.strip() for line in shown.splitlines() if line.strip().startswith(("sudo ", "tailscale "))]
    run.answer("", "yes")
    code, text = run.end()
    assert code == 1 and "restart this machine" in text  # the TPM group needs one
    assert [c.replace("portal.test", "MACHINE-NAME") for c in machine.changes()] == listed
    assert not (machine.state / "service.json").exists()

    # After the restart nothing is left to approve: straight to the questions.
    machine.mark("restarted")
    before = machine.changes()
    run = machine.setup()
    questions(run)
    p = sign_in(machine, run)
    docs = machine.home / "My Documents"
    docs.mkdir()
    (docs / "plan.txt").write_text("plan")
    run.answer("A folder your agents may work with", str(machine.home))  # the whole home folder: refused
    run.answer("whole home folder", str(docs))
    run.answer("A mail account to send from", "outlook")
    run.answer("Type icloud, gmail or other", "other")
    run.answer("SMTP server", "smtp.example.test")
    run.answer("IMAP server", "imap.example.test")
    run.answer("address to send from", "matt@example.test")
    run.answer("sign-in name", "")
    run.answer("app password", "synthetic-setup64")
    run.until("approve \"matt/mail\" on your phone")
    tab = machine.browser()
    assert tab.sign_in(p).status == 200
    [item] = tab.get("/api/pending").json()["pending"]
    assert item["kind"] == "account" and machine.op("account.list")["accounts"] == []  # staged is not connected
    assert approve(tab, p, item["approval"]).json()["status"] == "approved"
    run.until("The mail account is connected")
    code, text = run.end()
    assert code == 0, text
    assert "Purser is set up" in text and "0 failing" in text and "synthetic-setup64" not in text
    assert machine.changes() == before  # no system change was made without being listed

    status = machine.op("status")
    assert status["root_authority"]["mode"] == "signed"
    caps = status["root_authority"]["caps"]
    assert caps["budgets"] == {"send": 50} and caps["envelopes"]["matt"]["recipients"] == ["matt@example.test"]
    [mount] = machine.op("mount.list")["mounts"]
    assert (mount["mount"], mount["owner"], mount["files"]) == ("my-documents", "matt", 1)
    # Nothing secret is left behind, and what's kept is private.
    for path in machine.state.iterdir():
        assert not path.name.startswith(".mail-")
        if path.is_file():
            assert b"synthetic-setup64" not in path.read_bytes(), path
    for name in ("setup.json", "service.json"):
        assert stat.S_IMODE((machine.state / name).stat().st_mode) == 0o600

    # Run again, it asks nothing and changes nothing.
    config = (machine.state / "service.json").read_bytes()
    code, text = machine.setup().end()
    assert code == 0 and "Purser is set up" in text and "?" not in text and "sign in your phone" not in text
    assert (machine.state / "service.json").read_bytes() == config and machine.changes() == before


def test_where_systemd_opens_the_tpm_there_is_no_group_and_no_restart(machine):
    machine.mark("systemd-256")
    run = machine.setup()
    assert "restart" not in run.answer("Make these changes?", "yes")
    run.until("can take a minute")  # said before the silent wait, not after it
    run.until("$ tailscale cert")
    questions(run)  # in the same run
    assert not any("usermod" in c for c in machine.changes())


def approve(tab, passkey, approval):
    begin = tab.post("/api/decide/begin", {"id": approval, "approve": True}).json()
    a = passkey.assert_(unb64url(begin["challenge"]))
    return tab.post("/api/decide/finish", {"id": approval, "approve": True, "display_sha256": begin["display_sha256"],
                                           **{k: b64url(v) for k, v in a.items()}})


@pytest.mark.parametrize("answer", ["no", "", "maybe"])
def test_anything_but_yes_changes_nothing(machine, answer):
    run = machine.setup()
    run.answer("Make these changes?", answer)
    code, text = run.end()
    assert code == 1 and "Nothing was changed" in text and machine.log() == []


def test_vulnerable_setup_changes_the_system_without_a_yes(machine):
    run = machine.setup("setup_changes_without_yes")
    run.answer("Make these changes?", "no")
    run.end()
    assert any("usermod" in c for c in machine.changes())


def test_a_failed_change_stops_setup_and_only_what_is_left_is_asked_again(machine):
    machine.mark("group", "restarted", "broken-certificate")
    run = machine.setup()
    run.answer("Make these changes?", "yes")
    code, text = run.end()
    assert code == 1 and "HTTPS Certificates" in text and "enable-linger" not in " ".join(machine.changes())
    (machine.dir / "broken-certificate").unlink()
    run = machine.setup()
    run.answer("Make these changes?", "show")
    shown = run.answer("Make these changes?", "yes")
    assert "tailscale cert" in shown and "enable-linger" in shown
    assert "apt-get" not in shown and "tailscale up" not in shown
    run.until("Your name")


def test_a_missed_fingerprint_gives_a_new_link(machine):
    machine.finished()
    run = machine.setup()
    questions(run)
    refused = sign_in(machine, run, answer="n")
    run.answer("Show a new link?", "yes")
    p = sign_in(machine, run)
    run.answer("A folder your agents may work with", "")
    run.answer("A mail account to send from", "")
    code, text = run.end()
    assert code == 0, text
    assert machine.browser().sign_in(p).status == 200 and machine.browser().sign_in(refused).status == 401


def test_setup_stopped_at_the_phone_goes_on_from_there(machine):
    machine.finished()
    run = machine.setup()
    questions(run)
    run.until("Waiting for the passkey")
    run.proc.send_signal(signal.SIGINT)
    code, text = run.end()
    assert code == 1 and "keeps your answers" in text and "Traceback" not in text
    run = machine.setup()
    assert "Your name" not in run.until("sign in your phone")
    sign_in(machine, run)


# ---- the mail password's file ----

@pytest.mark.parametrize("vulns", [(), ("setup_keeps_mail_file",)])
def test_the_mail_file_is_gone_even_when_the_account_is_refused(machine, vulns):
    machine.finished()
    run = machine.setup(*vulns)
    questions(run)
    sign_in(machine, run)
    run.answer("A folder your agents may work with", "")
    run.answer("A mail account to send from", "icloud")
    run.answer("address to send from", "not an address")
    run.answer("sign-in name", "matt")
    run.answer("app password", "synthetic-refused64")
    run.until("Not added")
    left = [p for p in machine.state.glob(".mail-*") if b"synthetic-refused64" in p.read_bytes()]
    assert bool(left) == bool(vulns)


# ---- what it refuses ----

@pytest.mark.parametrize("vulns", [(), ("setup_file_without_tpm",)])
def test_without_a_tpm_it_stops_before_any_change(machine, vulns):
    machine.mark("no-tpm")  # everything else could be fixed, and must not be: it wouldn't help
    if vulns:
        machine.finished()
    run = machine.setup(*vulns)
    if vulns:
        questions(run)
        run.until("Waiting for the passkey")
        assert machine.op("status")["locker"]["backend"] == "file"
        return
    code, text = run.end()
    assert code == 1 and "no TPM" in text and machine.log() == [] and not machine.state.exists()


@pytest.mark.parametrize("vulns", [(), ("setup_adopts_existing",)])
def test_a_gateway_it_did_not_start_is_left_alone(machine, vulns):
    machine.finished()
    machine.state.mkdir(parents=True, mode=0o700)
    theirs = json.dumps({"locker": "file", "remote_host": "127.0.0.1", "remote_port": 0})
    (machine.state / "service.json").write_text(theirs)
    (machine.state / "service.json").chmod(0o600)
    code, text = machine.setup(*vulns).end()
    assert (machine.state / "service.json").read_text() == theirs
    started = any("enable --now purser" in line for line in machine.log())
    assert code == 1 and started == bool(vulns)
    if not vulns:
        assert "purser-admin upgrade" in text
