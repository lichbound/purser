"""`purser-admin init` (step 54, D35(2)) as the operator runs it, then the real service from what it wrote.

Every run puts fake `sudo`, `systemctl`, `loginctl`, `tailscale` and `usermod`
first on PATH. Each logs its arguments, so the tests see from outside which
commands init ran. Results are checked on disk (modes, contents, unchanged
files) and through the started service's own `status` and `check`.
"""

import json
import os
import shlex
import stat
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from test_service import GATEWAY, Running

CAPS = {"ops": ["derive", "read", "send"], "max_seconds": 3600, "budgets": {"send": 2},
        "envelopes": {"matt": {"recipients": ["matt@example.test"], "endpoints": []}}}
FAKES = ("sudo", "systemctl", "loginctl", "tailscale", "usermod")


def fake_tools(tmp_path, linger="no"):
    bin_dir, log = tmp_path / "fakebin", tmp_path / "commands.log"
    bin_dir.mkdir()
    replies = {"loginctl": f"echo Linger={linger}",
               "tailscale": "echo '{\"BackendState\": \"Stopped\", \"Self\": {\"DNSName\": \"\"}}'"}
    for name in FAKES:
        script = bin_dir / name
        script.write_text(f"#!/bin/sh\necho \"{name} $*\" >> {log}\n{replies.get(name, '')}\n")
        script.chmod(0o755)
    return bin_dir, log


def answers(tmp_path, **over):
    a = {"locker": "file", "remote_host": "127.0.0.1", "remote_port": 0, "root_request_caps": CAPS, **over}
    path = tmp_path / "answers.json"
    path.write_text(json.dumps(a))
    return path


def run_init(tmp_path, state, *args, vulns=(), stdin=None, umask=None, prelude=""):
    bin_dir = tmp_path / "fakebin"
    if not bin_dir.exists():
        fake_tools(tmp_path)
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"}
    argv = ["--state", str(state), "init", "--json", *args]
    code = prelude + f"\nimport sys\nfrom purser.admin import main\nsys.exit(main({argv!r}, vulns={list(vulns)!r}))\n"
    out = subprocess.run([sys.executable, "-c", code], cwd=GATEWAY, env=env, input=stdin, capture_output=True,
                         text=True, timeout=60, preexec_fn=(lambda: os.umask(umask)) if umask is not None else None)
    result = json.loads(out.stdout) if out.stdout.strip().startswith("{") else None
    return out.returncode, result, out


def logged(tmp_path):
    log = tmp_path / "commands.log"
    return log.read_text().splitlines() if log.exists() else []


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


# ---- a new service from init ---------------------------------------------------------

def test_init_writes_a_config_the_service_starts_in_signed_mode(tmp_path):
    state = tmp_path / "service"
    code, result, out = run_init(tmp_path, state, "--answers",
                                 str(answers(tmp_path, portal={"lab": "purser.test", "listen": "127.0.0.1", "port": 0})))
    assert code == 0, out.stderr
    config = json.loads((state / "service.json").read_text())
    assert config["root_request_caps"] == CAPS and config["portal"]["origin"] == "https://purser.test:8755"
    assert mode(state) == 0o700 and mode(state / "service.json") == 0o600
    assert not list(state.glob(".init-*")) and not list(state.glob(".service.json.*"))  # no staging left
    assert any("person add matt" in n for n in result["next"])  # a portal: the first key there (step 55)
    s = Running(state).start()
    try:
        assert s.ok("status")["root_authority"]["mode"] == "signed"
        check = subprocess.run([sys.executable, "-m", "purser.admin", "--state", str(state), "check", "--json"],
                               cwd=GATEWAY, capture_output=True, text=True, timeout=60)
        report = {i["check"]: i for i in json.loads(check.stdout)["checks"]}
        assert check.returncode == 0, check.stdout
        assert report["portal listener"]["status"] == "ok" and report["root authority"]["status"] == "ok"
    finally:
        s.stop()


@pytest.mark.parametrize("version, expected", [("255", "present"), ("256", "service"), ("259", "service")])
def test_the_probe_knows_when_systemd_opens_the_tpm_itself(tmp_path, monkeypatch, version, expected):
    """Before systemd 256 the user needs /dev/tpmrm0; from then on systemd's own service opens it (D35-C6)."""
    from purser import init
    monkeypatch.setattr(init, "Path", lambda p: tmp_path if p == "/dev/tpmrm0" else Path(p))
    monkeypatch.setattr(init.os, "access", lambda *a: False)
    replies = {"systemd-creds": f"systemd {version} ({version}.1)\n", "systemd-analyze": "yes\n"}
    monkeypatch.setattr(init, "run_read_only", lambda ran, argv, vulns=():
                        subprocess.CompletedProcess(argv, 0, replies[argv[0]], "") if argv[0] in replies else None)
    found = init.probe("linux")
    assert (found.linux_tpm, found.tpm2_stack) == (expected, True)


# What init finds is pinned, so each test means the same on a machine with a TPM and one without (W12(b)).
PIN_TPM = textwrap.dedent("""
    from dataclasses import replace
    from purser import init
    probe = init.probe
    init.probe = lambda *a, **kw: replace(probe(*a, **kw), linux_tpm={tpm!r}, tpm2_stack={stack!r})
""")


@pytest.mark.parametrize("tpm, stack, chooses_file, shown", [
    ("absent", None, "yes", "only the lab file backend"),
    ("openable", True, "file", "the linux-tpm backend"),
], ids=["no-tpm", "usable-tpm"])
def test_init_asks_and_writes_what_the_answers_file_would(tmp_path, tpm, stack, chooses_file, shown):
    state = tmp_path / "service"
    replies = [chooses_file, "no", "0", "derive,read,send", "1", "2", "matt", "matt@example.test", "", "none", ""]
    code, result, out = run_init(tmp_path, state, "--platform", "linux", stdin="\n".join(replies) + "\n",
                                 prelude=PIN_TPM.format(tpm=tpm, stack=stack))
    assert code == 0, out.stderr
    config = json.loads((state / "service.json").read_text())
    assert config == {"locker": "file", "remote_host": "127.0.0.1", "remote_port": 0,
                      "root_request_caps": {**CAPS, "max_seconds": 86400}}
    assert shown in out.stderr  # the prerequisites were shown before any question


def test_a_tpm_locker_on_plain_linux_is_refused(tmp_path):
    state = tmp_path / "service"
    code, result, _ = run_init(tmp_path, state, "--platform", "linux", "--answers", str(answers(tmp_path, locker="tpm")))
    assert code == 1 and "linux-tpm" in result["error"]  # the Windows helper's backend; Linux has its own
    assert not state.exists()


# ---- existing state is never touched ---------------------------------------------------

@pytest.mark.parametrize("present", ["service.json", "broker.db"])
def test_existing_state_is_refused_and_left_alone(tmp_path, present):
    state = tmp_path / "service"
    state.mkdir(mode=0o700)
    (state / present).write_text("existing")
    before = (state / present).read_bytes()
    code, result, _ = run_init(tmp_path, state, "--answers", str(answers(tmp_path)))
    assert code == 1 and "init is for a new service" in result["error"]
    assert (state / present).read_bytes() == before
    if present == "broker.db":
        assert not (state / "service.json").exists()


def test_vulnerable_init_overwrites_an_existing_config(tmp_path):
    state = tmp_path / "service"
    state.mkdir(mode=0o700)
    (state / "service.json").write_text('{"locker": "tpm"}')
    code, _, _ = run_init(tmp_path, state, "--answers", str(answers(tmp_path)), vulns=["init_overwrites_state"])
    assert code == 0 and json.loads((state / "service.json").read_text())["locker"] == "file"


# ---- system commands are printed, never run ---------------------------------------------

def test_fixes_are_printed_and_only_read_only_commands_run(tmp_path):
    fake_tools(tmp_path, linger="no")
    state = tmp_path / "service"
    code, result, _ = run_init(tmp_path, state, "--answers", str(answers(tmp_path)))
    assert code == 0
    assert any(f.startswith("sudo loginctl enable-linger ") for f in result["fixes"])
    ran = logged(tmp_path)
    assert ran and all(line.startswith(("loginctl show-user ", "tailscale status --json")) for line in ran), ran


def test_vulnerable_init_runs_the_fixes(tmp_path):
    fake_tools(tmp_path, linger="no")
    code, _, _ = run_init(tmp_path, tmp_path / "service", "--answers", str(answers(tmp_path)),
                          vulns=["init_runs_fix_commands"])
    assert any(line.startswith("sudo loginctl enable-linger") for line in logged(tmp_path))


# ---- credential files are never opened ----------------------------------------------------

AUDIT = textwrap.dedent("""
    import sys
    WATCH = {watch!r}
    def hook(event, args):
        if event == "open" and args and str(args[0]) == WATCH:
            sys.stderr.write("OPENED " + WATCH + "\\n")
    sys.addaudithook(hook)
""")


@pytest.mark.parametrize("vulns", [(), ("init_reads_secret_files",)])
def test_the_mail_configuration_is_checked_without_being_opened(tmp_path, vulns):
    mail = tmp_path / "my mail.json"  # a space: the printed command must quote it
    mail.write_text('{"password": "synthetic-init54"}')
    mail.chmod(0o600)
    state = tmp_path / "service"
    code, result, out = run_init(tmp_path, state, "--answers",
                                 str(answers(tmp_path, mail_import={"file": str(mail), "owner": "matt"})),
                                 vulns=vulns, prelude=AUDIT.format(watch=str(mail)))
    opened = f"OPENED {mail}" in out.stderr
    assert "synthetic-init54" not in out.stdout + out.stderr
    if vulns:
        assert opened
    else:
        assert not opened and code == 0
        # The printed command is one the CLI takes: with no service running, it fails only at the socket.
        [step] = [n for n in result["next"] if "import-mail" in n]
        command = shlex.split(step.split("   ")[0])
        assert command[0] == "purser-admin" and command[-4:] == ["--owner", "matt", "--from", str(mail)]
        tried = subprocess.run([sys.executable, "-m", "purser.admin", *command[1:]], cwd=GATEWAY,
                               capture_output=True, text=True, timeout=60)
        assert tried.returncode == 1 and "usage:" not in tried.stderr, tried.stderr


def test_a_mail_configuration_others_can_read_stops_init(tmp_path):
    mail = tmp_path / "icloud.json"
    mail.write_text("{}")
    mail.chmod(0o644)
    state = tmp_path / "service"
    code, result, _ = run_init(tmp_path, state, "--answers",
                               str(answers(tmp_path, mail_import={"file": str(mail), "owner": "matt"})))
    assert code == 1 and f"chmod 600 {mail}" in result["fixes"]
    assert not (state / "service.json").exists()


# ---- only a configuration the service accepts is written -----------------------------------

def test_a_config_the_service_would_refuse_writes_nothing(tmp_path):
    state = tmp_path / "service"
    bad = {"origin": "https://Portal.ts.net:8755", "cert": "/nonexistent/c.pem", "key": "/nonexistent/k.pem",
           "port": 0}  # any free port: a gateway on this machine may hold 8755
    code, result, _ = run_init(tmp_path, state, "--answers", str(answers(tmp_path, portal=bad)))
    assert code == 1 and "would refuse" in result["error"]
    assert not (state / "service.json").exists()
    code, _, _ = run_init(tmp_path, state, "--answers", str(answers(tmp_path, portal=bad)),
                          vulns=["init_skips_validation"])
    assert code == 0 and (state / "service.json").exists()


def test_a_missing_tailscale_certificate_prints_the_commands_to_make_it(tmp_path):
    state = tmp_path / "service"
    portal = {"origin": "https://purser.tail1.ts.net:8755", "cert": str(tmp_path / "c.crt"),
              "key": str(tmp_path / "c.key"), "port": 0}
    code, result, _ = run_init(tmp_path, state, "--answers", str(answers(tmp_path, portal=portal)))
    assert code == 1 and not (state / "service.json").exists()
    assert any(f.startswith("sudo tailscale cert ") for f in result["fixes"])
    assert not any(line.startswith(("sudo", "tailscale cert")) for line in logged(tmp_path))


# ---- modes, whatever the umask -----------------------------------------------------------

@pytest.mark.parametrize("vulns", [(), ("init_loose_modes",)])
def test_modes_are_private_whatever_the_umask(tmp_path, vulns):
    state = tmp_path / "service"
    code, _, out = run_init(tmp_path, state, "--answers", str(answers(tmp_path)), vulns=vulns, umask=0)
    assert code == 0, out.stderr
    private = mode(state) == 0o700 and mode(state / "service.json") == 0o600
    assert private != bool(vulns)


def test_a_port_in_use_stops_init(tmp_path):
    import socket
    with socket.socket() as busy:
        busy.bind(("0.0.0.0", 0))
        busy.listen()
        port = busy.getsockname()[1]
        state = tmp_path / "service"
        code, result, _ = run_init(tmp_path, state, "--answers", str(answers(tmp_path, remote_port=port)))
    assert code == 1 and any(i["check"] == "agent port" and i["status"] == "fail" for i in result["prerequisites"])
    assert not (state / "service.json").exists()
