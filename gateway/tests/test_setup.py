"""`purser-admin setup` (step 64, D36): what it plans, asks and refuses, in-process.

The process tests (tests/process/test_setup_service.py) run the whole of it with stand-in
system tools and a real service.
"""

import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from purser import init, setup, units
from purser.setup import Setup, SetupError
from test_init import host


def linux(**over):
    """A finished Ubuntu host; each test takes something away."""
    return host(**{**dict(platform="linux", tpm_helper=False, linux_tpm="openable", tpm2_stack=True,
                          tailscale={"state": "Running", "name": "box.tail1.ts.net"}), **over})


@pytest.fixture(autouse=True)
def machine(monkeypatch, tmp_path):
    """Nothing here depends on the machine running the tests."""
    monkeypatch.setattr(setup, "APPARMOR_LIMIT", tmp_path / "no-limit")
    monkeypatch.setattr(setup, "APPARMOR_DIR", tmp_path / "apparmor.d")
    monkeypatch.setattr(setup, "BWRAP_PROFILE", tmp_path / "bwrap-userns-restrict")
    monkeypatch.setattr(setup, "cert_ready", lambda name, home: True)
    monkeypatch.setattr(setup.shutil, "which", lambda tool: f"/usr/bin/{tool}")


def names(changes):
    return [c.name for c in changes]


def commands(changes):
    return [" ".join(c) for change in changes for c in change.commands]


# ---- the plan ----

def test_a_ready_machine_needs_no_change(tmp_path):
    assert setup.plan(linux(), "26.04", tmp_path, tss=True) == []


def test_a_fresh_machine_gets_every_change_in_one_list(tmp_path, monkeypatch):
    monkeypatch.setattr(setup, "cert_ready", lambda name, home: False)
    fresh = linux(linux_tpm="present", tpm2_stack=False, tailscale=None, linger=False, bwrap="missing", cryptography=())
    changes = setup.plan(fresh, "26.04", tmp_path, tss=False)
    assert names(changes) == ["packages", "tpm", "tailscale", "sign-in", "certificate", "linger"]
    ran = commands(changes)
    assert "sudo apt-get install -y python3-cryptography bubblewrap libtss2-rc0t64" in ran
    assert "sudo usermod -aG tss matt" in ran and "sudo loginctl enable-linger matt" in ran
    assert any("ubuntu/resolute.noarmor.gpg" in c for c in ran)
    assert [c.name for c in changes if c.restart] == ["tpm"]
    assert "public certificate logs" in next(c.why for c in changes if c.name == "certificate")
    noble = setup.plan(fresh, "24.04", tmp_path, tss=False)
    assert any("ubuntu/noble.noarmor.gpg" in c for c in commands(noble))


@pytest.mark.parametrize("over, expected", [
    ({"linger": False}, ["linger"]), ({"linger": None}, ["linger"]),
    ({"tailscale": {"state": "NeedsLogin", "name": None}}, ["sign-in", "certificate"]),
    ({"tailscale": {"state": "Running", "name": None}}, ["certificate"]),
    ({"linux_tpm": "present"}, ["tpm"]), ({"tpm2_stack": False}, ["packages"]),
])
def test_only_what_is_missing_is_planned(tmp_path, over, expected):
    assert names(setup.plan(linux(**over), "26.04", tmp_path, tss=False)) == expected


def test_a_user_already_in_the_tpm_group_is_not_added_again(tmp_path):
    assert setup.plan(linux(linux_tpm="present"), "26.04", tmp_path, tss=True) == []


def test_systemd_256_needs_no_group_and_no_restart(tmp_path, monkeypatch):
    monkeypatch.setattr(setup, "manager_has_group", lambda: False)  # it doesn't matter there
    ready = linux(linux_tpm="service")
    assert setup.plan(ready, "26.04", tmp_path, tss=False) == []
    s = Setup(tmp_path, terminal([]), None, say=lambda *a: None)
    s.ready(ready)
    assert s.locker(ready) == "linux-tpm"
    # The library systemd needs is still installed.
    assert commands(setup.plan(linux(linux_tpm="service", tpm2_stack=False), "26.04", tmp_path, tss=False))[-1] \
        == "sudo apt-get install -y libtss2-rc0t64"


def test_ubuntu_24s_sandbox_limit_is_lifted_for_bubblewrap_alone(tmp_path, monkeypatch):
    limit = tmp_path / "limit"
    limit.write_text("1\n")
    monkeypatch.setattr(setup, "APPARMOR_LIMIT", limit)
    changes = setup.plan(linux(bwrap="fails: setting up uid map"), "24.04", tmp_path, tss=True)
    assert names(changes) == ["packages", "sandbox"]
    assert "sudo apt-get install -y apparmor-profiles" in commands(changes)
    assert not any("sysctl" in c for c in commands(changes))  # never turned off for every program
    assert setup.plan(linux(), "24.04", tmp_path, tss=True) == []  # it already works
    setup.APPARMOR_DIR.mkdir()
    (setup.APPARMOR_DIR / "bwrap-userns-restrict").write_text("")
    assert "sandbox" not in names(setup.plan(linux(bwrap="missing"), "26.04", tmp_path, tss=True))


def test_an_odd_tailscale_name_is_never_used(tmp_path):
    for name in ("--reset", "box/../../etc", "box", "a b.ts.net"):
        assert setup.connected(linux(tailscale={"state": "Running", "name": name})) is None
    assert setup.connected(linux(tailscale={"state": "Stopped", "name": "box.tail1.ts.net"})) is None


# ---- machines it can't help ----

@pytest.mark.parametrize("over, version, says", [
    ({"linux_tpm": "absent"}, "26.04", "no TPM"), ({}, None, "Ubuntu 24.04 or 26.04"), ({}, "22.04", "Ubuntu 24.04"),
    ({"systemd": False}, "24.04", "systemd isn't running"),
    ({"platform": "wsl", "linux_tpm": "absent"}, "24.04", "Windows helper"),
])
def test_it_stops_before_any_change_where_none_would_help(over, version, says):
    with pytest.raises(SetupError, match=says):
        setup.refuse_machine(linux(**over), version)


def test_ubuntu_is_read_from_os_release(tmp_path):
    f = tmp_path / "os-release"
    f.write_text('NAME="Ubuntu"\nVERSION_ID="26.04"\nID=ubuntu\n')
    assert setup.ubuntu(f) == "26.04"
    f.write_text('VERSION_ID="12"\nID=debian\n')
    assert setup.ubuntu(f) is None and setup.ubuntu(tmp_path / "none") is None


# ---- running approved commands only ----

def terminal(replies):
    replies = list(replies)
    return lambda prompt, default: (replies.pop(0) if replies else pytest.fail(f"asked again: {prompt}")) or default


def test_a_command_that_was_not_on_the_list_is_refused(tmp_path, monkeypatch):
    ran = []
    monkeypatch.setattr(setup.subprocess, "run", lambda c, **kw: ran.append(c) or subprocess.CompletedProcess(c, 0))
    s = Setup(tmp_path, terminal([]), None, say=lambda *a: None)
    with pytest.raises(SetupError, match="approved list"):
        s.run(["sudo", "true"])
    s.approved.add(("sudo", "apt-get", "update"))
    assert s.run(["sudo", "apt-get", "update"]) and ran == [["sudo", "apt-get", "update"]]


def test_the_certificate_command_differs_from_the_shown_one_only_in_the_name(tmp_path):
    shown, real = setup.cert_command("MACHINE-NAME", tmp_path), setup.cert_command("box.tail1.ts.net", tmp_path)
    assert [a.replace("MACHINE-NAME", "box.tail1.ts.net") for a in shown] == real


# ---- the questions ----

def ask_all(tmp_path, replies, said=None):
    s = Setup(tmp_path / "service", terminal(replies), None, say=(said.append if said is not None else lambda *a: None))
    return s, s.questions(linux())


def test_three_answers_are_enough(tmp_path):
    said = []
    s, answers = ask_all(tmp_path, ["Matt", "matt@example.test, @example.org", ""], said)
    assert answers["root_request_caps"] == {**init.SUGGESTED, "envelopes": {"matt": {
        "recipients": ["matt@example.test", "@example.org"], "endpoints": []}}}
    assert answers["locker"] == "linux-tpm" and answers["remote_host"] == "0.0.0.0"
    assert answers["portal"]["origin"] == "https://box.tail1.ts.net:8755"
    init.check_answers(answers, linux())
    screen = "\n".join(said)
    for shown in ("read,write,send", "7 days", "50 in one grant", "8753", "https://box.tail1.ts.net:8755",
                  "private networks", "TPM"):
        assert shown in screen  # nothing is chosen silently
    assert oct(os.stat(s.kept_path).st_mode & 0o777) == "0o600"


def test_a_bad_answer_is_asked_again_and_a_setting_can_be_changed(tmp_path):
    s, answers = ask_all(tmp_path, ["matt adams", "matt", "@gmail.com", "", "2", "30", "2", "1", "1", "derive,read",
                                    "4", "no", "9", "yes"])
    assert answers["root_request_caps"] == {"ops": ["derive", "read"], "max_seconds": 86400, "budgets": {},
                                            "envelopes": {"matt": {"recipients": [], "endpoints": []}}}
    assert answers["remote_host"] == "127.0.0.1"
    init.check_answers(answers, linux())


def test_answers_are_kept_when_setup_stops(tmp_path):
    s = Setup(tmp_path / "service", terminal(["matt"]), None, say=lambda *a: None)
    s.ask = lambda prompt, default, first=[True]: "matt" if first and first.pop() else (_ for _ in ()).throw(EOFError)
    with pytest.raises(EOFError):
        s.questions(linux())
    _, answers = ask_all(tmp_path, ["a@example.test", ""])  # the name isn't asked again
    assert list(answers["root_request_caps"]["envelopes"]) == ["matt"]
    ask_all(tmp_path, [])  # and now nothing is


@pytest.mark.parametrize("vulns", [(), ("setup_file_without_tpm",)])
def test_the_lab_locker_is_never_a_fallback(tmp_path, vulns):
    none = linux(linux_tpm="absent")
    s = Setup(tmp_path, terminal([]), None, say=lambda *a: None, vulns=vulns)
    if vulns:
        setup.refuse_machine(none, "26.04", vulns)
        s.ready(none)
        assert s.locker(none) == "file"
    else:
        with pytest.raises(SetupError, match="no TPM"):
            setup.refuse_machine(none, "26.04")
        with pytest.raises(SetupError, match="locker"):
            s.ready(none)
        assert s.locker(none) == "linux-tpm"


def test_a_change_that_did_not_work_is_noticed(tmp_path, monkeypatch):
    broken = linux(bwrap="missing")
    s = Setup(tmp_path / "service", terminal(["yes"]), None, say=lambda *a: None, lab={"ubuntu": "26.04"})
    s.probe, s.run = lambda: broken, lambda command: True  # apt said yes; the sandbox still doesn't start
    with pytest.raises(SetupError, match="(?s)isn't ready.*bubblewrap"):
        s.machine()


def test_a_group_the_session_or_service_lacks_asks_for_a_restart(tmp_path, monkeypatch):
    s = Setup(tmp_path, terminal([]), None, say=lambda *a: None)
    with pytest.raises(SetupError, match="reboot"):
        s.ready(linux(linux_tpm="present"))
    monkeypatch.setattr(setup, "manager_has_group", lambda: False)
    with pytest.raises(SetupError, match="reboot"):
        s.ready(linux())


@pytest.mark.parametrize("groups, has", [("4 27 991", True), ("4 27", False)])
def test_the_service_managers_own_groups_decide(tmp_path, monkeypatch, groups, has):
    status = tmp_path / "status"
    status.write_text(f"Name:\tsystemd\nGroups:\t{groups} \n")
    monkeypatch.setattr(setup.grp, "getgrnam", lambda name: SimpleNamespace(gr_gid=991, gr_mem=["matt"]))
    monkeypatch.setattr(setup.os, "getgroups", lambda: [4, 27, 991])
    monkeypatch.setattr(setup.subprocess, "run", lambda c, **kw: subprocess.CompletedProcess(c, 0, "4242\n", ""))
    monkeypatch.setattr(setup, "Path", lambda p: status if p == "/proc/4242/status" else Path(p))
    assert setup.manager_has_group() is has


def test_root_is_refused(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(setup.os, "getuid", lambda: 0)
    assert setup.main(tmp_path / "service") == 1
    assert "not as root" in capsys.readouterr().err and not (tmp_path / "service").exists()


# ---- the service it starts ----

def started(tmp_path, monkeypatch, available=True):
    monkeypatch.setattr(setup.Path, "home", lambda: tmp_path)
    said, ran = [], []
    s = Setup(tmp_path / ".purser" / "service", terminal([]), None, say=said.append)
    s.state.mkdir(parents=True)
    (s.state / "service.json").write_text(json.dumps(
        {"portal": init.tailscale_portal("box.tail1.ts.net", tmp_path)}))
    s.systemctl = lambda *args: ran.append(" ".join(args))
    s.running = lambda: {"locker": {"available": available}, "portal": {"origin": "https://box"}}
    return s, said, ran


def test_the_certificate_renews_itself(tmp_path, monkeypatch):
    s, _, ran = started(tmp_path, monkeypatch)
    s.start()
    assert ran[-1] == "enable --now purser-cert.timer" and "enable --now purser" in ran
    renew = (tmp_path / ".config/systemd/user/purser-cert.service").read_text()
    assert f"--key-file {tmp_path}/.purser/tls/box.tail1.ts.net.key box.tail1.ts.net\n" in renew


def test_a_service_that_cannot_open_the_tpm_is_not_called_ready(tmp_path, monkeypatch):
    s, said, _ = started(tmp_path, monkeypatch, available=False)
    with pytest.raises(SetupError, match="can't use the TPM"):
        s.start()
    assert "Purser is running." not in said


def test_a_failing_check_is_not_a_finished_setup(tmp_path, monkeypatch):
    s, said, _ = started(tmp_path, monkeypatch)
    s.keep(person="matt", settings=setup.RECOMMENDED)
    for step in ("machine", "configure", "start", "clock", "phone", "folder", "mail"):
        setattr(s, step, lambda *a: None)
    report = {"service": "running", "checks": [{"check": "portal key", "status": "fail", "detail": "no match"}],
              "summary": {"ok": 0, "warn": 0, "fail": 1}}
    s.request = lambda op, **args: report
    assert s.go() == 1
    assert any("portal key" in line for line in said) and not any("is set up" in line for line in said)


# ---- a folder ----

def test_a_folder_with_the_accounts_own_files_is_refused(tmp_path):
    home = tmp_path / "home"
    for d in (home / "Documents", home / ".ssh" / "keys"):
        d.mkdir(parents=True)
    setup.shareable(home / "Documents", home)
    for bad in (home, tmp_path, Path("/"), home / ".ssh", home / ".ssh" / "keys", home / "missing"):
        with pytest.raises(ValueError):
            setup.shareable(bad, home)


# ---- the unit files ----

def test_the_unit_runs_this_checkout(tmp_path):
    units.write_service(tmp_path / "units", tmp_path / "bin")
    unit = (tmp_path / "units" / "purser.service").read_text()
    assert f"WorkingDirectory={init.Path(units.GATEWAY)}\n" in unit
    assert "ExecStart=/usr/bin/python3 -m purser.service --state %h/.purser/service\n" in unit
    assert "UMask=0077\nNoNewPrivileges=yes\n" in unit
    command = tmp_path / "bin" / "purser-admin"
    assert os.access(command, os.X_OK) and "purser.admin \"$@\"" in command.read_text()
    assert not list(tmp_path.rglob("*.tmp"))


@pytest.mark.parametrize("path", ["/home/a b/purser/gateway", "/home/%h/gateway", "/x\nExecStart=/bin/sh"])
def test_a_path_systemd_would_misread_is_refused(path):
    with pytest.raises(ValueError, match="path"):
        units.service_unit(Path(path))
