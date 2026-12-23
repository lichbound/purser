"""`purser-admin init` (step 54, D35(2)): the planner, answer checks and interview, in-process.

The process tests (tests/process/test_init_service.py) run it as the operator
does and start the real service from what it writes.
"""

import json
import os

import pytest

from purser import init
from purser.init import Host, InitError

CAPS = {"ops": ["derive", "read", "send"], "max_seconds": 3600, "budgets": {"send": 2}}


def host(**over):
    base = dict(platform="wsl", user="matt", systemd=True, linger=True, tpm_helper=True, linux_tpm="absent",
                tailscale=None, bwrap="ok", python=(3, 12, 3), cryptography=(41, 0))
    return Host(**{**base, **over})


def by_name(items):
    return {i["check"]: i for i in items}


# ---- answers ----

def test_caps_are_never_invented():
    with pytest.raises(InitError, match="never invented"):
        init.check_answers({"locker": "file"}, host())
    with pytest.raises(InitError, match="root_request_caps"):
        init.check_answers({"locker": "file", "root_request_caps": {"ops": ["send"], "max_seconds": 10}}, host())


def test_unknown_answers_are_refused():
    with pytest.raises(InitError, match="only"):
        init.check_answers({"locker": "file", "root_request_caps": CAPS, "smtp_config": "/x"}, host())


def test_the_locker_is_explicit_and_tpm_needs_the_windows_helper():
    with pytest.raises(InitError, match="tpm, linux-tpm or file"):
        init.check_answers({"root_request_caps": CAPS}, host())
    assert init.check_answers({"locker": "tpm", "root_request_caps": CAPS}, host()) == []
    linux = host(platform="linux", tpm_helper=False, linux_tpm="openable")
    with pytest.raises(InitError, match="linux-tpm"):
        init.check_answers({"locker": "tpm", "root_request_caps": CAPS}, linux)
    # Step 59 (D35-C5): plain Linux with an openable TPM uses systemd-creds; without one, file only.
    assert init.check_answers({"locker": "linux-tpm", "root_request_caps": CAPS}, linux) == []
    with pytest.raises(InitError, match="has-tpm2"):
        init.check_answers({"locker": "linux-tpm", "root_request_caps": CAPS},
                           host(platform="linux", tpm_helper=False, linux_tpm="openable", tpm2_stack=False))
    for tpm in ("absent", "present"):
        with pytest.raises(InitError, match="tss group"):
            init.check_answers({"locker": "linux-tpm", "root_request_caps": CAPS},
                               host(platform="linux", tpm_helper=False, linux_tpm=tpm))
    notes = init.check_answers({"locker": "file", "root_request_caps": CAPS}, host(platform="linux", tpm_helper=False))
    assert any("lab backend" in n for n in notes)


@pytest.mark.parametrize("portal, ok", [
    ({"lab": "purser.test"}, True),
    ({"lab": "purser.example.com"}, False),
    ({"lab": "Purser.test"}, False),
    ({"origin": "https://p.ts.net:8755", "cert": "/c", "key": "/k"}, True),
    ({"origin": "https://p.ts.net:8755", "cert": "/c"}, False),
    ({"lab": "purser.test", "cert": "/c"}, False),
    ("purser.test", False),
])
def test_portal_answers(portal, ok):
    answers = {"locker": "file", "root_request_caps": CAPS, "portal": portal}
    if ok:
        init.check_answers(answers, host())
    else:
        with pytest.raises(InitError):
            init.check_answers(answers, host())


def test_remote_host_is_one_of_two():
    with pytest.raises(InitError, match="remote_host"):
        init.check_answers({"locker": "file", "root_request_caps": CAPS, "remote_host": "10.0.0.5"}, host())


# ---- the machine ----

def test_only_read_only_commands_run():
    ran = []
    with pytest.raises(InitError, match="read-only"):
        init.run_read_only(ran, ["sudo", "loginctl", "enable-linger", "matt"])
    with pytest.raises(InitError, match="read-only"):
        init.run_read_only(ran, ["tailscale", "cert", "x"])
    assert ran == []


def test_prerequisites_name_their_fixes():
    items = by_name(init.prerequisites(host(systemd=False, linger=False, bwrap="missing")))
    assert items["systemd"]["status"] == "warn" and "wsl.conf" in items["systemd"]["fix"]
    assert items["linger"]["fix"] == "sudo loginctl enable-linger matt"
    assert items["bubblewrap"]["status"] == "fail" and "bubblewrap" in items["bubblewrap"]["fix"]
    linux = by_name(init.prerequisites(host(platform="linux", tpm_helper=False, linux_tpm="present")))
    assert "only the lab file backend" in linux["locker"]["detail"]
    assert linux["locker"]["fix"] == "sudo usermod -aG tss matt  (then log in again)"
    openable = by_name(init.prerequisites(host(platform="linux", tpm_helper=False, linux_tpm="openable")))
    assert openable["locker"]["status"] == "ok" and "linux-tpm" in openable["locker"]["detail"]
    # Ubuntu 26.04 out of the box: the device opens, but systemd lacks a TPM library (D35-C6).
    service = by_name(init.prerequisites(host(platform="linux", tpm_helper=False, linux_tpm="service")))
    assert service["locker"]["status"] == "ok" and "fix" not in service["locker"]
    partial = by_name(init.prerequisites(host(platform="linux", tpm_helper=False, linux_tpm="openable",
                                              tpm2_stack=False)))
    assert partial["locker"]["status"] == "warn" and "libtss2-rc0t64" in partial["locker"]["fix"]
    old = by_name(init.prerequisites(host(python=(3, 9, 1), cryptography=())))
    assert old["python"]["status"] == "fail" and old["cryptography"]["status"] == "fail"


def test_tailscale_suggests_a_portal_and_the_cert_commands(tmp_path):
    p = init.tailscale_portal("purser.tail1.ts.net", tmp_path)
    assert p["origin"] == "https://purser.tail1.ts.net:8755"
    fixes = init.tailscale_fixes(p, "matt")
    assert any(f.startswith("sudo tailscale cert --cert-file ") and f.endswith(" purser.tail1.ts.net") for f in fixes)


# ---- the interview ----

def scripted(replies):
    asked = []

    def ask(prompt, default):
        asked.append(prompt)
        reply = replies.pop(0)
        return reply if reply != "" else default
    return ask, asked


def test_the_interview_builds_explicit_answers():
    ask, asked = scripted(["", "no", "", "", "", "", "matt", "matt@example.test, @example.org", "", "lab", "", ""])
    answers = init.interview(host(), ask, say=lambda *a: None)
    assert answers == {"locker": "tpm", "remote_host": "127.0.0.1", "remote_port": 8753,
                       "root_request_caps": {**init.SUGGESTED, "envelopes": {"matt": {
                           "recipients": ["matt@example.test", "@example.org"], "endpoints": []}}},
                       "portal": {"lab": "purser.test"}}
    init.check_answers(answers, host())


def test_plain_linux_with_an_openable_tpm_defaults_to_linux_tpm():
    ask, asked = scripted(["", "no", "", "", "", "", "matt", "", "", "", "", ""])
    linux = host(platform="linux", tpm_helper=False, linux_tpm="openable")
    answers = init.interview(linux, ask, say=lambda *a: None)
    assert answers["locker"] == "linux-tpm" and "systemd-creds" in asked[0]


def test_without_a_usable_tpm_the_file_backend_must_be_chosen():
    ask, _ = scripted(["no"])
    with pytest.raises(InitError, match="no Locker"):
        init.interview(host(platform="linux", tpm_helper=False), ask, say=lambda *a: None)


def test_a_tailscale_portal_is_suggested_when_tailscale_runs(tmp_path):
    ts = {"state": "Running", "name": "purser.tail1.ts.net"}
    ask, _ = scripted(["", "", "", "derive,read", "1", "", "", "", "", "", ""])
    answers = init.interview(host(tailscale=ts), ask, say=lambda *a: None, home=tmp_path)
    assert answers["portal"]["origin"] == "https://purser.tail1.ts.net:8755"
    assert answers["root_request_caps"] == {"ops": ["derive", "read"], "max_seconds": 86400, "budgets": {}}


# ---- files ----

def test_a_credential_file_is_checked_by_its_metadata(tmp_path):
    f = tmp_path / "mail.json"
    f.write_text("not json at all")
    f.chmod(0o644)
    assert init.private_file(f)["status"] == "fail"
    f.chmod(0o600)
    assert init.private_file(f)["status"] == "ok"
    assert init.private_file(tmp_path / "missing.json")["status"] == "fail"
    with pytest.raises(ValueError):
        init.private_file(f, vulns={"init_reads_secret_files"})


def test_a_lab_portal_gets_its_certificate_in_the_state_directory(tmp_path):
    config = init.build_config({"locker": "file", "root_request_caps": CAPS, "portal": {"lab": "purser.test"}}, tmp_path)
    assert config["portal"]["origin"] == "https://purser.test:8755"
    assert config["portal"]["cert"] == str(tmp_path / "portal-tls" / "cert.pem")
    assert oct(os.stat(config["portal"]["key"]).st_mode & 0o777) == "0o600"
    assert json.loads(json.dumps(config)) == config


def test_a_file_someone_else_owns_is_refused(tmp_path, monkeypatch):
    f = tmp_path / "mail.json"
    f.write_text("{}")
    f.chmod(0o600)
    monkeypatch.setattr(init.os, "getuid", lambda: f.stat().st_uid + 1)
    assert "someone else" in init.private_file(f)["detail"]


def test_write_never_replaces_a_config_that_appears_meanwhile(tmp_path):
    (tmp_path / "service.json").write_text("theirs")
    with pytest.raises(FileExistsError):
        init.write({"locker": "file"}, tmp_path)
    assert (tmp_path / "service.json").read_text() == "theirs"
    assert not list(tmp_path.glob(".service.json.*"))


def test_a_port_in_use_is_not_free():
    import socket
    with socket.socket() as s:
        s.bind(("0.0.0.0", 0))
        s.listen()
        assert not init.port_free(s.getsockname()[1])
    assert init.port_free(0)
