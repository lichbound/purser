"""`bosun golden` (D34, D35(7), D34-C1), up to what can run without a VM.

The install itself (systemd, the TPM, Tailscale, a phone) is the VM run's evidence.
Here, the stages after it run against a real signed-mode service: the person's
paired helper stands in for the phone, approving whatever waits each time the
path pauses, and the hermetic mailbox runs in-process. Outcomes come from the
mailbox's own log and the gateway's views. The earlier stages are checked with
a fake process runner.
"""

import base64
import imaplib
import json
import re
import smtplib
import socket
import ssl
import subprocess
import sys
from types import SimpleNamespace

import pytest

from bosun import golden
from bosun.channel import read_bundle, secret_file
from bosun.golden_sink import Sink, init, messages
from person_device import Person
from service_fixture import Service
from test_bosun_signed import CAPS

INBOX = "accountant@example.test"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ---- the hermetic mailbox -------------------------------------------------------------------

@pytest.fixture
def sink(tmp_path):
    config = json.loads(init(tmp_path / "sink", free_port(), free_port()).read_text())
    running = Sink(tmp_path / "sink").start()
    yield tmp_path / "sink", config
    running.close()


def test_the_sink_keeps_what_it_is_sent_and_finds_it_over_imap(sink):
    directory, cfg = sink
    context = ssl.create_default_context(cafile=cfg["ca_file"])
    raw = b"From: golden@bosun-sink.test\r\nTo: you@example.test\r\nSubject: hi\r\nMessage-ID: <m1@x.test>\r\n\r\nbody\r\n"
    with smtplib.SMTP(cfg["host"], cfg["port"], timeout=5) as smtp:
        smtp.starttls(context=context)
        with pytest.raises(smtplib.SMTPAuthenticationError):
            smtp.login(cfg["username"], "wrong")
        smtp.login(cfg["username"], cfg["password"])
        smtp.sendmail(cfg["from"], ["you@example.test"], raw)
    [kept] = messages(directory)
    assert kept["to"] == ["you@example.test"] and kept["subject"] == "hi" and kept["message_id"] == "<m1@x.test>"
    imap = imaplib.IMAP4_SSL(cfg["imap_host"], cfg["imap_port"], ssl_context=context)
    imap.login(cfg["username"], cfg["password"])
    assert imap.select('"INBOX"', readonly=True)[0] == "OK"
    code, data = imap.uid("SEARCH", "HEADER", "Message-ID", '"<m1@x.test>"')
    assert code == "OK" and data[0] == b"1"
    code, parts = imap.uid("FETCH", "1", "(BODY.PEEK[])")
    assert code == "OK" and b"body" in parts[0][1]
    imap.logout()


def test_the_sink_refuses_mail_before_tls_and_login(sink):
    _, cfg = sink
    with smtplib.SMTP(cfg["host"], cfg["port"], timeout=5) as smtp:
        smtp.ehlo()
        assert smtp.mail(cfg["from"])[0] == 530
    imap = imaplib.IMAP4_SSL(cfg["imap_host"], cfg["imap_port"],
                             ssl_context=ssl.create_default_context(cafile=cfg["ca_file"]))
    with pytest.raises(imaplib.IMAP4.error):
        imap.login(cfg["username"], "wrong")


def test_the_sink_remembers_its_mailbox_across_a_restart(tmp_path):
    config = json.loads(init(tmp_path / "s", free_port(), free_port()).read_text())
    first = Sink(tmp_path / "s").start()
    first.keep(["you@example.test"], b"Message-ID: <a@b.test>\r\nSubject: s\r\n\r\nx\r\n")
    first.close()
    second = Sink(tmp_path / "s")
    try:
        assert len(second.kept) == 1 and len(messages(tmp_path / "s")) == 1
        assert (tmp_path / "s" / "config.json").stat().st_mode & 0o077 == 0
        assert (tmp_path / "s" / "key.pem").stat().st_mode & 0o077 == 0
        assert config["host"] == "127.0.0.1"
    finally:
        for server in second.servers:
            server.server_close()


# ---- the stages before the install, with a fake process runner -----------------------------

class Runner:
    """Answers each command as the machine would; records what was run."""

    def __init__(self, **answers):
        self.answers, self.ran = answers, []

    def __call__(self, command, **kwargs):
        self.ran.append(command)
        key = command[0] if command[0] != "git" else command[3]
        out = self.answers.get(key, (0, ""))
        return SimpleNamespace(returncode=out[0], stdout=out[1], stderr="")


def path(tmp_path, runner, **kw):
    options = dict(person="matt", inbox=INBOX, home=tmp_path, state=tmp_path / "state", run=runner,
                   say=lambda *a: None, sleep=lambda s: None, wait=0)
    options.update(kw)
    return golden.Golden(**options)


GOOD = dict(loginctl=(0, "Linger=yes\n"), tailscale=(0, json.dumps({"Self": {"DNSName": "vm.tail1.ts.net."}})))


def test_preflight_names_every_missing_prerequisite_with_its_command(tmp_path, monkeypatch):
    monkeypatch.setattr(golden, "_openable", lambda p: False)
    monkeypatch.setattr(golden.shutil, "which", lambda name: None)
    runner = Runner(loginctl=(0, "Linger=no\n"))
    with pytest.raises(golden.Stop) as stop:
        path(tmp_path, runner).preflight()
    text = str(stop.value) + "\n".join(stop.value.commands)
    for needed in ("tss", "tailscale up", "enable-linger", "bubblewrap"):
        assert needed in text
    assert not any("sudo" == c[0] for c in runner.ran)  # it prints sudo commands, never runs them
    assert not (tmp_path / ".bosun" / "golden" / "progress.json").exists()


def test_preflight_records_the_tailscale_name(tmp_path, monkeypatch):
    monkeypatch.setattr(golden, "_openable", lambda p: True)
    monkeypatch.setattr(golden.shutil, "which", lambda name: "/usr/bin/" + name)
    g = path(tmp_path, Runner(**GOOD))
    g.preflight()
    assert g.progress["done"]["preflight"]["portal"] == "vm.tail1.ts.net"
    answers = g.answers()
    assert answers["locker"] == "linux-tpm" and answers["remote_host"] == "127.0.0.1"
    assert answers["portal"]["origin"] == "https://vm.tail1.ts.net:8755"
    assert answers["root_request_caps"]["envelopes"] == {
        "matt": {"recipients": sorted([INBOX, golden.APPROVAL_REQUIRED])}}


def test_lab_preflight_needs_no_tpm_or_tailscale_and_says_so(tmp_path, monkeypatch):
    monkeypatch.setattr(golden, "_openable", lambda p: False)
    monkeypatch.setattr(golden.shutil, "which", lambda name: "/usr/bin/" + name if name == "bwrap" else None)
    said = []
    g = path(tmp_path, Runner(loginctl=(0, "Linger=yes\n")), lab=True, model="gemini-2.5-flash", say=said.append)
    g.preflight()
    assert any("rehearsal" in s for s in said)
    answers = g.answers()
    assert answers["locker"] == "file" and answers["portal"] == {"lab": golden.LAB_PORTAL}
    assert answers["root_request_caps"]["envelopes"]["matt"]["endpoints"] == [
        f"POST {golden.GEMINI_ORIGIN}/v1beta/models/gemini-2.5-flash:generateContent"]


def test_install_refuses_state_it_didnt_write(tmp_path):
    (tmp_path / "state").mkdir()
    (tmp_path / "state" / "service.json").write_text("{}")
    g = path(tmp_path, Runner())
    g.progress["done"]["preflight"] = {"portal": None}
    with pytest.raises(golden.Stop, match="fresh install"):
        g.install()


def test_a_failed_install_stops_without_marking_anything(tmp_path):
    runner = Runner(sh=(1, ""))
    g = path(tmp_path, runner, lab=True)
    g.progress["done"]["preflight"] = {"portal": None}
    with pytest.raises(golden.Stop, match="printed above"):
        g.install()
    assert ["sh", str(golden.GATEWAY / "service" / "install.sh")] in runner.ran
    assert not g.done("install")
    answers = read_bundle(tmp_path / ".bosun" / "golden" / "init-answers.json")
    assert answers["locker"] == "file"


def test_the_init_answers_are_plain_json_that_purser_init_takes(tmp_path):
    """Purser reads this file, so it carries no Bosun state envelope (`schema`); the VM run caught that."""
    g = path(tmp_path, Runner(sh=(1, "")), lab=True)
    g.progress["done"]["preflight"] = {"portal": None}
    with pytest.raises(golden.Stop):
        g.install()
    path_ = tmp_path / ".bosun" / "golden" / "init-answers.json"
    assert path_.stat().st_mode & 0o777 == 0o600
    answers = json.loads(path_.read_text())
    assert answers == g.answers()
    # The gateway's own list of what `init` takes, asked in a separate process (Bosun imports no Purser code).
    keys = subprocess.run([sys.executable, "-c", "from purser.init import ANSWER_KEYS; print(sorted(ANSWER_KEYS))"],
                          cwd=golden.GATEWAY, capture_output=True, text=True, check=True).stdout
    assert set(answers) <= set(json.loads(keys.replace("'", '"')))


def test_the_real_run_waits_for_the_hermetic_one(tmp_path):
    with pytest.raises(golden.Stop, match="hermetic golden path first"):
        path(tmp_path, Runner(), real=True, mail_config=tmp_path / "mail.json").go()
    with pytest.raises(ValueError, match="mail-config"):
        path(tmp_path, Runner(), real=True)


def test_the_real_run_never_opens_the_mail_configuration(tmp_path):
    secret = tmp_path / "icloud.json"
    secret.write_text("not json, and never read")
    secret.chmod(0o000)
    g = path(tmp_path, Runner(), real=True, mail_config=secret)
    assert g.mail_config == secret  # only the path, handed to purser-admin


# ---- after the install: a real signed-mode service, the helper as the phone -----------------

class GoldenService(Service):
    def __init__(self, directory):
        state = directory / "service"
        state.mkdir(parents=True, mode=0o700)
        caps = {**CAPS, "envelopes": {"test-person": {"recipients": sorted([INBOX, golden.APPROVAL_REQUIRED]),
                                                      "endpoints": []}}}
        (state / "service.json").write_text(json.dumps({"locker": "file", "root_request_caps": caps,
                                                        "settle_seconds": 0}))
        (state / "service.json").chmod(0o600)
        super().__init__(directory)

    def start(self):
        # No legacy service mail: the only mail account is the one the golden path imports.
        self.provider.config.unlink(missing_ok=True)
        return super().start()


@pytest.fixture
def installed(tmp_path, monkeypatch):
    service = GoldenService(tmp_path)
    mailbox = None
    try:
        person = Person(service)
        approvals = []

        def phone(seconds):  # each pause: the person approves whatever waits
            for request in person.pending():
                approvals.append(request)
                assert person.decide(request)["ok"]

        home = tmp_path / "home"
        g = golden.Golden(person="test-person", inbox=INBOX, home=home, state=service.state, sleep=phone,
                          say=print, wait=240)
        g.progress["done"].update(preflight={"portal": None}, install={})
        cfg = json.loads(init(g.directory / "sink", free_port(), free_port()).read_text())
        mailbox = Sink(g.directory / "sink").start()

        def sink_stage():  # the user unit is the VM's; here the mailbox runs in-process
            g.save("sink", config=str(g.directory / "sink" / "config.json"))
        monkeypatch.setattr(g, "sink", sink_stage)
        invitation = json.dumps(person.invite("bosun-hermetic"))
        answers = iter([invitation, ""])
        g.ask = lambda prompt: next(answers)
        yield SimpleNamespace(service=service, person=person, golden=g, approvals=approvals, sink=cfg)
    finally:
        if mailbox:
            mailbox.close()
        service.close()


def test_the_hermetic_path_after_install_reaches_the_mailbox(installed):
    g, service = installed.golden, installed.service
    g.go()
    # The mailbox's own log: the report reached the inbox, once.
    delivered = [m for m in messages(g.directory / "sink") if INBOX in m["to"]]
    assert len(delivered) == 1 and delivered[0]["subject"]
    # The gateway's views: the person holds every root; the mail account is the person's, approved
    # on their device; the mail effect was accepted with the person's approval.
    roots = service.admin("root", "list")["roots"]
    assert roots and {r["holder"] for r in roots} == {"test-person"}
    accounts = service.admin("account", "list")["accounts"]
    assert [a["name"] for a in accounts if a["kind"] == "mail"] == ["test-person/golden-sink"]
    mail = [e for e in service.admin("effects")["effects"] if e.get("op") == "mail.send"]
    assert [e["status"] for e in mail] == ["accepted"] and mail[0]["mail"]["to"] == [INBOX]
    assert any(a.startswith("account-") for a in installed.approvals)  # the mail account
    assert len(installed.approvals) >= 3  # the account, Bosun's scope, the email
    evidence = read_bundle(g.directory / "evidence-hermetic.json")
    assert evidence["problems"] == [] and len(evidence["mailbox"]) == 1
    # Resumable: a second run skips everything and sends nothing more.
    g.go()
    assert len([m for m in messages(g.directory / "sink") if INBOX in m["to"]]) == 1


def test_an_unapproved_scope_stops_and_resumes(installed):
    g = installed.golden
    phone = g.sleep
    g.wait, g.sleep = 0, lambda s: None
    with pytest.raises(golden.Stop, match="approve|Approve|waiting|Waiting"):
        g.go()
    assert g.done("mail") is False or g.done("setup") is False
    g.wait, g.sleep = 240, phone
    g.go()
    assert g.done("evidence")


def test_the_rehearsal_restores_and_bosun_asks_again(installed):
    # The upgrade itself needs release tags on a real checkout (the VM's); here: two more
    # reports around a snapshot and restore through the fence (D35-C3).
    g, service = installed.golden, installed.service
    g.go()
    g.service_control = lambda action: service.stop() if action == "stop" else service.start()
    g.rehearse()
    evidence = read_bundle(g.directory / "evidence-rehearsal.json")
    assert evidence["problems"] == [] and evidence["revived"] == [] and evidence["fresh_roots"]
    assert evidence["accepted_mail"] == 3
    assert len([m for m in messages(g.directory / "sink") if INBOX in m["to"]]) == 3
    roots = {r["grant"]: r["status"] for r in service.admin("root", "list")["roots"]}
    assert all(roots[r] != "active" for r in evidence["roots_before_restore"])
    assert list(service.state.parent.glob("service.before-restore-*"))  # the replaced state, kept whole


def test_rehearsal_waits_for_the_hermetic_path(tmp_path):
    with pytest.raises(golden.Stop, match="after the hermetic"):
        path(tmp_path, Runner()).rehearse()


# ---- the evidence and the person-facing checks, with a stand-in operator CLI ----------------

class Admin:
    def __init__(self, **views):
        self.views, self.calls = views, []

    def __call__(self, *arguments, interactive=False, check=True):
        self.calls.append(tuple(map(str, arguments)))
        return self.views.get(" ".join(map(str, arguments[:2])), self.views.get(str(arguments[0]), {}))


def evidence_path(tmp_path, admin, mailbox=()):
    g = path(tmp_path, Runner())
    g.admin = admin
    g.progress["done"]["hermetic:report"] = {"run": "golden-000001", "directory": "x"}
    sink_dir = g.directory / "sink"
    sink_dir.mkdir(parents=True)
    for m in mailbox:
        Sink.keep(SimpleNamespace(directory=sink_dir, kept=[], lock=__import__("threading").Lock()), *m)
    return g


ACCEPTED = {"op": "mail.send", "status": "accepted", "mail": {"to": [INBOX]}}
DELIVERED = ([INBOX], b"Message-ID: <r@x.test>\r\nSubject: Bosun report\r\n\r\nx\r\n")


@pytest.mark.parametrize("views, mailbox, problem", [
    (dict(effects={"effects": [ACCEPTED]}, root={"roots": [{"grant": "g-1", "holder": "operator"}]}),
     [DELIVERED], "someone other than the person"),
    (dict(effects={"effects": [{**ACCEPTED, "status": "uncertain"}]},
          root={"roots": [{"grant": "g-1", "holder": "matt"}]}), [DELIVERED], "no accepted mail"),
    (dict(effects={"effects": [ACCEPTED]}, root={"roots": [{"grant": "g-1", "holder": "matt"}]}), [],
     "received nothing"),
    (dict(effects={"effects": [ACCEPTED]}, root={"roots": [{"grant": "g-1", "holder": "matt"}]}),
     [(["someone-else@example.test"], DELIVERED[1])], "received nothing"),
], ids=["operator-root", "no-accepted-mail", "empty-mailbox", "mail-for-someone-else"])
def test_evidence_that_doesnt_hold_stops_the_path(tmp_path, views, mailbox, problem):
    g = evidence_path(tmp_path, Admin(**views), mailbox)
    with pytest.raises(golden.Stop, match=problem):
        g.evidence()
    assert not g.done("evidence")
    assert problem.split()[0] in " ".join(read_bundle(g.directory / "evidence-hermetic.json")["problems"])


def test_evidence_that_holds(tmp_path):
    g = evidence_path(tmp_path, Admin(effects={"effects": [ACCEPTED]},
                                      root={"roots": [{"grant": "g-1", "holder": "matt"}]}), [DELIVERED])
    g.evidence()
    assert g.done("evidence")


@pytest.mark.parametrize("roots, accepted, problem", [
    ([{"grant": "g-old", "status": "active"}, {"grant": "g-new", "status": "active"}], 3, "active again"),
    ([{"grant": "g-old", "status": "revoked"}], 3, "no root approved"),
    ([{"grant": "g-old", "status": "revoked"}, {"grant": "g-new", "status": "active"}], 2, "not 3"),
], ids=["revived", "no-fresh-root", "missing-email"])
def test_rehearsal_evidence_that_doesnt_hold_stops(tmp_path, roots, accepted, problem):
    g = path(tmp_path, Runner())
    g.admin = Admin(root={"roots": roots}, effects={"effects": [ACCEPTED] * accepted})
    g.progress["done"].update({"rehearse:restore": {"roots_before": ["g-old"]},
                               **{k: {"run": k} for k in ("hermetic:report", "rehearse:report-2",
                                                          "rehearse:report-3")}})
    with pytest.raises(golden.Stop, match=problem):
        g.rehearsal_evidence()


def test_the_real_mail_account_replaces_the_hermetic_one(tmp_path):
    secret = tmp_path / "icloud.json"
    g = path(tmp_path, Runner(), real=True, mail_config=secret)
    listed = [{"name": "matt/golden-sink", "kind": "mail", "owner": "matt", "status": "available"}]
    admin = Admin(**{"account list": {"accounts": listed}})

    def approve_after_import(*arguments, **kw):
        result = admin(*arguments, **kw)
        if arguments[:2] == ("account", "revoke"):
            listed.clear()
        if arguments[:2] == ("account", "import-mail"):
            listed.append({"name": "matt/icloud-mail", "kind": "mail", "owner": "matt", "status": "available"})
        return result
    g.admin = approve_after_import
    g.mail()
    order = [c[:2] for c in admin.calls if c[0] == "account" and c[1] != "list"]
    assert order == [("account", "revoke"), ("account", "import-mail")]
    imported = next(c for c in admin.calls if c[:2] == ("account", "import-mail"))
    assert str(secret) in imported and "icloud-mail" in imported
    assert g.progress["done"]["real:mail"]["account"] == "matt/icloud-mail"


@pytest.mark.parametrize("wrong, problem", [
    ("group", "Other users can open"), ("others", "Other users can open"),
    ("missing", "isn't there"), ("directory", "isn't a regular file"), ("owner", "belongs to another user")])
def test_a_mail_config_purser_would_refuse_stops_the_real_run_first(tmp_path, monkeypatch, wrong, problem):
    secret = tmp_path / "my mail.json"
    if wrong == "directory":
        secret.mkdir(mode=0o700)
    elif wrong != "missing":
        secret.write_text("{}")
        secret.chmod({"group": 0o640, "others": 0o604}.get(wrong, 0o600))
    if wrong == "owner":
        monkeypatch.setattr(golden.os, "getuid", lambda: secret.stat().st_uid + 1)
    said = []
    g = path(tmp_path, Runner(), real=True, mail_config=secret, say=said.append)
    g.admin = Admin()
    # As after the hermetic run, which already did the preflight stage.
    g.progress["done"].update(preflight={"portal": None}, install={}, **{"hermetic:evidence": {}})
    with pytest.raises(golden.Stop, match=problem) as stop:
        g.go()
    assert g.admin.calls == [] and said == []  # the hermetic mail account is still there
    if wrong in ("group", "others"):
        assert stop.value.commands == [f"chmod 600 '{secret}'"]


def test_a_private_mail_config_is_never_opened(tmp_path):
    secret = tmp_path / "icloud.json"
    secret.write_text("{}")
    secret.chmod(0o000)  # opening it would fail; looking at its mode doesn't
    path(tmp_path, Runner(), real=True, mail_config=secret).mail_file()


def test_an_invitation_for_another_gateway_is_refused(tmp_path):
    g = path(tmp_path, Runner())
    g.admin = Admin(status={"certificate_sha256": "a" * 64})
    lines = iter([json.dumps({"code": "c", "certificate_sha256": "b" * 64}), ""])
    g.ask = lambda prompt: next(lines)
    with pytest.raises(golden.Stop, match="another gateway"):
        g.connect()
    assert not (g.directory / "invitation-hermetic.json").exists()


def test_each_mode_names_its_reports_apart(tmp_path, monkeypatch):
    """The VM run: the real coordinator's first report reused `golden-000001`, so its workers'
    peer names were the hermetic run's, and the gateway refused them (`name_taken`)."""
    from bosun import schedule
    names = []

    def tick(config, runs, name, **kwargs):
        names.append(name)
        return {"run": f"{name}-000001", "directory": str(runs / f"{name}-000001"), "state": "complete"}

    monkeypatch.setattr(schedule, "tick", tick)
    g = path(tmp_path, Runner())
    for mode in ("hermetic", "real"):
        g.progress["done"][f"{mode}:setup"] = {"config": str(tmp_path / mode / "coordinator.json")}
        g._report(mode)
    assert len(set(names)) == 2 and names[0] == "golden"
    assert all(re.fullmatch(r"[A-Za-z0-9_-]{1,24}", n) for n in names)  # tick's own rule


def model_call(run, url=None, status="accepted"):
    """A typed Gemini call as the gateway's `effects` view shows it (the VM run's real record)."""
    url = url or f"{golden.GEMINI_ORIGIN}/v1beta/models/gemini-3.5-flash-lite:generateContent"
    return {"idem": f"{run}:analyst_a:1:write:model:1", "kind": "send", "op": "send", "status": status,
            "http": {"method": "POST", "url": url}}


def real_evidence_path(tmp_path, effects):
    g = evidence_path(tmp_path, Admin(effects={"effects": effects},
                                      root={"roots": [{"grant": "g-1", "holder": "matt"}]}))
    g.real, g.mode, g.model = True, "real", "gemini-3.5-flash-lite"
    g.progress["done"]["real:report"] = {"run": "golden-real-000003", "directory": "x"}
    return g


def test_real_evidence_counts_this_runs_model_calls(tmp_path):
    """The VM run reported 0 model calls after four accepted ones: it looked for the wrong `op`."""
    g = real_evidence_path(tmp_path, [ACCEPTED, model_call("golden-real-000003"), model_call("golden-real-000003"),
                                      model_call("golden-real-000003", status="uncertain"),
                                      model_call("golden-real-000002"),
                                      model_call("golden-000001")])
    g.evidence()
    assert read_bundle(g.directory / "evidence-real.json")["model_calls"] == 2


@pytest.mark.parametrize("effects", [
    [ACCEPTED],
    [ACCEPTED, model_call("golden-real-000002")],  # an earlier run's call
    [ACCEPTED, model_call("golden-real-000003", url="https://api.example.test/v1beta/models/x:generateContent")],
], ids=["none", "another-run", "another-origin"])
def test_real_evidence_without_a_model_call_stops(tmp_path, effects):
    g = real_evidence_path(tmp_path, effects)
    with pytest.raises(golden.Stop, match="no accepted model call"):
        g.evidence()
