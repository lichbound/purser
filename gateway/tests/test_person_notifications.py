"""Read-only device notices, independent of browser activity or real Mac APIs."""
import copy
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "device"))
import purser_person as person


class Sink:
    def __init__(self, result="submitted"):
        self.calls, self.result = [], result
    def send(self, *args):
        self.calls.append(args)
        return self.result


class Device:
    def __init__(self):
        self.value = {"pending": [{"approval": "one", "op": "SECRET: malicious content"}], "recoveries": []}
    def notice_snapshot(self, **kwargs):
        if isinstance(self.value, Exception): raise self.value
        return copy.deepcopy(self.value)


@pytest.mark.parametrize("vulnerable", [False, True])
def test_notices_never_publish_request_contents(tmp_path, capsys, vulnerable):
    device, sink = Device(), Sink()
    monitor = person.NoticeMonitor(device, sink, vulns=["notice_private"] if vulnerable else [])
    assert monitor.step()
    assert ("SECRET" in str(sink.calls)) is vulnerable
    assert "SECRET" not in capsys.readouterr().out + str(monitor.status())


@pytest.mark.parametrize("vulnerable", [False, True])
def test_script_arguments_stay_data_even_with_quotes_and_shell_text(monkeypatch, vulnerable):
    monkeypatch.setattr(person.sys, "platform", "darwin")
    commands = []
    def run(command, **options):
        commands.append((command, options))
        return SimpleNamespace(returncode=0)
    monkeypatch.setattr(person.subprocess, "run", run)
    attack = '\\" & (do shell script "touch /tmp/never-created") & " $(echo secret)'
    sink = person.MacNotices(["notice_script_data"] if vulnerable else [])
    assert sink.send("Purser", attack) == "submitted"
    command, options = commands[0]
    assert (attack in command[2]) is vulnerable
    if not vulnerable:
        assert command == ["/usr/bin/osascript", "-e", person.NOTICE_SCRIPT, "Purser", attack]
    assert options["shell"] is False and options["timeout"] == 5
    assert options["stdin"] == options["stderr"] == options["stdout"] == subprocess.DEVNULL


@pytest.mark.parametrize("vulnerable", [False, True])
def test_same_pending_set_does_not_repeat_each_poll(vulnerable):
    sink, device = Sink(), Device()
    monitor = person.NoticeMonitor(device, sink, vulns=["notice_repeat"] if vulnerable else [])
    monitor.step(); monitor.step()
    assert len(sink.calls) == (2 if vulnerable else 1)
    device.value["pending"].append({"approval": "two"})
    monitor.step()
    assert len(sink.calls) == (3 if vulnerable else 2)


@pytest.mark.parametrize("vulnerable", [False, True])
def test_failed_native_submission_is_not_acknowledged_and_retries_are_bounded(vulnerable):
    sink, device, now = Sink("failed"), Device(), [0]
    monitor = person.NoticeMonitor(device, sink, now=lambda: now[0],
                                   vulns=["notice_ack_failure"] if vulnerable else [])
    monitor.step(); monitor.step()
    assert len(sink.calls) == 1
    assert monitor.status()["delivery"] == "failed"
    now[0] = 30
    sink.result = "submitted"
    monitor.step()
    assert len(sink.calls) == (1 if vulnerable else 2)


@pytest.mark.parametrize("vulnerable", [False, True])
def test_recovery_is_loud_without_any_pending_approval_and_again_on_restart(capsys, vulnerable):
    sink, device = Sink(), Device()
    device.value = {"pending": [], "recoveries": [{"recovery": "recovery-secret", "ready_in": 100}]}
    flags = ["notice_ignore_recovery"] if vulnerable else []
    monitor = person.NoticeMonitor(device, sink, vulns=flags)
    monitor.step(); monitor.step()
    assert len(sink.calls) == (0 if vulnerable else 1)
    assert ("RECOVERY WAITING" in monitor.status()["message"]) is not vulnerable
    assert "recovery-secret" not in capsys.readouterr().out + str(sink.calls)
    person.NoticeMonitor(device, sink, vulns=flags).step()
    assert len(sink.calls) == (0 if vulnerable else 2)


def test_connection_failure_keeps_last_counts_marks_them_stale_and_recovers(capsys):
    sink, device = Sink(), Device()
    monitor = person.NoticeMonitor(device, sink)
    monitor.step()
    device.value = RuntimeError("SECRET transport details")
    assert not monitor.step()
    assert monitor.status()["stale"] and monitor.status()["pending"] == 1
    assert "SECRET" not in capsys.readouterr().out + str(monitor.status())
    device.value = {"pending": [], "recoveries": []}
    monitor.step()
    assert not monitor.status()["stale"] and monitor.status()["pending"] == 0


@pytest.mark.parametrize("result", ["error", "timeout", 1, 0])
def test_native_failure_is_visible_and_submitted_is_not_proof_of_delivery(monkeypatch, result):
    monkeypatch.setattr(person.sys, "platform", "darwin")
    def run(*args, **kwargs):
        if result == "error": raise OSError("SECRET OS detail")
        if result == "timeout": raise subprocess.TimeoutExpired("SECRET", 5)
        return SimpleNamespace(returncode=result)
    monkeypatch.setattr(person.subprocess, "run", run)
    assert person.MacNotices().send(*person.PENDING_NOTICE) == ("submitted" if result == 0 else "failed")


def test_non_mac_never_starts_a_native_program(monkeypatch):
    monkeypatch.setattr(person.sys, "platform", "linux")
    monkeypatch.setattr(person.subprocess, "run", lambda *a, **kw: pytest.fail("native call"))
    assert person.MacNotices().send(*person.PENDING_NOTICE) == "unsupported"


def test_background_loop_runs_without_browser_and_can_stop():
    import threading
    device, sink = Device(), Sink()
    notified = threading.Event()
    original = sink.send
    def send(*args):
        result = original(*args)
        notified.set()
        return result
    sink.send = send
    monitor = person.NoticeMonitor(device, sink)
    thread = monitor.start()
    try:
        assert notified.wait(3)
    finally:
        monitor.stopping.set()
        thread.join(3)
    assert not thread.is_alive() and len(sink.calls) == 1


def test_one_pass_iterable_preserves_requested_controls():
    monitor = person.NoticeMonitor(Device(), vulns=iter(["notice_private"]))
    assert monitor.vulns == monitor.sink.vulns == {"notice_private"}


def test_notify_test_command_reads_no_saved_identity(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(person, "STATE", tmp_path / "does-not-exist")
    monkeypatch.setattr(person.sys, "argv", ["purser_person.py", "notify-test"])
    monkeypatch.setattr(person.sys, "platform", "linux")
    person.main()
    assert "unsupported" in capsys.readouterr().out


class Gateway:
    def __init__(self):
        self.calls = []
        self.failed = None
        self.recoveries = []
    def call(self, op, handle=None):
        self.calls.append(op)
        if op == self.failed:
            return {"ok": False, "error": {"reason": "SECRET failure"}}
        values = {"device.list": {"devices": [], "recoveries": self.recoveries},
                  "hello": {"features": ["root_requests", "account_changes"]},
                  "root.mine": {"grants": [{"handle": "SECRET handle"}]},
                  "approval.pending": {"pending": [{"approval": "effect-id"}]},
                  "root.pending": {"pending": [{"request": "root-id"}]},
                  "account.pending": {"pending": [{"request": "account-id"}]}}
        return {"ok": True, "result": values[op]}


@pytest.mark.parametrize("vulnerable", [False, True])
def test_partial_failure_never_becomes_an_empty_successful_poll(vulnerable):
    device = person.Device({"peer": "matt"})
    device.gateway = Gateway()
    monitor = person.NoticeMonitor(device, Sink(), vulns=["notice_partial"] if vulnerable else [])
    monitor.step()
    assert monitor.status()["pending"] == 3
    device.gateway.failed = "root.pending"
    monitor.step()
    assert monitor.status()["stale"] is not vulnerable
    assert monitor.status()["pending"] == (2 if vulnerable else 3)
    assert monitor.seen == ({"effect-id", "account-id"} if vulnerable else {"effect-id", "root-id", "account-id"})


def test_recovery_warning_survives_dead_grant_and_all_poll_calls_are_read_only():
    device, sink = person.Device({"peer": "matt"}), Sink()
    device.gateway = Gateway()
    device.gateway.failed = "approval.pending"
    device.gateway.recoveries = [{"recovery": "rid"}]
    monitor = person.NoticeMonitor(device, sink)
    monitor.step()
    assert monitor.status()["stale"] and monitor.status()["recoveries"] == 1
    assert sink.calls == [person.RECOVERY_NOTICE]
    assert set(device.gateway.calls) <= {"device.list", "hello", "root.mine", "approval.pending",
                                       "root.pending", "account.pending"}
    device.gateway.failed = "device.list"
    monitor.step()
    assert monitor.status()["stale"] and "RECOVERY WAITING" in monitor.status()["message"]


def test_saved_roots_stay_when_the_gateway_refuses_to_list_them():
    gateway = person.Gateway.__new__(person.Gateway)
    gateway.state = {"handles": [{"handle": "saved"}]}
    gateway.call = lambda op, handle=None, **args: {"ok": False, "error": {"code": "denied", "reason": "x"}}
    assert gateway.refresh_handles() == [{"handle": "saved"}] and gateway.handle == "saved"
    gateway.call = lambda op, handle=None, **args: {"ok": True, "result": {"grants": []}}
    assert gateway.refresh_handles() == [] == gateway.state["handles"]


def test_browser_warning_is_outside_review_text_and_uses_its_own_timer():
    page = person.PAGE
    assert page.index('id="notice"') < page.index('id="view"')
    assert "noticeStatus(); setInterval(noticeStatus, 4000);" in page
    assert "banner.textContent = r.message" in page


@pytest.mark.parametrize("vulnerable", [False, True])
def test_permanently_dead_legacy_handles_do_not_flood_denial_logs(vulnerable):
    device, sink = person.Device({"peer": "matt", "handles": [{"handle": "old"}]}), Sink()
    calls = []
    class Dead:
        def call(self, op, handle=None):
            calls.append(op)
            if op == "device.list": return {"ok": True, "result": {"devices": [], "recoveries": []}}
            if op == "hello": return {"ok": True, "result": {"features": []}}
            assert op == "approval.pending"
            return {"ok": False, "error": {"code": "denied", "reason": "expired"}}
    device.gateway = Dead()
    monitor = person.NoticeMonitor(device, sink, vulns=["notice_keep_dead_handles"] if vulnerable else [])
    monitor.step(); monitor.step()
    assert calls.count("approval.pending") == (2 if vulnerable else 1)
    assert not monitor.status()["stale"] and sink.calls == []
