"""Service integration: effects observed through admin views and SMTP logs."""

import importlib.util
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from bosun.channel import read_bundle, secret_file
from bosun.client import ReplyLost, receive, transmit
from bosun.install_timer import units
from bosun.ledger import Ledger
from bosun.schedule import exclusive, tick
from bosun.service_easy import require_reachable
from bosun.service_run import configuration, execute
from bosun.service_setup import setup as enroll_service
from service_fixture import ORCH, Service


@pytest.fixture
def service(tmp_path):
    instance = Service(tmp_path)
    try:
        yield instance
    finally:
        instance.close()


class Interrupted(BaseException):
    pass


def crash_after_publication(point, row):
    if point == "reply" and row["method"] == "compute":
        raise Interrupted()


def test_service_enrollment_and_four_confined_workers(service, monkeypatch):
    config_path = service.enroll()
    config = configuration(config_path)
    assert config["peer"] == "bosun-coordinator"
    assert config_path.stat().st_mode & 0o077 == 0
    assert config_path.parent.stat().st_mode & 0o077 == 0
    from bosun import service_run
    original = service_run.launch_workers
    seen = []

    def checked(*args, **kwargs):
        workers = original(*args, **kwargs)
        for role, worker in workers.items():
            command = Path(f"/proc/{worker.process.pid}/cmdline").read_bytes()
            # bwrap's monitor stays outside; observe its actual Python descendant.
            from test_bosun_confine import descendants
            pid = next(p for p in descendants(worker.process.pid)
                       if Path(f"/proc/{p}/cmdline").read_bytes().split(b"\0")[0] == os.fsencode(sys.executable))
            assert os.readlink(f"/proc/{pid}/ns/net") != os.readlink("/proc/self/ns/net")
            assert not Path(f"/proc/{pid}/root{service.state}").exists()
            assert b"operator.sock" not in command
            seen.append(role)
        return workers

    monkeypatch.setattr(service_run, "launch_workers", checked)
    result = tick(config_path, service.directory / "runs", "weekly")
    assert result["state"] == "complete" and not result["reserved"]
    assert sorted(seen) == ["analyst_a", "analyst_b", "assembler", "sender"]
    assert len(service.provider.submissions) == 1
    assert len(service.provider.smtp_log.read_text().splitlines()) == 1
    assert (service.state / "store/objects/bosun-report/2.data").read_bytes() == b"# Analyst A\nFIRST INPUT\n# Analyst B\nSECOND INPUT"
    effects = service.effects()
    assert len([e for e in effects if e["status"] == "published"]) == 3
    assert len([e for e in effects if e["kind"] == "mail" and e["status"] == "accepted"]) == 1
    grants = service.admin("grants")["grants"]
    assert all(g["status"] == "revoked" for g in grants if g["holder"].startswith("weekly-") and g["ops"])
    metrics = read_bundle(Path(result["directory"]) / "controller/metrics.json")
    assert metrics["schema"] == 1 and metrics["available"]
    assert metrics["metrics"]["runs"][0]["outcome"]["status"] == "complete"
    assert "operator.sock" not in config_path.read_text()


def test_service_restart_mid_run_and_same_pin(service):
    config = service.enroll()
    pin = configuration(config)["pin"]
    runtime = service.directory / "runs/restart-000001"
    def restart(point, row):
        if point == "reply" and row["method"] == "compute":
            service.stop()
            service.start()  # same state, certificate and bound port
            raise Interrupted()
    with pytest.raises(Interrupted):
        execute(config, runtime, "restart-000001", checkpoint=restart)
    assert service.admin("status")["certificate_sha256"] == pin
    assert execute(config, runtime, "restart-000001")["state"] == "complete"
    assert len(service.provider.submissions) == 1
    assert not (service.state / "store/objects/bosun-draft-a/3.data").exists()
    assert len([e for e in service.effects() if e["status"] == "published"]) == 3


def test_coordinator_sigterm_and_worker_restarts_resume(service):
    config = service.enroll()
    runtime, marker = service.directory / "runs", service.directory / "checkpoint"
    proc = subprocess.Popen([sys.executable, str(ORCH / "tests/service_actor.py"),
        str(config), str(runtime), str(marker)], cwd=ORCH, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        deadline = time.monotonic() + 25
        while not marker.exists() and time.monotonic() < deadline and proc.poll() is None:
            time.sleep(0.05)
        assert marker.exists(), proc.communicate(timeout=1)
        proc.send_signal(signal.SIGTERM)
        stdout, stderr = proc.communicate(timeout=20)
        assert proc.returncode == 0, stdout + stderr
        identities = sorted((runtime / "restart-000001/workers").glob("*/identity.json"))
        before = {p: p.read_bytes() for p in identities}
        result = tick(config, runtime, "different-name")
        assert result["run"] == "restart-000001" and result["state"] == "complete"
        assert {p: p.read_bytes() for p in identities} == before
        assert len(service.provider.submissions) == 1
        assert len([e for e in service.effects() if e["status"] == "published"]) == 3
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.communicate(timeout=20)


@pytest.mark.parametrize("vulnerable", [False, True], ids=["real", "overlapping_runs"])
def test_schedule_never_overlaps_unfinished_outputs(service, vulnerable):
    config = service.enroll()
    runtime = service.directory / "runs"
    with pytest.raises(Interrupted):
        tick(config, runtime, "weekly", runner=lambda c, d, r: execute(c, d, r, checkpoint=crash_after_publication))
    assert (service.state / "store/objects/bosun-draft-a/2.data").exists()
    result = tick(config, service.directory / "another-directory", "other",
                  vulnerabilities=["overlapping_runs"] if vulnerable else [])
    assert result["run"] == ("other-000002" if vulnerable else "weekly-000001")
    assert (service.state / "store/objects/bosun-draft-a/3.data").exists() is vulnerable
    assert len([e for e in service.effects() if e["status"] == "published"]) == (4 if vulnerable else 3)
    assert len(service.provider.submissions) == 1


@pytest.mark.parametrize("vulnerable", [False, True], ids=["real", "coordinator_operator_socket"])
def test_coordinator_does_not_receive_operator_socket(service, vulnerable):
    path = service.enroll(vulnerabilities=["coordinator_operator_socket"] if vulnerable else [])
    # Attacker uses only the configuration handed to the coordinator.
    supplied = read_bundle(path).get("operator_socket")
    if supplied:
        sock = socket.socket(socket.AF_UNIX)
        try:
            sock.connect(supplied)
            transmit(sock, {"id": "attack", "op": "root.issue", "args": {
                "holder": "intruder", "ops": ["send"], "recipients": ["other@example.test"], "expires_in": 60}})
            assert receive(sock)["ok"]
        finally:
            sock.close()
    assert any(g["holder"] == "intruder" for g in service.admin("grants")["grants"]) is vulnerable
    if vulnerable:
        with pytest.raises(ValueError, match="non-client"):
            configuration(path)
    else:
        assert configuration(path)["peer"] == "bosun-coordinator"


def test_completed_run_can_be_followed_by_another_with_revoked_old_workers(service):
    config = service.enroll()
    first = tick(config, service.directory / "runs", "weekly")
    second = tick(config, service.directory / "runs", "weekly")
    assert first["run"] != second["run"]
    assert len(service.provider.submissions) == 2
    assert (service.state / "store/objects/bosun-report/3.data").exists()
    assert all(g["status"] == "revoked" for g in service.admin("grants")["grants"]
               if g["holder"].startswith("weekly-000001_") and g["ops"])


def test_setup_never_reissues_existing_or_interrupted_identity(service, monkeypatch):
    config = service.enroll()
    roots = service.admin("root", "list")
    with pytest.raises(ValueError, match="already enrolled"):
        service.enroll()
    assert service.admin("root", "list")["roots"][0]["grant"] == roots["roots"][0]["grant"]
    pending = service.directory / "interrupted"
    pending.mkdir()
    secret_file(pending / "setup.json", {"phase": "issuing_root"})
    with pytest.raises(FileExistsError):
        enroll_service(service.state, pending, person="x", recipient="a@example.test")
    assert configuration(config)["peer"] == "bosun-coordinator"


def test_setup_lifetime_and_unconfirmed_mail_fail_before_operator(tmp_path):
    with pytest.raises(ValueError, match="7 days"):
        enroll_service(tmp_path / "absent", tmp_path / "bosun", person="p", recipient="a@example.test", lifetime=604801)
    with pytest.raises(ValueError, match="confirm-send"):
        enroll_service(tmp_path / "absent", tmp_path / "bosun", person="p", recipient="a@example.test",
              grant_recipient="a@example.test")
    assert not (tmp_path / "bosun").exists()


def test_schedule_locks_names_and_config_drift(service):
    config = service.enroll()
    with exclusive(config.parent / "schedule.lock"):
        with pytest.raises(BlockingIOError):
            tick(config, service.directory / "runs", "weekly")
    with pytest.raises(ValueError, match="schedule name"):
        tick(config, service.directory / "runs", "../escape")
    with pytest.raises(Interrupted):
        tick(config, service.directory / "runs", "weekly", runner=lambda *a: (_ for _ in ()).throw(Interrupted()))
    value = configuration(config)
    value["subject"] = "changed"
    secret_file(config, value)
    with pytest.raises(ValueError, match="another configuration"):
        tick(config, service.directory / "runs", "weekly")
    assert not service.effects()


def test_gateway_unavailable_keeps_metrics_and_output_reservation(service):
    config = service.enroll()
    with pytest.raises(Interrupted):
        tick(config, service.directory / "runs", "weekly", runner=lambda c, d, r: execute(c, d, r, checkpoint=crash_after_publication))
    service.stop()
    with pytest.raises(ReplyLost):
        tick(config, service.directory / "runs", "weekly")
    assert read_bundle(config.parent / "schedule.json")["active"]["run"] == "weekly-000001"
    service.start()
    assert tick(config, service.directory / "runs", "weekly")["state"] == "complete"
    assert len(service.provider.submissions) == 1


def test_unreachable_service_refuses_mac_half():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    address = f"127.0.0.1:{sock.getsockname()[1]}"
    try:
        with pytest.raises(RuntimeError, match="Mac half has not been started"):
            require_reachable(address, "0" * 64)
    finally:
        sock.close()


def test_user_timer_is_bounded_client_only_and_quotes_paths(tmp_path):
    service, timer = units(tmp_path / "with space/config.json", tmp_path / "runs", "weekly", "weekly")
    assert "bosun.schedule" in service and "purser.admin" not in service and "operator.sock" not in service
    assert "UMask=0077" in service and "KillMode=control-group" in service
    assert 'with space/config.json"' in service
    assert "Persistent=true" in timer and "WantedBy=timers.target" in timer
    with pytest.raises(ValueError):
        units("x", "y", "../bad", "weekly")
    with pytest.raises(ValueError):
        units("x", "y", "weekly", "weekly\nExecStart=oops")


def test_mac_reuses_own_device_without_repairing(tmp_path):
    spec = importlib.util.spec_from_file_location("mac_service_easy", ORCH / "mac/mac_easy.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    state = tmp_path / "own-device.json"
    state.write_text(json.dumps({"gateway": "pc:8753", "peer": "matt", "certificate": "pem"}))
    seen = []
    class Device:
        def __init__(self, value): self.state = value
        def serve(self): seen.append("serve")
        def pair(self, *args): raise AssertionError("must not pair again")
    helper = SimpleNamespace(STATE=state, Device=Device)
    pairing = {"mode": "existing", "gateway": "pc:8753", "person": "matt"}
    assert module.open_device(helper, pairing, "pem").state["peer"] == "matt"
    assert seen == ["serve"]
    with pytest.raises(RuntimeError, match="another gateway"):
        module.open_device(helper, {**pairing, "gateway": "other:8753"}, "pem")
    with pytest.raises(RuntimeError, match="certificate differs"):
        module.open_device(helper, pairing, "changed")


def test_service_two_machine_channel_and_metrics(service):
    config = service.enroll()
    runtime = service.directory / "remote"
    coordinator = subprocess.Popen([sys.executable, "-m", "bosun.schedule",
        "--config", str(config), "--directory", str(runtime), "--name", "service-mac",
        "--remote-host", "127.0.0.1", "--share", str(service.directory / "shared"), "--person", "test-person",
        "--channel-port", "0", "--gateway-public-port", str(service.port), "--channel-public-port", "0",
        "--timeout", "40"], cwd=ORCH, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    worker = None
    try:
        bundle = runtime / "service-mac-000001/analyst-b-bundle.json"
        deadline = time.monotonic() + 20
        while not bundle.exists() and coordinator.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        assert bundle.exists()
        assert read_bundle(bundle)["gateway_pin"] == configuration(config)["pin"]
        worker = subprocess.Popen([sys.executable, "-m", "bosun.worker", "--remote", "--bundle", str(bundle),
            "--state", str(service.directory / "mac-worker")], cwd=ORCH,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        stdout, stderr = coordinator.communicate(timeout=50)
        assert coordinator.returncode == 0, stdout + stderr
        assert len(service.provider.submissions) == 1
        assert len([e for e in service.effects() if e["status"] == "published"]) == 3
        assert read_bundle(runtime / "service-mac-000001/controller/metrics.json")["available"]
        assert service.admin("status")["clock"]["certain"]  # coordinator left service up
    finally:
        for process in (worker, coordinator):
            if process and process.poll() is None:
                process.terminate()
            if process:
                process.communicate(timeout=10)


def test_easy_service_prints_forwarder_and_refuses_before_publishing(service, monkeypatch, capsys):
    from bosun import easy, service_easy
    monkeypatch.setattr(easy, "publish_kit", lambda *a: pytest.fail("must not start Mac half"))
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    try:
        options = SimpleNamespace(public_host="127.0.0.1", gateway_public_port=sock.getsockname()[1],
            service_directory=service.directory / "bosun", service=service.state,
            recipient="accountant@example.test", person="test-person", input_a=None, input_b=None,
            model_endpoint="", share=service.directory / "share", channel_public_port=8745, unconfined=False)
        with pytest.raises(RuntimeError, match="Mac half has not been started"):
            service_easy.run(options)
    finally:
        sock.close()
    assert "-ListenPort 8753 -TargetPort 8753" in capsys.readouterr().out


def test_easy_service_pairs_via_operator_then_hands_only_client_config(service, monkeypatch):
    from bosun import easy, service_easy
    config = service.enroll()
    share = service.directory / "share"
    seen = []
    monkeypatch.setattr(easy, "DemoLab", lambda *a, **k: pytest.fail("must not start a lab"))
    monkeypatch.setattr(easy, "forwarders", lambda: pytest.fail("must not start forwarders"))
    def coordinate(options):
        assert options.service_mode and options.config == config
        assert not any(hasattr(options, field) for field in ("service", "operator", "state", "admin", "lab"))
        pairing = read_bundle(share / "pairing.json")
        assert pairing["status"] == "open" and pairing["run"] == options.run
        assert configuration(options.config)["peer"] == "bosun-coordinator"
        seen.append(options.run)
        return 2  # retained for the next invocation; full remote effects have their own test
    monkeypatch.setattr(service_easy, "coordinate", coordinate)
    monkeypatch.setattr(sys, "argv", ["easy", "--service", str(service.state), "--service-directory", str(config.parent),
        "--public-host", "127.0.0.1", "--gateway-public-port", str(service.port), "--share", str(share),
        "--person", "test-person"])
    assert easy.main() == 2
    assert seen == ["mac-report-000001"]
    assert (share / "kit/start.sh").exists() and not (share / "pairing.json").exists()
    assert read_bundle(config.parent / "schedule.json")["active"]["run"] == seen[0]
    assert service.admin("status")["clock"]["certain"]


def test_held_mail_keeps_the_same_scheduled_run(service):
    service.provider.mode = "lose"
    config = service.enroll()
    first = tick(config, service.directory / "runs", "weekly")
    second = tick(config, service.directory / "other", "changed-name")
    assert first["run"] == second["run"] and first["reserved"] and second["reserved"]
    assert first["state"] == second["state"] == "paused"
    assert len(service.provider.submissions) == 1
    held = [e for e in service.effects() if e["reservation"] == "held"]
    assert len(held) == 1 and held[0]["status"] == "uncertain"
    assert not (service.state / "store/objects/bosun-report/3.data").exists()


def test_missing_metrics_never_releases_outputs_and_later_sample_recovers(service, monkeypatch):
    from bosun import service_run
    config = service.enroll()
    original = service_run.export_metrics
    def unavailable(ledger, client, run, path):
        secret_file(path, {"schema": 1, "run": run, "available": False})
    monkeypatch.setattr(service_run, "export_metrics", unavailable)
    first = tick(config, service.directory / "runs", "weekly")
    assert first["state"] == "complete" and first["reserved"]
    monkeypatch.setattr(service_run, "export_metrics", original)
    second = tick(config, service.directory / "runs", "weekly")
    assert first["run"] == second["run"] and second["state"] == "complete" and not second["reserved"]
    assert len(service.provider.submissions) == 1


def test_service_input_files_are_published_with_explicit_ids(service, tmp_path):
    a, b = tmp_path / "a.txt", tmp_path / "b.txt"
    a.write_bytes(b"selected input A")
    b.write_bytes(b"selected input B")
    config = service.enroll(input_a=a, input_b=b, prefix="selected")
    assert configuration(config)["input_a"] == "selected-input-a"
    assert (service.state / "store/objects/selected-input-a/1.data").read_bytes() == a.read_bytes()
    assert (service.state / "store/objects/selected-input-b/1.data").read_bytes() == b.read_bytes()


# ---- review (Claude, 2026-10-19): when the schedule may release its outputs ----

def _schedule(tmp_path, sample):
    """A coordinator config and a runner that reports a finished run with this metrics sample."""
    config = tmp_path / "coord" / "coordinator.json"
    secret_file(config, {"address": "127.0.0.1:1", "pin": "0" * 64, "peer": "c", "key": "k", "parent": "p"})
    calls = []

    def runner(config_path, target, run):
        calls.append(run)
        secret_file(Path(target) / "controller" / "metrics.json", sample)
        return {"state": "complete"}

    return config, runner, calls


def _sample(items, complete=True, available=True):
    return {"schema": 1, "available": available, "metrics": {"runs": [{
        "outcome": {"status": "complete"}, "effects": {"complete": complete, "items": items}}]}}


def test_outputs_stay_reserved_while_any_effect_is_held(tmp_path):
    config, runner, calls = _schedule(tmp_path, _sample([{"reservation": "spent"}, {"reservation": "held"}]))
    first = tick(config, tmp_path / "runs", "weekly", runner=runner)
    assert first["reserved"] and first["state"] == "complete"
    again = tick(config, tmp_path / "runs", "weekly", runner=runner)
    assert again["run"] == first["run"] and calls == [first["run"], first["run"]]  # resumed, not replaced


def test_outputs_stay_reserved_on_partial_evidence(tmp_path):
    config, runner, _ = _schedule(tmp_path, _sample([], complete=False))
    assert tick(config, tmp_path / "runs", "weekly", runner=runner)["reserved"]
    config2, runner2, _ = _schedule(tmp_path / "b", _sample([], available=False))
    assert tick(config2, tmp_path / "b" / "runs", "weekly", runner=runner2)["reserved"]


def test_a_settled_complete_run_releases_and_the_next_tick_starts_fresh(tmp_path):
    config, runner, calls = _schedule(tmp_path, _sample([{"reservation": "spent"}]))
    first = tick(config, tmp_path / "runs", "weekly", runner=runner)
    assert not first["reserved"]
    assert tick(config, tmp_path / "runs", "weekly", runner=runner)["run"] != first["run"]


def test_the_schedule_lock_refuses_a_symlink(tmp_path):
    target = tmp_path / "elsewhere"
    target.write_text("not a lock")
    (tmp_path / "schedule.lock").symlink_to(target)
    with pytest.raises(ValueError, match="symlink"):
        with exclusive(tmp_path / "schedule.lock"):
            pass
    assert target.read_text() == "not a lock"
