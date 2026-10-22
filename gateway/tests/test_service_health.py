"""Background account health: Locker reads under the lock; one failure never ends the loop."""
from types import SimpleNamespace

import pytest

from purser import service as service_module
from purser.broker import Broker
from purser.clock import VirtualClock
from purser.journal import Journal
from purser.receiver import FakeReceiver
from purser.service import Service
from purser.store import VersionedStore
from test_http import api
from test_mail_evidence import lab, config


def office(tmp_path, lab, api):
    config(lab)
    b = Broker(VersionedStore(), FakeReceiver(), VirtualClock(), Journal(), db_path=tmp_path / "broker.db")
    b.account_import_mail(lab.tmp / "mail.json", "matt")
    b.account_add("service/web", "http", {"origin": api.origin}, "Bearer synthetic-web",
                  header="Authorization", budget=1,
                  policy={"people": "everyone", "ops": ["http"], "endpoints": [f"GET {api.origin}/"]})
    return b


def run(b, vulns=()):
    owner = SimpleNamespace(server=SimpleNamespace(broker=b), vulns=set(vulns), health={"tools": {}})
    return Service.check_health(owner)


@pytest.mark.parametrize("vulns", [(), ("health_unlocked_config",)])
def test_mail_health_decrypts_only_under_the_broker_lock(tmp_path, lab, api, monkeypatch, vulns):
    b = office(tmp_path, lab, api)
    held, read = [], b.locker.read

    def watched(*args, **kwargs):
        held.append(b.lock.locked())
        return read(*args, **kwargs)
    monkeypatch.setattr(b.locker, "read", watched)
    monkeypatch.setattr(service_module.health, "check_all", lambda cfg, origins: {"mail server": {"ok": True}})
    monkeypatch.setattr(service_module.health, "check_origin", lambda origin: {"ok": True})
    tools = run(b, vulns)
    assert held and all(held) is not bool(vulns)
    assert tools["matt/icloud-mail"]["ok"] and tools["service/web"]["ok"]


@pytest.mark.parametrize("vulns", [(), ("health_uncaught_errors",)])
def test_one_failing_account_check_is_recorded_and_the_rest_still_run(tmp_path, lab, api, monkeypatch, vulns):
    b = office(tmp_path, lab, api)

    def broken(cfg, origins):
        raise RuntimeError("synthetic library failure")
    monkeypatch.setattr(service_module.health, "check_all", broken)
    monkeypatch.setattr(service_module.health, "check_origin", lambda origin: {"ok": True})
    if vulns:
        with pytest.raises(RuntimeError):
            run(b, vulns)
        return
    tools = run(b)
    assert tools["matt/icloud-mail"] == {"ok": False, "detail": "RuntimeError", "seconds": 0}
    assert tools["service/web"]["ok"]
