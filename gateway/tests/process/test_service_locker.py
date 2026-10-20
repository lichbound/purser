"""Locker behavior observed through service status, disk and an SDK client."""
import json
import os
from pathlib import Path
import sqlite3
import pytest

from test_service import Running, WebService, Client, Denied, enroll

def test_locked_service_starts_without_resetting_authority(tmp_path):
    api = WebService()
    state = tmp_path / "state"
    service = Running(state).start()
    try:
        service.ok("http.credential", origin=api.origin, header="Authorization", value="synthetic-process-key-34")
        root = service.ok("root.issue", holder="person", ops=["http", "derive"], expires_in=3600,
                          endpoints=[f"POST {api.origin}/x"], pools={"unchanged": 2})
        invite = service.ok("root.invite", grant=root["grant"], name="agent", ops=["http"],
                            endpoints=[f"POST {api.origin}/x"], expires_in=600)
        identity = enroll(service.gateway, code=invite["code"], fingerprint=invite["certificate_sha256"])
        assert service.ok("status")["locker"] == {"backend": "file", "available": True, "reason": None}
    finally:
        service.stop()
    (state / "locker.kek").unlink()
    service = Running(state).start()
    try:
        assert service.ok("status")["locker"]["reason"] == "locker_locked"
        assert service.ok("root.list")["roots"][0]["grant"] == root["grant"]
        assert not (state / "locker.kek").exists()
        assert b"synthetic-process-key-34" not in (state / "broker.db").read_bytes()
        identity.address = service.gateway
        with Client.remote(identity) as agent:
            with pytest.raises(Denied, match="locker_locked"):
                agent.http("POST", api.origin + "/x", idem="blocked-34")
        assert api.log == []
        with sqlite3.connect(state / "broker.db") as db:
            assert db.execute("SELECT reserved, spent FROM pools WHERE pid='unchanged'").fetchone() == (0, 0)
    finally:
        service.stop()
        api.close()
