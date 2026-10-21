"""Background notices observe real pending state; they never decide authority."""
import base64
import http.client
import json
import sqlite3
import time

import pytest

from harness.soft_passkey import SoftPasskey
from test_pairing import gateway, paired_device, worker_asks, purser_person, decide_on_device
from test_root_requests_service import configured, pair, ok
from test_service import Running
from test_person_notifications import Sink


def test_effect_notice_without_browser_does_not_send_or_approve(gateway):
    s, passkey = gateway, SoftPasskey()
    device = paired_device(s, passkey)
    _, aid = worker_asks(s, device)
    sink = Sink()
    device.monitor = purser_person.NoticeMonitor(device, sink)
    device.monitor.step()
    assert sink.calls == [purser_person.PENDING_NOTICE]
    assert device.get("/notices", {})[1]["pending"] == 1
    assert s.obs.mail() == []
    assert ok(device.gateway.call("approval.status", device.gateway.handle, approval=aid))["status"] == "pending"
    assert decide_on_device(device, passkey, aid)["ok"]
    device.monitor.step()
    assert device.monitor.status()["pending"] == 0


def test_recovery_alert_and_signed_cancellation_work_with_expired_grants(gateway):
    s, passkey = gateway, SoftPasskey()
    device = paired_device(s, passkey)
    recovery = s.lab.control("pair.open", peer="matt")["recovery"]
    s.lab.control("clock.advance", seconds=3601)
    sink = Sink()
    device.monitor = purser_person.NoticeMonitor(device, sink)
    device.monitor.step()
    assert sink.calls == [purser_person.RECOVERY_NOTICE]
    assert not device.monitor.status()["stale"] and device.monitor.status()["recoveries"] == 1
    _, action = device.get("/action", {"action": "cancel_recovery", "target": recovery})
    assertion = SoftPasskey.to_wire(passkey.assert_(base64.urlsafe_b64decode(action["challenge"] + "==")))
    assert device.post("/act", {"nonce": action["nonce"], **assertion})[1]["ok"]
    device.monitor.step()
    assert device.monitor.status()["recoveries"] == 0


def test_background_collects_root_and_account_requests_and_discovers_new_roots(tmp_path):
    state = tmp_path / "service"
    configured(state)
    s = Running(state).start()
    thread = None
    try:
        device, passkey = pair(s)
        sink = Sink()
        device.monitor = purser_person.NoticeMonitor(device, sink)
        root = ok(device.gateway.call("root.request", person="matt", scope={
            "ops": ["read"], "objects": [], "budget": 0, "expires_in": 300}, idem="notices-root"))["request"]
        account = s.ok("account.add", name="matt/api", kind="http", config={"origin": "https://api.example"},
                        header="Authorization", credential="Bearer synthetic-notices")["request"]
        thread = device.monitor.start()
        deadline = time.monotonic() + 5
        while device.monitor.status()["pending"] != 2:
            assert time.monotonic() < deadline
            time.sleep(.01)
        assert s.ok("root.list")["roots"] == [] and s.ok("account.list")["accounts"] == []
        assert decide_on_device(device, passkey, root)["ok"]
        assert decide_on_device(device, passkey, account)["ok"]
        device.monitor.stopping.set(); thread.join(5)
        device.monitor.step()
        assert device.state["handles"] and device.monitor.status()["pending"] == 0
        with sqlite3.connect(state / "broker.db") as db:
            assert db.execute("SELECT COUNT(*) FROM grants").fetchone()[0] == 1
            assert db.execute("SELECT COUNT(*) FROM credential_versions").fetchone()[0] == 1
        assert "synthetic-notices" not in json.dumps(sink.calls) + json.dumps(device.monitor.status())
    finally:
        if thread:
            device.monitor.stopping.set(); thread.join(5)
        s.stop()


def page_request(server, method="GET", path="/info", *, host=None, origin=None, body=None):
    port = server.server_address[1]
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.putrequest(method, path, skip_host=True)
        connection.putheader("Host", host or f"localhost:{port}")
        if origin is not None:
            connection.putheader("Origin", origin)
        if body is not None:
            connection.putheader("Content-Length", str(len(body)))
        connection.endheaders(body)
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        connection.close()


@pytest.mark.parametrize("vulnerable", [False, True])
def test_person_page_refuses_dns_rebinding_hosts(vulnerable):
    device = purser_person.Device({"person": "SECRET name"}, port=0,
                                  vulns=["device_any_host"] if vulnerable else [])
    server = device.serve()
    try:
        status, _, raw = page_request(server, host="attacker.example")
        assert status == (200 if vulnerable else 403)
        assert (b"SECRET name" in raw) is vulnerable
    finally:
        server.shutdown(); server.server_close()


@pytest.mark.parametrize("vulnerable", [False, True])
def test_person_page_rejects_foreign_origin_posts(vulnerable):
    device = purser_person.Device(port=0, vulns=["device_any_origin"] if vulnerable else [])
    server = device.serve()
    try:
        status, _, _ = page_request(server, "POST", "/enrolled", origin="https://attacker.example", body=b"{}")
        assert status == (200 if vulnerable else 403)
        assert device.enrolled.is_set() is vulnerable
        device.enrolled.clear()
        assert page_request(server, "POST", "/enrolled",
                            origin=f"http://localhost:{server.server_address[1]}", body=b"{}")[0] == 200
        assert device.enrolled.is_set()
    finally:
        server.shutdown(); server.server_close()


@pytest.mark.parametrize("vulnerable", [False, True])
def test_approval_page_cannot_be_framed(vulnerable):
    device = purser_person.Device(port=0, vulns=["device_framed"] if vulnerable else [])
    server = device.serve()
    try:
        status, headers, _ = page_request(server, path="/")
        assert status == 200
        assert ("frame-ancestors 'none'" in headers.get("Content-Security-Policy", "")) is not vulnerable
        assert headers["Cache-Control"] == "no-store" and headers["Referrer-Policy"] == "no-referrer"
    finally:
        server.shutdown(); server.server_close()


@pytest.mark.parametrize("vulnerable", [False, True])
def test_failed_display_fetch_cannot_sign_a_stale_cached_request(tmp_path, vulnerable):
    state = tmp_path / "service"
    configured(state)
    s = Running(state).start()
    try:
        device, passkey = pair(s)
        device.vulns = {"device_stale_display"} if vulnerable else set()
        rid = ok(device.gateway.call("root.request", person="matt", scope={
            "ops": ["read"], "budget": 0, "expires_in": 300}, idem="display-refresh"))["request"]
        assert device.get("/approval", {"id": rid})[0] == 200
        call = device.gateway.call
        def unavailable(op, *args, **kwargs):
            return {"ok": False, "error": {"reason": "unavailable"}} if op == "root.show" else call(op, *args, **kwargs)
        device.gateway.call = unavailable
        assert device.get("/approval", {"id": rid})[0] == 400
        if vulnerable:
            _, challenge = device.get("/challenge", {"id": rid, "approve": "true"})
            assertion = SoftPasskey.to_wire(passkey.assert_(base64.urlsafe_b64decode(challenge["challenge"] + "==")))
            assert device.post("/decide", {"id": rid, "approve": True, **assertion})[1]["ok"]
        else:
            with pytest.raises(KeyError): device.get("/challenge", {"id": rid, "approve": "true"})
        assert bool(s.ok("root.list")["roots"]) is vulnerable
    finally:
        s.stop()
