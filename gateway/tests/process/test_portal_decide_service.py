"""Deciding from the phone through a running service (D33-C3, step 50), end to end.

A phone enrolled and confirmed (step 48) subscribes to notices (step 49). The
operator stages an account for Matt, which waits for his signature. The phone
gets a notice, opens the request in the portal, and approves it with its
passkey. The account is then active, read from the operator's own listing
and from the journal in the state database.
"""

import base64
import json
import sqlite3
import time

import pytest

from harness.portal_lab import b64url, unb64url
from harness.push_service import PushService, Subscriber
from test_push_service import phone_signed_in, stage_account_change, start, wait_for


@pytest.fixture
def push_service(tmp_path):
    p = PushService(tmp_path / "push-tls")
    yield p
    p.close()


def test_a_notice_then_an_approval_from_the_phone(tmp_path, push_service):
    s = start(tmp_path, push_service)
    try:
        _, _, did, tab = phone_signed_in(s)
        sub = Subscriber(push_service)
        assert tab.post("/api/push/subscribe", sub.subscription()).status == 200
        staged = stage_account_change(s)
        assert wait_for(lambda: push_service.to(sub))  # the notice
        [item] = tab.get("/api/pending").json()["pending"]
        assert item["approval"] == staged["request"] and item["kind"] == "account"
        shown = tab.get(f"/api/approval?id={item['approval']}").json()["display"]
        begin = tab.post("/api/decide/begin", {"id": item["approval"], "approve": True}).json()
        assert begin["display"] == shown
        a = tab.phone.assert_(unb64url(begin["challenge"]))
        r = tab.post("/api/decide/finish", {"id": item["approval"], "approve": True,
                                            "display_sha256": begin["display_sha256"],
                                            **{k: b64url(v) for k, v in a.items()}})
        assert r.json() == {"id": item["approval"], "kind": "account", "status": "approved"}, r.body
        assert [a["name"] for a in s.ok("account.list")["accounts"]] == ["matt/api"]
        with sqlite3.connect(s.state / "broker.db") as db:
            entries = [json.loads(b) for (b,) in db.execute("SELECT body FROM journal ORDER BY seq")]
        assert any(e.get("device") == did and "account" in e["kind"] for e in entries)
        assert tab.get("/api/pending").json()["pending"] == []
    finally:
        s.stop()
