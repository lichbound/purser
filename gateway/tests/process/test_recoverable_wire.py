"""Recoverable commands over the wire: features, decisions, lookups by ID, attribution."""

from lab_setup import ACCOUNTANT, INVOICE, b64, ok, reason


def test_hello_lists_the_features(setup):
    got = ok(setup.p["client"].call("hello"))
    assert got["protocol"] == 1
    assert {"object_views", "write_idem", "requester_pools", "send_decision", "status_by_idem",
            "command_idem", "invite_reissue", "approval_status", "read_attribution"} <= set(got["features"])


def test_a_lost_send_reply_is_recovered_by_its_id(setup):
    s = setup
    first = ok(s.p["client"].call("dispatch.send", s.client, recipient=ACCOUNTANT,
                                  body=b64(b"Q3"), idem="s-1"))
    assert first["decision"]
    again = ok(s.p["client"].call("dispatch.send", s.client, recipient=ACCOUNTANT,
                                  body=b64(b"Q3"), idem="s-1"))
    assert again == first  # same status, same decision
    entries = ok(s.p["client"].call("status.get", s.client, idem="s-1"))["entries"]
    assert entries[0]["id"] == first["decision"]
    assert reason(s.p["client"].call("status.get", s.client, idem="s-1", decision="d-1")) == "schema"
    assert reason(s.p["client"].call("status.get", s.client)) == "schema"


def test_writes_and_reads_carry_their_decision(setup):
    s = setup
    w = ok(s.p["service"].call("obj.write", s.service, object=INVOICE, expect_version=1,
                               data=b64(b"v2"), idem="w-1"))
    r = ok(s.p["service"].call("obj.read", s.service, object=INVOICE))
    assert r["written_by"] == {"decision": w["decision"], "peer": "service"}
    assert ok(s.p["service"].call("obj.read", s.service, object=INVOICE, version=1))["written_by"] is None


def test_a_derive_repeated_with_its_id(setup):
    s = setup
    args = dict(ops=["read"], objects=[INVOICE], expires_in=30, idem="d-1")
    first = ok(s.p["service"].call("handle.derive", s.service, **{"for": "worker"}, **args))
    again = ok(s.p["service"].call("handle.derive", s.service, **{"for": "worker"}, **args))
    assert again == first
