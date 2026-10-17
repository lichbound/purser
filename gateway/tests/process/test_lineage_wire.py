"""The lineage view across processes (D25): a client sees its workers' grants and
effects, checked against the receiver's own log; a worker sees nothing of its sibling."""

from lab_setup import ACCOUNTANT, b64, ok, reason


def test_a_client_sees_its_workers_and_what_they_did(setup):
    s = setup
    worker = s.derive("client", s.client, "worker", ops=["send"])
    worker2 = s.derive("client", s.client, "worker2", ops=["send"])
    assert "lineage_view" in ok(s.p["client"].call("hello"))["features"]
    r = ok(s.p["worker"].call("dispatch.send", worker, recipient=ACCOUNTANT, body=b64(b"hi"),
                              idem="w-1"))
    assert r["status"] == "accepted"
    tree = ok(s.p["client"].call("handle.tree", s.client))
    assert [g["holder"] for g in tree["grants"]] == ["client", "worker", "worker2"]
    assert tree["grants"][1]["sends_left"] == 0  # one send in the shared pool, used
    [effect] = ok(s.p["client"].call("effects.list", s.client))["effects"]
    assert (effect["decision"], effect["holder"], effect["status"]) == (r["decision"], "worker", "accepted")
    # The receiver's own log agrees: one delivery, under that decision.
    assert [m["idem"] for m in s.obs.received()] == [r["decision"]]
    assert ok(s.p["worker2"].call("effects.list", worker2))["effects"] == []
    assert reason(s.p["worker2"].call("handle.tree", worker)) == "wrong_peer"
