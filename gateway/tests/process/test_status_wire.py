"""status.get across processes: a confined intruder walks the decision IDs and learns nothing."""

import pytest

from lab_setup import ACCOUNTANT, b64, ok, reason


@pytest.mark.parametrize("vulns, blocked", [((), True), (("open_status",), False)],
                         ids=["real", "open_status"])
def test_an_intruder_cant_walk_the_journal(make_setup, vulns, blocked):
    s = make_setup(vulns)
    assert ok(s.p["client"].call("dispatch.send", s.client, recipient=ACCOUNTANT,
                                 body=b64(b"Q3 figures"), idem="s-1")) == {"status": "accepted"}
    mine = s.lab.issue_root("intruder", ops={"read"}, expires_in=60)
    seen = []
    for n in range(1, 40):  # decision IDs are sequential: try them all
        r = s.p["intruder"].call("status.get", mine, decision=f"d-{n:04d}")
        if r.get("ok"):
            seen += r["result"]["entries"]
        else:
            assert reason(r) == "unknown_decision"
    leaked = [e for e in seen if e.get("recipient") == ACCOUNTANT]
    assert (leaked == []) == blocked


def test_the_sender_can_still_reconcile(make_setup):
    s = make_setup()
    ok(s.p["client"].call("dispatch.send", s.client, recipient=ACCOUNTANT, body=b64(b"x"),
                          idem="s-1"))
    did = next(e["id"] for e in s.lab.control("journal")["entries"] if e["kind"] == "send")
    entries = ok(s.p["client"].call("status.get", s.client, decision=did))["entries"]
    assert [e["kind"] for e in entries] == ["send", "outcome"]
