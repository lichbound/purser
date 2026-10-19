"""The operator's views show expiry as Purser itself answers it (D28, phase 3)."""

from purser import operator_views as views
from test_approval import INVOICE, Office


def test_a_lapsed_approval_shows_as_expired():
    o = Office()
    aid = o.ask()
    [shown] = views.approvals(o.broker)["approvals"]
    assert (shown["approval"], shown["status"]) == (aid, "pending")
    o.clock.advance(400)  # past the 300-second approval window
    [shown] = views.approvals(o.broker)["approvals"]
    assert shown["status"] == "expired" and shown["expires_in"] == 0


def test_an_unused_invitation_shows_as_expired():
    o = Office()
    o.broker.invite("service", o.service, name="helper", ops={"read"}, objects={INVOICE},
                    expires_in=600, invite_seconds=60)
    [inv] = views.agents(o.broker)["invites"]
    assert inv["status"] == "pending"
    o.clock.advance(61)
    [inv] = views.agents(o.broker)["invites"]
    assert inv["status"] == "expired"
