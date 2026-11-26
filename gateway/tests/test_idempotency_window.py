"""An origin keeps an Idempotency-Key only so long (D29). Past that, a resend could act again.

Stripe, for one, may drop a key once it's 24 hours old, and a request with a
dropped key is a new request. So a credential carries the window its
origin promises. Reconciliation resends an uncertain request only inside
it, on a certain clock; otherwise the request stays uncertain and keeps
its reservation.
"""

import math
import sqlite3
import time

import pytest

from purser.broker import Broker
from purser.clock import VirtualClock
from purser.http_tool import HttpClient
from purser.journal import Journal
from purser.receiver import FakeReceiver
from purser.store import VersionedStore
from test_http import TOKEN, Shop, api  # noqa: F401  (api is the fixture)

WINDOW = 60.0


def uncertain_shop(api, vulns=()):
    """An idempotent origin with a 60-second window, and one request whose answer was lost."""
    api.slow_seconds = 1.0
    shop = Shop(api, vulns=vulns, timeout=0.3, idempotent=True)
    shop.b.set_http_credential(api.origin, "Authorization", TOKEN, True, WINDOW)
    assert shop.call("/slow", idem="s-1")["status"] == "uncertain"
    time.sleep(1.2)  # the first answer is ready, should anyone ask again
    return shop


def test_inside_the_window_reconciliation_resends_with_the_same_key(api):
    shop = uncertain_shop(api)
    shop.clock.advance(WINDOW - 1)
    assert [m["status"] for m in shop.b.reconcile()] == ["accepted"]
    assert len(api.effects()) == 1 and len(api.log) == 2  # the resend was a replay
    assert shop.b.pool("policy:api").spent == 1


@pytest.mark.parametrize("vulns", [(), ("resend_after_window",)], ids=["real", "resend_after_window"])
def test_past_the_window_nothing_is_resent(api, vulns):
    shop = uncertain_shop(api, vulns)
    shop.clock.advance(WINDOW)
    made = shop.b.reconcile()
    if vulns:
        assert [m["status"] for m in made] == ["accepted"] and len(api.log) == 2
    else:
        assert made == [] and len(api.log) == 1  # never resent: the origin may have forgotten the key
        assert shop.b.pool("policy:api").reserved == 1  # still uncertain, still held


def test_an_uncertain_clock_allows_no_resend(api):
    shop = uncertain_shop(api)
    shop.clock.certain = False
    assert shop.b.reconcile() == [] and len(api.log) == 1


@pytest.mark.realtime
def test_without_a_window_an_idempotent_origin_resends_as_before(api):
    api.slow_seconds = 1.0
    shop = Shop(api, timeout=0.3, idempotent=True)
    assert shop.call("/slow", idem="s-1")["status"] == "uncertain"
    time.sleep(1.2)
    shop.clock.advance(5 * WINDOW)  # past any 60-second window, inside the agent's grant (D24)
    assert [m["status"] for m in shop.b.reconcile()] == ["accepted"]


@pytest.mark.parametrize("idempotent, window", [(False, 60), (True, 0), (True, -1), (True, math.inf),
                                                (True, math.nan), (True, True), (True, "60")])
def test_a_window_must_be_positive_and_for_an_idempotent_origin(idempotent, window):
    b = Broker(VersionedStore(), FakeReceiver(), VirtualClock(), Journal())
    with pytest.raises(ValueError, match="window"):
        b.set_http_credential("https://api.example", "Authorization", "Bearer x", idempotent, window)


def test_an_older_state_database_gains_the_columns(tmp_path, api):
    db = tmp_path / "broker.db"
    b = Broker(VersionedStore(), FakeReceiver(), VirtualClock(), Journal(), db_path=db)
    b.set_http_credential(api.origin, "Authorization", TOKEN, True)
    b.db.close()
    old = sqlite3.connect(db)
    old.execute("ALTER TABLE http_credentials DROP COLUMN idem_window")
    old.execute("ALTER TABLE http_exchanges DROP COLUMN sent_at")
    old.execute("PRAGMA user_version = 0")  # as written before versioned migrations (step 33)
    old.commit()
    old.close()
    b = Broker(VersionedStore(), FakeReceiver(), VirtualClock(), Journal(), db_path=db,
               http_client=HttpClient(timeout=1.0))
    cred = b._credential(api.origin)
    assert (cred.idempotent, cred.window) == (True, None)
    b.set_http_credential(api.origin, "Authorization", TOKEN, True, 86400)
    assert b._credential(api.origin).window == 86400


@pytest.mark.parametrize("vulns", [(), ("sequential_idempotency_keys",)],
                         ids=["real", "sequential_idempotency_keys"])
def test_two_new_gateways_never_share_a_key(api, vulns):
    """Each fresh gateway's first decision is d-0001. A service keeps keys for its whole account,
    so a bare decision ID from a second gateway would get the first one's answer, and do nothing."""
    first, second = Shop(api, vulns=vulns, idempotent=True), Shop(api, vulns=vulns, idempotent=True)
    a = first.call("/v1/invoices", idem="op-1", body=b'{"amount": 1}')
    b = second.call("/v1/invoices", idem="op-1", body=b'{"amount": 2}')
    assert a["decision"] == b["decision"]  # both gateways' own numbering
    assert (len(api.effects()) == 1) is bool(vulns)  # the second request swallowed as a replay


def test_a_gateway_keeps_its_keys_across_a_restart(tmp_path, api):
    db = tmp_path / "broker.db"
    b = Broker(VersionedStore(), FakeReceiver(), VirtualClock(), Journal(), db_path=db)
    key = b._idempotency_key("d-0001")
    b.db.close()
    again = Broker(VersionedStore(), FakeReceiver(), VirtualClock(), Journal(), db_path=db)
    assert again._idempotency_key("d-0001") == key and key.startswith("purser-")
