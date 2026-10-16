"""Object views across processes: a confined analyst can't rewrite its input or read past its pin."""

from lab_setup import INVOICE, TAXES, b64, ok, reason


def test_an_analyst_view_over_the_wire(setup):
    s = setup
    # The service (reads and writes invoice and taxes) updates the invoice, then hands a
    # worker the invoice as a pinned input and the taxes as its only writable object.
    ok(s.p["service"].call("obj.write", s.service, object=INVOICE, expect_version=1,
                           data=b64(b"invoice v2")))
    analyst = ok(s.p["service"].call("handle.derive", s.service, **{"for": "worker"},
                                     ops=["read", "write"], objects=[INVOICE, TAXES],
                                     writes=[TAXES], pins={INVOICE: 1},
                                     expires_in=60))["handle"]
    w = s.p["worker"]
    assert ok(w.call("obj.read", analyst, object=INVOICE))["version"] == 1
    assert reason(w.call("obj.read", analyst, object=INVOICE, version=2)) == "out_of_scope"
    assert reason(w.call("obj.write", analyst, object=INVOICE, expect_version=2,
                         data=b64(b"tampered"))) == "out_of_scope"
    assert ok(w.call("obj.write", analyst, object=TAXES, expect_version=1,
                     data=b64(b"analysis"))) == {"version": 2}
    view = ok(w.call("handle.describe", analyst))
    assert view["writes"] == [TAXES] and view["pins"] == {INVOICE: 1}
    assert s.obs.versions(INVOICE) == [b"invoice v1", b"invoice v2"]  # untouched by the worker


def test_a_widened_view_is_refused_over_the_wire(setup):
    s = setup
    narrow = ok(s.p["service"].call("handle.derive", s.service, **{"for": "worker"},
                                    ops=["read", "write", "derive"], objects=[INVOICE, TAXES],
                                    writes=[TAXES], pins={INVOICE: 1}, expires_in=60))["handle"]
    r = s.p["worker"].call("handle.derive", narrow, **{"for": "worker2"}, ops=["read", "write"],
                           objects=[INVOICE], writes=[INVOICE], expires_in=30)
    assert reason(r) == "not_narrower"
