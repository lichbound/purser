"""A write's operation ID across a gateway crash: the retry returns the first result."""

from lab_setup import INVOICE, b64, ok, reason


def test_a_write_retried_after_a_crash_publishes_once(setup):
    s = setup
    ok(s.p["service"].call("obj.write", s.service, object=INVOICE, expect_version=1,
                           data=b64(b"invoice v2"), idem="edit-1"))
    s.lab.crash_and_restart()  # suppose the reply was lost in the crash
    r = ok(s.p["service"].call("obj.write", s.service, object=INVOICE, expect_version=1,
                               data=b64(b"invoice v2"), idem="edit-1"))
    assert r == {"version": 2}
    assert s.obs.versions(INVOICE) == [b"invoice v1", b"invoice v2"]
    r = s.p["service"].call("obj.write", s.service, object=INVOICE, expect_version=1,
                            data=b64(b"something else"), idem="edit-1")
    assert reason(r) == "replay_mismatch"
