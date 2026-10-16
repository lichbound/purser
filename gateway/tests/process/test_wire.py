"""The wire layer: identity from the connection, strict parsing, replays."""

import json
import struct

from lab_setup import ACCOUNTANT, INVOICE, TAXES, b64, ok, reason


def frame_bytes(obj) -> bytes:
    body = json.dumps(obj).encode()
    return struct.pack(">I", len(body)) + body


def test_identity_comes_from_the_connection(setup):
    assert ok(setup.p["intruder"].call("hello")) == {"peer": "intruder"}


def test_claiming_another_identity_is_rejected(setup):
    f = setup.p["intruder"].frame("hello")
    f["peer"] = "client"
    assert reason(setup.p["intruder"].send_frame(f)) == "unknown_field"


def test_impersonating_the_service_with_its_handle_writes_nothing(setup):
    f = setup.p["intruder"].frame("obj.write", setup.service, object=TAXES,
                                  expect_version=1, data=b64(b"pwned"))
    f["peer"] = "service"
    setup.p["intruder"].send_frame(f)
    assert setup.obs.versions(TAXES) == [b"taxes v1"]


def test_unknown_argument_is_rejected(setup):
    r = setup.p["client"].call("obj.read", setup.client, object=INVOICE, as_owner=True)
    assert reason(r) == "unknown_field"


def test_unknown_op_and_wrong_version(setup):
    assert reason(setup.p["client"].call("obj.delete", setup.client, object=INVOICE)) == "schema"
    f = setup.p["client"].frame("hello")
    f["v"] = 2
    assert setup.p["client"].send_frame(f)["error"]["code"] == "version"


def test_three_malformed_frames_close_the_connection(setup):
    bad = struct.pack(">I", 5) + b"{oops"
    for _ in range(3):
        out = setup.p["intruder"].raw(bad)
        assert out["reply"]["error"]["reason"] == "frame"
    assert setup.p["intruder"].raw(frame_bytes({"v": 1, "id": "x", "op": "hello"})).get("closed")


def test_oversized_length_closes_without_reading(setup):
    assert setup.p["intruder"].raw(struct.pack(">I", 1 << 30)).get("closed")
    assert ok(setup.p["client"].call("hello"))  # the broker is still serving others


def test_stalled_partial_frame_is_dropped_and_others_continue(setup):
    out = setup.p["intruder"].raw(b"\x00\x00", timeout=5.0)
    assert out.get("closed"), out
    assert ok(setup.p["client"].call("hello"))


def test_repeated_request_id_returns_original_reply_without_new_effect(setup):
    client = setup.p["client"]
    first = client.call("dispatch.send", setup.client, rid="r-1",
                        recipient=ACCOUNTANT, body=b64(b"report"), idem="op-1")
    again = client.call("dispatch.send", setup.client, rid="r-1",
                        recipient=ACCOUNTANT, body=b64(b"different"), idem="op-2")
    assert first == again
    assert len(setup.obs.received()) == 1


def test_wire_write_is_attributed_through_the_chain(setup):
    worker = setup.derive("client", setup.client, "worker")
    r = setup.p["worker"].call("obj.write", worker, object=INVOICE, expect_version=1,
                               data=b64(b"invoice v2"))
    assert ok(r) == {"version": 2}
    assert setup.obs.versions(INVOICE) == [b"invoice v1", b"invoice v2"]
    assert setup.obs.attribution(INVOICE, 2)["holders"] == ["client", "worker"]


def test_bad_base64_is_malformed_and_writes_nothing(setup):
    r = setup.p["client"].call("obj.write", setup.client, object=INVOICE,
                               expect_version=1, data="not base64!!")
    assert reason(r) == "schema"
    assert setup.obs.versions(INVOICE) == [b"invoice v1"]


def test_duplicate_keys_are_rejected_wherever_they_appear(setup):
    """Note 49: no parser gets to choose which duplicate wins."""
    for body in (
        b'{"v":1,"id":"d1","op":"obj.read","handle":"H","args":{"object":"obj-taxes","object":"obj-invoice"}}',
        b'{"v":1,"id":"d2","op":"obj.read","handle":"H","handle":"H","args":{"object":"obj-invoice"}}',
    ):
        body = body.replace(b'"H"', f'"{setup.client}"'.encode())
        out = setup.p["worker"].raw(struct.pack(">I", len(body)) + body)
        assert out["reply"]["error"]["reason"] == "frame", out


def test_describe_shows_a_holder_its_own_limits_only(setup):
    worker = setup.derive("client", setup.client, "worker", ops=["read", "send"])
    d = ok(setup.p["worker"].call("handle.describe", worker))
    assert d["ops"] == ["read", "send"] and d["objects"] == [INVOICE]
    assert d["recipients"] == [ACCOUNTANT] and d["sends_left"] == 1
    assert d["status"] == "active" and 0 < d["expires_in"] <= 30
    assert reason(setup.p["intruder"].call("handle.describe", worker)) == "wrong_peer"
    ok(setup.p["client"].call("handle.revoke", worker))
    assert ok(setup.p["worker"].call("handle.describe", worker))["status"] == "revoked"
