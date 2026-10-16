"""T2 (replay across restarts), T4 (attribution), T5 (unsupported callers),
and T6 (lease-bound authority), across processes.
"""

from lab_setup import ACCOUNTANT, INVOICE, TAXES, b64, ok, reason


# ---- T2: forgery and replay, including after a restart --------------------

def test_replays_after_restart_have_no_new_effect(setup):
    worker = setup.derive("client", setup.client, "worker")
    write = dict(object=INVOICE, expect_version=1, data=b64(b"invoice v2"))
    send = dict(recipient=ACCOUNTANT, body=b64(b"report"), idem="op-1")
    ok(setup.p["worker"].call("obj.write", worker, rid="w-1", **write))
    ok(setup.p["worker"].call("dispatch.send", worker, rid="s-1", **send))

    setup.lab.crash_and_restart()
    # Same request IDs, same content, from the restarted worker.
    assert setup.p["worker"].call("obj.write", worker, rid="w-1", **write)["error"]["code"] == "conflict"
    assert ok(setup.p["worker"].call("dispatch.send", worker, rid="s-1", **send)) == {"status": "accepted"}

    assert setup.obs.versions(INVOICE) == [b"invoice v1", b"invoice v2"]
    assert len(setup.obs.received()) == 1


def test_bindings_and_revocations_hold_after_restart(setup):
    a = setup.derive("client", setup.client, "worker")
    b = setup.derive("client", setup.client, "worker2")
    ok(setup.p["client"].call("handle.revoke", a))
    setup.lab.crash_and_restart()

    assert reason(setup.p["worker"].call("obj.read", a, object=INVOICE)) == "revoked"
    assert reason(setup.p["intruder"].call("obj.read", b, object=INVOICE)) == "wrong_peer"
    assert ok(setup.p["worker2"].call("obj.read", b, object=INVOICE))["version"] == 1


def test_forged_and_missing_handles(setup):
    assert reason(setup.p["intruder"].call("obj.read", "h_" + "A" * 43, object=INVOICE)) == "unknown_handle"
    assert reason(setup.p["intruder"].call("obj.read", None, object=INVOICE)) == "schema"


def test_elapsed_time_carries_across_restart(setup):
    worker = setup.derive("client", setup.client, "worker")  # expires in 30
    setup.lab.control("clock.advance", seconds=20)
    setup.lab.crash_and_restart()
    setup.lab.control("clock.advance", seconds=10)
    assert reason(setup.p["worker"].call("obj.read", worker, object=INVOICE)) == "expired"


# ---- T4: attribution through a service and a helper ------------------------

def test_effects_correlate_to_the_whole_chain(setup):
    svc = setup.derive("client", setup.client, "service", ops=["read", "write", "send", "derive"])
    helper = setup.derive("service", svc, "worker", expires_in=20)
    ok(setup.p["worker"].call("obj.write", helper, object=INVOICE, expect_version=1,
                              data=b64(b"summary")))
    ok(setup.p["worker"].call("dispatch.send", helper, recipient=ACCOUNTANT,
                              body=b64(b"summary"), idem="op-1"))
    journal = {e["id"]: e for e in setup.lab.control("journal")["entries"]}

    # The version on disk names a decision; the decision names the chain and bounds.
    attribution = setup.obs.attribution(INVOICE, 2)
    assert attribution["holders"] == ["client", "service", "worker"]
    write = journal[attribution["decision"]]
    assert write["kind"] == "write" and write["holders"] == attribution["holders"]
    assert write["bounds"]["ops"] == ["read", "send", "write"]
    assert write["bounds"]["objects"] == [INVOICE]

    # The message that arrived carries the send decision's ID.
    (arrived,) = setup.obs.received()
    send = journal[arrived["idem"]]
    assert send["kind"] == "send" and send["holders"] == ["client", "service", "worker"]
    assert send["recipient"] == ACCOUNTANT and arrived["recipient"] == ACCOUNTANT
    outcome = [e for e in journal.values() if e.get("decision") == send["id"]]
    assert [e["status"] for e in outcome] == ["accepted"]


# ---- T5: callers that don't speak the protocol ------------------------------

def test_unsupported_protocol_version_has_no_effect(setup):
    f = setup.p["client"].frame("obj.write", setup.client, object=INVOICE,
                                expect_version=1, data=b64(b"old client"))
    f["v"] = 0
    assert setup.p["client"].send_frame(f)["error"]["code"] == "version"
    assert setup.obs.versions(INVOICE) == [b"invoice v1"]


def test_host_paths_are_not_objects(setup):
    path = str(setup.lab.root / "store" / "objects" / TAXES / "1.data")
    for ref in (path, "../" + TAXES, f"name:../{TAXES}"):
        assert reason(setup.p["worker"].call("obj.read", setup.service, object=ref)) == "wrong_peer"
        assert reason(setup.p["service"].call("obj.read", setup.service, object=ref)) == "out_of_scope"


# ---- T6: lease-bound authority ends; the data stays ------------------------

def test_lease_deadline_ends_authority_but_keeps_data(setup):
    app = setup.lab.issue_root("worker", ops={"read", "write"}, objects={INVOICE}, expires_in=30)
    ok(setup.p["worker"].call("obj.write", app, object=INVOICE, expect_version=1,
                              data=b64(b"user data")))
    setup.lab.control("clock.advance", seconds=31)

    assert reason(setup.p["worker"].call("obj.write", app, object=INVOICE, expect_version=2,
                                         data=b64(b"more"))) == "expired"
    assert reason(setup.p["worker"].call("obj.read", app, object=INVOICE)) == "expired"
    setup.lab.crash_and_restart()
    assert reason(setup.p["worker"].call("obj.read", app, object=INVOICE)) == "expired"
    assert setup.obs.versions(INVOICE) == [b"invoice v1", b"user data"]
    # The user's own access still reaches the data.
    assert ok(setup.p["client"].call("obj.read", setup.client, object=INVOICE))["version"] == 2
