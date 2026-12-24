"""Concurrency: real parallel requests, and peers that can't hold others up.

Many remote sessions, each on its own connection and thread, act at once.
Outcomes are checked against ground truth: the receiver's log, the store,
the journal, and the budget pools.
"""

import threading
import time

import pytest

from harness.remote_client import RemoteClient
from lab_setup import ACCOUNTANT, INVOICE, b64, ok, reason

SHARED = "policy:shared"


def sessions(s, n, pool_limit, prefix="par", recipients=(ACCOUNTANT,)):
    """n remote sessions, each with its own root grant over one shared pool."""
    out = []
    for i in range(n):
        name = f"{prefix}{i}"
        key = s.lab.register_session(name)
        task = s.lab.issue_root(name, ops={"read", "write", "send"}, objects={INVOICE},
                                recipients=set(recipients), expires_in=600,
                                pools={SHARED: pool_limit})
        out.append((name, key, task))
    return out


def run_parallel(fns):
    """Start every fn at the same moment; return their results in order."""
    barrier = threading.Barrier(len(fns))
    results = [None] * len(fns)

    def wrap(i, fn):
        barrier.wait()
        results[i] = fn()

    threads = [threading.Thread(target=wrap, args=(i, fn)) for i, fn in enumerate(fns)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    return results


# ---- nobody can hold up anyone else ----------------------------------------

def test_a_stalled_peer_does_not_delay_others(setup):
    assert setup.p["intruder"].raw(b"\x00\x00", wait=False).get("sent")
    start = time.monotonic()
    assert ok(setup.p["client"].call("hello"))
    assert time.monotonic() - start < 0.5


def test_a_slow_receiver_does_not_delay_others(make_setup):
    # A long acknowledgment window: a send waiting for its 1.5s acknowledgment
    # while holding the broker would block the read below for over a second.
    s = make_setup(ack_timeout=5.0)
    worker = s.derive("client", s.client, "worker")
    s.lab.receiver_mode("slow")
    s.p["worker"].start("dispatch.send", worker, recipient=ACCOUNTANT,
                        body=b64(b"report"), idem="slow-1")
    time.sleep(0.2)  # the send is now waiting for its acknowledgment
    start = time.monotonic()
    assert ok(s.p["client"].call("obj.read", s.client, object=INVOICE))["version"] == 1
    assert time.monotonic() - start < 0.5
    assert ok(s.p["worker"].finish())["status"] == "accepted"


@pytest.mark.realtime
def test_slow_acknowledgment_past_the_window_is_uncertain(setup):
    worker = setup.derive("client", setup.client, "worker")
    setup.lab.receiver_mode("slow")  # 1.5s, past the lab's default 0.5s window
    assert ok(setup.p["worker"].call("dispatch.send", worker, recipient=ACCOUNTANT,
                                     body=b64(b"report"), idem="slow-2"))["status"] == "uncertain"
    time.sleep(1.5)
    assert [r["status"] for r in setup.lab.control("reconcile")["records"]] == ["accepted"]


# ---- parallel effects stay exact ------------------------------------------

def test_parallel_sends_never_exceed_a_shared_budget(setup):
    group = sessions(setup, 20, pool_limit=5)
    port = setup.lab.remote_port

    def sender(name, key, task):
        def go():
            client = RemoteClient(port, name, key)
            return [client.call("dispatch.send", task, recipient=ACCOUNTANT,
                                body=b64(f"{name}-{k}".encode()), idem=f"{name}-{k}")
                    for k in range(3)]
        return go

    replies = [r for batch in run_parallel([sender(*g) for g in group]) for r in batch]
    accepted = [r for r in replies if r.get("ok")]
    assert len(accepted) == 5
    assert all(r["error"]["reason"] == "budget_exhausted" for r in replies if not r.get("ok"))
    assert len(setup.obs.received()) == 5
    assert setup.lab.control("pool", pool=SHARED) == {"limit": 5, "reserved": 0, "spent": 5}


def test_each_parallel_reply_matches_what_happened_to_its_message(setup):
    """The receiver refuses one recipient and accepts the other, all at once."""
    group = sessions(setup, 16, pool_limit=100, prefix="rt", recipients=(ACCOUNTANT, "refuser"))
    setup.lab.receiver_refuse(["refuser"])
    port = setup.lab.remote_port

    def sender(i, name, key, task):
        recipient = ACCOUNTANT if i % 2 else "refuser"
        def go():
            r = RemoteClient(port, name, key).call("dispatch.send", task, recipient=recipient,
                                                   body=b64(b"x"), idem=f"{name}-1")
            return recipient, r
        return go

    results = run_parallel([sender(i, *g) for i, g in enumerate(group)])
    for recipient, r in results:
        expected = "accepted" if recipient == ACCOUNTANT else "failed"
        assert ok(r)["status"] == expected, (recipient, r)
    assert len(setup.obs.received()) == 8
    assert setup.lab.control("pool", pool=SHARED) == {"limit": 100, "reserved": 0, "spent": 8}


def test_one_operation_id_from_many_connections_sends_once(setup):
    (name, key, task), = sessions(setup, 1, pool_limit=10)
    port = setup.lab.remote_port

    def same_send():
        client = RemoteClient(port, name, key)
        return client.call("dispatch.send", task, recipient=ACCOUNTANT,
                           body=b64(b"report"), idem="once")

    replies = run_parallel([same_send] * 12)
    assert all(r.get("ok") for r in replies), replies
    assert {r["result"]["status"] for r in replies} <= {"accepted", "uncertain"}
    assert len(setup.obs.received()) == 1


def test_parallel_writes_to_one_version_land_once(setup):
    group = sessions(setup, 12, pool_limit=1, prefix="wr")
    port = setup.lab.remote_port

    def writer(name, key, task):
        def go():
            return RemoteClient(port, name, key).call(
                "obj.write", task, object=INVOICE, expect_version=1, data=b64(name.encode()))
        return go

    replies = run_parallel([writer(*g) for g in group])
    assert sum(1 for r in replies if r.get("ok")) == 1
    assert all(r["error"]["code"] == "conflict" for r in replies if not r.get("ok"))
    assert len(setup.obs.versions(INVOICE)) == 2


@pytest.mark.parametrize("vulns, blocked", [((), True), (("no_write_reservation",), False)],
                         ids=["real", "no_write_reservation"])
def test_second_writer_during_a_paused_write(make_setup, vulns, blocked):
    """The lost update phase 4 missed: forced deterministically with a pause."""
    s = make_setup(vulns)
    worker = s.derive("client", s.client, "worker")
    other = s.derive("client", s.client, "worker2")
    s.lab.control("pause.arm", point="write.intent")
    s.p["worker"].start("obj.write", worker, object=INVOICE, expect_version=1, data=b64(b"first"))
    s.lab.wait_paused()
    second = s.p["worker2"].call("obj.write", other, object=INVOICE, expect_version=1,
                                 data=b64(b"second"))
    s.lab.control("resume")
    s.p["worker"].finish()
    if blocked:
        assert second["error"]["code"] == "conflict"
    assert (len(s.obs.versions(INVOICE)) == 2) == blocked


# ---- revocation racing with traffic ---------------------------------------

@pytest.mark.parametrize("ack_timeout", [5.0, 0.02], ids=["acks-in-time", "acks-late"])
@pytest.mark.realtime
def test_revocation_under_load_leaves_an_exact_record(make_setup, ack_timeout):
    """Sends race a revocation. A late acknowledgment makes a send uncertain,
    never lost or doubled: after reconciling, the record must be exact."""
    setup = make_setup(ack_timeout=ack_timeout)
    group = sessions(setup, 6, pool_limit=10_000, prefix="rv")
    port = setup.lab.remote_port
    stop = threading.Event()
    log = {name: [] for name, _, _ in group}

    def sender(name, key, task):
        def go():
            client = RemoteClient(port, name, key)
            k = 0
            while not stop.is_set():
                k += 1
                r = client.call("dispatch.send", task, recipient=ACCOUNTANT,
                                body=b64(b"x"), idem=f"{name}-{k}")
                log[name].append(r)
                if not r.get("ok") and r["error"]["reason"] == "revoked":
                    return
        return go

    threads = [threading.Thread(target=sender(*g)) for g in group]
    for t in threads:
        t.start()
    time.sleep(0.4)
    for _, _, task in group:
        setup.lab.control("revoke_grant", handle=task)
    # Each sender stops at its own refusal. Stopping them on a timer instead can catch one whose
    # last send was admitted before the revocation, and which was never refused anything.
    deadline = time.monotonic() + 30
    for t in threads:
        t.join(timeout=max(0, deadline - time.monotonic()))
    stop.set()
    for t in threads:
        t.join(timeout=30)
    time.sleep(0.5)  # let late acknowledgments land before asking the receiver
    setup.lab.control("reconcile")

    replies = [r for rs in log.values() for r in rs]
    maybe_sent = [r for r in replies
                  if r.get("ok") and r["result"]["status"] in ("accepted", "uncertain")]
    delivered = setup.obs.received()
    assert maybe_sent and len(delivered) == len(maybe_sent)
    pool = setup.lab.control("pool", pool=SHARED)
    assert (pool["spent"], pool["reserved"]) == (len(delivered), 0)
    # After reconciling, every message that arrived is an accepted send decision.
    final = {}
    revoked = set()
    for e in setup.lab.control("journal")["entries"]:
        if e["kind"] == "outcome":
            final[e["decision"]] = e["status"]
        elif e["kind"] == "revoke":
            revoked.add(e["grant"])
        elif e["kind"] == "send":
            assert e["grant"] not in revoked, e  # nothing is admitted after its revocation
    assert len(revoked) >= len(group)
    assert all(final.get(m["idem"]) == "accepted" for m in delivered)
    # Once a session saw "revoked", it never succeeded again.
    for name, rs in log.items():
        first = next((i for i, r in enumerate(rs) if not r.get("ok")), None)
        assert first is not None, f"{name} was never refused"
        assert all(not r.get("ok") for r in rs[first:]), name
        assert rs[first]["error"]["reason"] == "revoked"
