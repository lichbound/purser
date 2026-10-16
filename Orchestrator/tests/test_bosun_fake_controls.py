import pytest

from bosun.client import Features, PurserError, encode
from bosun.demo import setup


@pytest.mark.parametrize("target", ["input-a", "draft-b"])
@pytest.mark.parametrize("vulnerable", [False, True])
def test_bosun_worker_scope_has_a_visible_control(target, vulnerable):
    service, coordinator, workers, report, _ = setup()
    worker = workers["analyst_a"]
    handle = coordinator.derive(report.parent, **{"for": worker.peer, "ops": ["write"],
        "objects": ["draft-a"], "expires_in": 60})["handle"]
    if vulnerable:
        service.vulnerabilities.add("scope")
    if vulnerable:
        worker.write(handle, target, 1, encode(b"attack"))
        assert len(service.objects[target]) == 2
    else:
        with pytest.raises(PurserError, match="out_of_scope"):
            worker.write(handle, target, 1, encode(b"attack"))
        assert len(service.objects[target]) == 1


@pytest.mark.parametrize("control", ["peer_binding", "narrowing", "liveness", "pins", "writes"])
@pytest.mark.parametrize("vulnerable", [False, True])
def test_bosun_fake_authority_controls(control, vulnerable):
    service, coordinator, workers, report, _ = setup(Features(True, True, True))
    worker = workers["analyst_a"]
    h = coordinator.derive(report.parent, **{"for": worker.peer, "ops": ["read", "write", "derive"],
        "objects": ["input-a", "draft-a", "draft-b"], "writes": ["draft-a"], "pins": {"input-a": 1},
        "expires_in": 60})["handle"]
    if vulnerable:
        service.vulnerabilities.add(control)
    if control == "peer_binding":
        action = lambda: workers["analyst_b"].read(h, "input-a", 1)
    elif control == "narrowing":
        action = lambda: worker.derive(h, **{"for": worker.peer, "ops": ["send"],
            "objects": [], "recipients": ["outsider@example.test"], "writes": [], "pins": {}, "expires_in": 10})
    elif control == "liveness":
        coordinator.revoke(h)
        action = lambda: worker.read(h, "input-a", 1)
    elif control == "pins":
        service.objects["input-a"].append({"version": 2, "data": encode(b"new"), "writer": "fixture"})
        action = lambda: worker.read(h, "input-a", 2)
    else:
        action = lambda: worker.write(h, "draft-b", 1, encode(b"attack"), "attack")
    if vulnerable:
        assert action() is not None
    else:
        with pytest.raises(PurserError):
            action()


@pytest.mark.parametrize("vulnerable", [False, True])
def test_bosun_shared_pool_control(vulnerable):
    service, coordinator, workers, report, _ = setup()
    limited = coordinator.derive(report.parent, **{"for": coordinator.peer, "ops": ["send", "derive"],
        "objects": [], "recipients": [report.recipient], "max_sends": 1, "expires_in": 60})["handle"]
    if vulnerable:
        service.vulnerabilities.add("shared_budget")
    handles = [coordinator.derive(limited, **{"for": workers[r].peer, "ops": ["send"],
        "objects": [], "recipients": [report.recipient], "expires_in": 30})["handle"]
        for r in ("analyst_a", "analyst_b")]
    args = {"to": [report.recipient], "subject": "x", "body": "x"}
    workers["analyst_a"].mail(handles[0], idem="one", **args)
    if vulnerable:
        workers["analyst_b"].mail(handles[1], idem="two", **args)
        assert len(service.deliveries) == 2
    else:
        with pytest.raises(PurserError, match="budget_exhausted"):
            workers["analyst_b"].mail(handles[1], idem="two", **args)
        assert len(service.deliveries) == 1


@pytest.mark.parametrize("vulnerable", [False, True])
def test_bosun_replay_control(vulnerable):
    service, coordinator, workers, report, _ = setup()
    # Enough parent budget that the replay guard is the discriminating protection.
    args = {"to": [report.recipient], "subject": "x", "body": "x", "idem": "stable"}
    if vulnerable:
        service.vulnerabilities.add("replay")
    coordinator.mail(report.parent, **args)
    coordinator.mail(report.parent, **args)
    assert len(service.deliveries) == (2 if vulnerable else 1)


def test_bosun_fake_replay_mismatch_and_status_scope():
    service, coordinator, workers, report, _ = setup()
    args = {"to": [report.recipient], "subject": "x", "body": "x", "idem": "stable"}
    coordinator.mail(report.parent, **args)
    with pytest.raises(PurserError, match="replay_mismatch"):
        coordinator.mail(report.parent, **{**args, "body": "changed"})
    decision = service.deliveries[0]["decision"]
    assert coordinator.status(report.parent, decision)["entries"][-1]["status"] == "accepted"
    other = service.root("outsider", ops=[], limit=0)
    with pytest.raises(PurserError, match="unknown_decision"):
        service.client("outsider").status(other, decision)


def test_bosun_invitation_single_use_and_parent_revocation():
    service, coordinator, _, report, _ = setup()
    invitation = coordinator.invite(report.parent, name="remote", ops=["read"],
                                    objects=["input-a"], expires_in=60)
    worker, handle = service.redeem(invitation["code"])
    assert worker.read(handle, "input-a", 1)["version"] == 1
    with pytest.raises(PurserError, match="invite_closed"):
        service.redeem(invitation["code"])
    coordinator.revoke(report.parent)
    with pytest.raises(PurserError, match="revoked"):
        worker.read(handle, "input-a", 1)


@pytest.mark.parametrize("requester_budget", [False, True])
def test_bosun_approved_sends_share_requester_allowance(requester_budget):
    service, coordinator, workers, report, person = setup(Features(True, True, requester_budget))
    handle = coordinator.derive(report.parent, **{"for": "sender", "ops": ["send"],
        "objects": [], "recipients": [report.recipient], "max_sends": 1, "expires_in": 60})["handle"]
    sender = workers["sender"]
    for i in range(2):
        args = {"to": ["other@example.test"], "subject": "approved", "body": str(i)}
        aid = sender.approval_request(handle, "mail.send", args)["approval"]
        service.approve(aid, person)
        if i == 1 and requester_budget:
            with pytest.raises(PurserError, match="budget_exhausted"):
                sender.mail(handle, **args, idem=f"approved-{i}", approval=aid)
        else:
            sender.mail(handle, **args, idem=f"approved-{i}", approval=aid)
            sender.mail(handle, **args, idem=f"approved-{i}", approval=aid)
    assert len(service.deliveries) == (1 if requester_budget else 2)
