"""Signed setup and renewal (D34, slice 10), against a real signed-mode service.

The coordinator is admitted with the person's zero-operation invitation, asks
for its exact scope, and adopts only what the person approved. Renewal asks
again with the same scope, only between runs. Outcomes come from the gateway's
operator views and the SMTP provider's log, never from Bosun's own word.
"""

import json

import pytest

from bosun import signed
from bosun.channel import read_bundle, secret_file
from bosun.client import ReplyLost, WireClient
from bosun.schedule import tick
from bosun.service_run import configuration, connect
from bosun.service_setup import MAX_LIFETIME
from person_device import Person
from service_fixture import Service

INBOX = "accountant@example.test"
CAPS = {"ops": ["derive", "http", "read", "send", "write"], "max_seconds": MAX_LIFETIME,
        "budgets": {"send": 1000, "http": 1000},
        "envelopes": {"test-person": {"recipients": [INBOX], "endpoints": []}}}


class SignedService(Service):
    """The standing service, cut over to person-signed roots (D28-C1)."""

    def __init__(self, directory):
        state = directory / "service"
        state.mkdir(parents=True, mode=0o700)
        (state / "service.json").write_text(json.dumps({"locker": "file", "root_request_caps": CAPS,
                                                        "settle_seconds": 0, "health_seconds": 0}))
        (state / "service.json").chmod(0o600)
        super().__init__(directory)


@pytest.fixture
def home(tmp_path):
    service = SignedService(tmp_path)
    try:
        person = Person(service)
        yield service, person
    finally:
        service.close()


def enroll(service, invitation, **kw):
    options = dict(person="test-person", recipient=INBOX, grant_recipient=INBOX, confirmed_send=True,
                   reports=4, wait=0, sleep=lambda s: None)
    options.update(kw)
    return signed.setup(service.state, service.directory / "bosun", invitation=invitation, **options)


def _journal(service):
    import sqlite3
    with sqlite3.connect(service.state / "broker.db") as db:
        return [json.loads(b) for (b,) in db.execute("SELECT body FROM journal ORDER BY seq")]


def root_requests(service):
    return [e for e in _journal(service) if e["kind"] == "root_requested"]


def adopted(service, person, **kw):
    """Setup asks, the person approves, setup is run again and adopts."""
    invitation = person.invite()
    with pytest.raises(signed.Waiting):
        enroll(service, invitation, **kw)
    [request] = person.pending()
    assert person.decide(request)["ok"]
    return enroll(service, invitation, **kw), request


# ---- setup ----------------------------------------------------------------------------

def test_signed_setup_asks_adopts_and_runs_a_report(home):
    service, person = home
    config_path, request = adopted(service, person)
    config = configuration(config_path)
    authority = read_bundle(config_path.parent / "authority.json")
    assert authority["mode"] == "signed" and authority["request"] == request and authority["person"] == "test-person"
    assert config_path.stat().st_mode & 0o077 == 0
    # The operator issued nothing: the root came from the person's signature.
    assert not [e for e in _journal(service) if e["kind"] == "operator" and e.get("action", "").startswith("root.")]
    roots = service.admin("root", "list")["roots"]
    assert {r["holder"] for r in roots} == {"test-person"}
    # The adopted grant is exactly the scope asked for, and works for a whole report.
    described = connect(config).describe(config["parent"])
    assert described["objects"] == sorted(authority["scope"]["objects"]) and described["status"] == "active"
    result = tick(config_path, service.directory / "runs", "weekly")
    assert result["state"] == "complete"
    assert len(service.provider.submissions) == 1


def test_setup_refuses_an_interim_service(tmp_path):
    service = Service(tmp_path)
    try:
        with pytest.raises(ValueError, match="signed mode"):
            signed.setup(service.state, tmp_path / "bosun", person="test-person", recipient=INBOX,
                         grant_recipient=INBOX, confirmed_send=True, invitation={}, wait=0)
    finally:
        service.close()


@pytest.mark.parametrize("vulns", [(), ("invitation_pin_unchecked",)], ids=["real", "invitation_pin_unchecked"])
def test_an_invitation_from_another_gateway_is_refused(home, vulns):
    service, person = home
    invitation = {**person.invite(), "certificate_sha256": "0" * 64}
    if not vulns:
        with pytest.raises(ValueError, match="another gateway"):
            enroll(service, invitation)
        assert not (service.directory / "bosun" / "setup.json").exists() or \
            "key" not in read_bundle(service.directory / "bosun" / "setup.json")
    else:
        with pytest.raises(signed.Waiting):
            enroll(service, invitation, vulnerabilities=vulns)


def test_a_declined_request_adopts_nothing(home):
    service, person = home
    invitation = person.invite()
    with pytest.raises(signed.Waiting):
        enroll(service, invitation)
    [request] = person.pending()
    assert person.decide(request, approve=False)["ok"]
    with pytest.raises(PermissionError, match="declined"):
        enroll(service, invitation)
    assert not (service.directory / "bosun" / "coordinator.json").exists()


def test_rerunning_setup_never_asks_twice(home):
    service, person = home
    invitation = person.invite()
    for _ in range(3):
        with pytest.raises(signed.Waiting):
            enroll(service, invitation)
    assert len(root_requests(service)) == 2  # the person's own root, and one for the coordinator


@pytest.mark.parametrize("vulns", [(), ("adopt_unchecked",)], ids=["real", "adopt_unchecked"])
def test_only_the_exact_request_is_adopted(home, vulns):
    service, person = home
    invitation = person.invite()
    with pytest.raises(signed.Waiting):
        enroll(service, invitation)
    progress = service.directory / "bosun" / "setup.json"
    known = read_bundle(progress)
    # The coordinator (or anything holding its key) asks for more, and the person approves that.
    client = connect({"address": known["address"], "pin": service.admin("status")["certificate_sha256"],
                      "peer": known["peer"], "key": known["key"]})
    wider = client.call("root.request", None, {"person": "test-person", "idem": "wider",
                                               "scope": {**known["scope"], "budget": known["scope"]["budget"] + 50}})
    client.close()
    assert person.decide(wider["request"])["ok"]
    secret_file(progress, {**known, "request": wider["request"]})  # setup.json now points at it
    if vulns:
        assert enroll(service, invitation, vulnerabilities=vulns).exists()
    else:
        with pytest.raises(PermissionError, match="doesn't match"):
            enroll(service, invitation)


@pytest.mark.parametrize("vulns, asked", [((), 1), (("renew_new_idem",), 2)], ids=["real", "renew_new_idem"])
def test_a_lost_reply_is_retried_under_the_same_id(home, monkeypatch, vulns, asked):
    service, person = home
    invitation = person.invite()
    original, lost = WireClient.call, []

    def lose_first_request_reply(self, op, handle, args):
        result = original(self, op, handle, args)
        if op == "root.request" and not lost:
            lost.append(args["idem"])
            raise ReplyLost("reply lost after the gateway acted")
        return result

    monkeypatch.setattr(WireClient, "call", lose_first_request_reply)
    with pytest.raises(signed.Waiting):
        enroll(service, invitation, vulnerabilities=vulns)
    coordinator = [e for e in root_requests(service) if e["requester"] == "bosun-coordinator"]
    assert len(coordinator) == asked


# ---- renewal ---------------------------------------------------------------------------

def test_renewal_asks_for_the_same_scope_and_swaps_between_runs(home):
    service, person = home
    config_path, first = adopted(service, person, lifetime=3600)  # under a day: due for renewal
    before = configuration(config_path)["parent"]
    waiting = signed.ensure_authority(config_path, wait=0, sleep=lambda s: None)
    assert waiting["state"] == "waiting"
    assert configuration(config_path)["parent"] == before  # nothing changes before approval
    [request] = person.pending()
    asked = next(e for e in root_requests(service) if e["request"] == request)
    original = next(e for e in root_requests(service) if e["request"] == first)
    assert asked["scope"] == original["scope"]  # never wider, never different
    assert person.decide(request)["ok"]
    renewed = signed.ensure_authority(config_path, wait=0, sleep=lambda s: None)
    assert renewed["state"] == "renewed"
    assert configuration(config_path)["parent"] != before
    assert read_bundle(config_path.parent / "authority.json")["renewal"] is None


@pytest.mark.parametrize("vulns", [(), ("renew_while_running",)], ids=["real", "renew_while_running"])
def test_renewal_never_happens_under_an_unfinished_run(home, vulns):
    service, person = home
    config_path, _ = adopted(service, person, lifetime=3600)
    result = signed.ensure_authority(config_path, active_run=True, wait=0, sleep=lambda s: None,
                                     vulnerabilities=vulns)
    assert (result["state"] == "current") == (not vulns)
    assert bool(person.pending()) == bool(vulns)


def test_the_scheduler_waits_for_an_unapproved_renewal_then_runs(home):
    service, person = home
    config_path, _ = adopted(service, person, lifetime=3600)
    authority = lambda path, active_run: signed.ensure_authority(path, active_run=active_run, wait=0,
                                                                 sleep=lambda s: None)
    runs = service.directory / "runs"
    result = tick(config_path, runs, "weekly", authority=authority)
    assert result["state"] == "waiting_for_authority" and not result["reserved"]
    assert "waiting for test-person's approval" in result["detail"]
    assert not (config_path.parent / "schedule.json").exists()  # nothing reserved, nothing started
    [request] = person.pending()
    assert person.decide(request)["ok"]
    result = tick(config_path, runs, "weekly", authority=authority)
    assert result["state"] == "complete"
    assert len(service.provider.submissions) == 1


def test_a_declined_renewal_is_asked_again_as_a_new_attempt(home):
    service, person = home
    config_path, _ = adopted(service, person, lifetime=3600)
    signed.ensure_authority(config_path, wait=0, sleep=lambda s: None)
    [request] = person.pending()
    assert person.decide(request, approve=False)["ok"]
    result = signed.ensure_authority(config_path, wait=0, sleep=lambda s: None)
    assert result["state"] == "waiting" and "declined" in result["detail"]
    signed.ensure_authority(config_path, wait=0, sleep=lambda s: None)
    [again] = person.pending()
    assert again != request
    assert read_bundle(config_path.parent / "authority.json")["renewal"]["attempt"] == 2


def test_an_interim_coordinator_is_left_alone(tmp_path):
    service = Service(tmp_path)
    try:
        config_path = service.enroll()
        assert signed.ensure_authority(config_path) == {"state": "interim"}
        assert tick(config_path, tmp_path / "runs", "weekly")["state"] == "complete"
    finally:
        service.close()


def test_an_approval_revoked_before_adoption_is_not_adopted(home):
    service, person = home
    invitation = person.invite()
    with pytest.raises(signed.Waiting):
        enroll(service, invitation)
    [request] = person.pending()
    assert person.decide(request)["ok"]
    coordinator_root = next(r["grant"] for r in person.roots() if r["ops"] != ["derive"])
    assert person.act("revoke_root", coordinator_root)["ok"]  # he changes his mind first
    with pytest.raises(PermissionError):
        enroll(service, invitation)
    assert not (service.directory / "bosun" / "coordinator.json").exists()


def test_a_revoked_root_is_renewed_even_with_days_left(home):
    service, person = home
    config_path, _ = adopted(service, person)  # seven days: nothing due by time
    assert signed.ensure_authority(config_path, wait=0, sleep=lambda s: None)["state"] == "current"
    coordinator_root = next(r["grant"] for r in person.roots() if r["ops"] != ["derive"])
    assert person.act("revoke_root", coordinator_root)["ok"]
    result = signed.ensure_authority(config_path, wait=0, sleep=lambda s: None)
    assert result["state"] == "waiting" and len(person.pending()) == 1
