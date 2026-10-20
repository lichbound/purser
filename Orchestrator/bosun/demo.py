"""Explicitly simulated fixture; never used as a fallback for a real gateway."""

from dataclasses import asdict

from .client import Features
from .state_json import document
from .fake import FakePurser
from .workflow import Report, STEPS


def setup(features=Features()):
    service = FakePurser(features)
    for object, data in {"input-a": b"first input", "input-b": b"second input",
                         "draft-a": b"", "draft-b": b"", "report": b""}.items():
        service.create(object, data)
    coordinator = service.client("coordinator")
    workers = {role: service.client(role) for role in STEPS}
    source = service.root("person", ops=["derive", "read", "write", "send"],
                          objects=list(service.objects), recipients=["accountant@example.test", "other@example.test"],
                          limit=5, person=True)
    parent = service.client("person").derive(source, **{
        "for": coordinator.peer, "ops": ["derive", "read", "write", "send"],
        "objects": list(service.objects), "recipients": ["accountant@example.test"],
        "expires_in": 1200})["handle"]
    return service, coordinator, workers, Report(parent), source


def export(service):
    names = ("grants", "objects", "pools", "replays", "decisions", "approvals",
             "invitations", "deliveries", "calls", "losses", "now", "uncertain_next")
    return {**{name: getattr(service, name) for name in names}, "demo": True, "schema": 1,
            "features": asdict(service.features), "peers": sorted(service.peers),
            "people": sorted(service.people)}


def restore(state):
    state = document(state, "simulated service")
    if state.get("demo") is not True:
        raise ValueError("not a demo service snapshot")
    service = FakePurser(Features(**state["features"]))
    for name, value in state.items():
        if name not in {"features", "demo", "peers", "people", "schema"}:
            setattr(service, name, value)
    service.peers, service.people = set(state["peers"]), set(state["people"])
    return service
