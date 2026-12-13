"""Changing the model after setup (W12(a), D35-C7, slice 13), with no hand-edited state.

On the golden-path VM (2026-12-05) Google had retired the model mid-run, and moving the
analysts to another one took two hand edits: the person's envelope in `service.json`, and
Bosun's saved scope. Here the operator changes the envelope with `purser-admin envelope
change` on the running service (gateway step 61), Bosun saves the new model with
`python3 -m bosun.signed model`, and the person approves the renewal that names it. The
stand-in Gemini's own log shows which model each report called.
"""

import json
import subprocess
import sys

import pytest

from bosun import signed
from bosun.channel import read_bundle
from bosun.schedule import tick
from bosun.service_run import configuration
from service_fixture import GATEWAY, ORCH
from test_bosun_typed_model import enroll, endpoint, model_for, typed_home  # noqa: F401 (fixture)
from test_bosun_model import MODEL

NEW = "gemini-3.7-flash-lite"


def new_endpoint(gemini):
    return f"POST {gemini.base}/v1beta/models/{NEW}:generateContent"


def operator(service, *argv):
    done = subprocess.run([sys.executable, "-m", "purser.admin", "--state", str(service.state), *argv],
                          cwd=GATEWAY, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def bosun_model(config_path, model):
    return subprocess.run([sys.executable, "-m", "bosun.signed", "model", model, "--config", str(config_path)],
                          cwd=ORCH, capture_output=True, text=True, timeout=60)


def enrolled(service, person, gemini):
    invitation = person.invite()
    with pytest.raises(signed.Waiting):
        enroll(service, invitation, model=model_for(gemini), model_calls=2)
    [request] = person.pending()
    assert person.decide(request)["ok"]
    return enroll(service, invitation, model=model_for(gemini), model_calls=2)


def models_called(gemini):
    return [c["path"].rsplit("/", 1)[1].split(":")[0] for c in gemini.calls]


def test_the_model_changes_on_a_running_install_and_the_person_approves_it(typed_home):
    service, person, gemini = typed_home
    config_path = enrolled(service, person, gemini)
    assert tick(config_path, service.directory / "runs", "weekly")["state"] == "complete"
    assert models_called(gemini) == [MODEL] * 4

    # The operator moves the person's envelope to the new model, with the service running.
    changed = operator(service, "envelope", "change", "test-person", "--add-endpoint", new_endpoint(gemini),
                       "--remove-endpoint", endpoint(gemini.base))
    assert changed["envelope"]["endpoints"] == [new_endpoint(gemini)]

    # Bosun saves the new model. Nothing is approved yet, so nothing new runs.
    said = bosun_model(config_path, NEW)
    assert said.returncode == 0, said.stderr
    assert f"--add-endpoint '{new_endpoint(gemini)}'" in said.stdout
    assert configuration(config_path)["model_operation"]["model"] == MODEL
    waiting = tick(config_path, service.directory / "runs", "weekly")
    assert waiting["state"] == "waiting_for_authority" and waiting["run"] is None
    [renewal] = person.pending()
    asked = read_bundle(config_path.parent / "authority.json")["renewal"]["scope"]
    assert asked["operations"][0]["limits"]["models"] == [NEW]
    assert len(gemini.calls) == 4

    # The person approves the root naming the new model; the next report calls it.
    assert person.decide(renewal)["ok"]
    result = tick(config_path, service.directory / "runs", "weekly")
    assert result["state"] == "complete", result
    assert models_called(gemini) == [MODEL] * 4 + [NEW] * 4
    assert configuration(config_path)["model_operation"]["model"] == NEW
    assert len(service.provider.submissions) == 2

    # Nothing was edited by hand: service.json is what the command wrote, the old file kept.
    state = service.state
    saved = json.loads((state / "service.json").read_text())["root_request_caps"]["envelopes"]["test-person"]
    assert saved["endpoints"] == [new_endpoint(gemini)]
    assert endpoint(gemini.base) in (state / "service.json.prev").read_text()
    checks = {i["check"]: i for i in operator(service, "check", "--json")["checks"]}
    assert checks["roots and envelopes"]["status"] == "warn"  # the first root still names the old model


@pytest.mark.parametrize("vulns", [(), ("model_change_early",)], ids=["real", "model_change_early"])
def test_the_configuration_takes_the_new_model_only_once_approved(typed_home, vulns):
    service, person, gemini = typed_home
    config_path = enrolled(service, person, gemini)
    result = signed.change_model(config_path, NEW, vulnerabilities=vulns)
    assert result["to"] == NEW and result["endpoints"]["new"] == new_endpoint(gemini)
    assert configuration(config_path)["model_operation"]["model"] == (NEW if vulns else MODEL)
    assert read_bundle(config_path.parent / "authority.json")["scope"]["operations"][0]["limits"]["models"] == [NEW]


def test_a_model_change_is_refused_when_it_cant_be_asked_for_cleanly(typed_home):
    service, person, gemini = typed_home
    config_path = enrolled(service, person, gemini)
    with pytest.raises(ValueError, match="already uses"):
        signed.change_model(config_path, MODEL)
    with pytest.raises(ValueError):
        signed.change_model(config_path, "models/../other")
    signed.change_model(config_path, NEW)
    with pytest.raises(ValueError, match="waiting for the person's approval"):
        signed.change_model(config_path, "gemini-other")  # saved, not yet asked
    tick(config_path, service.directory / "runs", "weekly")  # asks for the renewal
    with pytest.raises(ValueError, match="already asked for"):
        signed.change_model(config_path, "gemini-other")
    refused = bosun_model(config_path, "gemini-other")
    assert refused.returncode == 1 and "model not changed" in refused.stderr


def test_an_interim_coordinator_has_no_model_to_change(tmp_path):
    config_path = tmp_path / "coordinator.json"
    config_path.write_text("{}")
    with pytest.raises(ValueError, match="interim"):
        signed.change_model(config_path, NEW)
