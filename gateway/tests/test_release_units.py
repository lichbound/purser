"""Release listings and the certificate timer's units (D35-C4, step 58). No service, no git."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

from purser.units import cert_units
from purser.upgrade import TAG, VULNERABILITIES, Upgrade, releases

REPO = Path(__file__).resolve().parents[2]
PORTAL = {"cert": "/home/matt/.purser/portal/cert.pem", "key": "/home/matt/.purser/portal/key.pem",
          "rp_id": "gateway.tail1234.ts.net"}


def test_the_releases_table_names_each_tags_schema_and_protocol():
    text = ("| Tag | Storage schema | Wire protocol | What |\n|---|---|---|---|\n"
            "| v0.58.0 | 13 | 1 | first |\n| `v0.59.0` | 14 | 1 | second |\n| v1.0 | 3 | 1 | not a tag |\n"
            "| Tag | x | y | z |\n")
    assert releases(text) == {"v0.58.0": {"schema": 13, "protocol": 1},
                              "v0.59.0": {"schema": 14, "protocol": 1}}


def test_this_checkouts_releases_list_the_current_schema_and_protocol():
    from purser import migrations
    listed = releases((REPO / "RELEASES.md").read_text())
    assert listed and max(r["schema"] for r in listed.values()) == migrations.LATEST
    assert {r["protocol"] for r in listed.values()} == {1}


@pytest.mark.parametrize("tag, ok", [("v0.58.0", True), ("v10.0.12", True), ("v0.58", False),
                                     ("main", False), ("v0.58.0; rm -rf /", False), ("-v0.58.0", False)])
def test_only_release_shaped_tags(tag, ok):
    assert bool(TAG.fullmatch(tag)) == ok


def test_an_unknown_switch_is_refused():
    with pytest.raises(ValueError):
        Upgrade(Path("/tmp/x"), "v0.58.0", vulns=["nope"])
    assert "upgrade_restores_itself" in VULNERABILITIES


def test_no_portal_no_timer():
    assert cert_units({"portal": None}) is None


def test_the_timer_renews_the_portals_own_certificate_daily():
    units = cert_units({"portal": PORTAL})
    service, timer = units["purser-cert.service"], units["purser-cert.timer"]
    assert ("ExecStart=/usr/bin/tailscale cert --cert-file /home/matt/.purser/portal/cert.pem "
            "--key-file /home/matt/.purser/portal/key.pem gateway.tail1234.ts.net\n") in service
    assert "Type=oneshot" in service and "UMask=0077" in service
    assert "OnCalendar=daily" in timer and "RandomizedDelaySec=1h" in timer and "Persistent=true" in timer


@pytest.mark.parametrize("field, value", [("cert", "relative/cert.pem"), ("cert", "/a b/cert.pem"),
                                          ("key", "/x/key.pem\nExecStart=/bin/sh"), ("key", "/x/../etc/key"),
                                          ("rp_id", "localhost"), ("rp_id", "a.b --cert-file /etc/x")])
def test_anything_but_a_plain_path_or_host_writes_no_unit(field, value):
    with pytest.raises(ValueError):
        cert_units({"portal": {**PORTAL, field: value}})


def test_the_command_writes_both_units_only_with_a_portal(tmp_path):
    state = tmp_path / "service"
    state.mkdir()
    (state / "service.json").write_text(json.dumps({"locker": "file"}))
    run = lambda: subprocess.run([sys.executable, "-m", "purser.units", "cert-timer", "--state", str(state),  # noqa: E731
                                  "--dir", str(tmp_path / "units")], cwd=REPO / "gateway",
                                 capture_output=True, text=True, timeout=60)
    r = run()
    assert r.returncode == 0 and "No portal" in r.stdout and not (tmp_path / "units").exists()
    (state / "service.json").write_text(json.dumps({"locker": "file", "portal": {
        "origin": "https://gateway.tail1234.ts.net:8755", "cert": "/home/matt/p/cert.pem", "key": "/home/matt/p/key.pem"}}))
    r = run()
    assert r.returncode == 0 and "tailscale set --operator" in r.stdout
    written = {p.name: p.read_text() for p in (tmp_path / "units").iterdir()}
    assert written == cert_units({"portal": {"cert": "/home/matt/p/cert.pem", "key": "/home/matt/p/key.pem",
                                             "rp_id": "gateway.tail1234.ts.net"}})
