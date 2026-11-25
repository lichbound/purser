"""`purser-admin check` (step 53): a read-only first-run and pre-upgrade check.

Run as the operator runs it, a separate process, against state directories
with and without a running service. Checked from outside: its exit code, its
report, and that the state directory and journal are unchanged afterwards.
"""

import datetime
import json
import os
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from harness.portal_lab import ORIGIN, make_cert
from purser import migrations
from test_service import GATEWAY, Running

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
SECRET = "Bearer synthetic-check53"


def check(state, *extra):
    out = subprocess.run([sys.executable, "-m", "purser.admin", "--state", str(state), "check", "--json", *extra],
                         cwd=GATEWAY, capture_output=True, text=True, timeout=60)
    report = json.loads(out.stdout) if out.stdout.strip().startswith("{") else None
    return out.returncode, report, out


def by_name(report):
    return {i["check"]: i for i in report["checks"]}


def write_config(state, **values):
    state.mkdir(parents=True, exist_ok=True)
    os.chmod(state, 0o700)
    cfg = {"locker": "file", "settle_seconds": 0, "health_seconds": 0, **values}
    (state / "service.json").write_text(json.dumps(cfg))
    (state / "service.json").chmod(0o600)


def portal_config(tmp_path, host="portal.test", **over):
    cert, key = make_cert(tmp_path / "ptls", host=host)
    return {"origin": ORIGIN, "cert": str(cert), "key": str(key), "listen": "127.0.0.1", "port": 0, **over}


def snapshot(state):
    return {p.relative_to(state): (p.stat().st_mtime_ns, p.stat().st_size)
            for p in state.rglob("*") if p.is_file() and p.name != "service.lock"}


# ---- without a running service ----------------------------------------------------

def test_a_fresh_lab_directory_passes_with_notes(tmp_path):
    state = tmp_path / "s"
    write_config(state)
    code, report, _ = check(state)
    assert code == 0 and report["service"] == "not running"
    items = by_name(report)
    assert items["service.json"]["status"] == "ok"
    assert items["locker backend"]["status"] == "warn"  # file: a lab backend
    assert items["root authority"]["status"] == "warn"  # interim until caps
    assert items["schema"]["status"] == "ok" and "first start" in items["schema"]["detail"]
    assert report["summary"]["fail"] == 0


def test_a_config_that_wouldnt_start_fails(tmp_path):
    state = tmp_path / "s"
    write_config(state, portal={"origin": "http://portal.test", "cert": "c", "key": "k"})
    code, report, _ = check(state)
    assert code == 1
    [item] = report["checks"]
    assert item["check"] == "service.json" and "portal origin" in item["detail"]


def test_an_open_state_directory_fails(tmp_path):
    state = tmp_path / "s"
    write_config(state)
    os.chmod(state, 0o755)
    code, report, _ = check(state)
    assert code == 1 and by_name(report)["state directory"]["status"] == "fail"


@pytest.mark.parametrize("problem, check_name, status", [
    ("other-name", "portal certificate name", "fail"),
    ("wrong-key", "portal key", "fail"),
    ("open-key", "portal key mode", "warn"),
    ("missing", "portal certificate", "fail"),
])
def test_portal_certificate_problems_are_named(tmp_path, problem, check_name, status):
    state = tmp_path / "s"
    portal = portal_config(tmp_path, host="elsewhere.test" if problem == "other-name" else "portal.test")
    if problem == "wrong-key":
        _, other_key = make_cert(tmp_path / "other")
        portal["key"] = str(other_key)
    if problem == "open-key":
        os.chmod(portal["key"], 0o644)
    if problem == "missing":
        portal["cert"] = str(tmp_path / "nowhere.pem")
    write_config(state, portal=portal)
    code, report, _ = check(state)
    assert by_name(report)[check_name]["status"] == status
    assert code == (1 if status == "fail" else 0)


@pytest.mark.parametrize("days, status, words", [(5, "warn", "ends in 5 days"), (-1, "fail", "expired")])
def test_a_certificate_near_or_past_its_end_is_flagged(tmp_path, days, status, words):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "portal.test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - datetime.timedelta(days=80))
            .not_valid_after(now + datetime.timedelta(days=days, hours=1 if days > 0 else 0))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("portal.test")]), critical=False)
            .sign(key, hashes.SHA256()))
    (tmp_path / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()))
    os.chmod(tmp_path / "k.pem", 0o600)
    state = tmp_path / "s"
    write_config(state, portal={"origin": ORIGIN, "cert": str(tmp_path / "c.pem"), "key": str(tmp_path / "k.pem")})
    code, report, _ = check(state)
    item = by_name(report)["portal certificate"]
    assert item["status"] == status and words in item["detail"]
    assert code == (1 if status == "fail" else 0)


def test_an_older_schema_is_a_note_and_a_newer_one_fails_and_nothing_changes(tmp_path):
    state = tmp_path / "s"
    shutil.copytree(FIXTURES / "state-step40", state)
    write_config(state)
    before = snapshot(state)
    code, report, _ = check(state)
    item = by_name(report)["schema"]
    assert item["status"] == "warn" and f"to {migrations.LATEST}" in item["detail"] and code == 0
    assert snapshot(state) == before  # read-only: no migration, no copy, no write
    db = sqlite3.connect(state / "broker.db")
    db.execute(f"PRAGMA user_version = {migrations.LATEST + 1}")
    db.commit()
    db.close()
    code, report, _ = check(state)
    assert code == 1 and by_name(report)["schema"]["status"] == "fail"


# ---- with a running service --------------------------------------------------------

def test_a_running_service_adds_live_checks_and_reveals_no_secret(tmp_path):
    from test_root_requests_service import CAPS, pair
    state = tmp_path / "service"
    write_config(state, root_request_caps=CAPS, portal=portal_config(tmp_path))
    s = Running(state).start()
    try:
        pair(s)  # matt has a device, and no envelope in CAPS
        s.ok("account.add", name="matt/api", kind="http", config={"origin": "https://api.example.test"},
             header="Authorization", credential=SECRET, idem="check53")  # sealed, waiting for matt
        mount = tmp_path / "project"
        mount.mkdir()
        s.ok("mount.add", name="proj", path=str(mount), owner="matt")
        journal_before = len(s.journal())
        code, report, out = check(state)
        assert report["service"] == "running"
        items = by_name(report)
        assert items["clock"]["status"] == "ok" and items["locker"]["status"] == "ok"
        assert items["schema"]["detail"] == str(migrations.LATEST)
        assert items["root authority"]["status"] == "ok"
        assert items["envelopes"]["status"] == "warn" and "matt" in items["envelopes"]["detail"]
        assert items["portal listener"]["status"] == "ok" and items["notices"]["status"] == "ok"
        assert items["mount proj"]["status"] == "ok"
        assert SECRET not in out.stdout and "synthetic" not in out.stdout
        assert len(s.journal()) == journal_before  # the check journals nothing and changes nothing
        assert code == 0
        shutil.rmtree(mount)  # a mapped directory that's gone fails
        code, report, _ = check(state)
        assert code == 1 and by_name(report)["mount proj"]["status"] == "fail"
    finally:
        s.stop()


def test_the_text_report_reads_plainly(tmp_path):
    state = tmp_path / "s"
    write_config(state)
    out = subprocess.run([sys.executable, "-m", "purser.admin", "--state", str(state), "check"],
                         cwd=GATEWAY, capture_output=True, text=True, timeout=60)
    assert out.returncode == 0
    assert "WARN  locker backend: file: a lab backend" in out.stdout
    assert out.stdout.strip().splitlines()[-1].endswith("failing (service not running)")
