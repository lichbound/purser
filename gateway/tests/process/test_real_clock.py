"""The gateway on real elapsed time: deadlines pass on their own, and survive a crash.

These run in real time, so their deadlines are a few seconds long.
"""

import json
import sqlite3
import time

import pytest

from harness.lab import LabError
from lab_setup import INVOICE, ok, reason

pytestmark = pytest.mark.realtime


@pytest.fixture
def real(make_setup):
    return make_setup(clock="real")


def test_a_grant_expires_on_its_own(real):
    s = real
    task = s.lab.issue_root("worker", ops={"read"}, objects={INVOICE}, expires_in=1.5)
    assert ok(s.p["worker"].call("obj.read", task, object=INVOICE))["version"] == 1
    time.sleep(2)
    assert reason(s.p["worker"].call("obj.read", task, object=INVOICE)) == "expired"


def test_elapsed_time_carries_on_through_a_crash(real):
    s = real
    task = s.lab.issue_root("worker", ops={"read"}, objects={INVOICE}, expires_in=3)
    before = s.lab.control("clock.read")
    s.lab.crash_and_restart()  # killed without warning: nothing saved on the way out
    time.sleep(1)
    after = s.lab.control("clock.read")
    assert after["certain"]  # same boot: the kernel kept counting while it was down
    assert after["now"] >= before["now"] + 1 and after["measured"] >= before["measured"] + 1
    assert ok(s.p["worker"].call("obj.read", task, object=INVOICE))["version"] == 1
    time.sleep(max(0.0, 3.5 - (after["now"] - before["now"])))
    assert reason(s.p["worker"].call("obj.read", task, object=INVOICE)) == "expired"


def test_a_real_clock_cant_be_wound_forward(real):
    with pytest.raises(LabError, match="can't be advanced"):
        real.lab.control("clock.advance", seconds=3600)


def test_the_clock_is_saved_every_few_seconds(real):
    """Across a reboot, measured time since the last save is lost to recovery waits."""

    def saved():
        db = sqlite3.connect(f"file:{real.lab.root / 'broker.db'}?mode=ro", uri=True)
        try:
            return json.loads(db.execute("SELECT value FROM meta WHERE key = 'clock'").fetchone()[0])
        finally:
            db.close()

    first = saved()
    time.sleep(5)
    assert saved()["measured"] >= first["measured"] + 2
