"""Real elapsed time (D7): restarts, reboots, pauses, and a wall clock that lies.

The real clock reads three sources, faked here: the kernel's boot-time
counter (counts sleep, starts over at reboot), the wall clock (anyone with
the machine can set it), and the boot ID. Deadlines take the larger
estimate; waits that grant authority count only measured time.
"""

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from purser.broker import RECOVERY_WAIT, Broker, Denied
from purser.clock import ElapsedClock, VirtualClock
from purser.journal import Journal
from purser.receiver import FakeReceiver
from purser.store import VersionedStore

HOUR = 3600.0


class Machine:
    """Fake time sources for one machine, which can sleep, pause, and reboot."""

    def __init__(self):
        self.boot, self.wall, self.boots = 100.0, 1_800_000_000.0, 1

    def clock(self) -> ElapsedClock:
        return ElapsedClock(lambda: self.boot, lambda: self.wall,
                            lambda: f"boot-{self.boots}")

    def run(self, seconds):  # time passes, measured by the kernel and seen on the wall
        self.boot += seconds
        self.wall += seconds

    def pause(self, seconds):  # a virtual machine paused: the wall moves, the counter doesn't
        self.wall += seconds

    def reboot(self, off_for, wall_shift=0.0):
        self.boots += 1
        self.boot = 5.0
        self.wall += off_for + wall_shift


# ---- the clock alone ---------------------------------------------------------

def test_measured_time_counts_toward_both():
    m = Machine()
    c = m.clock()
    m.run(90)
    assert (c.now(), c.measured(), c.certain) == (90, 90, True)


def test_a_pause_counts_toward_deadlines_not_waits():
    m = Machine()
    c = m.clock()
    m.pause(HOUR)
    m.run(10)
    assert (c.now(), c.measured()) == (HOUR + 10, 10)


def test_small_wall_jitter_and_a_wall_clock_set_back_are_ignored():
    m = Machine()
    c = m.clock()
    m.run(10)
    m.wall += 3  # within tolerance
    assert c.now() == 10
    m.wall -= HOUR  # someone sets the wall clock back: elapsed time doesn't run backwards
    m.run(5)
    assert (c.now(), c.measured()) == (15, 15)


def test_a_restart_in_the_same_boot_counts_the_downtime():
    m = Machine()
    c = m.clock()
    m.run(50)
    saved = c.snapshot()
    m.run(600)  # the gateway is down for ten minutes
    c2 = m.clock()
    c2.restore(saved)
    assert (c2.now(), c2.measured(), c2.certain) == (650, 650, True)


def test_a_reboot_counts_the_wall_gap_for_deadlines_only_and_is_uncertain():
    m = Machine()
    c = m.clock()
    m.run(50)
    saved = c.snapshot()
    m.reboot(off_for=2 * HOUR)
    c2 = m.clock()
    c2.restore(saved)
    assert (c2.now(), c2.measured(), c2.certain) == (50 + 2 * HOUR, 50, False)


def test_a_wall_clock_set_back_across_a_reboot_doesnt_rewind():
    m = Machine()
    c = m.clock()
    m.run(50)
    saved = c.snapshot()
    m.reboot(off_for=HOUR, wall_shift=-10 * HOUR)
    c2 = m.clock()
    c2.restore(saved)
    assert (c2.now(), c2.certain) == (50, False)


def test_a_virtual_clocks_state_is_treated_as_unknown():
    m = Machine()
    c = m.clock()
    c.restore(VirtualClock(500).snapshot())
    assert (c.now(), c.certain) == (500, False)


def test_a_real_clock_cant_be_advanced():
    with pytest.raises(ValueError):
        Machine().clock().advance(10)


# ---- the gateway on a real clock ----------------------------------------------

class Gateway:
    def __init__(self, path, machine, vulns=()):
        self.path, self.m, self.vulns = path, machine, vulns
        self.start()

    def start(self):
        self.b = Broker(VersionedStore(), FakeReceiver(), self.m.clock(), Journal(),
                        vulnerabilities=self.vulns, db_path=self.path)
        self.b.register_peer("agent")

    def restart(self):
        self.b.db.close()
        self.start()


def make_gateway(path, vulns=()):
    g = Gateway(path, Machine(), vulns)
    key = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    g.b.register_human("matt", key)
    g.task = g.b.issue_root("agent", ops={"send"}, recipients={"acct@firm.example"},
                            expires_in=HOUR)
    return g


@pytest.fixture
def gw(tmp_path):
    return make_gateway(tmp_path / "broker.db")


def status(g):
    return g.b.describe("agent", g.task)["status"]


def test_a_grant_expires_in_real_time_across_a_restart(gw):
    gw.m.run(30 * 60)
    gw.restart()
    assert status(gw) == "active"
    gw.m.run(30 * 60)  # an hour in all, half of it while the gateway was down
    assert status(gw) == "expired"


def test_after_a_reboot_deadline_work_pauses_until_the_operator_confirms(gw):
    rid = gw.b.begin_enrollment("matt")["recovery"]
    gw.m.reboot(off_for=2 * HOUR)
    gw.restart()
    assert status(gw) == "clock_uncertain"
    with pytest.raises(Denied) as exc:
        gw.b.send("agent", gw.task, "acct@firm.example", b"hi", "s-1")
    assert exc.value.reason == "clock_uncertain"
    assert gw.b.begin_enrollment("matt")["status"] == "clock_uncertain"

    gw.b.clock.certain = True  # the operator confirms the time
    assert status(gw) == "expired"  # two hours off counted toward the deadline...
    waiting = gw.b.begin_enrollment("matt")
    assert waiting["recovery"] == rid
    assert waiting["ready_in"] == RECOVERY_WAIT  # ...and not toward the recovery wait


def test_a_forward_wall_clock_jump_cant_hurry_a_recovery(gw):
    """Someone with the machine sets the clock 3 days ahead: grants end, the wait doesn't.

    The jump does bring the recovery's lapse closer, so it can only lapse
    sooner: the safe direction. The operator then has to start again.
    """
    rid = gw.b.begin_enrollment("matt")["recovery"]
    gw.m.pause(RECOVERY_WAIT)
    gw.m.run(1)
    assert status(gw) == "expired"
    assert gw.b.begin_enrollment("matt") == {"status": "waiting", "recovery": rid,
                                             "ready_in": RECOVERY_WAIT - 1}
    gw.m.run(RECOVERY_WAIT)
    again = gw.b.begin_enrollment("matt")
    assert again["status"] == "waiting" and again["recovery"] != rid


def test_a_small_jump_leaves_the_recovery_usable(gw):
    rid = gw.b.begin_enrollment("matt")["recovery"]
    gw.m.pause(12 * HOUR)
    gw.m.run(RECOVERY_WAIT)
    assert gw.b.begin_enrollment("matt") == {"status": "ready", "recovery": rid,
                                             "authority": {"recovery": rid}}


def test_virtual_estimates_follow_the_same_rule(tmp_path):
    """The tests' clock models the same split: estimate() ends authority, never waits."""
    clock = VirtualClock()
    b = Broker(VersionedStore(), FakeReceiver(), clock, Journal())
    key = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    b.register_human("matt", key)
    rid = b.begin_enrollment("matt")["recovery"]
    clock.estimate(12 * HOUR)
    assert b.begin_enrollment("matt")["status"] == "waiting"
    clock.advance(RECOVERY_WAIT)
    assert b.begin_enrollment("matt") == {"status": "ready", "recovery": rid,
                                          "authority": {"recovery": rid}}


@pytest.mark.parametrize("vulns, hurried", [((), False), (("estimated_waits",), True)],
                         ids=["real", "estimated_waits"])
def test_only_measured_time_counts_toward_a_recovery(tmp_path, vulns, hurried):
    g = make_gateway(tmp_path / "broker.db", vulns)
    g.b.begin_enrollment("matt")
    g.m.pause(12 * HOUR)  # someone moves the wall clock half a day ahead
    g.m.run(RECOVERY_WAIT - 12 * HOUR)
    assert (g.b.begin_enrollment("matt")["status"] == "ready") == hurried


@pytest.mark.parametrize("vulns, revived", [((), False), (("trust_wall_clock",), True)],
                         ids=["real", "trust_wall_clock"])
def test_a_clock_set_back_across_a_reboot_doesnt_revive_a_grant(tmp_path, vulns, revived):
    """Off for two hours, but the wall clock was set back two hours before booting."""
    g = make_gateway(tmp_path / "broker.db", vulns)
    g.m.run(HOUR - 60)
    g.m.reboot(off_for=2 * HOUR, wall_shift=-2 * HOUR)
    g.restart()
    sent = True
    try:
        g.b.send("agent", g.task, "acct@firm.example", b"hi", "s-1")
    except Denied as d:
        assert d.reason == "clock_uncertain"
        sent = False
    assert sent == revived


def test_a_recovery_started_after_a_pause_waits_exactly_its_measured_time(gw):
    """The two counts differ once anything was estimated; the wait is on the measured one."""
    gw.m.pause(12 * HOUR)
    gw.m.run(1)
    rid = gw.b.begin_enrollment("matt")["recovery"]
    gw.m.run(RECOVERY_WAIT)
    assert gw.b.begin_enrollment("matt") == {"status": "ready", "recovery": rid,
                                             "authority": {"recovery": rid}}
