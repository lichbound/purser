"""--advertise changes what hello lists, and nothing else.

Clients build their feature profile from hello. Testing a client against
what a more limited gateway would advertise shouldn't mean editing the
gateway: this option does it, without switching any behavior off.
"""

import subprocess
import sys
from pathlib import Path

import pytest

from lab_setup import INVOICE, b64, ok

GATEWAY = Path(__file__).resolve().parents[2]


def test_none_advertises_nothing_but_changes_nothing(make_setup):
    s = make_setup(advertise="none")
    assert ok(s.p["service"].call("hello"))["features"] == []
    w = ok(s.p["service"].call("obj.write", s.service, object=INVOICE, expect_version=1,
                               data=b64(b"v2"), idem="w-1"))
    assert w["decision"]  # write IDs and decisions still work: only the list changed


def test_a_chosen_list(make_setup):
    s = make_setup(advertise="object_views,write_idem")
    assert ok(s.p["service"].call("hello"))["features"] == ["object_views", "write_idem"]


def test_the_default_lists_everything(setup):
    assert "command_idem" in ok(setup.p["service"].call("hello"))["features"]


def test_an_unknown_feature_is_refused_at_startup(tmp_path):
    r = subprocess.run([sys.executable, "-m", "purser.broker_server", "--root", str(tmp_path),
                        "--control-fd", "0", "--advertise", "object_views,teleport"],
                       cwd=GATEWAY, capture_output=True, text=True, timeout=30,
                       stdin=subprocess.DEVNULL)
    assert r.returncode != 0 and "teleport" in r.stderr
