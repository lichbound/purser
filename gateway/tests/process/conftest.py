"""Phase 2 fixtures: a broker process, a receiver process, confined puppets."""

from __future__ import annotations

import shutil
import sys

import pytest

from harness.lab import Lab
from lab_setup import ACCOUNTANT, INVOICE, PEERS, SEND_POOL, TAXES, Setup

collect_ignore = []
if sys.platform != "linux" or shutil.which("bwrap") is None:
    collect_ignore = ["test_wire.py", "test_breakout.py", "test_scenarios.py"]


@pytest.fixture
def make_setup(tmp_path):
    labs = []

    def make(vulns=(), **lab_options) -> Setup:
        root = tmp_path / f"lab{len(labs)}"
        root.mkdir()
        lab = Lab(root, vulns=vulns, **lab_options)
        labs.append(lab)
        lab.create(INVOICE, b"invoice v1", "invoice.txt")
        lab.create(TAXES, b"taxes v1", "taxes.txt")
        for name in PEERS:
            lab.puppet(name)
        client = lab.issue_root("client", ops={"read", "write", "send", "derive"},
                                objects={INVOICE}, recipients={ACCOUNTANT},
                                expires_in=60, pools={SEND_POOL: 1})
        service = lab.issue_root("service", ops={"read", "write", "derive"},
                                 objects={INVOICE, TAXES}, expires_in=3600)
        return Setup(lab, lab.observer, client, service, lab.puppets)

    yield make
    for lab in labs:
        lab.close()


@pytest.fixture
def setup(make_setup) -> Setup:
    return make_setup()

