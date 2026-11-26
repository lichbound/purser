from pathlib import Path
import tempfile

import pytest

from bosun.client import Features
from bosun.demo import setup
from bosun.ledger import Ledger
from bosun.workflow import Workflow


def pytest_configure(config):
    if config.option.basetemp is None:
        # On WSL's own disk, not /mnt/e: every ledger is SQLite, and DrvFs makes it slow.
        config.option.basetemp = str(Path(tempfile.gettempdir()) / "bosun-tests")
    Path(config.option.basetemp).parent.mkdir(parents=True, exist_ok=True)


@pytest.fixture
def lab(tmp_path):
    opened = []

    def make(features=Features(), **options):
        service, coordinator, workers, report, person = setup(features)
        ledger = Ledger(tmp_path / f"run-{len(opened)}.sqlite")
        opened.append(ledger)
        engine = Workflow(ledger, coordinator, workers, **options)
        engine.create("test", report)
        return service, ledger, engine, report, person

    yield make
    for ledger in opened:
        ledger.close()
