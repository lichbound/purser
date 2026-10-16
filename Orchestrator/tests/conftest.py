from pathlib import Path

import pytest

from bosun.client import Features
from bosun.demo import setup
from bosun.ledger import Ledger
from bosun.workflow import Workflow


def pytest_configure(config):
    if config.option.basetemp is None:
        config.option.basetemp = str(Path(__file__).resolve().parents[1] / ".runtime" / "test-temp")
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
