import ast
from pathlib import Path

import pytest

from bosun.ledger import Ledger


def test_bosun_one_controller_and_read_only_inspection(tmp_path):
    path = tmp_path / "ledger.sqlite"
    ledger = Ledger(path)
    try:
        with pytest.raises(RuntimeError, match="another Bosun"):
            Ledger(path)
        reader = Ledger(path, read_only=True)
        try:
            assert reader.one("SELECT value FROM meta WHERE key='schema'")["value"] == "1"
        finally:
            reader.close()
    finally:
        ledger.close()
    restarted = Ledger(path)
    restarted.close()


def test_bosun_does_not_import_purser_or_gateway():
    package = Path(__file__).resolve().parents[1] / "bosun"
    for path in package.glob("*.py"):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            else:
                continue
            assert not any(name.split(".")[0] in {"purser", "gateway"} for name in names), path
