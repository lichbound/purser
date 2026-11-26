"""The gateway's QR encoder (`purser/qr.py`, step 55) is the device helper's, copied.

The helper stays one standalone file, so the encoder lives in both. The helper's
copy is the one checked against zbarimg (`test_phone_qr.py`); this checks that
the two give the same code for every length, and that the terminal rendering
carries exactly the matrix.
"""

import importlib.util
from pathlib import Path

import pytest

from purser import qr

HELPER = Path(__file__).resolve().parents[1] / "device" / "purser_person.py"


@pytest.fixture(scope="module")
def person():
    spec = importlib.util.spec_from_file_location("purser_person_qr", HELPER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("n", list(range(0, 214, 7)) + [213])
def test_the_two_copies_agree(person, n):
    text = "https://purser.tail1234.ts.net:8755/#enroll=" + ("ABCDE-23456" * 20)[:max(0, n - 44)]
    text = text[:n] if n < len(text) else text
    assert qr.qr_matrix(text) == person.qr_matrix(text)


def test_the_same_limit(person):
    for module in (qr, person):
        with pytest.raises(ValueError):
            module.qr_matrix("x" * 214)


def test_the_terminal_rendering_is_the_matrix():
    rows = qr.qr_matrix("https://purser.test:8755/#enroll=ABCDE-23456")
    lines = qr.terminal(rows, quiet=2).split("\n")
    width = len(rows) + 4
    assert all(len(line) == width for line in lines) and len(lines) == (width + 1) // 2
    top = {"█": "0", " ": "1", "▄": "1", "▀": "0"}
    bottom = {"█": "0", " ": "1", "▄": "0", "▀": "1"}
    decoded = []
    for line in lines:
        decoded += ["".join(top[c] for c in line), "".join(bottom[c] for c in line)]
    assert [r[2:-2] for r in decoded[2:2 + len(rows)]] == rows
    assert set("".join(decoded[:2] + decoded[2 + len(rows):])) == {"0"}  # the quiet zone is light
