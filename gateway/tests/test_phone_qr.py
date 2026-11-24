"""The helper's link and QR code for adding a phone (D33-C1, step 48).

The QR code comes from the helper's own small encoder. Its output is checked
structurally here and, where `zbarimg` is installed (apt package zbar-tools),
decoded by an independent reader.
"""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "device"))
import purser_person as person  # noqa: E402

PORTAL = "https://gateway.tail1234.ts.net:8755"


def test_the_code_rides_in_the_fragment():
    link = person.phone_link(PORTAL, "ABCDE-FGHJK")
    assert link == PORTAL + "/#enroll=ABCDE-FGHJK"
    before_fragment = link.split("#", 1)[0]
    assert "ABCDE" not in before_fragment  # what a browser sends: path and query only
    leaky = person.phone_link(PORTAL, "ABCDE-FGHJK", {"enroll_code_in_query"})
    assert "ABCDE" in leaky.split("#", 1)[0]


def test_the_vulnerable_link_is_a_known_control():
    person.Device(vulns={"enroll_code_in_query"})
    with pytest.raises(ValueError):
        person.Device(vulns={"enroll_typo"})


# Texts reaching each version 1-10 at level M (byte capacities 14, 26, 42, 62, 84, 106, 122, 152, 180, 213).
LENGTHS = [1, 14, 20, 42, 55, 84, 100, 122, 150, 180, 213]


@pytest.mark.parametrize("n", LENGTHS)
def test_the_symbol_has_its_fixed_patterns(n):
    rows = person.qr_matrix("x" * n)
    size = len(rows)
    assert all(len(r) == size for r in rows) and (size - 17) % 4 == 0
    finder = ["1111111", "1000001", "1011101", "1011101", "1011101", "1000001", "1111111"]
    for r0, c0 in ((0, 0), (0, size - 7), (size - 7, 0)):
        assert [rows[r0 + i][c0:c0 + 7] for i in range(7)] == finder
    assert rows[6][8:size - 8] == "".join("1" if i % 2 == 0 else "0" for i in range(8, size - 8))
    assert rows[size - 8][8] == "1"  # the dark module


def test_too_long_is_refused():
    with pytest.raises(ValueError):
        person.qr_matrix("x" * 214)


def test_the_versions_grow_with_the_text():
    sizes = [len(person.qr_matrix("x" * n)) for n in LENGTHS]
    assert sizes == sorted(sizes) and sizes[0] == 21 and sizes[-1] == 57


ZBAR = shutil.which("zbarimg")


@pytest.mark.skipif(ZBAR is None, reason="zbarimg not installed (apt-get install zbar-tools)")
@pytest.mark.parametrize("text", [
    "https://gateway.tail1234.ts.net:8755/#enroll=ABCDE-FGHJK",
    "A", "x" * 14, "y" * 42, "z" * 84,
    "https://a-much-longer-gateway-name.tail1234.ts.net:8755/#enroll=ABCDE-FGHJK&" + "q" * 60,
    "w" * 150, "v" * 213,
])
def test_an_independent_reader_decodes_it(tmp_path, text):
    rows = person.qr_matrix(text)
    scale, quiet = 4, 4
    n = (len(rows) + 2 * quiet) * scale
    pixels = bytearray(b"\xff" * (n * n))
    for y, row in enumerate(rows):
        for x, bit in enumerate(row):
            if bit == "1":
                for dy in range(scale):
                    start = ((y + quiet) * scale + dy) * n + (x + quiet) * scale
                    pixels[start:start + scale] = b"\x00" * scale
    image = tmp_path / "qr.pgm"
    image.write_bytes(f"P5 {n} {n} 255\n".encode() + bytes(pixels))
    out = subprocess.run([ZBAR, "--raw", "-q", str(image)], capture_output=True, text=True, timeout=30)
    assert out.stdout.rstrip("\n") == text
