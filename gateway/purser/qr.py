"""A QR code for a portal link (D35, step 55), without a dependency.

A copy of the device helper's encoder (`device/purser_person.py`), which stays a
single standalone file; `tests/test_qr_copy.py` checks that the two agree.
Byte mode, error correction level M, versions 1-10 (up to 213 bytes, ample for a
portal link). Follows ISO/IEC 18004.
"""

from __future__ import annotations

_QR_M = {  # version: (EC codewords per block, [(blocks, data codewords per block), ...])
    1: (10, [(1, 16)]), 2: (16, [(1, 28)]), 3: (26, [(1, 44)]), 4: (18, [(2, 32)]),
    5: (24, [(2, 43)]), 6: (16, [(4, 27)]), 7: (18, [(4, 31)]), 8: (22, [(2, 38), (2, 39)]),
    9: (22, [(3, 36), (2, 37)]), 10: (26, [(4, 43), (1, 44)]),
}
_QR_ALIGN = {1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34],
             7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50]}


def _gf_mul(x: int, y: int) -> int:
    z = 0
    for i in reversed(range(8)):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z


def _rs_remainder(data: list[int], degree: int) -> list[int]:
    divisor = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for j in range(degree):
            divisor[j] = _gf_mul(divisor[j], root)
            if j + 1 < degree:
                divisor[j] ^= divisor[j + 1]
        root = _gf_mul(root, 0x02)
    result = [0] * degree
    for b in data:
        factor = b ^ result.pop(0)
        result.append(0)
        for i, coef in enumerate(divisor):
            result[i] ^= _gf_mul(coef, factor)
    return result


def _qr_codewords(data: bytes, version: int) -> list[int]:
    ec_len, groups = _QR_M[version]
    capacity = sum(n * k for n, k in groups)
    bits = [0, 1, 0, 0]  # byte mode
    count_bits = 8 if version < 10 else 16
    bits += [(len(data) >> i) & 1 for i in reversed(range(count_bits))]
    for b in data:
        bits += [(b >> i) & 1 for i in reversed(range(8))]
    bits += [0] * min(4, capacity * 8 - len(bits))
    bits += [0] * (-len(bits) % 8)
    words = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
    pad = 0xEC
    while len(words) < capacity:
        words.append(pad)
        pad ^= 0xEC ^ 0x11
    blocks, at = [], 0
    for n, k in groups:
        for _ in range(n):
            blocks.append(words[at:at + k])
            at += k
    ecs = [_rs_remainder(b, ec_len) for b in blocks]
    out = [b[i] for i in range(max(map(len, blocks))) for b in blocks if i < len(b)]
    return out + [e[i] for i in range(ec_len) for e in ecs]


def _qr_mask(m: int, x: int, y: int) -> bool:
    return [(x + y) % 2 == 0, y % 2 == 0, x % 3 == 0, (x + y) % 3 == 0,
            (x // 3 + y // 2) % 2 == 0, x * y % 2 + x * y % 3 == 0,
            (x * y % 2 + x * y % 3) % 2 == 0, ((x + y) % 2 + x * y % 3) % 2 == 0][m]


def _qr_penalty(grid: list[list[bool]]) -> int:
    size, score = len(grid), 0
    lines = grid + [list(col) for col in zip(*grid)]
    finder = [True, False, True, True, True, False, True]
    for line in lines:
        run, prev = 0, None
        for v in line + [None]:
            if v == prev:
                run += 1
            else:
                if prev is not None and run >= 5:
                    score += 3 + run - 5
                run, prev = 1, v
        padded = [False] * 4 + line + [False] * 4
        for i in range(len(padded) - 10):
            window = padded[i:i + 11]
            if window == [False] * 4 + finder or window == finder + [False] * 4:
                score += 40
    for y in range(size - 1):
        for x in range(size - 1):
            if grid[y][x] == grid[y][x + 1] == grid[y + 1][x] == grid[y + 1][x + 1]:
                score += 3
    dark = sum(map(sum, grid))
    score += 10 * (abs(dark * 20 - size * size * 10) // (size * size))
    return score


def qr_matrix(text: str) -> list[str]:
    """The QR code for `text`, as rows of '1' (dark) and '0' (light), without the quiet zone."""
    data = text.encode("utf-8")
    version = next((v for v in _QR_M if 4 + (8 if v < 10 else 16) + 8 * len(data)
                    <= 8 * sum(n * k for n, k in _QR_M[v][1])), None)
    if version is None:
        raise ValueError("too long for a QR code here")
    size = 17 + 4 * version
    grid = [[False] * size for _ in range(size)]
    fixed = [[False] * size for _ in range(size)]

    def put(x, y, dark):
        grid[y][x], fixed[y][x] = dark, True

    for i in range(size):
        put(6, i, i % 2 == 0)
        put(i, 6, i % 2 == 0)
    for cx, cy in ((3, 3), (size - 4, 3), (3, size - 4)):
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                x, y = cx + dx, cy + dy
                if 0 <= x < size and 0 <= y < size:
                    put(x, y, max(abs(dx), abs(dy)) not in (2, 4))
    centers = _QR_ALIGN[version]
    last = len(centers) - 1
    for i, cx in enumerate(centers):
        for j, cy in enumerate(centers):
            if (i, j) in ((0, 0), (0, last), (last, 0)):
                continue
            for dy in range(-2, 3):
                for dx in range(-2, 3):
                    put(cx + dx, cy + dy, max(abs(dx), abs(dy)) != 1)

    def format_bits(mask):  # level M is 00
        rem = mask
        for _ in range(10):
            rem = (rem << 1) ^ ((rem >> 9) * 0x537)
        bits = (mask << 10 | rem) ^ 0x5412
        bit = [(bits >> i) & 1 == 1 for i in range(15)]
        for i in range(6):
            put(8, i, bit[i])
        put(8, 7, bit[6])
        put(8, 8, bit[7])
        put(7, 8, bit[8])
        for i in range(9, 15):
            put(14 - i, 8, bit[i])
        for i in range(8):
            put(size - 1 - i, 8, bit[i])
        for i in range(8, 15):
            put(8, size - 15 + i, bit[i])
        put(8, size - 8, True)

    format_bits(0)  # reserve the format areas
    if version >= 7:
        rem = version
        for _ in range(12):
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
        bits = version << 12 | rem
        for i in range(18):
            a, b = size - 11 + i % 3, i // 3
            put(a, b, (bits >> i) & 1 == 1)
            put(b, a, (bits >> i) & 1 == 1)
    words = _qr_codewords(data, version)
    i, right = 0, size - 1
    while right >= 1:
        if right == 6:
            right = 5
        for vert in range(size):
            for j in range(2):
                x = right - j
                y = size - 1 - vert if ((right + 1) & 2) == 0 else vert
                if not fixed[y][x] and i < len(words) * 8:
                    grid[y][x] = (words[i >> 3] >> (7 - (i & 7))) & 1 == 1
                    i += 1
        right -= 2
    data_grid = [row[:] for row in grid]
    best = None
    for mask in range(8):
        for y in range(size):
            for x in range(size):
                grid[y][x] = data_grid[y][x] ^ (not fixed[y][x] and _qr_mask(mask, x, y))
        format_bits(mask)
        score = _qr_penalty(grid)
        if best is None or score < best[0]:
            best = (score, mask)
    mask = best[1]
    for y in range(size):
        for x in range(size):
            grid[y][x] = data_grid[y][x] ^ (not fixed[y][x] and _qr_mask(mask, x, y))
    format_bits(mask)
    return ["".join("1" if v else "0" for v in row) for row in grid]


def terminal(rows: list[str], quiet: int = 2) -> str:
    """The code for a terminal with a dark background: light modules are the
    terminal's foreground, two rows per line in half blocks."""
    width = len(rows[0]) + 2 * quiet
    blank = ["0" * width] * quiet
    full = blank + ["0" * quiet + r + "0" * quiet for r in rows] + blank + ["0" * width] * (len(rows) % 2)
    chars = {("0", "0"): "█", ("1", "1"): " ", ("1", "0"): "▄", ("0", "1"): "▀"}
    return "\n".join("".join(chars[top[x], bottom[x]] for x in range(width))
                     for top, bottom in zip(full[0::2], full[1::2]))
