"""A small QR code encoder for authenticator setup links (GH #362).

Byte mode, error correction level M, versions 1-40, the mask with the lowest
penalty (ISO/IEC 18004). Kept here rather than pulled in as a dependency: a
setup key passes through it, and Portunus keeps what touches secrets in code
it ships. tests/test_qr.py checks it module for module against `segno`.

Nothing here writes anywhere. `terminal()` and `svg()` return text; the
caller decides where it goes (only ever a terminal or the local page).
"""
from __future__ import annotations

import os
from typing import List, Optional, Sequence

# Level M, indexed by version (index 0 unused).
_ECC_PER_BLOCK = (
    -1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26,
    26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28)
_BLOCKS = (
    -1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16,
    17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49)
_LEVEL_M_BITS = 0  # format bits for level M

QUIET = 4   # modules of blank border the standard asks for


class QRError(ValueError):
    pass


# --- Reed-Solomon over GF(256), polynomial 0x11D --------------------------------

def _gf_mul(x: int, y: int) -> int:
    z = 0
    for i in range(7, -1, -1):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z & 0xFF


def _rs_divisor(degree: int) -> List[int]:
    result = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for j in range(degree):
            result[j] = _gf_mul(result[j], root)
            if j + 1 < degree:
                result[j] ^= result[j + 1]
        root = _gf_mul(root, 0x02)
    return result


def _rs_remainder(data: Sequence[int], divisor: Sequence[int]) -> List[int]:
    result = [0] * len(divisor)
    for b in data:
        factor = b ^ result.pop(0)
        result.append(0)
        for i, coef in enumerate(divisor):
            result[i] ^= _gf_mul(coef, factor)
    return result


# --- sizes ---------------------------------------------------------------------

def _raw_modules(ver: int) -> int:
    result = (16 * ver + 128) * ver + 64
    if ver >= 2:
        n = ver // 7 + 2
        result -= (25 * n - 10) * n - 55
        if ver >= 7:
            result -= 36
    return result


def _data_codewords(ver: int) -> int:
    return _raw_modules(ver) // 8 - _ECC_PER_BLOCK[ver] * _BLOCKS[ver]


def _alignment_positions(ver: int) -> List[int]:
    if ver == 1:
        return []
    n = ver // 7 + 2
    step = 26 if ver == 32 else (ver * 4 + n * 2 + 1) // (n * 2 - 2) * 2
    result = [ver * 4 + 10 - i * step for i in range(n - 1)] + [6]
    return sorted(result)


# --- the matrix ----------------------------------------------------------------

class _Matrix:
    def __init__(self, ver: int):
        self.ver = ver
        self.size = ver * 4 + 17
        self.dark = [[False] * self.size for _ in range(self.size)]
        self.fixed = [[False] * self.size for _ in range(self.size)]

    def set(self, x: int, y: int, dark: bool) -> None:
        self.dark[y][x] = dark
        self.fixed[y][x] = True

    def patterns(self) -> None:
        size = self.size
        for i in range(size):
            self.set(6, i, i % 2 == 0)
            self.set(i, 6, i % 2 == 0)
        for cx, cy in ((3, 3), (size - 4, 3), (3, size - 4)):
            for dy in range(-4, 5):
                for dx in range(-4, 5):
                    x, y = cx + dx, cy + dy
                    if 0 <= x < size and 0 <= y < size:
                        dist = max(abs(dx), abs(dy))
                        self.set(x, y, dist not in (2, 4))
        pos = _alignment_positions(self.ver)
        last = len(pos) - 1
        for i, ax in enumerate(pos):
            for j, ay in enumerate(pos):
                if (i, j) in ((0, 0), (0, last), (last, 0)):
                    continue
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        self.set(ax + dx, ay + dy, max(abs(dx), abs(dy)) != 1)
        self.format_bits(0)     # reserve the areas; real bits come later
        self.version_bits()

    def format_bits(self, mask: int) -> None:
        data = _LEVEL_M_BITS << 3 | mask
        rem = data
        for _ in range(10):
            rem = (rem << 1) ^ ((rem >> 9) * 0x537)
        bits = (data << 10 | rem) ^ 0x5412
        size = self.size

        def bit(i):
            return (bits >> i) & 1 != 0
        for i in range(6):
            self.set(8, i, bit(i))
        self.set(8, 7, bit(6))
        self.set(8, 8, bit(7))
        self.set(7, 8, bit(8))
        for i in range(9, 15):
            self.set(14 - i, 8, bit(i))
        for i in range(8):
            self.set(size - 1 - i, 8, bit(i))
        for i in range(8, 15):
            self.set(8, size - 15 + i, bit(i))
        self.set(8, size - 8, True)

    def version_bits(self) -> None:
        if self.ver < 7:
            return
        rem = self.ver
        for _ in range(12):
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
        bits = self.ver << 12 | rem
        for i in range(18):
            dark = (bits >> i) & 1 != 0
            a, b = self.size - 11 + i % 3, i // 3
            self.set(a, b, dark)
            self.set(b, a, dark)

    def place(self, codewords: Sequence[int]) -> None:
        size, i = self.size, 0
        total = len(codewords) * 8
        right = size - 1
        while right >= 1:
            if right == 6:
                right = 5
            for vert in range(size):
                for j in range(2):
                    x = right - j
                    upward = (right + 1) & 2 == 0
                    y = size - 1 - vert if upward else vert
                    if not self.fixed[y][x] and i < total:
                        self.dark[y][x] = (codewords[i >> 3] >> (7 - (i & 7))) & 1 != 0
                        i += 1
            right -= 2

    def apply_mask(self, mask: int) -> None:
        for y in range(self.size):
            for x in range(self.size):
                if self.fixed[y][x]:
                    continue
                flip = (
                    (x + y) % 2 == 0,
                    y % 2 == 0,
                    x % 3 == 0,
                    (x + y) % 3 == 0,
                    (x // 3 + y // 2) % 2 == 0,
                    x * y % 2 + x * y % 3 == 0,
                    (x * y % 2 + x * y % 3) % 2 == 0,
                    ((x + y) % 2 + x * y % 3) % 2 == 0,
                )[mask]
                if flip:
                    self.dark[y][x] = not self.dark[y][x]

    def penalty(self) -> int:
        size, dark = self.size, self.dark
        score = 0
        lines = [row[:] for row in dark] + [[dark[y][x] for y in range(size)] for x in range(size)]
        finder = ([True, False, True, True, True, False, True, False, False, False, False],
                  [False, False, False, False, True, False, True, True, True, False, True])
        for line in lines:
            run, prev = 0, None
            for cell in line:
                if cell == prev:
                    run += 1
                else:
                    if run >= 5:
                        score += run - 2
                    run, prev = 1, cell
            if run >= 5:
                score += run - 2
            padded = [False] * 4 + line + [False] * 4
            for k in range(len(padded) - 10):
                window = padded[k:k + 11]
                if window == finder[0] or window == finder[1]:
                    score += 40
        for y in range(size - 1):
            for x in range(size - 1):
                c = dark[y][x]
                if c == dark[y][x + 1] == dark[y + 1][x] == dark[y + 1][x + 1]:
                    score += 3
        total = sum(sum(row) for row in dark)
        k = (abs(total * 20 - size * size * 10) + size * size - 1) // (size * size) - 1
        return score + max(k, 0) * 10


def _codewords(data: bytes, ver: int) -> List[int]:
    capacity = _data_codewords(ver) * 8
    bits: List[int] = []

    def put(value: int, length: int) -> None:
        bits.extend((value >> i) & 1 for i in range(length - 1, -1, -1))
    put(0b0100, 4)
    put(len(data), 8 if ver <= 9 else 16)
    for b in data:
        put(b, 8)
    put(0, min(4, capacity - len(bits)))
    put(0, -len(bits) % 8)
    pad = 0xEC
    while len(bits) < capacity:
        put(pad, 8)
        pad ^= 0xEC ^ 0x11
    words = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]

    blocks, ecc_len = _BLOCKS[ver], _ECC_PER_BLOCK[ver]
    raw = _raw_modules(ver) // 8
    short = blocks - raw % blocks
    short_len = raw // blocks
    divisor = _rs_divisor(ecc_len)
    split, k = [], 0
    for i in range(blocks):
        n = short_len - ecc_len + (0 if i < short else 1)
        chunk = words[k:k + n]
        k += n
        ecc = _rs_remainder(chunk, divisor)
        if i < short:
            chunk = chunk + [None]
        split.append(chunk + ecc)
    out = []
    for i in range(len(split[0])):
        for j, block in enumerate(split):
            if i != short_len - ecc_len or j >= short:
                out.append(block[i])
    return out


def encode(text: str, mask: Optional[int] = None) -> List[List[bool]]:
    """The QR matrix for `text` (UTF-8, byte mode, level M): rows of
    dark=True modules, without the quiet zone."""
    data = text.encode("utf-8")
    for ver in range(1, 41):
        header = 4 + (8 if ver <= 9 else 16)
        if header + len(data) * 8 <= _data_codewords(ver) * 8:
            break
    else:
        raise QRError("too long for a QR code")
    words = _codewords(data, ver)
    best, best_score = None, None
    for m in range(8) if mask is None else (mask,):
        mat = _Matrix(ver)
        mat.patterns()
        mat.place(words)
        mat.apply_mask(m)
        mat.format_bits(m)
        score = mat.penalty()
        if best_score is None or score < best_score:
            best, best_score = mat, score
    return [row[:] for row in best.dark]


# --- drawing -------------------------------------------------------------------

# Black on white whatever the terminal's own colours are, so a dark theme does
# not turn the code into a negative that some scanners refuse.
_ON = "\x1b[30;107m"
_OFF = "\x1b[0m"


def terminal(text: str) -> str:
    """The code drawn with half blocks, two rows of modules per line, with
    its quiet zone and fixed black-on-white colours."""
    matrix = encode(text)
    size = len(matrix) + 2 * QUIET

    def dark(x, y):
        x, y = x - QUIET, y - QUIET
        return 0 <= y < len(matrix) and 0 <= x < len(matrix) and matrix[y][x]
    lines = []
    for y in range(0, size, 2):
        row = []
        for x in range(size):
            top, bottom = dark(x, y), (y + 1 < size and dark(x, y + 1))
            row.append("█" if top and bottom else "▀" if top else "▄" if bottom else " ")
        lines.append(_ON + "".join(row) + _OFF)
    return "\n".join(lines)


def terminal_width(text: str) -> int:
    return len(encode(text)) + 2 * QUIET


def can_draw(text: str, stream, env=None) -> str:
    """"" when the code can be drawn on `stream`, else why not (shown to the
    person, who then uses the key or the page instead)."""
    env = os.environ if env is None else env
    if not getattr(stream, "isatty", lambda: False)():
        return "the output is not a terminal"
    if env.get("TERM", "") == "dumb":
        return "this terminal cannot draw it"
    if env.get("PORTUNUS_NO_QR"):
        return "PORTUNUS_NO_QR is set"
    encoding = (getattr(stream, "encoding", "") or "").lower().replace("-", "")
    if encoding not in ("utf8", "utf_8"):
        return "this terminal is not set to UTF-8"
    try:
        columns = os.get_terminal_size(stream.fileno()).columns
    except (OSError, ValueError, AttributeError):
        columns = 80
    if columns < terminal_width(text):
        return f"the window is narrower than {terminal_width(text)} columns"
    return ""


def svg(text: str, module: int = 6) -> str:
    """The code as an SVG image, black on a white square, quiet zone included."""
    matrix = encode(text)
    size = len(matrix) + 2 * QUIET
    path = []
    for y, row in enumerate(matrix):
        x = 0
        while x < len(row):
            if row[x]:
                start = x
                while x < len(row) and row[x]:
                    x += 1
                path.append(f"M{start + QUIET} {y + QUIET}h{x - start}v1h-{x - start}z")
            else:
                x += 1
    px = size * module
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" '
            f'width="{px}" height="{px}" shape-rendering="crispEdges" role="img" '
            f'aria-label="QR code for the authenticator setup">'
            f'<rect width="{size}" height="{size}" fill="#fff"/>'
            f'<path fill="#000" d="{"".join(path)}"/></svg>')
