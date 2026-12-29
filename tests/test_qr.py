"""The QR encoder (GH #362): every code it draws must decode to exactly the
text it was given, in the terminal and on the page."""
import random
import re
import string

import pytest

from portunus import qr

zxingcpp = pytest.importorskip("zxingcpp")
np = pytest.importorskip("numpy")

URI = ("otpauth://totp/Portunus%20approvals:alice%40laptop?secret="
       "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567&issuer=Portunus%20approvals")


def _decode(matrix, scale=4, invert=False):
    q = qr.QUIET
    n = len(matrix) + 2 * q
    light, dark = (0, 255) if invert else (255, 0)
    img = np.full((n, n), light, dtype=np.uint8)
    for y, row in enumerate(matrix):
        for x, cell in enumerate(row):
            if cell:
                img[y + q, x + q] = dark
    img = np.kron(img, np.ones((scale, scale), dtype=np.uint8))
    return [b.text for b in zxingcpp.read_barcodes(img, formats=zxingcpp.BarcodeFormat.QRCode)]


@pytest.mark.parametrize("length", [1, 14, 20, 80, 106, 150, 213, 300, 800])
@pytest.mark.parametrize("mask", list(range(8)) + [None])
def test_every_version_and_mask_decodes(length, mask):
    rnd = random.Random(length)
    text = "".join(rnd.choice(string.printable[:94]) for _ in range(length))
    assert _decode(qr.encode(text, mask=mask)) == [text]


def test_an_otpauth_link_and_unicode_decode():
    assert _decode(qr.encode(URI)) == [URI]
    assert _decode(qr.encode("Zoë ✓")) == ["Zoë ✓"]


def test_too_long_is_refused():
    with pytest.raises(qr.QRError):
        qr.encode("x" * 3000)


def _from_terminal(text):
    """Turn the half-block drawing back into modules (quiet zone included)."""
    rows = []
    for line in text.split("\n"):
        assert line.startswith(qr._ON) and line.endswith(qr._OFF)
        body = line[len(qr._ON):-len(qr._OFF)]
        rows.append([c in "█▀" for c in body])
        rows.append([c in "█▄" for c in body])
    q = qr.QUIET
    size = len(rows[0]) - 2 * q
    return [row[q:q + size] for row in rows[q:q + size]]


def test_terminal_drawing_decodes_and_fixes_its_own_colours():
    drawn = qr.terminal(URI)
    # Every line sets black-on-white itself, so a dark theme draws the same code.
    assert all(line.startswith("\x1b[30;107m") for line in drawn.split("\n"))
    assert _decode(_from_terminal(drawn)) == [URI]


def test_svg_has_a_white_background_and_decodes():
    image = qr.svg(URI)
    assert '<rect width="' in image and 'fill="#fff"' in image and 'fill="#000"' in image
    size = len(qr.encode(URI))
    matrix = [[False] * size for _ in range(size)]
    for x, y, w in re.findall(r"M(\d+) (\d+)h(\d+)v1", image):
        for dx in range(int(w)):
            matrix[int(y) - qr.QUIET][int(x) - qr.QUIET + dx] = True
    assert _decode(matrix) == [URI]


class _Tty:
    def __init__(self, tty=True, encoding="utf-8"):
        self.tty, self.encoding = tty, encoding

    def isatty(self):
        return self.tty

    def fileno(self):
        raise OSError


@pytest.mark.parametrize("stream,env,why", [
    (_Tty(False), {}, "not a terminal"),
    (_Tty(), {"TERM": "dumb"}, "cannot draw"),
    (_Tty(), {"PORTUNUS_NO_QR": "1"}, "PORTUNUS_NO_QR"),
    (_Tty(encoding="ascii"), {}, "UTF-8"),
])
def test_can_draw_says_why_not(stream, env, why):
    assert why in qr.can_draw(URI, stream, env)


def test_can_draw_on_a_utf8_terminal():
    assert qr.can_draw(URI, _Tty(), {"TERM": "xterm-256color"}) == ""
