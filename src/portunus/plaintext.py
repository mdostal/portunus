"""Make text written by somebody else safe to show to a person (GH #345).

An approval window shows words chosen by the program that wants something.
``clean`` turns them into one short line of plain text: no control characters,
no line breaks, no invisible or direction-changing characters, no stacked
accents, and no double quotes, so the text cannot leave the quotes it is shown
in or imitate the window's own lines. A full card number is replaced.
"""
from __future__ import annotations

import re
import unicodedata

CARD_REMOVED = "[card number removed]"
# Digits with up to three spaces, dots, slashes, underscores or dashes of any kind between them.
_CARD_LIKE = re.compile(r"(?<![0-9])[0-9](?:[ .\-_/\u2010-\u2015\u2212]{0,3}[0-9]){11,18}(?![0-9])")
# Cc control, Cf invisible or bidi, Cs surrogate, Co private use, Cn unassigned.
_INVISIBLE = {"Cc", "Cf", "Cs", "Co", "Cn"}
# Blank-looking characters that are not in the categories above.
_BLANK = dict.fromkeys(map(ord, "ᅟᅠㅤﾠ⠀͏"), " ")
# Everything that could pass for the double quote around the text. Some of these fall apart
# into other characters under NFKC, so they are replaced before it as well as after.
_QUOTES = dict.fromkeys(map(ord, "\"“”„‟«»〝〞〟＂″‴⁗‶‷ʺ˝˵˶״ˮ〃❝❞❠⹂🙶🙷🙸\u1cd3\u1426"), "'")
# Two single ones side by side.
_PAIRED = re.compile("['‘’‚‛′‵´`ʹʼˈ❛❜❟׳ˊˋʻʽʾʿ՚՛՝‹›❮❯\ua78b\ua78c\u07f4\u07f5\u16cc]{2,}")


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch) * (2 if i % 2 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


def mask_card_numbers(text: str) -> str:
    def replace(match):
        return CARD_REMOVED if _luhn(re.sub(r"[^0-9]", "", match.group())) else match.group()

    return _CARD_LIKE.sub(replace, text)


def clean(text, limit: int = 200) -> str:
    """One line of plain text, at most `limit` characters, safe inside quotes."""
    out = []
    marks = 0
    text = unicodedata.normalize("NFKC", str(text or "").translate(_QUOTES))
    for ch in text.translate(_BLANK):
        kind = unicodedata.category(ch)
        if ch.isspace():
            ch = " "
        elif kind in _INVISIBLE:
            # An invisible character vanishes; a control character leaves a gap.
            ch = " " if kind == "Cc" else ""
        marks = marks + 1 if kind in ("Mn", "Me", "Mc") else 0
        # A mark on its own can look like a quote, so it needs a letter under it.
        if marks <= 2 and not (marks and (not out or out[-1] == " ")):
            out.append(ch)
    flat = mask_card_numbers(" ".join("".join(out).split())).translate(_QUOTES)
    flat = _PAIRED.sub("'", flat)
    return flat if len(flat) <= limit else flat[: limit - 1].rstrip() + "…"


def word(text, limit: int = 100) -> str:
    """`text` as one word for a space-separated audit line, so it cannot add a
    field of its own."""
    return clean(text, limit).replace(" ", "_") or "-"


def quote(text, limit: int = 200) -> str:
    return f'"{clean(text, limit)}"'
