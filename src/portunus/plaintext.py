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
_CARD_LIKE = re.compile(r"(?<![0-9])[0-9](?:[ .\-]?[0-9]){11,18}(?![0-9])")
# Cc control, Cf invisible or bidi, Cs surrogate, Co private use, Cn unassigned.
_INVISIBLE = {"Cc", "Cf", "Cs", "Co", "Cn"}
# Blank-looking characters that are not in the categories above.
_BLANK = dict.fromkeys(map(ord, "ᅟᅠㅤﾠ⠀͏"), " ")
_QUOTES = dict.fromkeys(map(ord, "\"“”„‟«»〝〞＂"), "'")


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
    for ch in unicodedata.normalize("NFKC", str(text or "")).translate(_BLANK):
        kind = unicodedata.category(ch)
        if ch.isspace():
            ch = " "
        elif kind in _INVISIBLE:
            # An invisible character vanishes; a control character leaves a gap.
            ch = " " if kind == "Cc" else ""
        marks = marks + 1 if kind in ("Mn", "Me", "Mc") else 0
        if marks <= 2:
            out.append(ch)
    flat = mask_card_numbers(" ".join("".join(out).split())).translate(_QUOTES)
    return flat if len(flat) <= limit else flat[: limit - 1].rstrip() + "…"


def quote(text, limit: int = 200) -> str:
    return f'"{clean(text, limit)}"'
