"""Master pass in three parts (PANT-3806): an approval method for phone calls.

The person picks three parts: an image described in words, a number and a
phrase. They need not be related. This module turns what was said into one
form (speech is not exact), refuses weak parts at setup, and keeps only slow,
salted hashes. proof.py decides when the method may be used.

- Spoken and typed forms agree: "Seven nine", "79" and "seventy-nine" are the
  same number; capitals, punctuation and filler words ("um", "uh") are dropped.
  A different word is still a different word.
- The parts are hashed **together**, never one at a time, so a stolen record
  can't be attacked part by part. A person set up to be asked for two of the
  three parts also gets one hash per pair; still never one part alone.
- The record lives in the encrypted vault; scrypt makes each guess slow even
  for a reader who has the vault key.
- Nothing here logs, prints or raises with what the person said.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import itertools
import re
import secrets
import unicodedata
from typing import Dict, List, Optional

PARTS = ("image", "number", "phrase")
CONTEXT = b"portunus.master-pass/1\n"

SCRYPT_N = 2 ** 15      # about 32 MiB and a tenth of a second per guess
SCRYPT_R = 8
SCRYPT_P = 1
SALT_BYTES = 16

MIN_WORDS = 3           # image and phrase
MIN_LETTERS = 12
MIN_DIGITS = 4          # number


class WeakPart(ValueError):
    """A part was refused at setup. The message names the part and the rule,
    never the part itself."""


# --- one form for spoken and typed answers ------------------------------------

FILLERS = {"um", "umm", "uh", "uhh", "uhm", "er", "erm", "ah", "ahh", "hmm", "hm", "mm", "mmm"}
UNITS = {"zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6,
         "seven": 7, "eight": 8, "nine": 9}
TEENS = {"ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14, "fifteen": 15,
         "sixteen": 16, "seventeen": 17, "eighteen": 18, "nineteen": 19}
TENS = {"twenty": 20, "thirty": 30, "forty": 40, "fifty": 50, "sixty": 60, "seventy": 70,
        "eighty": 80, "ninety": 90}
SCALES = {"thousand": 1000, "million": 1000000}


def _is_number_word(word: str, oh_is_zero: bool) -> bool:
    return (word.isdigit() or word in UNITS or word in TEENS or word in TENS
            or word in SCALES or word == "hundred" or (oh_is_zero and word == "oh"))


def _run_to_digits(words: List[str]) -> List[str]:
    """Number words to digit groups. Words that can't extend the number said
    so far start a new group, and groups are read one after another the way
    people say them: "seven nine" is 79, "nineteen eighty four" is 1984,
    "twenty twenty four" is 2024, "one hundred and five" is 105."""
    groups: List[str] = []
    total, cur, last = 0, None, ""

    def close():
        nonlocal total, cur
        if cur is not None or total:
            groups.append(str(total + (cur or 0)))
        total, cur = 0, None

    for word in words:
        if word.isdigit():
            close()
            groups.append(word)
            last = "digits"
        elif word == "and":
            continue
        elif word in UNITS or word == "oh":
            value = UNITS.get(word, 0)
            if last in ("tens", "hundred", "scale"):
                cur = (cur or 0) + value
            else:
                close()
                cur = value
            last = "unit"
        elif word in TEENS or word in TENS:
            value = TEENS.get(word) or TENS[word]
            if last in ("hundred", "scale"):
                cur = (cur or 0) + value
            else:
                close()
                cur = value
            last = "tens" if word in TENS else "teen"
        elif word == "hundred":
            if last in ("unit", "teen", "tens") and cur:
                cur *= 100
            else:
                close()
                cur = 100
            last = "hundred"
        else:   # thousand, million
            total += (cur if cur else 1) * SCALES[word]
            cur = None
            last = "scale"
    close()
    return groups


def normalize(text: str, number: bool = False) -> str:
    """The one form of a part, whether it was spoken, typed or transcribed.

    Unicode compatibility form without accents, lower case, apostrophes
    dropped ("don't" is "dont"), other punctuation as spaces, filler words
    dropped, number words as digits and digits next to each other joined.
    In the number part "oh" is also zero."""
    if not isinstance(text, str):
        return ""
    text = unicodedata.normalize("NFKD", text)
    text = "".join(c for c in text if not unicodedata.combining(c))
    text = text.casefold().replace("&", " and ")
    text = re.sub(r"['’‘`]", "", text)
    text = re.sub(r"[^\w]|_", " ", text)
    text = re.sub(r"(?<=\d)(?=[^\W\d])|(?<=[^\W\d])(?=\d)", " ", text)
    words = [w for w in text.split() if w not in FILLERS]
    out: List[str] = []
    i = 0
    while i < len(words):
        if not _is_number_word(words[i], number):
            out.append(words[i])
            i += 1
            continue
        run = []
        while i < len(words):
            word = words[i]
            if _is_number_word(word, number):
                run.append(word)
            elif (word == "and" and run and run[-1] in ("hundred", *SCALES)
                  and i + 1 < len(words) and _is_number_word(words[i + 1], number)
                  and not words[i + 1].isdigit()):
                run.append(word)
            else:
                break
            i += 1
        digits = "".join(_run_to_digits(run))
        if out and out[-1].isdigit():
            out[-1] += digits       # "7 9" and "79" agree
        else:
            out.append(digits)
    return " ".join(out)


def normalize_parts(parts: Dict[str, str]) -> Dict[str, str]:
    return {name: normalize(value, number=(name == "number")) for name, value in parts.items()}


# --- setup: refuse weak parts ----------------------------------------------------

COMMON_PHRASES = {
    "i love you", "i love you so much", "let me in", "open sesame", "password",
    "correct horse battery staple", "the quick brown fox jumps over the lazy dog",
    "to be or not to be", "may the force be with you", "trust no one", "hello world",
    "god is good", "jesus loves me", "live laugh love", "carpe diem", "hakuna matata",
    "keep calm and carry on", "just do it", "i am the walrus", "winter is coming",
    "all you need is love", "the truth is out there", "you only live once",
    "sunset over the ocean", "sunset on the beach", "a red rose", "a red apple",
    "my dog", "my cat", "my house", "my family", "the eiffel tower",
    "the statue of liberty", "a white cat", "a black cat", "a blue sky", "a rainbow",
}
COMMON_NUMBERS = {"1212", "2580", "6969", "8008", "1004", "0007", "007", "4200", "1337",
                  "3141", "31415", "314159", "12321", "1010", "2020", "0101", "112233",
                  "123123", "121212", "696969", "420420", "8675309", "11223344"}


def _weak_number(digits: str) -> Optional[str]:
    if not digits.isdigit():
        return "must be digits only (spoken or written)"
    if len(digits) < MIN_DIGITS:
        return f"must have at least {MIN_DIGITS} digits"
    if len(set(digits)) == 1:
        return "must not be one digit repeated"
    steps = {int(b) - int(a) for a, b in zip(digits, digits[1:])}
    if steps in ({1}, {-1}):
        return "must not be a run of digits counting up or down"
    if digits in COMMON_NUMBERS or (len(digits) == 4 and 1900 <= int(digits) <= 2099):
        return "is too common (years and well-known numbers are guessed first)"
    if len(digits) % 2 == 0 and digits[: len(digits) // 2] == digits[len(digits) // 2:]:
        return "must not be the same digits twice"
    return None


def _weak_words(text: str) -> Optional[str]:
    words = text.split()
    if len(words) < MIN_WORDS:
        return f"must have at least {MIN_WORDS} words"
    if sum(c.isalpha() for c in text) < MIN_LETTERS:
        return f"must have at least {MIN_LETTERS} letters"
    if len(set(words)) == 1:
        return "must not be one word repeated"
    stripped = " ".join(w for w in words if w not in ("a", "an", "the", "my"))
    if text in COMMON_PHRASES or stripped in {" ".join(w for w in p.split() if w not in (
            "a", "an", "the", "my")) for p in COMMON_PHRASES}:
        return "is too common (well-known phrases are guessed first)"
    return None


def check_strength(parts: Dict[str, str]) -> Dict[str, str]:
    """The normalized parts, or WeakPart naming the first part that fails a
    rule. The message never repeats what was entered."""
    if set(parts) != set(PARTS):
        raise WeakPart("all three parts are needed: image, number and phrase")
    norm = normalize_parts(parts)
    for name in PARTS:
        reason = _weak_number(norm[name]) if name == "number" else _weak_words(norm[name])
        if reason:
            raise WeakPart(f"the {name} part {reason}")
    if norm["image"] == norm["phrase"]:
        raise WeakPart("the image and the phrase must be different")
    for name in ("image", "phrase"):
        if norm["number"] in norm[name].split():
            raise WeakPart(f"the {name} part must not contain the number part")
    return norm


# --- the hashes --------------------------------------------------------------------

def subset_name(names) -> str:
    return "+".join(sorted(names))


def _message(norm: Dict[str, str], names) -> bytes:
    """Every part of the subset, length-prefixed, in a fixed order: no two
    different answers give the same bytes."""
    out = bytearray(CONTEXT)
    for name in sorted(names):
        value = norm[name].encode("utf-8")
        out += name.encode("ascii") + b"\0" + len(value).to_bytes(4, "big") + value
    return bytes(out)


def _kdf(message: bytes, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(message, salt=salt, n=n, r=r, p=p, dklen=32,
                          maxmem=256 * r * n + 16 * 1024 * 1024)


def subsets(ask: int) -> List[tuple]:
    """Which subsets get a hash: all three, and every pair when the person
    is asked for two parts."""
    out = [tuple(PARTS)]
    if ask == 2:
        out += list(itertools.combinations(PARTS, 2))
    return out


def make_record(norm: Dict[str, str], ask: int) -> dict:
    """The record kept in the vault: kdf parameters, a salt and one hash per
    subset. No part, and no hash of a single part."""
    salt = secrets.token_bytes(SALT_BYTES)
    hashes = {subset_name(s): base64.b64encode(
        _kdf(_message(norm, s), salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)).decode("ascii")
        for s in subsets(ask)}
    return {"version": 1, "kdf": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P,
            "salt": base64.b64encode(salt).decode("ascii"), "hashes": hashes}


def matches(record: dict, parts: Dict[str, str]) -> bool:
    """Whether the given parts (all three, or the asked pair) match. One
    yes or no for the whole answer: which part was wrong is never known."""
    norm = normalize_parts(parts)
    stored = record.get("hashes", {}).get(subset_name(norm))
    if not stored or len(norm) < 2:
        return False
    salt = base64.b64decode(record["salt"])
    got = _kdf(_message(norm, norm), salt, record["n"], record["r"], record["p"])
    return hmac.compare_digest(got, base64.b64decode(stored))
