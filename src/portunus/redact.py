"""Scrub resolved values out of a command's output before it reaches a model.

Used by ``Resolver.run_redacted`` (``portunus resolve --redact --exec``), the
path the Paperclip plug-in takes. It replaces each value, and the encodings a
command is most likely to print it in, with ``[redacted:NAME]``:

  * the value itself
  * standard and URL-safe base64, with and without padding (HTTP Basic
    auth headers, JWT-style tokens)
  * percent-encoding (query strings, form bodies)
  * lower- and upper-case hex
  * JSON string escaping (a value holding quotes or backslashes)

What it does not catch: any other transformation (a substring, a reversed or
re-encoded value, a hash, a value split across lines, base64 of the value
together with other text such as ``user:key``). A command that wants to leak
its key can. This stops the accident, not a hostile command.
"""
from __future__ import annotations

import base64
import binascii
import json
from typing import Dict, Iterable, Tuple
from urllib.parse import quote

# Shorter values would blank out ordinary words and digits in the output.
# They are still redacted in their plain form.
MIN_ENCODED_LEN = 4


def _forms(value: str) -> Iterable[str]:
    yield value
    if len(value) < MIN_ENCODED_LEN:
        return
    raw = value.encode("utf-8")
    for enc in (base64.b64encode(raw), base64.urlsafe_b64encode(raw)):
        text = enc.decode("ascii")
        yield text
        yield text.rstrip("=")
    yield quote(value, safe="")
    yield quote(value)
    hexed = binascii.hexlify(raw).decode("ascii")
    yield hexed
    yield hexed.upper()
    yield json.dumps(value)[1:-1]


def redact(text: str, values: Dict[str, str]) -> Tuple[str, int]:
    """Return `text` with every form of every value replaced, and the count.

    `values` maps reference name to value. Longer forms are replaced first so
    a value that contains another value is scrubbed whole."""
    pairs = []
    for name, value in values.items():
        if not value:
            continue
        for form in set(_forms(value)):
            if form:
                pairs.append((form, f"[redacted:{name}]"))
    pairs.sort(key=lambda p: len(p[0]), reverse=True)
    count = 0
    for form, label in pairs:
        n = text.count(form)
        if n:
            text = text.replace(form, label)
            count += n
    return text, count
