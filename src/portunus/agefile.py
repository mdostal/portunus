"""A small, dependency-free implementation of the age v1 file format
(https://c2sp.org/age) on top of `cryptography`, which Portunus already
depends on. Used by `portunus share export/open` (#331).

Why not shell out to the `age`/`rage` binary: neither is a Portunus
dependency, and `age -p` reads its passphrase from the terminal itself, so a
passphrase could not go through getpass. Implementing the format here keeps
plaintext in process memory only (nothing on disk, nothing in argv) and the
files stay fully interoperable: anything written here opens with stock
`age -d` / `rage -d`, and anything they write to an X25519 or scrypt
recipient opens here.

Supported: X25519 recipients (`age1...`) and identities
(`AGE-SECRET-KEY-1...`), the scrypt passphrase recipient, and the PEM-style
ASCII armor. Not supported: plugin, SSH and post-quantum (`age1pq...`)
recipients -- they are refused with a clear message.

Error messages never contain key material or plaintext.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
from typing import List, Optional, Sequence, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives import serialization

INTRO = b"age-encryption.org/v1\n"
CHUNK = 64 * 1024
X25519_INFO = b"age-encryption.org/v1/X25519"
SCRYPT_LABEL = b"age-encryption.org/v1/scrypt"
# age's own default work factor; overridable for tests.
SCRYPT_LOG_N = 18
# Refuse files that ask for more than this (2^22 x 1 KiB = 4 GiB of memory).
SCRYPT_MAX_LOG_N = 22
ARMOR_BEGIN = "-----BEGIN AGE ENCRYPTED FILE-----"
ARMOR_END = "-----END AGE ENCRYPTED FILE-----"


class AgeError(ValueError):
    """Encryption/decryption failed. The message never holds a secret."""


# --- bech32 (BIP-173, no length limit as age requires) -----------------------

_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(values: Sequence[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (top >> i) & 1 else 0
    return chk


def _hrp_expand(hrp: str) -> List[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _convertbits(data: Sequence[int], frombits: int, tobits: int, pad: bool) -> List[int]:
    acc = bits = 0
    out: List[int] = []
    maxv = (1 << tobits) - 1
    for value in data:
        if value < 0 or value >> frombits:
            raise AgeError("bad bech32 data")
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & maxv)
    if pad:
        if bits:
            out.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        raise AgeError("bad bech32 padding")
    return out


def bech32_encode(hrp: str, data: bytes) -> str:
    five = _convertbits(data, 8, 5, True)
    values = _hrp_expand(hrp) + five
    polymod = _polymod(values + [0] * 6) ^ 1
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_CHARSET[d] for d in five + checksum)


def bech32_decode(text: str) -> Tuple[str, bytes]:
    if text.lower() != text and text.upper() != text:
        raise AgeError("bech32 string mixes upper and lower case")
    text = text.lower()
    pos = text.rfind("1")
    if pos < 1 or pos + 7 > len(text):
        raise AgeError("not a bech32 string")
    hrp, rest = text[:pos], text[pos + 1:]
    try:
        values = [_CHARSET.index(c) for c in rest]
    except ValueError:
        raise AgeError("bad bech32 character") from None
    if _polymod(_hrp_expand(hrp) + values) != 1:
        raise AgeError("bad bech32 checksum")
    return hrp, bytes(_convertbits(values[:-6], 5, 8, False))


# --- keys ----------------------------------------------------------------------

def parse_recipient(text: str) -> bytes:
    """The 32-byte X25519 public key of an `age1...` recipient."""
    text = (text or "").strip()
    if text.lower().startswith(("age1pq", "age1tag")) or text.startswith("ssh-"):
        raise AgeError("only X25519 recipients (age1...) are supported; post-quantum, "
                       "tag and SSH recipients are not")
    try:
        hrp, key = bech32_decode(text)
    except AgeError as exc:
        raise AgeError(f"not a valid age recipient: {exc}") from None
    if hrp != "age" or len(key) != 32:
        raise AgeError("not a valid age recipient (want age1... X25519 public key)")
    return key


def parse_identity(text: str) -> bytes:
    """The 32-byte X25519 secret of an `AGE-SECRET-KEY-1...` line."""
    try:
        hrp, key = bech32_decode(text.strip())
    except AgeError:
        raise AgeError("not a valid age identity") from None
    if hrp != "age-secret-key-" or len(key) != 32:
        raise AgeError("not a valid age identity (want AGE-SECRET-KEY-1...)")
    return key


def identities_from_text(text: str) -> List[bytes]:
    """Every identity in an age key file (comments and blank lines skipped)."""
    lines = [ln.strip() for ln in text.splitlines()
             if ln.strip() and not ln.lstrip().startswith("#")]
    out = [parse_identity(ln) for ln in lines
           if not ln.upper().startswith(("AGE-SECRET-KEY-PQ-", "AGE-PLUGIN-"))]
    if not out:
        hint = (" (only post-quantum/plugin identities found: generate a classic key "
                "with `age-keygen -pq=false` or `portunus share keygen`)" if lines else "")
        raise AgeError("no AGE-SECRET-KEY-1... line in the identity file" + hint)
    return out


def generate_identity() -> Tuple[str, str]:
    """(identity string, recipient string) -- used by tests and docs."""
    sk = X25519PrivateKey.generate()
    raw = sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                           serialization.NoEncryption())
    return (bech32_encode("age-secret-key-", raw).upper(), recipient_of(raw))


def recipient_of(identity_key: bytes) -> str:
    pub = X25519PrivateKey.from_private_bytes(identity_key).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return bech32_encode("age", pub)


# --- helpers -----------------------------------------------------------------

def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode().rstrip("=")


def _unb64(text: str) -> bytes:
    if "=" in text or not re.fullmatch(r"[A-Za-z0-9+/]*", text):
        raise AgeError("malformed header (base64)")
    try:
        data = base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
    except ValueError:
        raise AgeError("malformed header (base64)") from None
    if _b64(data) != text:
        raise AgeError("malformed header (non-canonical base64)")
    return data


def _hkdf(ikm: bytes, salt: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)


def _wrap(key: bytes, file_key: bytes) -> bytes:
    return ChaCha20Poly1305(key).encrypt(b"\x00" * 12, file_key, None)


def _unwrap(key: bytes, body: bytes) -> Optional[bytes]:
    if len(body) != 32:
        raise AgeError("malformed stanza body")
    try:
        return ChaCha20Poly1305(key).decrypt(b"\x00" * 12, body, None)
    except InvalidTag:
        return None


def _scrypt(passphrase: str, salt: bytes, log_n: int) -> bytes:
    return Scrypt(salt=SCRYPT_LABEL + salt, length=32, n=1 << log_n, r=8, p=1).derive(
        passphrase.encode("utf-8"))


def _stanza(args: Sequence[str], body: bytes) -> bytes:
    encoded = _b64(body)
    lines = [encoded[i:i + 64] for i in range(0, len(encoded), 64)]
    if not lines or len(lines[-1]) == 64:
        lines.append("")
    return ("-> " + " ".join(args) + "\n" + "\n".join(lines) + "\n").encode()


# --- encrypt -------------------------------------------------------------------

def encrypt(plaintext: bytes, recipients: Sequence[str] = (),
            passphrase: Optional[str] = None, armor: bool = False) -> bytes:
    """age-encrypt `plaintext` in memory to X25519 recipients OR a passphrase."""
    if bool(recipients) == bool(passphrase):
        raise AgeError("encrypt to recipients or to a passphrase (exactly one)")
    file_key = os.urandom(16)
    header = bytearray(INTRO)
    if passphrase:
        salt = os.urandom(16)
        header += _stanza(["scrypt", _b64(salt), str(SCRYPT_LOG_N)],
                          _wrap(_scrypt(passphrase, salt, SCRYPT_LOG_N), file_key))
    else:
        for text in recipients:
            pub = parse_recipient(text)
            eph = X25519PrivateKey.generate()
            share = eph.public_key().public_bytes(serialization.Encoding.Raw,
                                                  serialization.PublicFormat.Raw)
            shared = eph.exchange(X25519PublicKey.from_public_bytes(pub))
            header += _stanza(["X25519", _b64(share)],
                              _wrap(_hkdf(shared, share + pub, X25519_INFO), file_key))
    header += b"---"
    mac = hmac.new(_hkdf(file_key, b"", b"header"), bytes(header), hashlib.sha256).digest()
    header += b" " + _b64(mac).encode() + b"\n"
    nonce = os.urandom(16)
    aead = ChaCha20Poly1305(_hkdf(file_key, nonce, b"payload"))
    out = bytearray(header) + nonce
    chunks = [plaintext[i:i + CHUNK] for i in range(0, len(plaintext), CHUNK)] or [b""]
    for i, chunk in enumerate(chunks):
        last = b"\x01" if i == len(chunks) - 1 else b"\x00"
        out += aead.encrypt(i.to_bytes(11, "big") + last, chunk, None)
    data = bytes(out)
    return armor_encode(data).encode() if armor else data


# --- decrypt -------------------------------------------------------------------

def _parse_header(data: bytes):
    if not data.startswith(INTRO):
        raise AgeError("not an age file (missing age-encryption.org/v1 header)")
    pos = len(INTRO)
    stanzas = []
    while True:
        end = data.find(b"\n", pos)
        if end < 0:
            raise AgeError("truncated header")
        line = data[pos:end].decode("ascii", "replace")
        if line.startswith("---"):
            if not line.startswith("--- "):
                raise AgeError("malformed header")
            mac = _unb64(line[4:])
            header_for_mac = data[:pos + 3]
            return stanzas, header_for_mac, mac, end + 1
        if not line.startswith("-> "):
            raise AgeError("malformed header")
        args = line[3:].split(" ")
        pos = end + 1
        body = ""
        while True:
            end = data.find(b"\n", pos)
            if end < 0:
                raise AgeError("truncated header")
            chunk = data[pos:end].decode("ascii", "replace")
            pos = end + 1
            if len(chunk) > 64:
                raise AgeError("malformed header")
            body += chunk
            if len(chunk) < 64:
                break
        stanzas.append((args, _unb64(body)))


def decrypt(data: bytes, identities: Sequence[bytes] = (),
            passphrase: Optional[str] = None) -> bytes:
    """Decrypt an age file (binary or armored) in memory."""
    if data.lstrip().startswith(ARMOR_BEGIN.encode()):
        data = armor_decode(data.decode("ascii", "replace"))
    stanzas, header_for_mac, mac, body_start = _parse_header(data)
    file_key = None
    scrypt_stanzas = [s for s in stanzas if s[0] and s[0][0] == "scrypt"]
    if scrypt_stanzas and len(stanzas) != 1:
        raise AgeError("an scrypt stanza must be the only stanza")
    if passphrase is not None:
        if not scrypt_stanzas:
            raise AgeError("this file is encrypted to age recipients, not a passphrase; "
                           "use an identity file")
        args, body = scrypt_stanzas[0]
        if len(args) != 3 or not re.fullmatch(r"[1-9][0-9]*", args[2]):
            raise AgeError("malformed scrypt stanza")
        salt, log_n = _unb64(args[1]), int(args[2])
        if len(salt) != 16:
            raise AgeError("malformed scrypt stanza")
        if log_n > SCRYPT_MAX_LOG_N:
            raise AgeError(f"scrypt work factor 2^{log_n} is above the 2^{SCRYPT_MAX_LOG_N} limit")
        file_key = _unwrap(_scrypt(passphrase, salt, log_n), body)
        if file_key is None:
            raise AgeError("wrong passphrase")
    else:
        if scrypt_stanzas:
            raise AgeError("this file is passphrase-encrypted; use the passphrase")
        for args, body in stanzas:
            if not args or args[0] != "X25519":
                continue
            if len(args) != 2:
                raise AgeError("malformed X25519 stanza")
            share = _unb64(args[1])
            if len(share) != 32:
                raise AgeError("malformed X25519 stanza")
            for ident in identities:
                sk = X25519PrivateKey.from_private_bytes(ident)
                shared = sk.exchange(X25519PublicKey.from_public_bytes(share))
                if shared == b"\x00" * 32:
                    raise AgeError("invalid X25519 share")
                pub = sk.public_key().public_bytes(serialization.Encoding.Raw,
                                                   serialization.PublicFormat.Raw)
                file_key = _unwrap(_hkdf(shared, share + pub, X25519_INFO), body)
                if file_key is not None:
                    break
            if file_key is not None:
                break
        if file_key is None:
            raise AgeError("no identity matched any of the file's recipients")
    expected = hmac.new(_hkdf(file_key, b"", b"header"), header_for_mac, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, mac):
        raise AgeError("header MAC mismatch (file corrupted or tampered with)")
    payload = data[body_start:]
    if len(payload) < 16 + 16:
        raise AgeError("truncated payload")
    nonce, payload = payload[:16], payload[16:]
    aead = ChaCha20Poly1305(_hkdf(file_key, nonce, b"payload"))
    size = CHUNK + 16
    chunks = [payload[i:i + size] for i in range(0, len(payload), size)]
    out = bytearray()
    for i, chunk in enumerate(chunks):
        last = i == len(chunks) - 1
        try:
            plain = aead.decrypt(i.to_bytes(11, "big") + (b"\x01" if last else b"\x00"),
                                 chunk, None)
        except InvalidTag:
            raise AgeError("payload authentication failed (file corrupted, truncated "
                           "or tampered with)") from None
        if last and not plain and i > 0:
            raise AgeError("malformed payload (empty final chunk)")
        out += plain
    return bytes(out)


# --- armor ---------------------------------------------------------------------

def armor_encode(data: bytes) -> str:
    text = base64.b64encode(data).decode()
    lines = [text[i:i + 64] for i in range(0, len(text), 64)]
    return "\n".join([ARMOR_BEGIN, *lines, ARMOR_END]) + "\n"


def armor_decode(text: str) -> bytes:
    lines = [ln.rstrip("\r") for ln in text.strip().split("\n")]
    if len(lines) < 2 or lines[0] != ARMOR_BEGIN or lines[-1] != ARMOR_END:
        raise AgeError("malformed armor")
    body = lines[1:-1]
    if any(len(ln) > 64 for ln in body) or any(len(ln) != 64 for ln in body[:-1]):
        raise AgeError("malformed armor (line length)")
    try:
        return base64.b64decode("".join(body), validate=True)
    except ValueError:
        raise AgeError("malformed armor (base64)") from None
