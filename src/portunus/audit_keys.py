"""Keys for the audit chain (PANT-4943).

Two kinds of key live in ``<state home>/keys`` (0700):

* **HMAC keys** sign every audit entry (``kid`` + ``sig``). They are secret:
  anyone holding one can forge entries. Each key is a 0600 file
  ``hmac-<kid>.key`` holding 32 random bytes as hex. ``hmac.json`` names the
  active key and the ``seq`` of the first signed entry. Rotation adds a new
  key and makes it active; retired keys stay on disk by ``kid`` so entries
  they signed keep verifying.
* **The Ed25519 key** signs ``portunus audit export`` bundles.
  ``audit-sign.key`` (0600, PKCS#8 PEM) and ``audit-sign.pub`` (0644, SPKI
  PEM). Rotation replaces the pair; the retired public key stays as
  ``audit-sign-<key id>.pub`` so bundles it signed can still be checked. The
  retired private key is deleted: nothing needs it again.

A key id is the first 16 hex characters of the SHA-256 of the key (the raw
public key for Ed25519). It never reveals key bytes.

Callers that must not fail (an audit append) catch ``OSError`` themselves;
this module raises it.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
from pathlib import Path
from typing import List, Optional, Tuple

from .atomicio import atomic_write

KID_RE = re.compile(r"^[0-9a-f]{16}$")
_KEYRING = "hmac.json"
SIGN_KEY = "audit-sign.key"
SIGN_PUB = "audit-sign.pub"


def key_id(material: bytes) -> str:
    return hashlib.sha256(material).hexdigest()[:16]


def entry_sig(key: bytes, prev: str, body: str) -> str:
    """HMAC-SHA256 over exactly the bytes ``h`` hashes (``prev + body``), so
    the signature covers the entry and its link to the one before it."""
    return hmac.new(key, (prev + body).encode(), hashlib.sha256).hexdigest()


class AuditKeys:
    def __init__(self, keys_dir: Path):
        self.dir = Path(keys_dir)

    # --- HMAC keyring ---------------------------------------------------

    def _ensure_dir(self) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.dir, 0o700)

    def _keyring(self) -> Optional[dict]:
        try:
            data = json.loads((self.dir / _KEYRING).read_text())
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def _save_keyring(self, data: dict) -> None:
        self._ensure_dir()
        atomic_write(self.dir / _KEYRING, json.dumps(data, indent=2, sort_keys=True) + "\n")

    def has_hmac(self) -> bool:
        """True once a keyring exists (signing has been set up here)."""
        return self._keyring() is not None

    def _new_hmac_key(self) -> str:
        self._ensure_dir()
        key = secrets.token_bytes(32)
        kid = key_id(key)
        path = self.dir / f"hmac-{kid}.key"
        # O_EXCL: never overwrite a key that entries may already be signed with.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, key.hex().encode() + b"\n")
            os.fsync(fd)
        finally:
            os.close(fd)
        return kid

    def hmac_key(self, kid: str) -> Optional[bytes]:
        """The key for ``kid``, or None when it is unknown or unreadable."""
        if not isinstance(kid, str) or not KID_RE.match(kid):
            return None
        try:
            key = bytes.fromhex((self.dir / f"hmac-{kid}.key").read_text().strip())
        except (OSError, ValueError):
            return None
        return key if key_id(key) == kid else None

    def hmac_kids(self) -> List[str]:
        return sorted(p.name[5:-4] for p in self.dir.glob("hmac-*.key")
                      if KID_RE.match(p.name[5:-4]))

    def active_hmac(self, create: bool = True) -> Optional[Tuple[str, bytes]]:
        """(kid, key) of the active HMAC key. With ``create`` a keyring is set
        up on first use. An existing keyring whose active key is missing is
        NOT silently replaced: that returns None, the entry goes unsigned and
        ``verify`` reports it."""
        ring = self._keyring()
        if ring is None:
            if not create:
                return None
            ring = {"active": self._new_hmac_key(), "signed_since_seq": None}
            self._save_keyring(ring)
        kid = ring.get("active")
        key = self.hmac_key(kid)
        return (kid, key) if key is not None else None

    def signed_since(self) -> Optional[int]:
        ring = self._keyring() or {}
        seq = ring.get("signed_since_seq")
        return seq if isinstance(seq, int) and not isinstance(seq, bool) else None

    def mark_signed(self, seq: int) -> None:
        """Record the first signed ``seq``; every later entry must be signed."""
        ring = self._keyring()
        if ring is not None and self.signed_since() is None:
            ring["signed_since_seq"] = seq
            self._save_keyring(ring)

    def rotate_hmac(self) -> str:
        """Make a fresh key active. Retired keys stay so old sigs verify."""
        ring = self._keyring() or {"signed_since_seq": None}
        ring["active"] = self._new_hmac_key()
        self._save_keyring(ring)
        return ring["active"]

    # --- Ed25519 export key ---------------------------------------------

    def signing_key(self, create: bool = True):
        """The Ed25519 private key (generated on first use with ``create``)."""
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        path = self.dir / SIGN_KEY
        if path.exists():
            key = serialization.load_pem_private_key(path.read_bytes(), password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise ValueError(f"{path} is not an Ed25519 key")
            return key
        if not create:
            return None
        return self._write_signing_key(Ed25519PrivateKey.generate())

    def _write_signing_key(self, key):
        from cryptography.hazmat.primitives import serialization

        self._ensure_dir()
        atomic_write(self.dir / SIGN_KEY, key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()), mode=0o600)
        atomic_write(self.dir / SIGN_PUB, public_pem(key.public_key()), mode=0o644)
        return key

    def rotate_signing(self) -> Optional[str]:
        """Replace the Ed25519 pair. Returns the retired key id (or None)."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        old = self.signing_key(create=False)
        retired = None
        if old is not None:
            retired = public_key_id(old.public_key())
            atomic_write(self.dir / f"audit-sign-{retired}.pub",
                         public_pem(old.public_key()), mode=0o644)
        self._write_signing_key(Ed25519PrivateKey.generate())
        return retired


def public_pem(pub) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return pub.public_bytes(serialization.Encoding.PEM,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


def public_key_id(pub) -> str:
    from cryptography.hazmat.primitives import serialization

    return key_id(pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
