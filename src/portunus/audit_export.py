"""Audit key management and signed export (PANT-4943).

``keygen`` creates or rotates the audit keys (see ``audit_keys``).
``export_bundle`` writes a bundle a third party can check offline:

    audit.ndjson          copy of audit.log, taken under the audit lock
    audit-manifest.json   entry_count, chain_hash, content_hash, key ids, ...
    audit.sig             base64 Ed25519 signature over the manifest bytes
    audit.pub             Ed25519 public key (PEM)
    verify-offline.py     stdlib-only verifier (audit_verify_offline.py)

The signature covers the manifest, and the manifest carries the SHA-256 of
the log, so one signature covers every file that matters. A broken chain
(or a bad HMAC signature, when the key is here) is never exported.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from . import audit_verify_offline
from .audit import AuditChain, _parse_lines, check_lines
from .audit_keys import AuditKeys, public_key_id, public_pem

FORMAT = audit_verify_offline.FORMAT


class ExportRefused(Exception):
    pass


def keygen(chain: AuditChain, rotate: bool = False) -> dict:
    """Create missing audit keys, or with ``rotate`` replace both. Retired
    HMAC keys stay (old entry signatures keep verifying); the retired Ed25519
    public key stays as ``audit-sign-<id>.pub``. Audited by key id only."""
    keys = AuditKeys(chain.keys_dir)
    with chain._locked():
        had_hmac = keys.has_hmac()
        old_sign = keys.signing_key(create=False)
        old_kid = (keys.active_hmac(create=False) or (None,))[0]
        if rotate and had_hmac:
            kid = keys.rotate_hmac()
        else:
            active = keys.active_hmac(create=True)
            kid = active[0] if active else None
        if rotate and old_sign is not None:
            keys.rotate_signing()
        sign_id = public_key_id(keys.signing_key(create=True).public_key())
    old_sign_id = public_key_id(old_sign.public_key()) if old_sign is not None else None
    rotated = rotate and (had_hmac or old_sign is not None)
    created = not had_hmac or old_sign is None
    if rotated:
        chain.append("audit_keygen", "audit-keys",
                     f"rotated:hmac={old_kid or '-'}->{kid}:sign={old_sign_id or '-'}->{sign_id}")
    elif created:
        chain.append("audit_keygen", "audit-keys", f"created:hmac={kid}:sign={sign_id}")
    return {
        "hmac_kid": kid,
        "sign_key_id": sign_id,
        "retired_hmac_kids": [k for k in keys.hmac_kids() if k != kid],
        "rotated": rotated,
        "created": created and not rotated,
        "keys_dir": str(keys.dir),
    }


def _default_out(chain: AuditChain) -> Path:
    stamp = datetime.fromtimestamp(time.time(), tz=timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = chain.path.parent / "exports" / f"audit-{stamp}"
    out, n = base, 1
    while out.exists():
        out = base.with_name(f"{base.name}.{n}")
        n += 1
    return out


def export_bundle(chain: AuditChain, out: Optional[Path] = None) -> dict:
    """Write a signed bundle to ``out`` (default ``<home>/exports/audit-<UTC>``).
    Raises ExportRefused for a broken log or a non-empty ``out``; on any
    failure no partial bundle is left at ``out``."""
    out = Path(out).expanduser() if out else _default_out(chain)
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        raise ExportRefused(f"{out} exists and is not empty")
    out.parent.mkdir(parents=True, exist_ok=True)
    keys = AuditKeys(chain.keys_dir)
    stage = Path(tempfile.mkdtemp(prefix=f".{out.name}.", dir=out.parent))
    try:
        log_copy = stage / "audit.ndjson"
        with chain._locked():
            shutil.copyfile(chain.path, log_copy)
            signing = keys.signing_key(create=True)
        os.chmod(log_copy, 0o600)
        has_key = keys.has_hmac()
        lines = _parse_lines(log_copy)
        result = check_lines(lines, keys=keys if has_key else None,
                             signatures="checked" if has_key else "no-key")
        if not result["ok"]:
            raise ExportRefused(f"audit chain: BROKEN at line {result['line']}: "
                                f"{result['reason']} -- fix or reseal it before exporting")
        entries = [e for _, e, _ in lines if e is not None]
        data = log_copy.read_bytes()
        sign_id = public_key_id(signing.public_key())
        manifest = {
            "format": FORMAT,
            "created_ts": int(time.time()),
            "entries_file": "audit.ndjson",
            "entry_count": result["entries"],
            "first_seq": entries[0]["seq"] if entries else None,
            "last_seq": entries[-1]["seq"] if entries else None,
            "chain_hash": entries[-1]["h"] if entries else "genesis",
            "content_hash": hashlib.sha256(data).hexdigest(),
            "content_hash_alg": "sha256",
            "hmac_key_ids": sorted({e["kid"] for e in entries if isinstance(e.get("kid"), str)}),
            "hmac_signed_entries": result["signed"],
            "hmac_checked": result["signatures"] == "checked",
            "signature_file": "audit.sig",
            "signature_alg": "ed25519",
            "public_key_file": "audit.pub",
            "sign_key_id": sign_id,
        }
        body = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode()
        (stage / "audit-manifest.json").write_bytes(body)
        (stage / "audit.sig").write_text(base64.b64encode(signing.sign(body)).decode() + "\n")
        (stage / "audit.pub").write_bytes(public_pem(signing.public_key()))
        verifier = stage / "verify-offline.py"
        verifier.write_bytes(Path(audit_verify_offline.__file__).read_bytes())
        os.chmod(verifier, 0o755)
        if out.exists():
            out.rmdir()  # empty, checked above
        os.replace(stage, out)
        os.chmod(out, 0o700)
    except BaseException:
        shutil.rmtree(stage, ignore_errors=True)
        raise
    chain.append("audit_export", chain.path.name,
                 f"ok:entries={manifest['entry_count']}:sign_key={sign_id}")
    return {
        "out": str(out),
        "entry_count": manifest["entry_count"],
        "chain_hash": manifest["chain_hash"],
        "content_hash": manifest["content_hash"],
        "sign_key_id": sign_id,
        "hmac_key_ids": manifest["hmac_key_ids"],
    }
