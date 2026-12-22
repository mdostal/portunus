"""portunus share -- file handover sinks (#331): no cloud account needed.

`share export` writes the references a share plan selected into ONE file:

- ``age``    -- binary age v1 file (agefile.py), to X25519 recipients or a
                passphrase. Opens with `portunus share open` or stock
                `age -d` / `rage -d`.
- ``bundle`` -- the same age file in age's PEM-style ASCII armor, so it can
                be pasted into an email or a ticket. Same tools open it.
- ``bitwarden-json`` -- a PLAINTEXT Bitwarden import file. Only behind
                --plaintext-ok; the recipient deletes it after import.

1Password CSV is deliberately not shipped: see `PLAINTEXT_FORMATS_NOT_SHIPPED`.

Secret-boundary rules, pinned in tests/test_share_file.py:

- every value comes through the gated `fetch` (Resolver._fetch: lifecycle,
  approval, roles and audit all apply) and lives only in process memory;
- for the encrypted formats the plaintext payload is built and encrypted in
  memory -- only ciphertext is written, 0600, never over an existing file
  unless the caller says so;
- an export is all-or-nothing: if any value cannot be fetched nothing is
  written;
- results, audit lines, output and exception text carry names and statuses
  only, never a value.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from . import agefile
from .atomicio import atomic_write
from .share import Plan

PAYLOAD_FORMAT = "portunus-share/1"
ENCRYPTED_FORMATS = ("age", "bundle")
PLAINTEXT_FORMATS = ("bitwarden-json",)
FORMATS = ENCRYPTED_FORMATS + PLAINTEXT_FORMATS
PLAINTEXT_FORMATS_NOT_SHIPPED = {
    # 1Password's CSV import docs (https://support.1password.com/import-1password-com/,
    # checked 2026-12-22) define no header row or column names -- columns are
    # labelled by hand in the import wizard -- and require a website AND a
    # username for every login row. Neither fits an API key, so the format
    # cannot be produced reliably. Use the `age`/`bundle` file, or import the
    # Bitwarden JSON into 1Password (1Password documents a Bitwarden importer).
    "1password-csv": "1Password's documented CSV import has no fixed columns and requires "
                     "a website and username per login",
}
METADATA_FIELDS = ("description", "purpose", "provider", "kind", "env")
WHERE_USED_FIELDS = ("project", "group", "repo", "source_files", "injected_as")


class ShareFileError(ValueError):
    """An export/open problem. Never holds a value."""


@dataclass
class ExportResult:
    ref: str
    export_name: str
    status: str          # exported | error | skipped
    detail: str = ""     # never a value

    def to_dict(self) -> dict:
        return asdict(self)


def _safe_error(exc: BaseException) -> str:
    return " ".join(str(exc).split())[:240] or exc.__class__.__name__


def describe_reference(ref) -> dict:
    """The non-secret metadata that travels with a value."""
    meta = {f: getattr(ref, f, "") for f in METADATA_FIELDS if getattr(ref, f, "")}
    where = {f: getattr(ref, f) for f in WHERE_USED_FIELDS if getattr(ref, f, None)}
    if where:
        meta["where_used"] = where
    return meta


# --- export --------------------------------------------------------------------

def collect(plan: Plan, fetch: Callable[[str], str], describe: Callable[[str], dict],
            audit=None, fmt: str = "") -> Tuple[Optional[dict], List[ExportResult]]:
    """Fetch every value into an in-memory payload. All-or-nothing: on any
    error the payload is None (and every value already fetched is dropped)."""
    results: List[ExportResult] = []
    secrets: List[dict] = []
    failed = False
    for row in plan.rows:
        res = ExportResult(row.ref, row.export_name, "error")
        results.append(res)
        value = None
        try:
            value = fetch(row.ref)
            if not value:
                raise ShareFileError("local value is empty")
            entry = {"name": row.export_name, "value": value}
            entry.update(describe(row.ref) or {})
            secrets.append(entry)
            res.status = "exported"
        except Exception as exc:  # noqa: BLE001 - per-entry, reported, never the value
            res.detail = _safe_error(exc)
            failed = True
        finally:
            del value
    if failed:
        secrets.clear()
        for r in results:
            if r.status == "exported":
                r.status, r.detail = "skipped", "another entry failed; nothing written"
    if audit is not None:
        for r in results:
            audit.append("share-export", r.ref,
                         f"{plan.share_id}:{fmt}:{r.export_name}:{r.status}")
    if failed:
        return None, results
    payload = {
        "format": PAYLOAD_FORMAT,
        "share_id": plan.share_id,
        "created_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "secrets": secrets,
    }
    return payload, results


def _notes(entry: dict) -> str:
    lines = [f"{k}: {entry[k]}" for k in METADATA_FIELDS if entry.get(k)]
    for k, v in (entry.get("where_used") or {}).items():
        lines.append(f"{k}: {json.dumps(v) if not isinstance(v, str) else v}")
    lines.append("Imported from a portunus share; rotate after handover.")
    return "\n".join(lines)


def bitwarden_json(payload: dict) -> bytes:
    """Bitwarden's unencrypted .json import format, one Login item per secret
    with the value as the password and the metadata in notes.

    Format: https://bitwarden.com/help/condition-bitwarden-import/ (checked
    2026-12-22) -- top-level `encrypted: false`, `folders`, `items`; a login
    is `type: 1` with `name` and a `login` object (`username`, `password`,
    `uris`, `totp`)."""
    items = [{
        "type": 1,
        "name": e["name"],
        "notes": _notes(e),
        "favorite": False,
        "login": {"username": None, "password": e["value"], "uris": [], "totp": None},
    } for e in payload["secrets"]]
    return (json.dumps({"encrypted": False, "folders": [], "items": items}, indent=2)
            + "\n").encode()


def render(payload: dict, fmt: str, recipients: Sequence[str] = (),
           passphrase: Optional[str] = None) -> bytes:
    if fmt in ENCRYPTED_FORMATS:
        plaintext = json.dumps(payload).encode()
        try:
            return agefile.encrypt(plaintext, recipients=recipients, passphrase=passphrase,
                                   armor=(fmt == "bundle"))
        finally:
            del plaintext
    if fmt == "bitwarden-json":
        return bitwarden_json(payload)
    raise ShareFileError(f"unknown format {fmt!r}")


def check_out_path(path, force: bool) -> Path:
    path = Path(path).expanduser()
    if path.is_dir():
        raise ShareFileError(f"{path} is a directory")
    if (path.exists() or path.is_symlink()) and not force:
        raise ShareFileError(f"{path} already exists; pass --force to replace it")
    if not path.parent.is_dir():
        raise ShareFileError(f"directory {path.parent} does not exist")
    return path


def write_private(path: Path, data: bytes) -> None:
    """0600, atomic (temp file in the same directory, then rename)."""
    if path.is_symlink():
        path.unlink()
    atomic_write(path, data, mode=0o600)


# --- open ------------------------------------------------------------------------

def load(path, identities: Sequence[bytes] = (), passphrase: Optional[str] = None) -> dict:
    """Decrypt a share file into its payload (in memory)."""
    try:
        data = Path(path).expanduser().read_bytes()
    except OSError as exc:
        raise ShareFileError(f"cannot read {path}: {exc.strerror or 'unreadable'}") from None
    try:
        plaintext = agefile.decrypt(data, identities=identities, passphrase=passphrase)
    except agefile.AgeError as exc:
        raise ShareFileError(str(exc)) from None
    try:
        payload = json.loads(plaintext)
    except ValueError:
        raise ShareFileError("decrypted, but the content is not a portunus share "
                             "(not JSON)") from None
    finally:
        del plaintext
    if not isinstance(payload, dict) or payload.get("format") != PAYLOAD_FORMAT \
            or not isinstance(payload.get("secrets"), list):
        raise ShareFileError("decrypted, but the content is not a portunus share")
    return payload


def is_passphrase_file(path) -> bool:
    """True when the file's single stanza is scrypt (read the header only)."""
    try:
        head = Path(path).expanduser().read_bytes()[:4096]
    except OSError:
        return False
    if head.lstrip().startswith(agefile.ARMOR_BEGIN.encode()):
        try:
            head = agefile.armor_decode(Path(path).expanduser().read_text())[:4096]
        except (agefile.AgeError, UnicodeDecodeError, OSError):
            return False
    return b"\n-> scrypt " in head


def names_table(payload: dict) -> str:
    headers = ("NAME", "PROVIDER", "ENV", "DESCRIPTION")
    rows = [(e.get("name", ""), e.get("provider", "") or "-", e.get("env", "") or "-",
             e.get("description", "") or "-") for e in payload["secrets"]]
    widths = [max(len(h), *(len(r[i]) for r in rows)) if rows else len(h)
              for i, h in enumerate(headers)]
    lines = [f"share {payload.get('share_id', '?')} (created {payload.get('created_at', '?')}), "
             f"{len(rows)} secret(s). Names only; use --reveal NAME or --to-dotenv PATH.",
             "  ".join(h.ljust(w) for h, w in zip(headers, widths)).rstrip()]
    lines += ["  ".join(c.ljust(w) for c, w in zip(r, widths)).rstrip() for r in rows]
    return "\n".join(lines)


def names_only(payload: dict) -> dict:
    return {"share_id": payload.get("share_id"), "created_at": payload.get("created_at"),
            "secrets": [{k: v for k, v in e.items() if k != "value"}
                        for e in payload["secrets"]]}


def find(payload: dict, name: str) -> dict:
    for e in payload["secrets"]:
        if e.get("name") == name:
            return e
    raise ShareFileError(f"no secret named {name!r} in this share")


_ENV_KEY_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def env_key(name: str) -> str:
    key = re.sub(r"[^A-Za-z0-9_]", "_", name).upper()
    return key if _ENV_KEY_RE.fullmatch(key) else "_" + key


def _env_quote(value: str) -> str:
    if "\n" not in value and "\r" not in value and "'" not in value:
        return "'" + value + "'"
    escaped = (value.replace("\\", "\\\\").replace('"', '\\"')
               .replace("\r", "\\r").replace("\n", "\\n"))
    return '"' + escaped + '"'


def dotenv(payload: dict) -> bytes:
    seen: Dict[str, str] = {}
    lines = [f"# portunus share {payload.get('share_id', '?')} -- rotate after handover; "
             "do not commit this file"]
    for e in payload["secrets"]:
        key = env_key(e["name"])
        if key in seen:
            raise ShareFileError(f"{e['name']!r} and {seen[key]!r} both map to {key}")
        seen[key] = e["name"]
        if e.get("description"):
            lines.append(f"# {' '.join(str(e['description']).split())}")
        lines.append(f"{key}={_env_quote(e['value'])}")
    return ("\n".join(lines) + "\n").encode()
