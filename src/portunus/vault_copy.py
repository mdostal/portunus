"""Owner-only, selective local-vault copy. No transport and no plaintext files."""
from __future__ import annotations

import json
import re
from dataclasses import replace
from pathlib import Path
from uuid import uuid4

from .approval import agent_marker
from .audit import AuditChain
from .backend import load_vault_bindings
from .localvault import LocalEncryptedBackend
from .paths import home
from .registry import Registry
from .routing import resolve_backend


def _validate_json(path: Path, *, required: bool = False) -> None:
    if not required and not path.exists():
        return
    if not isinstance(json.loads(path.read_text()), dict):
        raise ValueError(f"invalid vault state: {path.name}")  # noqa: TRY004 -- invalid file contents


def copy_references(source_home: Path, source_name: str, names=(), *, sync=False) -> dict:
    """Copy explicitly named references, or refresh only this source's copies.

    The owner supplies the source home on each invocation; labels never resolve
    to paths or network destinations implicitly. Existing references are never
    replaced by copy. Sync changes values only and retains local policy/tags.
    """
    if agent_marker():
        raise ValueError("vault copy/sync must be run by the owner at their own terminal")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}", source_name):
        raise ValueError("source name must be a plain vault label (letters, digits, _, . or -)")
    source_home = Path(source_home).expanduser().resolve()
    target_home = home().resolve()
    if source_home == target_home:
        raise ValueError("source and destination must be different vault homes")
    if not sync and not names:
        raise ValueError("copy requires at least one reference name")
    if sync and names:
        raise ValueError("sync selects references by source, not by name")
    for filename in ("registry.json", "vault.enc.json"):
        _validate_json(source_home / filename, required=True)
        _validate_json(target_home / filename)
    if (target_home / "vault.enc.json").exists() and not (target_home / "master.key").is_file():
        raise ValueError("destination vault has no master.key; restore it before copying")
    if not (source_home / "master.key").is_file():
        raise ValueError("source vault has no master.key")
    _validate_json(source_home / "vault-bindings.json")
    source = Registry(source_home / "registry.json")
    target = Registry(target_home / "registry.json")
    source_backend = LocalEncryptedBackend(source_home / "vault.enc.json", source_home / "master.key")
    binding_path = source_home / "vault-bindings.json"
    if not binding_path.exists():
        binding_path = source_home / "gcp-bindings.json"
    _validate_json(binding_path)
    # Do not let the loader fall back to the destination home or its env.
    bindings = load_vault_bindings(binding_path) if binding_path.exists() else {}
    tag = f"vault:{source_name}"
    result = {"copied": [], "updated": [], "unchanged": [], "skipped": []}
    # Serialize against retag/drop so source=here cannot be overwritten by a
    # stale selection. A fresh storage slot on updates also protects aliases.
    with target._locked():
        _validate_json(target.path)
        selected = ([r.name for r in target if r.tags.get("source") == tag]
                    if sync else list(dict.fromkeys(names)))
        pending = []
        for name in selected:
            existing = target.get(name)
            if existing and existing.tags.get("source") == "here":
                result["skipped"].append(name)
                continue
            if existing and not sync:
                raise ValueError(f"reference already exists: {name}; use vault sync for its source")
            upstream = source.get(name)
            if upstream is None:
                raise ValueError(f"source reference not found: {name}")
            if upstream.state != "enabled":
                raise ValueError(f"source reference is not enabled: {name}")
            if resolve_backend(upstream, bindings, fallback="local").kind != "local":
                raise ValueError(f"source reference is not stored locally: {name}")
            if sync and (existing.backend != "local" or existing.state != "enabled"):
                raise ValueError(f"destination reference is not enabled and local: {name}")
            # Never discard unknown future policy fields during a copy.
            if sync and upstream.approval == "required" and existing.approval != "required":
                raise ValueError(f"source now requires approval; gate the destination first: {name}")
            if source._unknown.get(name):
                raise ValueError(f"source reference requires a newer Portunus: {name}")
            pending.append((upstream, existing, source_backend.access(upstream.sm_name)))
        if pending:
            target_backend = LocalEncryptedBackend(target_home / "vault.enc.json", target_home / "master.key")
            with target_backend._locked():
                _validate_json(target_backend.vault_path)
                data = target_backend._load()
                for upstream, existing, value in pending:
                    if (existing and target_backend.has(existing.sm_name)
                            and target_backend.access(existing.sm_name) == value):
                        result["unchanged"].append(existing.name)
                        continue
                    slot = f"vault-copy-{uuid4().hex}"
                    data[slot] = target_backend._fernet.encrypt(value.encode()).decode()
                    ref = (replace(existing, sm_name=slot) if existing else
                           replace(upstream, sm_name=slot, sm_path="", backend="local",
                                   tags={**upstream.tags, "source": tag}, suggested={}))
                    target._data[ref.name] = ref
                    result["updated" if existing else "copied"].append(ref.name)
                target_backend._flush(data)
    AuditChain().append("vault_sync" if sync else "vault_copy", "-",
                        f"source={tag} copied={len(result['copied'])} updated={len(result['updated'])}")
    return result
