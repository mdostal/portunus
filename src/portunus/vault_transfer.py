"""portunus vault access export|import|verify (portunus-vault-transfer).

Lets a SECOND Portunus instance gain working access to some or all of what
a FIRST instance's vault already exposes -- without ever moving a secret
value. Distinct from `portunus vault export/import` (backup.py -- a
full-vault, passphrase-locked, local-VALUE backup/restore) and distinct
from bidirectional sync (explicitly out of scope, portunus-vault-backup's
own design-discussion §4). For the majority of real references
(GCP/AWS-backed), the value lives in the cloud provider, not locally -- only
the registry pointer + vault-bindings config ever need to move.

Zero secret-boundary surface, by construction: this module has no
legitimate reason to import LocalEncryptedBackend/GcloudBackend/
SecretBackend/Broker -- it only ever reads/writes registry and bindings
metadata (verified structurally in tests/test_vault_transfer_export.py).
"""
from __future__ import annotations

import json
import shlex
from dataclasses import asdict
from pathlib import Path
from typing import Dict, Optional

from .backend import BackendError, VaultBinding
from .broker import ApprovalRequired, NotAuthorized, NotInjectable
from .plaintext import clean
from .registry import VALID_STATES, IdentityLocked, Reference, Registry
from .rotation import RotationBinding
from .routing import resolve_backend

DEFAULT_BUNDLE_FILENAME = "portunus-vault-access.json"


def resolved_backend_kind(ref: Reference, vault_bindings: Dict[str, VaultBinding]) -> str:
    """Return the kind for callers that only need the bundle's legacy field."""
    return resolve_backend(ref, vault_bindings).kind


def _matches_all(ref: Reference, project: str, org: str, tags: Dict[str, str]) -> bool:
    if project and ref.project != project:
        return False
    if org and ref.org != org:
        return False
    for key, value in tags.items():
        if not ref.matches_tag(key, value):
            return False
    return True


def _parse_tags(raw: str) -> Dict[str, str]:
    tags: Dict[str, str] = {}
    for pair in raw.split(","):
        pair = pair.strip()
        if not pair:
            continue
        if "=" not in pair:
            raise ValueError(f"invalid tags entry (want k=v): {pair!r}")
        k, v = pair.split("=", 1)
        tags[k.strip()] = v.strip()
    return tags


def build_bundle(
    registry: Registry,
    vault_bindings: Dict[str, VaultBinding],
    rotation_bindings: Dict[str, RotationBinding],
    project: str = "",
    org: str = "",
    tags: str = "",
) -> dict:
    """No filter = every reference, matching `reg json`'s own
    no-filter-means-everything convention. Never passphrase-locked --
    structurally cannot contain a value: only Reference/VaultBinding/
    RotationBinding fields, all non-secret by their own docstrings."""
    parsed_tags = _parse_tags(tags)
    matched = [r for r in registry if _matches_all(r, project, org, parsed_tags)]

    ref_entries = []
    included_projects = set()
    included_providers = set()
    for ref in matched:
        entry = asdict(ref)
        entry.update(resolve_backend(ref, vault_bindings).metadata())
        ref_entries.append(entry)
        if ref.project:
            included_projects.add(ref.project)
        if ref.provider:
            included_providers.add(ref.provider)

    bundle_vault_bindings = {
        proj: asdict(vault_bindings[proj]) for proj in included_projects if proj in vault_bindings
    }
    bundle_rotation_bindings = {
        provider: asdict(rotation_bindings[provider])
        for provider in included_providers
        if provider in rotation_bindings
    }

    return {
        "format_version": 1,
        "references": ref_entries,
        "vault_bindings": bundle_vault_bindings,
        "rotation_bindings": bundle_rotation_bindings,
    }


def write_bundle(bundle: dict, out: Optional[str] = None) -> Path:
    path = Path(out) if out else Path.cwd() / DEFAULT_BUNDLE_FILENAME
    path.write_text(json.dumps(bundle, indent=2))
    return path


def _write_reference(registry: Registry, entry: dict, state: str, backend: str) -> None:
    registry.add(
        name=entry["name"],
        sm_name=entry["sm_name"],
        scope=entry.get("scope", ""),
        kind=entry.get("kind", ""),
        state=state,
        approval=entry.get("approval", ""),
        org=entry.get("org", ""),
        project=entry.get("project", ""),
        provider=entry.get("provider", ""),
        env=entry.get("env", ""),
        tags=entry.get("tags", {}),
        description=entry.get("description", ""),
        purpose=entry.get("purpose", ""),
        injected_as=entry.get("injected_as", {}),
        group=entry.get("group", ""),
        related=entry.get("related", []),
        backend=backend,
        repo=entry.get("repo", ""),
        source_files=entry.get("source_files", []),
        account=entry.get("account") or None,
        old_account=True,       # the other vault accepted it, maybe under older rules
    )


def _check_bundle(bundle) -> tuple:
    """(references, vault bindings, rotation bindings), or ValueError before
    anything is written, so that a damaged bundle is never half imported."""
    if not isinstance(bundle, dict):
        raise ValueError("damaged bundle: not an object")
    entries = bundle.get("references", [])
    if not isinstance(entries, list):
        raise ValueError("damaged bundle: references is not a list")
    for entry in entries:
        if not isinstance(entry, dict) or not all(
                isinstance(entry.get(k), str) and entry[k] for k in ("name", "sm_name")):
            raise ValueError("damaged bundle: a reference without a name and an sm_name")
        if entry.get("state", "enabled") not in VALID_STATES:
            raise ValueError(f"damaged bundle: {clean(entry['name'], 80)!r} has an unknown state")
        for key, kind in (("tags", dict), ("injected_as", dict), ("related", list),
                          ("source_files", list), ("account", str)):
            if not isinstance(entry.get(key) or kind(), kind):
                raise ValueError(f"damaged bundle: {clean(entry['name'], 80)!r} has a wrong {key}")
    try:
        return (entries,
                {p: VaultBinding(**raw) for p, raw in bundle.get("vault_bindings", {}).items()},
                {p: RotationBinding(**raw) for p, raw in bundle.get("rotation_bindings", {}).items()})
    except (TypeError, AttributeError):
        raise ValueError("damaged bundle: a binding that this build cannot read") from None


def _conflict(existing, entry: dict, backend: str, **more) -> dict:
    return {"name": existing.name, "existing_sm_name": existing.sm_name,
            "existing_backend": existing.backend, "new_sm_name": entry["sm_name"],
            "new_backend": backend, **more}


def import_bundle(
    bundle: dict,
    registry: Registry,
    vault_bindings: Dict[str, VaultBinding],
    rotation_bindings: Dict[str, RotationBinding],
    force: bool = False,
) -> dict:
    """Reconstructs registry entries + bindings on the target from a Story 01
    bundle. The one piece of real logic: resolved_backend=="local" always
    forces state="requested" on import, regardless of the source's own
    state -- the value literally doesn't exist anywhere the target can
    reach. Every other backend's state (and its precomputed resolved_backend,
    pinned into the target's own ref.backend field -- never re-derived here,
    design-discussion.md §2a) transfers as exported. A per-reference
    conflict never aborts the rest of the batch (matches drop_bulk's own
    established precedent). `vault_bindings`/`rotation_bindings` are the
    target's own current dicts -- mutated in place (upsert, never clobbering
    an unrelated existing binding); the caller persists them via
    save_vault_bindings()/save_rotation_bindings() after this returns."""
    entries, new_bindings, new_rotations = _check_bundle(bundle)
    report: Dict[str, list] = {"created": [], "updated": [], "conflicted": [], "skipped": []}

    for entry in entries:
        name = entry["name"]
        resolved_backend = entry.get("resolved_backend", "")
        state = "requested" if resolved_backend == "local" else entry.get("state", "enabled")
        existing = registry.get(name)

        def write(kind: str) -> None:
            try:
                _write_reference(registry, entry, state, resolved_backend)
                report[kind].append(name)
            except IdentityLocked as exc:   # an agent, and a gated item
                report["conflicted"].append(_conflict(
                    existing or registry.require(exc.name), entry, resolved_backend,
                    error=str(exc)))

        if existing is None:
            write("created")
            continue

        same_identity = existing.sm_name == entry["sm_name"] and existing.backend == resolved_backend
        if same_identity:
            if existing.state == state:
                report["skipped"].append(name)
            else:
                write("updated")
            continue

        if not force:
            report["conflicted"].append(_conflict(existing, entry, resolved_backend))
            continue

        write("updated")

    for project, binding in new_bindings.items():
        try:
            if binding.backend != getattr(vault_bindings.get(project), "backend", ""):
                registry.check_agent_project(project)
            vault_bindings[project] = binding
        except IdentityLocked as exc:   # an agent, and a gated item follows this project
            report.setdefault("kept_bindings", []).append({"project": project, "error": str(exc)})
    rotation_bindings.update(new_rotations)

    return report


def _reachable_boundary(_value: str) -> str:
    """resolve_call()'s boundary sink for verify -- structurally ignores its
    own argument entirely (verified by AST test) and always returns the
    same literal. This is the ONLY place a resolved value ever flows in
    this module, and even here it's discarded on arrival."""
    return "reachable"


def verify_access(
    registry: Registry,
    resolver,
    vault_bindings: Dict[str, VaultBinding],
    project: str = "",
) -> dict:
    """Real per-reference reachability check via resolver.resolve_call() --
    the same boundary-safe fetch mechanism a real resolve/ask/mcp call
    uses, with a boundary that discards the result instead of acting on
    it. Failures are translated into actionable hints, never a raw
    traceback. One bad reference never aborts the batch (matches
    build_bundle/import_bundle's own established precedent)."""
    report: Dict[str, list] = {"reachable": [], "needs_drop": [], "needs_auth": [], "failed": []}

    for ref in registry:
        if project and ref.project != project:
            continue
        template = "{{secret:%s}}" % ref.name
        try:
            resolver.resolve_call(template, _reachable_boundary)
            report["reachable"].append(ref.name)
        except NotInjectable:
            report["needs_drop"].append({
                "name": ref.name,
                "hint": f"portunus drop {shlex.quote(ref.name)} {shlex.quote(ref.sm_name)} --stdin",
            })
        except BackendError:
            binding = vault_bindings.get(ref.project)
            account = binding.account if binding and binding.account else "<account>"
            proj = ref.project or "<project>"
            report["needs_auth"].append({
                "name": ref.name,
                "hint": (
                    f"portunus auth login {shlex.quote(account)}, or grant IAM access: "
                    f"gcloud projects add-iam-policy-binding {proj} "
                    f"--member=user:{account} --role=roles/secretmanager.secretAccessor"
                ),
            })
        except (ApprovalRequired, NotAuthorized) as exc:
            report["failed"].append({"name": ref.name, "hint": str(exc)})

    return report
