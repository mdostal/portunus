"""portunus share -- hand a chosen set of secrets to someone else (#331).

This module is the metadata-only half: it reads an allow-list manifest,
checks every reference against the registry, and builds the dry-run plan
that `share plan` prints and `share push` refuses to run past. It never
reads a value and never touches the network: no backend, resolver or broker
import (pinned structurally in tests/test_share.py). The value-moving half
lives in share_gcp.py.

Manifest (JSON)::

    {
      "share_id": "acme-handover",
      "secrets": {
        "acme-prod-db-url": "prod-database-url",
        "acme-stripe-key": null
      }
    }

`secrets` maps reference name -> exported name (null/"" keeps the reference
name). A list of reference names, or of {"ref": ..., "as": ...} objects, is
accepted too. `share_id` becomes the `portunus-share` label on every secret
written to the target; when absent, the manifest file's stem is used.

The shared-slot hazard: LocalEncryptedBackend keys values by the bare
`sm_name`, across every project, so two references with the same `sm_name`
read and write ONE value. A selected reference that shares its value slot
with any other reference may carry somebody else's value; the plan flags it
and push refuses it unless the operator explicitly allows shared slots.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

from .routing import resolve_backend

# Secret Manager secret ids: letters, digits, '-' and '_', at most 255.
SECRET_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,255}")
# GCP label values: lowercase letters, digits, '-' and '_', at most 63.
SHARE_ID_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")
SHARE_LABEL = "portunus-share"
MANAGED_LABEL = "managed-by"
MANAGED_VALUE = "portunus"
# Kinds whose value we can't prove present without a network call.
_LOCAL_KINDS = ("local",)


class ShareError(ValueError):
    """A manifest or plan problem the operator must fix. Never holds a value."""


@dataclass(frozen=True)
class ManifestEntry:
    ref: str
    export_name: str


@dataclass(frozen=True)
class Manifest:
    share_id: str
    entries: Tuple[ManifestEntry, ...]

    def labels(self) -> Dict[str, str]:
        return {SHARE_LABEL: self.share_id, MANAGED_LABEL: MANAGED_VALUE}


def _sanitize_share_id(raw: str) -> str:
    cleaned = re.sub(r"[^a-z0-9_-]+", "-", raw.lower()).strip("-_")
    return cleaned[:63]


def parse_manifest(data, default_share_id: str = "") -> Manifest:
    if not isinstance(data, dict):
        raise ShareError("manifest must be a JSON object with a `secrets` field")
    share_id = str(data.get("share_id") or "") or _sanitize_share_id(default_share_id)
    if not SHARE_ID_RE.fullmatch(share_id or ""):
        raise ShareError(
            f"share_id {share_id!r} is not a valid label value "
            "(lowercase letters, digits, '-' or '_', 1-63 chars, starting alphanumeric)")
    raw = data.get("secrets")
    pairs: List[Tuple[str, str]] = []
    if isinstance(raw, dict):
        pairs = [(str(k), str(v or "")) for k, v in raw.items()]
    elif isinstance(raw, list):
        for item in raw:
            if isinstance(item, str):
                pairs.append((item, ""))
            elif isinstance(item, dict) and item.get("ref"):
                pairs.append((str(item["ref"]), str(item.get("as") or "")))
            else:
                raise ShareError(f"manifest entry not understood: {item!r}")
    else:
        raise ShareError("manifest `secrets` must be an object (ref -> export name) or a list")
    if not pairs:
        raise ShareError("manifest selects no secrets")
    seen_refs: Set[str] = set()
    entries: List[ManifestEntry] = []
    for ref, export in pairs:
        ref = ref.strip()
        if not ref:
            raise ShareError("manifest has an empty reference name")
        if ref in seen_refs:
            raise ShareError(f"reference listed twice in manifest: {ref}")
        seen_refs.add(ref)
        entries.append(ManifestEntry(ref=ref, export_name=(export.strip() or ref)))
    return Manifest(share_id=share_id, entries=tuple(entries))


def load_manifest(path) -> Manifest:
    path = Path(path)
    try:
        data = json.loads(path.read_text())
    except OSError as exc:
        raise ShareError(f"cannot read manifest {path}: {exc.strerror or 'unreadable'}") from None
    except ValueError as exc:
        raise ShareError(f"manifest {path} is not valid JSON: {exc}") from None
    return parse_manifest(data, default_share_id=path.stem)


@dataclass
class PlanRow:
    ref: str
    export_name: str
    env: str = ""
    group: str = ""
    project: str = ""
    backend: str = ""
    state: str = ""
    value: str = ""          # "present" | "missing" | "unchecked (<kind>)" | "-"
    issues: List[str] = field(default_factory=list)   # block push
    notes: List[str] = field(default_factory=list)    # informational
    shared_slot: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Plan:
    share_id: str
    rows: List[PlanRow]

    @property
    def blocking(self) -> List[PlanRow]:
        return [r for r in self.rows if r.issues]

    def blocking_ignoring_shared_slots(self) -> List[PlanRow]:
        out = []
        for r in self.rows:
            rest = [i for i in r.issues if not i.startswith("shared value slot")]
            if rest:
                out.append(r)
        return out

    def to_dict(self) -> dict:
        return {"share_id": self.share_id, "rows": [r.to_dict() for r in self.rows]}


def slot_key(ref, bindings, fallback: Optional[str] = None) -> Tuple[str, str, str]:
    """The physical place a reference's value lives. The local vault keys by
    bare sm_name across projects; remote stores are per-project."""
    kind = resolve_backend(ref, bindings, fallback).kind
    if kind in _LOCAL_KINDS:
        return (kind, "", ref.sm_name)
    return (kind, ref.project, ref.sm_name)


def build_plan(registry, manifest: Manifest, bindings, local_keys: Set[str],
               fallback: Optional[str] = None) -> Plan:
    """Check every manifest entry. Metadata only: `local_keys` is the set of
    KEY NAMES in the local vault (routing.local_vault_keys), never values."""
    all_refs = list(registry)
    slots: Dict[Tuple[str, str, str], List[str]] = defaultdict(list)
    for ref in all_refs:
        if ref.sm_name:
            slots[slot_key(ref, bindings, fallback)].append(ref.name)
    selected = {e.ref for e in manifest.entries}
    export_counts: Dict[str, int] = defaultdict(int)
    for e in manifest.entries:
        export_counts[e.export_name] += 1

    rows: List[PlanRow] = []
    for entry in manifest.entries:
        row = PlanRow(ref=entry.ref, export_name=entry.export_name)
        rows.append(row)
        if not SECRET_ID_RE.fullmatch(entry.export_name):
            row.issues.append("export name is not a valid Secret Manager id")
        if export_counts[entry.export_name] > 1:
            row.issues.append("export name used by more than one entry")
        ref = registry.get(entry.ref)
        if ref is None:
            row.value = "-"
            row.issues.append("unknown reference")
            continue
        route = resolve_backend(ref, bindings, fallback)
        row.env, row.group, row.project = ref.env, ref.group, ref.project
        row.backend = route.kind
        row.state = ref.state or "enabled"
        if row.state != "enabled":
            row.issues.append(f"state={row.state} (only enabled references can be shared)")
        if ref.secret_type == "totp":
            row.issues.append("TOTP seed (never shared)")
        if ref.approval == "required":
            row.notes.append("approval-gated: push needs an approval for it")
        if route.kind in _LOCAL_KINDS:
            row.value = "present" if ref.sm_name in local_keys else "missing"
            if row.value == "missing":
                row.issues.append("no value in the local vault")
        else:
            row.value = f"unchecked ({route.kind})"
        others = [n for n in slots.get(slot_key(ref, bindings, fallback), []) if n != ref.name]
        if others:
            row.shared_slot = True
            inside = sorted(n for n in others if n in selected)
            outside = sorted(n for n in others if n not in selected)
            parts = []
            if inside:
                parts.append("selected: " + ", ".join(inside))
            if outside:
                parts.append("not selected: " + ", ".join(outside))
            row.issues.append(f"shared value slot `{ref.sm_name}` with " + "; ".join(parts))
    return Plan(share_id=manifest.share_id, rows=rows)


def format_plan(plan: Plan) -> str:
    headers = ("REFERENCE", "EXPORT AS", "ENV", "GROUP", "BACKEND", "VALUE", "STATUS")
    body = []
    for r in plan.rows:
        status = "BLOCKED" if r.issues else ("ok*" if r.notes else "ok")
        body.append((r.ref, r.export_name, r.env or "-", r.group or "-", r.backend or "-",
                     r.value or "-", status))
    widths = [max(len(h), *(len(row[i]) for row in body)) for i, h in enumerate(headers)]
    lines = ["  ".join(h.ljust(w) for h, w in zip(headers, widths)).rstrip()]
    lines += ["  ".join(c.ljust(w) for c, w in zip(row, widths)).rstrip() for row in body]
    details = [(r.ref, i) for r in plan.rows for i in r.issues]
    notes = [(r.ref, n) for r in plan.rows for n in r.notes]
    if details:
        lines.append("")
        lines.append("blocking issues:")
        lines += [f"  {name}: {msg}" for name, msg in details]
    if notes:
        lines.append("")
        lines.append("notes:")
        lines += [f"  {name}: {msg}" for name, msg in notes]
    lines.append("")
    lines.append(f"share {plan.share_id}: {len(plan.rows)} secret(s), "
                 f"{len(plan.blocking)} blocked. Names only; no value was read.")
    return "\n".join(lines)


def iter_export_names(manifest: Manifest) -> Iterable[str]:
    return (e.export_name for e in manifest.entries)
