"""portunus inventory export|merge (PANT-1675, PANT-1608 gap 1).

Answers "which of my Portunus instances holds which credential, and what
uses it?" across several same-host Portunus instances (the operator's Mac,
the pantheon vault on host-b, user@host-b/work, ...), without a network broker
(architecture §12) and without moving a value.

- `export` writes one instance's manifest. It is the existing
  `vault access export` bundle (registry metadata + the effective backend
  and its source per reference, PANT-1673, + consumers, PANT-1674), plus
  this host's label and the last keepalive status from
  `keepalive.build_host_report`. Not a third format: a manifest is a bundle
  with a `host` field, and `vault access import` ignores the extra keys.
- `merge` reads manifests (files the operator copies to one machine and
  merges on demand; nothing standing on any host) and builds a credential x
  instance table.

Cross-instance identity (D1): two references on different instances are
the same credential when their `sm_name` and `provider` match. Nothing is
derived from a value, so the merge never needs or reveals one; a renamed
copy shows up as two separate credentials.

Metadata only, by construction: this module imports no backend, broker or
resolver and never decrypts the vault.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional

from .backend import VaultBinding
from .registry import Registry
from .routing import REMOTE_STORE_KINDS
from .rotation import RotationBinding

MANIFEST_KIND = "portunus-inventory"
FORMAT_VERSION = 1
LOCAL_ONLY_CONSUMED_ELSEWHERE = "local-only-consumed-elsewhere"

# Fields copied per instance into the merged table. Everything else in the
# bundle entry (description, tags, ...) stays in the manifest itself.
_INSTANCE_FIELDS = ("name", "state", "project", "kind", "scope", "sm_path",
                    "resolved_backend", "backend_source", "keepalive_status")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _norm_host(host: str) -> str:
    """Host labels compare on the lower-cased short name, matching
    `keepalive.host_name()` (which drops the domain)."""
    return (host or "").strip().split(".")[0].lower()


def build_manifest(
    registry: Registry,
    vault_bindings: Dict[str, VaultBinding],
    rotation_bindings: Dict[str, RotationBinding],
    host: str = "",
) -> dict:
    """This instance's manifest: the vault-access bundle for every
    reference, labelled with the host and each reference's last keepalive
    status."""
    from . import keepalive
    from .vault_transfer import build_bundle

    bundle = build_bundle(registry, vault_bindings, rotation_bindings)
    report = keepalive.build_host_report(registry)
    status = {e["name"]: e["status"] for e in report["entries"]}
    for entry in bundle["references"]:
        entry["keepalive_status"] = status.get(entry["name"], "unchecked")
    return {
        "kind": MANIFEST_KIND,
        "host": host or report["host"],
        "generated_at": _now(),
        **bundle,
        "inventory_version": FORMAT_VERSION,
    }


def load_manifest(path: Path) -> dict:
    try:
        data = json.loads(Path(path).expanduser().read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read manifest {path}: {exc}") from exc
    if not isinstance(data, dict) or data.get("kind") != MANIFEST_KIND:
        raise ValueError(f"{path} is not a `portunus inventory export` manifest")
    if not data.get("host"):
        raise ValueError(f"{path} has no host label")
    if not isinstance(data.get("references"), list):
        raise ValueError(f"{path} has no references list")
    return data


def manifest_paths(paths: Iterable[str], directory: Optional[str] = None) -> List[Path]:
    """Explicit files first, then every *.json in `directory` (sorted)."""
    out = [Path(p).expanduser() for p in paths]
    if directory:
        d = Path(directory).expanduser()
        if d.is_dir():
            out.extend(sorted(d.glob("*.json")))
    return out


def _is_remote(kind: str) -> bool:
    return kind in REMOTE_STORE_KINDS


def merge_manifests(manifests: List[dict]) -> dict:
    """Credential x instance table plus warnings.

    Each credential is keyed by (sm_name, provider). A consumer with no
    `host` is taken to run on the instance whose registry declares it.

    Warning `local-only-consumed-elsewhere`: every instance holding the
    credential resolves it from a non-remote store (local vault, keychain,
    ...), and a consumer runs on a host that has no copy -- so that host can
    only get it by hand (the Codex/Gemini scp-and-drop case). A credential
    held in a remote store (gcp, aws, ...) on some instance is not flagged:
    another host can bind the same project to that store."""
    hosts: List[str] = []
    seen = {}
    for m in manifests:
        label = _norm_host(m["host"])
        if label in seen:
            raise ValueError(f"two manifests share the host label {m['host']!r} "
                             f"(generated {seen[label]} and {m.get('generated_at', '?')}); "
                             "set PORTUNUS_HOST_NAME or pass --host on export")
        seen[label] = m.get("generated_at", "?")
        hosts.append(label)

    creds: Dict[tuple, dict] = {}
    for m, host in zip(manifests, hosts):
        for entry in m["references"]:
            key = (entry.get("sm_name") or entry.get("name", ""), entry.get("provider", ""))
            cred = creds.setdefault(key, {
                "sm_name": key[0], "provider": key[1], "names": [],
                "instances": {}, "consumers": [],
            })
            if entry.get("name") and entry["name"] not in cred["names"]:
                cred["names"].append(entry["name"])
            # Two refs on one instance can point at one stored value; keep
            # the first and list the extra names.
            inst = cred["instances"].setdefault(
                host, {f: entry.get(f, "") for f in _INSTANCE_FIELDS})
            if inst["name"] != entry.get("name"):
                inst.setdefault("also_named", []).append(entry.get("name", ""))
            for consumer in entry.get("consumers") or []:
                c = {**consumer, "declared_on": host,
                     "runs_on": _norm_host(consumer.get("host", "")) or host}
                if not any(x["name"] == c["name"] and x["runs_on"] == c["runs_on"]
                           for x in cred["consumers"]):
                    cred["consumers"].append(c)

    credentials = []
    warnings = []
    for key in sorted(creds):
        cred = creds[key]
        cred["names"].sort()
        cred["consumers"].sort(key=lambda c: (c["runs_on"], c["name"]))
        holders = set(cred["instances"])
        remote = any(_is_remote(i["resolved_backend"]) for i in cred["instances"].values())
        cred["held_remotely"] = remote
        if not remote:
            for c in cred["consumers"]:
                if c["runs_on"] not in holders:
                    warnings.append({
                        "code": LOCAL_ONLY_CONSUMED_ELSEWHERE,
                        "sm_name": cred["sm_name"], "provider": cred["provider"],
                        "consumer": c["name"], "consumer_host": c["runs_on"],
                        "held_on": sorted(holders),
                        "message": (f"{cred['sm_name']} is held only locally on "
                                    f"{', '.join(sorted(holders))}, but {c['name']} uses it on "
                                    f"{c['runs_on']}, which has no copy"),
                    })
        credentials.append(cred)

    return {
        "kind": "portunus-inventory-merge",
        "generated_at": _now(),
        "identity": "sm_name+provider",
        "hosts": [{"host": h, "generated_at": m.get("generated_at", ""),
                   "references": len(m["references"])} for m, h in zip(manifests, hosts)],
        "credentials": credentials,
        "warnings": warnings,
    }


def render_table(merged: dict) -> str:
    """Plain-text credential x instance table for the terminal."""
    hosts = [h["host"] for h in merged["hosts"]]
    rows = [["credential", *hosts, "consumers"]]
    for cred in merged["credentials"]:
        label = cred["sm_name"] + (f" [{cred['provider']}]" if cred["provider"] else "")
        cells = []
        for h in hosts:
            inst = cred["instances"].get(h)
            cells.append(f"{inst['resolved_backend']} ({inst['state'] or 'enabled'})" if inst else "-")
        consumers = ", ".join(f"{c['name']}@{c['runs_on']}" for c in cred["consumers"]) or "-"
        rows.append([label, *cells, consumers])
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    lines = ["  ".join(cell.ljust(w) for cell, w in zip(r, widths)).rstrip() for r in rows]
    lines.insert(1, "  ".join("-" * w for w in widths))
    for w in merged["warnings"]:
        lines.append(f"WARNING: {w['message']}")
    return "\n".join(lines)
