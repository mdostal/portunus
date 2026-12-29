"""Findable entries (PANT-3856): what a reference is missing for an agent
to find it by search, and which tags to suggest.

An entry saved with no description, purpose or tags can only be found by
an agent that guesses its exact name; one that doesn't asks the owner for
a password Portunus already holds. Saving asks for these fields, and
`portunus reg missing` lists every entry that still lacks them. Metadata
only: nothing here touches a backend or a value.
"""
from __future__ import annotations

import os
import re
import shlex
import socket
from typing import Dict, Iterable, List, Mapping, Optional

# The two fields a search needs most: what the secret is, and what it is for.
DESCRIBE_FIELDS = ("description", "purpose")

# Words that mark a machine login (sudo, root, ssh, a login password): for
# those, the host and the user are what tell two entries apart.
_LOGIN_WORDS = frozenset({
    "sudo", "root", "admin", "administrator", "system", "superuser", "ssh",
    "login", "password", "passwd", "pw", "pwd", "passphrase", "unix", "macos",
    "linux", "keychain",
})
_WORD_RE = re.compile(r"[a-z0-9]+")


def missing_fields(ref) -> List[str]:
    """The describe fields left empty on `ref`, in DESCRIBE_FIELDS order."""
    return [name for name in DESCRIBE_FIELDS if not (getattr(ref, name, "") or "").strip()]


def looks_like_login(ref) -> bool:
    text = " ".join((ref.name, ref.sm_name, ref.kind, ref.description, ref.purpose)).lower()
    return bool(_LOGIN_WORDS & set(_WORD_RE.findall(text)))


def suggested_tags(ref, env: Optional[Mapping[str, str]] = None,
                   hostname: Optional[str] = None) -> Dict[str, str]:
    """host/user tags for a machine login that has neither set yet. Only a
    suggestion: nothing is written until the owner says so."""
    if not looks_like_login(ref):
        return {}
    env = os.environ if env is None else env
    out: Dict[str, str] = {}
    if "host" not in ref.tags:
        host = hostname if hostname is not None else socket.gethostname()
        host = host.split(".")[0]
        if host:
            out["host"] = host
    if "user" not in ref.tags:
        user = env.get("USER") or env.get("LOGNAME") or ""
        if user:
            out["user"] = user
    return out


def needs_attention(ref) -> bool:
    return bool(missing_fields(ref)) or (not ref.tags and looks_like_login(ref))


def undescribed(refs: Iterable) -> List:
    """Every reference a search would struggle to find: no description or
    purpose, or a machine login without tags. Sorted by name."""
    return sorted((r for r in refs if needs_attention(r)), key=lambda r: r.name)


def fix_command(ref, tags: Optional[Dict[str, str]] = None) -> str:
    """The `portunus retag` line that fills in what is missing. `--tags`
    replaces the whole tag set, so the existing tags are kept in it."""
    parts = ["portunus", "retag", ref.name]
    for name in missing_fields(ref):
        parts += [f"--{name}", f"<{name}>"]
    if tags:
        merged = {**ref.tags, **tags}
        parts += ["--tags", ",".join(f"{k}={v}" for k, v in merged.items())]
    return " ".join(shlex.quote(p) if not p.startswith("<") else f'"{p}"' for p in parts)


def report(ref, env: Optional[Mapping[str, str]] = None,
           hostname: Optional[str] = None) -> dict:
    """One entry's findability, for JSON output and agents."""
    tags = suggested_tags(ref, env, hostname)
    return {"name": ref.name, "missing": missing_fields(ref), "tags": dict(ref.tags),
            "suggested_tags": tags, "fix": fix_command(ref, tags)}
