"""Free-text search over the already-loaded Registry — pure metadata filtering,
never touches a backend or returns a value.
"""
from __future__ import annotations

import re
from typing import FrozenSet, List, Optional

from .registry import Registry, Reference

# Words people use for the same kind of secret (PANT-3856). An agent that
# asks for "the system password" or "root" must find an entry named
# sudo-pw, so a query word also matches any whole word of its group.
# Kept to whole words on purpose: "su" or "pass" as substrings would match
# "supabase" and "passport".
SYNONYM_GROUPS = (
    ("sudo", "root", "admin", "administrator", "system", "superuser", "sudoer"),
    ("password", "passwd", "pw", "pwd", "passphrase"),
    ("token", "apikey", "api_key"),
    ("ssh", "sshkey"),
    ("db", "database", "postgres", "postgresql", "mysql"),
)

# Generic words that say "a secret" without saying which one. In a
# multi-word query they are optional: "system password" finds an entry
# called just "sudo".
GENERIC_WORDS = frozenset({
    "password", "passwd", "pw", "pwd", "passphrase", "secret", "secrets",
    "credential", "credentials", "cred", "creds", "login", "the", "a", "an",
    "my", "our", "for", "of", "to",
})

_WORD_RE = re.compile(r"[a-z0-9]+")


def _alternatives(word: str) -> FrozenSet[str]:
    for group in SYNONYM_GROUPS:
        if word in group:
            return frozenset(group)
    return frozenset((word,))


def _fields(ref: Reference) -> List[str]:
    values = [ref.name, ref.sm_name, ref.description, ref.purpose, ref.group, ref.kind,
              ref.account]
    for key, val in ref.tags.items():
        values.extend((str(key), str(val)))
    return [v.lower() for v in values if v]


def _matches_query(ref: Reference, query_lower: str) -> bool:
    """Case-insensitive match across name, sm_name, description, purpose,
    account, tags (keys and values), group and kind.

    The whole query as a substring always matches. Otherwise every
    meaningful word of the query has to appear, either as a substring or,
    through SYNONYM_GROUPS, as a whole word with the same meaning."""
    fields = _fields(ref)
    if any(query_lower in value for value in fields):
        return True
    words = _WORD_RE.findall(query_lower)
    if not words:
        return False
    required = [w for w in words if w not in GENERIC_WORDS] or words
    text_words = set()
    for value in fields:
        text_words.update(_WORD_RE.findall(value))
        text_words.update(value.split())
    for word in required:
        if any(word in value for value in fields):
            continue
        if _alternatives(word) & text_words:
            continue
        return False
    return True


def search_references(
    registry: Registry,
    query: str,
    *,
    project: Optional[str] = None,
    provider: Optional[str] = None,
    env: Optional[str] = None,
    state: Optional[str] = None,
) -> List[Reference]:
    """Search references by free-text query with optional scope filters.

    Matches case-insensitively across name, sm_name, description, purpose,
    tags (keys and values), group and kind, with synonyms for common words
    (see _matches_query). An empty query always returns an empty list.
    Never touches a backend or fetches a value.

    Results sorted: enabled state first, then alphabetical by name.
    """
    query = (query or "").strip()
    if not query:
        return []

    query_lower = query.lower()
    results: List[Reference] = []
    for ref in registry:
        if project is not None and ref.project != project:
            continue
        if provider is not None and ref.provider != provider:
            continue
        if env is not None and ref.env != env:
            continue
        if state is not None and ref.state != state:
            continue
        if _matches_query(ref, query_lower):
            results.append(ref)

    results.sort(key=lambda r: (r.state != "enabled", r.name))
    return results
