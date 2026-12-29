"""Where a reference's value is read from (GH #345).

The gate belongs to a value, but a caller names a reference, and one value can
be written in several ways: by a second name, a cache key, an item's name
instead of its id. So before an agent reads anything, the broker compares the
places the read could reach with the places of every gated reference.

A place is a tuple: the store, then what finds the value there. A part that
cannot be told is ANY and matches everything, so doubt counts as "the same".
Metadata only: nothing here reads a secret value.
"""
from __future__ import annotations

import posixpath
import re
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

from .paths import home
from .routing import REMOTE_STORE_KINDS, local_vault_keys, resolve_backend

ANY = None
PREVIOUS_SUFFIX = ".previous"       # an old value that a rotation keeps
# The sm_name prefixes that name a store. No project can be called one of these.
SCHEMES = ("bitwarden:", "chrome:", "keychain:", "infisical:")
# Local keys that only Portunus itself writes.
RESERVED = ("session:", "oauth:")

Place = Tuple[Optional[str], ...]
Lookup = Callable[[str], str]       # Bitwarden item name -> item id, or raises

_GCP_PATH = re.compile(r"(?:.*/)?projects/([^/]+)(?:/locations/[^/]+)?/secrets/([\w-]+)"
                       r"(?:/versions/[^/]+)?/?", re.ASCII)
_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def match(mine: Iterable[Place], theirs: Iterable[Place]) -> bool:
    theirs = list(theirs)
    return any(a[0] == b[0] and all(x is ANY or y is ANY or x == y for x, y in zip(a, b))
               for a in mine for b in theirs)


# --- one store each -----------------------------------------------------------

def _gcp(sm_name: str, project: str) -> Place:
    path = _GCP_PATH.fullmatch(sm_name.strip())
    if path:
        project, name = path.groups()
    elif "/" in sm_name:
        return ("gcp", ANY, ANY)
    else:
        name = sm_name.strip()
    # No project means the caller's default one. A number is another name for some project.
    return ("gcp", project.lower() if project and not project.isdigit() else ANY, name)


def _bitwarden(sm_name: str, lookup: Optional[Lookup]) -> Place:
    from .bitwarden import BitwardenError, parse_sm_name

    item, fld = parse_sm_name(sm_name)
    item_id = item.lower()
    if not _UUID.fullmatch(item_id):    # `bw` searches for anything that is not an id
        try:
            item_id = lookup(item).lower() if lookup else ANY
        except BitwardenError:
            item_id = ANY
    return ("bitwarden", item_id, fld)


def _infisical(ref, logins: bool, mappings: Optional[Callable] = None) -> Set[Place]:
    from .infisical import load_mappings, parse_address

    addr = parse_address(ref.sm_name, ref.project, (mappings or load_mappings)())
    folder = posixpath.normpath("/" + addr.secret_path.lstrip("/"))
    places = {("infisical", addr.project_id.lower(), addr.environment.lower(), folder.lower(),
               addr.name.lower())}
    if logins:      # these local values are sent to the mapping's site
        places |= _present((addr.client_id_ref, addr.client_secret_ref))
    return places


def _present(names: Iterable[str]) -> Set[Place]:
    return {("local", n) for n in set(names) & local_vault_keys(home())}


def _plain(name: str) -> Optional[str]:
    """The secret's own name in any spelling of it, or ANY."""
    path = _GCP_PATH.fullmatch(name.strip())
    if path:
        return path.group(2).casefold()
    if "/secrets/" in name:
        return ANY
    return name.strip().rstrip("/").rpartition("/")[2].casefold() or ANY


def _splits(name: str) -> List[Tuple[str, str]]:
    """(project, name) for each way to read `name` as a cache key. A project
    or a name can have a colon in it too."""
    if name.startswith(SCHEMES):
        return []
    parts = name.split(":")
    return [(":".join(parts[:i]), ":".join(parts[i:])) for i in range(1, len(parts))]


def _local(name: str) -> Set[Place]:
    """A local value. With a colon in its name it may be a cached copy, and its
    project may have no binding any more, so any item of that name counts."""
    return {("local", name)} | {("copy", _plain(rest)) for _, rest in _splits(name)}


def _in_store(kind: str, ref, lookup: Optional[Lookup] = None, reading: bool = False,
              mappings: Optional[Callable] = None) -> Set[Place]:
    name = ref.sm_name
    try:
        if kind in ("local", "mock"):
            return _local(name) if reading else {("local", name)}
        if kind == "gcp":
            return {_gcp(name, ref.project)}
        if kind == "bitwarden":
            return {_bitwarden(name, lookup)}
        if kind == "infisical":
            return _infisical(ref, logins=reading, mappings=mappings)
        if kind == "oauth":
            from .localvault import LocalEncryptedBackend

            provider, _, account = name.partition(":")
            return {("local", LocalEncryptedBackend.oauth_key(provider, account))}
        if kind == "chrome":
            from .chrome_discovery import parse_chrome_ref

            login = parse_chrome_ref(name)
            return {("chrome", login.profile, login.origin, login.username)}
        if kind == "keychain":
            from .keystore import parse_sm_name

            service, account = parse_sm_name(name)
            return {("keychain", service.casefold(), account.casefold() or ANY)}
    except (ValueError, RuntimeError):      # a name this store cannot read
        return {(kind, *[ANY] * 4)}
    return {(kind, ref.project, name)}


_SPEC_KINDS = ("convex", "vercel", "convex-fn")


def named_references(tags: dict) -> Set[str]:
    """The references that an item's tags name: the keys and addresses that
    decide where its value is sent or how it is rotated. Every such tag ends in
    `_ref`, or holds targets like `convex:<reference>:<VAR>`."""
    names = set()
    for key, value in tags.items():
        key = str(key).lower()
        if key.endswith("_ref"):
            names.add(str(value).strip())
        elif key.endswith("_targets") or key == "rotation_verify":
            specs = (spec.split(":") for spec in re.split(r"[\s,;]+", str(value)))
            names |= {spec[1] for spec in specs if len(spec) > 1 and spec[0] in _SPEC_KINDS}
    return names - {""}


# --- one reference ------------------------------------------------------------

def file_bindings() -> Dict[str, object]:
    """The bindings on disk. Without any, `load_vault_bindings` makes one from
    the environment, and an agent chooses its own environment."""
    from .backend import _legacy_gcp_bindings_path, _vault_bindings_path, load_vault_bindings

    if _vault_bindings_path().exists() or _legacy_gcp_bindings_path().exists():
        return load_vault_bindings()
    return {}


def read_places(ref, bindings, lookup: Optional[Lookup] = None,
                mappings: Optional[Callable] = None) -> Set[Place]:
    """Every place a read of `ref` could take a value from, now and here."""
    route = resolve_backend(ref, bindings)
    places = _in_store(route.kind, ref, lookup, True, mappings)
    if route.kind in REMOTE_STORE_KINDS and route.source != "global-fallback":
        # A local copy is served when the store does not have the secret (#246). The cache
        # key of a plain name holds what the remote place above says.
        if ":" in ref.sm_name:      # stored or not: a cache can be filled at any time
            places |= _local(ref.sm_name) | {("local", f"{ref.project}:{ref.sm_name}")}
        else:
            places |= _present([ref.sm_name])
    return places


def gated_places(ref, bindings: Dict[str, object], lookup: Optional[Lookup] = None,
                 mappings: Optional[Callable] = None) -> Set[Place]:
    """Every place that may hold the value of the gated `ref`, whatever the
    environment says. `bindings` are the ones on disk."""
    binding = bindings.get(ref.project)
    kinds = {ref.backend or getattr(binding, "backend", "")} & {
        *REMOTE_STORE_KINDS, "local", "oauth", "chrome", "bitwarden", "keychain"}
    kinds = kinds or {"local", "gcp"}       # PORTUNUS_BACKEND decides
    kinds |= {s[:-1] for s in SCHEMES if ref.sm_name.startswith(s)}
    places = {("local", ref.sm_name), ("local", ref.sm_name + PREVIOUS_SUFFIX),
              ("local", f"{ref.project}:{ref.sm_name}")}
    if kinds & set(REMOTE_STORE_KINDS):     # a cache under a project it was in before
        places |= {("local", f"{p}:{ref.sm_name}") for p in bindings}
    if not ref.sm_name.startswith(SCHEMES) or ref.sm_name.startswith("infisical:"):
        places.add(("copy", _plain(ref.sm_name)))
        # When the gated item is itself a cached copy: where that copy came from.
        places |= {_gcp(rest, project) for project, rest in _splits(ref.sm_name)
                   if "/" not in rest or _GCP_PATH.fullmatch(rest)}
    for kind in kinds:
        places |= _in_store(kind, ref, lookup, mappings=mappings)
    return places


def sharing(ref, gated: Iterable, bindings=None, lookup: Optional[Lookup] = None,
            mappings: Optional[Callable] = None) -> List:
    """Those of the `gated` references whose value a read of `ref` could give.
    `lookup` is asked only when Bitwarden names leave it open. `mappings` gives
    the Infisical mappings that the read will use."""
    others = [g for g in gated if g.name != ref.name]
    if not others:
        return []
    disk = file_bindings()
    if bindings is None:
        from .backend import load_vault_bindings

        bindings = load_vault_bindings()
    for ask in (None, lookup) if lookup else (None,):
        mine = read_places(ref, bindings, ask, mappings)
        others = [g for g in others if match(mine, gated_places(g, disk, ask, mappings))]
        if not others or not any(p[0] == "bitwarden" for p in mine):
            break
    return others


def is_cache_key(ref, bindings: Dict[str, object], gated: Iterable = ()) -> bool:
    """True for a local name that only Portunus may write: `<project>:<name>`
    is its copy of a remote value (backend.SyncingBackend)."""
    name = ref.sm_name
    if resolve_backend(ref, bindings).kind not in ("local", "mock", *REMOTE_STORE_KINDS) \
            or name.startswith(SCHEMES):
        return False
    projects = {p for p, b in bindings.items() if getattr(b, "backend", "") in REMOTE_STORE_KINDS}
    projects |= {g.project for g in gated if g.project}
    return name.startswith((*RESERVED, *(f"{p}:" for p in projects)))


def source(ref) -> list:
    """What decides, on disk, which store the value is read from. An approval
    is tied to it."""
    out = [ref.backend, ref.project]
    if not ref.backend:
        out.append(getattr(file_bindings().get(ref.project), "backend", ""))
    if "infisical" in out or ref.sm_name.startswith("infisical:"):
        from .infisical import InfisicalError, load_mappings

        try:
            out.append(repr(load_mappings().get(ref.project)))
        except InfisicalError:
            out.append("unreadable")
    return out
