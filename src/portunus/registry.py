"""Reference registry — name -> Secret Manager location, NEVER the value.

A ``Reference`` records where a secret lives (its Secret Manager name/path),
its scope/kind, its lifecycle state, and whether access is approval-gated. It
deliberately has no field for the secret value: the registry is safe to read,
copy, and inspect. The value is only ever fetched, at the call boundary, by
the resolver.
"""
from __future__ import annotations

import json
import sys
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
from dataclasses import MISSING, asdict, dataclass, field, fields, replace
from pathlib import Path
from typing import Dict, Iterator, List, Optional

from .atomicio import atomic_write
from .filelock import LockTimeout, flock_path
from .paths import home
from .plaintext import clean
from .totp import SECRET_TYPES as _SECRET_TYPES

# Lifecycle states, mirroring bin/secrets. "enabled"/"locked" are injectable;
# "dropped"/"revoked"/"requested" fail closed. "requested" is an agent-initiated
# placeholder (no value stored yet) -- see Registry.request(). "used" is a
# one-time recovery code that has already been handed out (PANT-1404).
VALID_STATES = ("enabled", "locked", "dropped", "revoked", "requested", "used")

# Tag keys resolved against Reference's own fields; anything else is looked
# up in the open `tags` dict. Keep in sync with Reference's structured fields.
_STRUCTURED_TAG_FIELDS = ("org", "provider", "project", "env", "scope", "kind", "repo",
                          "account")

# Fields an agent may ever suggest via Registry.suggest_metadata() --
# deliberately excludes every routing field (org/provider/project/env/repo/
# backend). Those carry resolution-time consequences (backend.py's 3-level
# precedence tree keys on project/backend) -- an agent that could set them
# could effectively redirect where a future resolve fetches from. Wrong
# description/purpose/tags/group is annoying, not dangerous -- that's the
# whole reason these four, and only these four, get the lighter suggest/
# confirm workflow (portunus-vault-trust-and-access design-discussion.md §2).
# What an approval prompt shows as Portunus's own records, and what decides
# where a value is read from or sent to and how it is rotated. An agent may not
# change these on a gated reference (GH #345), nor any tag but the ones below:
# too many tags name an address, an account or another key.
IDENTITY_FIELDS = ("sm_name", "backend", "kind", "secret_type", "provider", "org", "project", "env",
                   "account", "description", "purpose", "card", "allowed_origins",
                   "injected_as", "repo", "scope")
HARMLESS_TAGS = frozenset(("rotation_requested",))

CONSUMER_KINDS = ("service", "agent", "daemon", "ci", "repo", "host")

SUGGESTIBLE_FIELDS = ("description", "purpose", "tags", "group", "consumers")


class NoMatch(KeyError):
    """resolve_by_tags() found zero references matching the given tags."""


class AmbiguousMatch(KeyError):
    """resolve_by_tags() found more than one match. Never guesses -- fails closed."""

    def __init__(self, candidates: List[str]):
        self.candidates = candidates
        super().__init__(f"ambiguous match: {candidates!r}")


def _consumer_entry(
    name: str, kind: str = "service", host: str = "", via: str = "", note: str = "",
) -> dict:
    if not all(isinstance(value, str) for value in (name, kind, host, via, note)):
        raise ValueError("consumer metadata must contain strings")
    if not name.strip():
        raise ValueError("consumer name is required")
    if kind not in CONSUMER_KINDS:
        raise ValueError(f"consumer kind must be one of {', '.join(CONSUMER_KINDS)}")
    if via and via != "exec":
        scheme, _, target = via.partition(":")
        if scheme not in ("env", "file") or not target.strip():
            raise ValueError("consumer via must be env:VAR, file:path, or exec")
    entry = {"name": name, "kind": kind}
    entry.update({key: value for key, value in (
        ("host", host), ("via", via), ("note", note),
    ) if value})
    return entry


def _consumer_key(entry: dict) -> tuple:
    return entry["name"], entry.get("host", "")


# The fields every build that shares a registry file already writes and reads.
# This list never grows (GH #342).
_ALWAYS_WRITTEN = frozenset((
    "name", "sm_name", "scope", "kind", "state", "approval", "sm_path", "org", "provider",
    "project", "env", "tags", "description", "purpose", "injected_as", "group", "related",
    "backend", "repo", "source_files", "suggested",
))
ACCOUNT_TAG = "account"
ACCOUNT_MAX = 100


def _is_default(ref: "Reference", f) -> bool:
    default = f.default_factory() if f.default_factory is not MISSING else f.default
    return getattr(ref, f.name) == default


def _stored_dict(ref: "Reference") -> dict:
    """The on-disk form of a Reference. One rule for every field added after
    _ALWAYS_WRITTEN: it is written only when set, because a build up to 0.35.0
    loads entries with Reference(**entry) and fails on a key it does not know.

    `account` goes further and is never a key of its own. It is stored as the
    `account` tag, which those builds load, show and write back unchanged, so
    setting it cannot break them."""
    data = asdict(ref)
    for f in fields(ref):
        if f.name not in _ALWAYS_WRITTEN and _is_default(ref, f):
            del data[f.name]
    account = data.pop("account", "")
    if account:
        data["tags"][ACCOUNT_TAG] = account
    return data


def reference_from_dict(entry: dict) -> tuple:
    """(Reference, the fields this build does not know) from an on-disk entry."""
    known = {f.name for f in fields(Reference)}
    return (Reference(**{k: v for k, v in entry.items() if k in known}),
            {k: v for k, v in entry.items() if k not in known})


def check_account(account: str) -> str:
    """`account` names who a secret belongs to: an email, a user or a
    business. The error never repeats the text."""
    account = str(account or "").strip()
    if account and clean(account, ACCOUNT_MAX) != account:
        raise ValueError(f"account must be a plain label of at most {ACCOUNT_MAX} characters, "
                         "such as an email or a business name, never a card number or a secret")
    return account


class IdentityLocked(RuntimeError):
    """An agent tried to change what the owner is shown about a gated
    reference. Not a ValueError, so no "bad input" handler hides it."""

    def __init__(self, ref: "Reference", what: str, marker: str):
        self.name, self.sm_name, self.what, self.marker = ref.name, ref.sm_name, what, marker
        super().__init__(
            f"refused: {clean(ref.name, 80)!r} is gated, and this is running inside an agent "
            f"({marker}). An agent cannot change {what}: the owner is shown Portunus's records "
            "before they approve. Ask the owner to run this at their own terminal, or suggest a "
            "description, purpose or tags with portunus_suggest_metadata.")


class CacheKeyName(IdentityLocked):
    """An agent chose a stored name that only Portunus itself writes."""

    def __init__(self, ref: "Reference", marker: str):
        super().__init__(ref, "a cached value", marker)
        self.args = (
            f"refused: this is running inside an agent ({marker}), and {clean(ref.sm_name, 80)!r} "
            "is the form of a name that Portunus keeps for its own copies of stored values. "
            "Choose a stored name without the project in front of it.",)


def _identity(ref: "Reference") -> dict:
    out = {f: getattr(ref, f) for f in IDENTITY_FIELDS}
    out["tags"] = _identity_tags(ref.tags)
    return out


def _identity_tags(tags: dict) -> dict:
    return {k: v for k, v in tags.items() if k not in HARMLESS_TAGS and k != ACCOUNT_TAG}


def _place(ref: "Reference") -> tuple:
    """What decides which value a reference leads to."""
    return ref.sm_name, ref.project, ref.backend


class RegistryLocked(RuntimeError):
    """Could not acquire the registry write lock within the timeout."""


@dataclass
class Reference:
    """A pointer to a secret. Holds location + policy metadata, never a value."""

    name: str            # the reference / placeholder key, e.g. "shared-anthropic"
    sm_name: str         # Secret Manager secret name, e.g. "demo-shared-anthropic"
    scope: str = ""      # "shared" or a client slug
    kind: str = ""       # gemini | anthropic | linear | slack | ...
    state: str = "enabled"
    approval: str = ""   # "required" if access is gated
    sm_path: str = ""    # projects/<p>/secrets/<sm_name> (informational)
    org: str = ""        # organizational umbrella above project, e.g. "firefly-events" --
                          # many projects can share one org (portunus-vault-trust-and-access)
    provider: str = ""   # e.g. "vercel", "gcp", "github"
    project: str = ""    # e.g. a project/site slug such as "example.com"
    env: str = ""        # e.g. "prod" | "staging" | "dev"
    tags: dict = field(default_factory=dict)  # open, forward-compat key/value tags
    description: str = ""  # what this secret is, e.g. "Stripe billing API key"
    purpose: str = ""      # what it's for, e.g. "Charges customers for subscriptions"
    injected_as: dict = field(default_factory=dict)  # {env_name: "env:VAR" | "file:path"}
    group: str = ""       # hierarchical path, e.g. "project-y/supabase/auth" -- for `portunus tree`
    related: list = field(default_factory=list)  # other reference names this one relates to
    backend: str = ""     # "" | "local" | "gcp" | "aws" -- overrides the project's VaultBinding
    repo: str = ""         # the git repo that consumes this secret -- distinct from `project`
                            # (one cloud project, e.g. a GCP project, can span many repos)
    source_files: list = field(default_factory=list)  # file(s) in that repo declaring/
                            # referencing this secret, e.g. "docker-compose.prod.yml"
    suggested: dict = field(default_factory=dict)  # {field_name: {"value":..., "by":..., "at":...}}
                            # agent-proposed metadata, pending human confirm/reject -- NEVER
                            # applied to the live field except via Registry.confirm_suggestion()
                            # (portunus-vault-trust-and-access). See SUGGESTIBLE_FIELDS.
    card: dict = field(default_factory=dict)  # kind=card only: {"brand", "last4"} --
                            # the ONLY card data kept outside the vault, so list/status/
                            # MCP/UI can show "visa ••••4242" (portunus/card.py, GH #251)
    secret_type: str = ""  # "" (opaque secret) | "totp" | "recovery_code" -- see totp.py.
                            # A totp reference never resolves through {{secret:NAME}};
                            # only `portunus otp` / portunus_otp hand out its current code.
    allowed_origins: list = field(default_factory=list)  # web origins this secret may be
                            # typed into by `portunus browser fill` (PANT-1400), e.g.
                            # ["https://checkout.stripe.com"]. Empty = never typed into a page.

    consumers: list = field(default_factory=list)

    account: str = ""      # whose it is: an email, a username or a business name. A label,
                            # never a secret. On disk this is the `account` tag, see _stored_dict.

    def __post_init__(self):
        if not isinstance(self.tags, dict):     # an entry with "tags": null
            self.tags = {}
        if not self.account and isinstance(self.tags.get(ACCOUNT_TAG), str):
            self.tags = dict(self.tags)
            self.account = self.tags.pop(ACCOUNT_TAG)

    def to_dict(self) -> dict:
        return asdict(self)

    def matches_tag(self, key: str, value: str) -> bool:
        """Exact-value match only -- never substring/fuzzy. See resolve_by_tags().

        A structured key (scope, kind, ...) left empty on the reference
        falls back to the same key in tags{}: a reference tagged
        scope=account-wide but never given a structured scope otherwise
        resolves through `ask` (whose output shows that tag) and not through
        `inject --tags scope=account-wide` (PANT-1142)."""
        if key in _STRUCTURED_TAG_FIELDS:
            structured = getattr(self, key)
            if structured:
                return structured == value
        return self.tags.get(key) == value


class Registry:
    """A JSON-backed map of reference name -> Reference. 0600 on disk."""

    _LOCK_POLL_INTERVAL = 0.02

    def __init__(self, path: Optional[Path] = None, lock_timeout: float = 5.0):
        self.path = Path(path) if path else home() / "registry.json"
        self.lock_path = self.path.with_suffix(".lock")
        self.lock_timeout = lock_timeout
        self._data: Dict[str, Reference] = {}
        self._unknown: Dict[str, dict] = {}  # fields written by a newer build, kept as they are
        self._warned = False
        # True: every caller is an agent (the MCP server). None: look for the
        # markers an agent runtime sets, like `portunus approve` does.
        self.by_agent: Optional[bool] = None
        # The reference that an approved rotation is changing: its adapter may
        # record tags on it, such as the id of the new key (Broker.rotation).
        self.recording = ""
        self._load()

    def reload(self) -> None:
        """Read the file again, for a caller that waited for a person."""
        self._load()

    def agent(self) -> str:
        """Why this caller counts as an agent, or ""."""
        from .approval import agent_marker

        marker = agent_marker() if self.by_agent is not False else ""
        return f"{marker} is set" if marker else "an MCP caller" if self.by_agent else ""

    # --- persistence -----------------------------------------------------
    def _load(self) -> None:
        if not self.path.exists():
            self._data, self._unknown = {}, {}
            return
        try:
            raw = json.loads(self.path.read_text() or "{}")
        except (json.JSONDecodeError, OSError):
            raw = {}
        self._data, self._unknown = {}, {}
        for name, entry in raw.items():
            self._data[name], extra = reference_from_dict(entry)
            if extra:
                self._unknown[name] = extra
        if self._unknown and not self._warned:
            self._warned = True
            names = sorted({clean(k, 60) for extra in self._unknown.values() for k in extra})
            print("portunus: warning: the registry was written by a newer Portunus. This build "
                  f"does not use these fields and keeps them unchanged: {', '.join(names)}",
                  file=sys.stderr)

    def _flush(self) -> None:
        atomic_write(self.path, json.dumps(
            {k: {**self._unknown.get(k, {}), **_stored_dict(v)} for k, v in self._data.items()},
            indent=2))

    @contextmanager
    def _locked(self, trusted: bool = False):
        """Serialize mutation across processes/threads sharing this registry file.

        Acquires an exclusive flock (bounded by lock_timeout, else RegistryLocked),
        reloads the freshest on-disk state so this instance never overwrites a
        sibling writer's update with a stale in-memory copy, yields for the
        mutation, then flushes and releases. An agent's mutation is dropped
        with IdentityLocked when it touched the identity of a gated reference;
        `trusted` is for facts Portunus itself took from what a person typed.
        """
        with ExitStack() as stack:
            try:
                stack.enter_context(flock_path(
                    self.lock_path, timeout=self.lock_timeout,
                    poll_interval=self._LOCK_POLL_INTERVAL,
                ))
            except LockTimeout as exc:
                raise RegistryLocked(
                    f"could not acquire registry lock within {self.lock_timeout}s "
                    f"({self.lock_path})"
                ) from exc
            self._load()
            agent = "" if trusted else self.agent()
            before = {r.name: (_identity(r), r.approval, _place(r)) for r in self} if agent else {}
            yield
            if agent:
                try:
                    self._check_identity(before, agent)
                except IdentityLocked:
                    self._load()
                    raise
            self._flush()

    def _check_identity(self, before: dict, agent: str) -> None:
        gated = {n: identity for n, (identity, gate, _) in before.items() if gate == "required"}
        for name, identity in gated.items():
            old = Reference(name=name, sm_name=identity["sm_name"])
            ref = self._data.get(name)
            if ref is None or ref.approval != "required":
                raise IdentityLocked(old, "or remove its gate", agent)
            changed = self._changed(ref, identity)
            if changed:
                raise IdentityLocked(old, f"its {changed}", agent)
        for name, owner in self._destinations(
                Reference(name=n, sm_name=i["sm_name"], tags=i["tags"])
                for n, i in gated.items()).items():
            ref, (identity, *_) = self._data.get(name), before.get(name, (None,))
            if (ref is None) != (identity is None) or (ref and self._changed(ref, identity)):
                raise self._locked_destination(owner, name, agent)
        for ref in self:
            if before.get(ref.name, (None, "", ""))[2] != _place(ref):
                self._check_second_name(ref, agent)

    def _changed(self, ref: "Reference", identity: dict) -> str:
        now = _identity(ref)
        return ", ".join(f.replace("_", " ") for f in identity if identity[f] != now[f]
                         and not (f == "tags" and ref.name == self.recording))

    @staticmethod
    def _destinations(gated) -> Dict[str, "Reference"]:
        """The references that gated ones name in their tags, each with one that
        names it. Whoever changes these changes where a gated value goes."""
        from .places import named_references

        return {name: ref for ref in gated for name in named_references(ref.tags)
                if name != ref.name}

    @staticmethod
    def _locked_destination(owner: "Reference", name: str, agent: str) -> IdentityLocked:
        return IdentityLocked(owner, f"{clean(name, 80)!r}, which decides where its value is sent "
                              "or how it is rotated", agent)

    def check_agent_store(self, ref: "Reference") -> None:
        """Raise IdentityLocked when an agent is about to register or store
        `ref` and a gated reference names it, or its value, in its tags: another
        deploy key there would send the gated value to another place. New values
        always land in the local vault, so that place counts whatever store
        `ref` names."""
        from . import places

        agent = self.agent()
        named = self._destinations(self.gated()) if agent else {}
        if ref.name in named:
            raise self._locked_destination(named[ref.name], ref.name, agent)
        known = [self._data[n] for n in named if n in self._data]
        for written in (ref, replace(ref, backend="local")):
            for other in places.sharing(written, known):
                raise self._locked_destination(named[other.name], other.name, agent)

    def _check_second_name(self, new: "Reference", agent: str) -> None:
        """A second name for the value of a gated reference would get around
        the gate and the records shown with it. The broker checks again when a
        value is read; this says so early. Bitwarden is not asked here."""
        from . import places
        from .backend import load_vault_bindings

        gated = self.gated()
        shared = places.sharing(new, gated)
        if shared:
            raise IdentityLocked(shared[0], "which names lead to its value", agent)
        if places.is_cache_key(new, load_vault_bindings(), gated):
            raise CacheKeyName(new, agent)

    def gated(self) -> List["Reference"]:
        return [ref for ref in self if ref.approval == "required"]

    def check_agent_value(self, ref: "Reference", what: str) -> None:
        """Raise IdentityLocked when an agent is about to do `what` to a stored
        value that belongs to a gated reference, under whatever name."""
        from . import places

        agent = self.agent()
        if agent:
            mine = [ref] if ref.approval == "required" else []
            for owner in mine + places.sharing(ref, self.gated()):
                raise IdentityLocked(owner, what, agent)
            self.check_agent_store(ref)

    def check_agent_project(self, project: str, backends: tuple = ("",)) -> None:
        """Raise IdentityLocked when an agent changes the settings of a project
        that a gated reference with one of these backends follows, or one that
        a gated reference names."""
        agent = self.agent()
        gated = self.gated() if agent else []
        for ref in gated + [self._data[n] for n in self._destinations(gated) if n in self._data]:
            if ref.project == project and ref.backend in backends:
                raise IdentityLocked(ref, f"where the values of project {clean(project, 60)!r} "
                                     "are read from", agent)

    def held_for_owner(self, name: str) -> bool:
        """True when this caller is an agent and `name` is gated."""
        ref = self._data.get(name)
        return ref is not None and ref.approval == "required" and bool(self.agent())

    def check_agent_change(self, name: str, **values) -> None:
        """Raise IdentityLocked when an agent gives a gated reference other
        identity values than it has. Empty values are not a change: they keep
        what is recorded. Lets a prompt refuse before a person types."""
        agent, ref = self.agent(), self._data.get(name)
        if not agent:
            return
        if ref is None or ref.sm_name != values["sm_name"]:
            self._check_second_name(Reference(name=name, sm_name=values["sm_name"],
                                              project=values.get("project") or "",
                                              backend=values.get("backend") or ""), agent)
        self.check_agent_store(Reference(name=name, sm_name=values["sm_name"],
                                         project=values.get("project") or "",
                                         backend=values.get("backend") or ""))
        if not self.held_for_owner(name):
            return
        backend = values.pop("backend", "")
        tags = _identity_tags(values.pop("tags", None) or {})
        changed = [f.replace("_", " ") for f, v in values.items() if v and v != getattr(ref, f)]
        if any(ref.tags.get(k) != v for k, v in tags.items()):
            changed.append("tags")
        if backend and backend not in (ref.backend, self._routed(ref)):
            changed.append("backend")
        if changed:
            raise IdentityLocked(ref, f"its {', '.join(changed)}", self.agent())

    @staticmethod
    def _routed(ref: "Reference") -> str:
        from .backend import load_vault_bindings
        from .routing import resolve_backend

        return resolve_backend(ref, load_vault_bindings()).kind

    # --- mutation --------------------------------------------------------
    def add(
        self,
        name: str,
        sm_name: str,
        scope: str = "",
        kind: str = "",
        state: str = "enabled",
        approval: Optional[str] = None,
        org: str = "",
        project: str = "",
        provider: str = "",
        env: str = "",
        tags: Optional[dict] = None,
        description: str = "",
        purpose: str = "",
        injected_as: Optional[dict] = None,
        group: str = "",
        related: Optional[list] = None,
        backend: str = "",
        repo: str = "",
        source_files: Optional[list] = None,
        reject_collisions: bool = False,
        secret_type: str = "",
        account: Optional[str] = None,
        old_account: bool = False,
    ) -> Reference:
        """Register (or overwrite) a reference. Value is never accepted here.

        reject_collisions=True (reg add / drop / drop-bulk / prompt) raises
        AmbiguousMatch when ANOTHER reference already carries the exact same
        org/provider/project/env/repo/tags set -- two such references can
        never be told apart by `inject --tags` nor retagged independently,
        so the error belongs here, not in a later unrelated retag (#246).
        Raised before anything is written, so a drop stores no value.

        approval=None (the default) keeps an existing reference's gate when
        this call overwrites it (GH #257): re-dropping or fulfilling a gated
        reference must never quietly ungate it. Only `gate --off` (or an
        explicit approval="") clears a gate. account=None keeps an existing
        account the same way, unless the name now points at another secret.
        `old_account` takes an account from another vault as it is.

        For an agent the identity of a gated reference is fixed: values left
        empty keep what is recorded, others raise IdentityLocked."""
        if state not in VALID_STATES:
            raise ValueError(f"invalid state: {state!r} (want one of {VALID_STATES})")
        if secret_type not in _SECRET_TYPES:
            raise ValueError(f"invalid secret_type: {secret_type!r} (want one of {_SECRET_TYPES})")
        sm_path = f"projects/{project}/secrets/{sm_name}" if project else ""
        with self._locked():
            existing = self._data.get(name)
            kept: dict = {}
            self.check_agent_store(Reference(name=name, sm_name=sm_name, project=project,
                                             backend=backend))
            if self.held_for_owner(name):
                self.check_agent_change(
                    name, sm_name=sm_name, kind=kind, org=org, project=project, provider=provider,
                    env=env, description=description, purpose=purpose, secret_type=secret_type,
                    account=account or (tags or {}).get(ACCOUNT_TAG), tags=tags, backend=backend,
                    injected_as=injected_as, repo=repo, scope=scope)
                backend = existing.backend
                kept = {"card": existing.card, "allowed_origins": existing.allowed_origins}
                kind, org, project = existing.kind, existing.org, existing.project
                provider, env, secret_type = existing.provider, existing.env, existing.secret_type
                description, purpose = existing.description, existing.purpose
                account, approval = existing.account, existing.approval
                injected_as, repo, scope = existing.injected_as, existing.repo, existing.scope
                tags = {**existing.tags, **(tags or {})}
                tags.pop(ACCOUNT_TAG, None)
                sm_path = f"projects/{project}/secrets/{sm_name}" if project else ""
            if approval is None:
                approval = existing.approval if existing is not None else ""
            tags = dict(tags or {})
            tag_account = tags.pop(ACCOUNT_TAG, None)
            if account is None:
                account = tag_account if tag_account is not None else (
                    existing.account if existing and existing.sm_name == sm_name else "")
            if not old_account and (existing is None or account != existing.account):
                account = check_account(account)
            if reject_collisions:
                clash = self.identical_tags(
                    name, org=org, provider=provider, project=project, env=env,
                    repo=repo, tags=tags, account=account,
                )
                if clash:
                    raise AmbiguousMatch(sorted(clash + [name]))
            ref = Reference(
                name=name, sm_name=sm_name, scope=scope, kind=kind,
                state=state, approval=approval, sm_path=sm_path, org=org,
                provider=provider, project=project, env=env, tags=tags,
                description=description, purpose=purpose,
                injected_as=dict(injected_as or {}),
                group=group, related=list(related or []), backend=backend,
                repo=repo, source_files=list(source_files or []),
                secret_type=secret_type, account=account,
                consumers=existing.consumers if existing else [], **kept,
            )
            self._data[name] = ref
        return ref

    @staticmethod
    def _full_tag_set(org: str, provider: str, project: str, env: str, repo: str,
                      tags: dict, account: str = "") -> Dict[str, str]:
        full: Dict[str, str] = {}
        for field_name, val in (("org", org), ("provider", provider), ("project", project),
                                ("env", env), ("repo", repo),
                                (ACCOUNT_TAG, account)):
            if val:
                full[field_name] = val
        full.update(tags or {})
        return full

    def identical_tags(self, name: str, *, org: str = "", provider: str = "",
                       project: str = "", env: str = "", repo: str = "",
                       tags: Optional[dict] = None, account: str = "") -> List[str]:
        """Names of OTHER references whose full tag set equals this one's.
        An empty tag set never collides (untagged references are common)."""
        mine = self._full_tag_set(org, provider, project, env, repo, tags or {}, account)
        if not mine:
            return []
        return sorted(
            other.name for other in self._data.values()
            if other.name != name and self._full_tag_set(
                other.org, other.provider, other.project, other.env, other.repo, other.tags,
                other.account,
            ) == mine
        )

    def remove(self, name: str) -> bool:
        with self._locked():
            existed = self._data.pop(name, None) is not None
            self._unknown.pop(name, None)
        return existed

    def set_state(self, name: str, state: str) -> Reference:
        if state not in VALID_STATES:
            raise ValueError(f"invalid state: {state!r}")
        with self._locked():
            ref = self.require(name)
            ref.state = state
        return ref

    def set_allowed_origins(self, name: str, origins: List[str]) -> Reference:
        """Replace the web origins `portunus browser fill` may type this
        reference into (PANT-1400). The caller normalizes the origins."""
        with self._locked():
            ref = self.require(name)
            ref.allowed_origins = list(dict.fromkeys(origins))
        return ref

    def set_approval(self, name: str, required: bool) -> Reference:
        with self._locked():
            ref = self.require(name)
            ref.approval = "required" if required else ""
        return ref

    def set_card(self, name: str, meta: Optional[dict]) -> Reference:
        """Record a card's display metadata (brand + last four, nothing else).
        Portunus takes it from the number a person typed, never from a caller."""
        allowed = {k: str(v) for k, v in (meta or {}).items() if k in ("brand", "last4")}
        with self._locked(trusted=True):
            ref = self.require(name)
            ref.card = allowed
        return ref

    def migrate_legacy_tags(self) -> int:
        """Additively copy scope/kind into tags{} for references that have no
        tags yet. Never touches scope/kind. Idempotent -- a reference with
        tags already set (from this or a prior migration) is left alone."""
        migrated = 0
        with self._locked():
            for ref in self._data.values():
                if ref.tags:
                    continue
                new_tags = {}
                if ref.scope:
                    new_tags["scope"] = ref.scope
                if ref.kind:
                    new_tags["kind"] = ref.kind
                if new_tags:
                    ref.tags = new_tags
                    migrated += 1
        return migrated

    def request(
        self,
        name: str,
        sm_name: str = "",
        *,
        org: str = "",
        provider: str = "",
        project: str = "",
        env: str = "",
        tags: Optional[dict] = None,
    ) -> Reference:
        """Create a value-less placeholder reference in state=requested.

        This is an agent-initiated ASK for a secret to be added -- never a
        way to supply one. No value is stored anywhere; state=requested
        fails closed via Broker.check_injectable exactly like dropped/
        revoked, so a placeholder can never accidentally become injectable
        on its own.
        """
        if not sm_name:
            # Key the placeholder to its own name, so the audit `denied-requested`
            # entries that result from agents trying to resolve it are correlateable
            # back to this reference (see requests.py).
            sm_name = name
        with self._locked():
            ref = Reference(
                name=name, sm_name=sm_name, state="requested", org=org,
                provider=provider, project=project, env=env, tags=dict(tags or {}),
            )
            self._data[name] = ref
        return ref

    def retag(
        self,
        name: str,
        *,
        org: Optional[str] = None,
        provider: Optional[str] = None,
        project: Optional[str] = None,
        env: Optional[str] = None,
        tags: Optional[dict] = None,
        description: Optional[str] = None,
        purpose: Optional[str] = None,
        injected_as: Optional[dict] = None,
        group: Optional[str] = None,
        related: Optional[list] = None,
        backend: Optional[str] = None,
        repo: Optional[str] = None,
        source_files: Optional[list] = None,
        account: Optional[str] = None,
    ) -> Reference:
        """Update a reference's org/provider/project/env/repo/tags/description/
        purpose/injected_as/group/related/backend/source_files in place.

        Only fields explicitly passed (non-None) change. org/provider/
        project/env/repo/tags are collision-checked against every other
        reference (reuses matches_tag(), the same exact-match logic
        resolve_by_tags() uses, so there is one collision definition, not
        two; retagging to a reference's own current tags always succeeds).
        description/purpose/injected_as/group/related/backend/source_files
        are deliberately NOT collision-checked -- they're not in
        _STRUCTURED_TAG_FIELDS, so two references can never collide over
        them by definition.
        """
        with self._locked():
            ref = self.require(name)
            new_org = org if org is not None else ref.org
            new_provider = provider if provider is not None else ref.provider
            new_project = project if project is not None else ref.project
            new_env = env if env is not None else ref.env
            new_repo = repo if repo is not None else ref.repo
            new_tags_dict = dict(tags if tags is not None else ref.tags)
            tag_account = new_tags_dict.pop(ACCOUNT_TAG, None)
            if account is None:
                account = tag_account if tag_account is not None else ref.account
            new_account = account if account == ref.account else check_account(account)
            new_description = description if description is not None else ref.description
            new_purpose = purpose if purpose is not None else ref.purpose
            new_injected_as = injected_as if injected_as is not None else ref.injected_as
            new_group = group if group is not None else ref.group
            new_related = related if related is not None else ref.related
            new_backend = backend if backend is not None else ref.backend
            new_source_files = source_files if source_files is not None else ref.source_files

            full_tags: Dict[str, str] = {}
            for field_name, val in (
                ("org", new_org), ("provider", new_provider), ("project", new_project),
                ("env", new_env), ("repo", new_repo), (ACCOUNT_TAG, new_account),
            ):
                if val:
                    full_tags[field_name] = val
            full_tags.update(new_tags_dict)

            # Only a change to the tag set can create a collision. A retag
            # that leaves org/provider/project/env/repo/tags as they are
            # (say, only --description) is never refused for an overlap that
            # already existed (GH #251).
            old_tags = self._full_tag_set(ref.org, ref.provider, ref.project, ref.env,
                                          ref.repo, ref.tags, ref.account)
            colliding = [] if full_tags == old_tags else [
                other.name for other in self._data.values()
                if other.name != name and full_tags
                and all(other.matches_tag(k, v) for k, v in full_tags.items())
            ]
            if colliding:
                # Name only the OTHER references: the one being retagged
                # is not something it collides with.
                raise AmbiguousMatch(sorted(colliding))

            ref.org = new_org
            ref.provider = new_provider
            ref.project = new_project
            ref.env = new_env
            ref.repo = new_repo
            ref.tags = dict(new_tags_dict)
            ref.description = new_description
            ref.purpose = new_purpose
            ref.injected_as = dict(new_injected_as)
            ref.group = new_group
            ref.related = list(new_related)
            ref.backend = new_backend
            ref.source_files = list(new_source_files)
            ref.account = new_account
        return ref

    def suggest_metadata(self, name: str, by: str, fields: Dict[str, object]) -> Reference:
        """Agent-proposed metadata, landing ONLY in the `suggested` sidecar
        -- never the live field. Only SUGGESTIBLE_FIELDS may ever be
        proposed here; passing a routing field (org/provider/project/env/
        repo/backend) raises rather than silently dropping it, so a caller
        never mistakes "was ignored" for "was suggested but not yet shown."
        """
        invalid = sorted(set(fields) - set(SUGGESTIBLE_FIELDS))
        if invalid:
            raise ValueError(f"not suggestible: {invalid} (only {SUGGESTIBLE_FIELDS})")
        if "consumers" in fields:
            try:
                consumers = fields["consumers"]
                if not isinstance(consumers, list):
                    raise ValueError("consumers must be a list")
                fields = {**fields, "consumers": [_consumer_entry(**item) for item in consumers]}
            except TypeError as exc:
                raise ValueError("invalid consumer fields") from exc
        now = datetime.now(timezone.utc).isoformat()
        with self._locked():
            ref = self.require(name)
            for field_name, value in fields.items():
                ref.suggested[field_name] = {"value": value, "by": by, "at": now}
        return ref

    def add_consumer(
        self, ref_name: str, name: str, *, kind: str = "service",
        host: str = "", via: str = "", note: str = "",
    ) -> Reference:
        entry = _consumer_entry(name, kind=kind, host=host, via=via, note=note)
        with self._locked():
            ref = self.require(ref_name)
            entries = {_consumer_key(consumer): consumer for consumer in ref.consumers}
            entries[_consumer_key(entry)] = entry
            ref.consumers = list(entries.values())
        return ref

    def confirm_consumer_suggestion(self, name: str) -> dict:
        """Add proposed consumers while preserving existing entries."""
        with self._locked():
            ref = self.require(name)
            suggestion = ref.suggested.pop("consumers")
            entries = {_consumer_key(consumer): consumer for consumer in ref.consumers}
            for consumer in suggestion["value"]:
                entries.setdefault(_consumer_key(consumer), consumer)
            ref.consumers = list(entries.values())
        return suggestion

    def remove_consumer(
        self, ref_name: str, name: str, *, host: Optional[str] = None,
        kind: Optional[str] = None, via: Optional[str] = None,
    ) -> Reference:
        with self._locked():
            ref = self.require(ref_name)
            ref.consumers = [
                consumer for consumer in ref.consumers
                if not (
                    consumer["name"] == name
                    and (host is None or consumer.get("host", "") == host)
                    and (kind is None or consumer["kind"] == kind)
                    and (via is None or consumer.get("via", "") == via)
                )
            ]
        return ref

    def used_by(self, name: str, *, host: Optional[str] = None) -> list:
        """Match a consumer name or its hyphen-delimited service family."""
        name = name.casefold().strip()
        results = []
        for ref in sorted(self, key=lambda ref: ref.name):
            matches = [
                consumer.copy() for consumer in ref.consumers
                if name and (
                    consumer["name"].casefold() == name
                    or consumer["name"].casefold().startswith(name + "-")
                ) and (host is None or consumer.get("host", "") == host)
            ]
            if matches:
                results.append({"name": ref.name, "consumers": matches})
        return results

    def clear_suggestion(self, name: str, field_name: str) -> Reference:
        """Drop one field's pending suggestion, whether it was just applied
        (confirm) or discarded outright (reject) -- the caller decides
        which by whether it called retag() first. No-op if there was no
        pending suggestion for that field."""
        with self._locked():
            ref = self.require(name)
            ref.suggested.pop(field_name, None)
        return ref

    # --- lookup ----------------------------------------------------------
    def get(self, name: str) -> Optional[Reference]:
        return self._data.get(name)

    def require(self, name: str) -> Reference:
        ref = self._data.get(name)
        if ref is None:
            raise KeyError(name)
        return ref

    def resolve_by_tags(self, **partial_tags: str) -> Reference:
        """Fail-closed tag resolution: exactly one match or an explicit error.

        Never guesses. Zero matches raises NoMatch; more than one match raises
        AmbiguousMatch (never silently picks one) with every candidate name.
        Matching is exact-value only -- no substring/fuzzy matching, ever.
        """
        matches = [
            ref for ref in self._data.values()
            if all(ref.matches_tag(k, v) for k, v in partial_tags.items())
        ]
        if not matches:
            raise NoMatch(f"no reference matches tags: {partial_tags!r}")
        if len(matches) > 1:
            raise AmbiguousMatch([m.name for m in matches])
        return matches[0]

    def list_by_project(
        self, project: str, *, provider: Optional[str] = None, env: Optional[str] = None
    ) -> List[Reference]:
        """Metadata-only browse: every reference for `project`, optionally
        narrowed by provider/env. Zero-to-many, never raises on zero or many
        matches -- deliberately a different method from resolve_by_tags()
        (a fail-closed single-match resolve), not an overload of it, so an
        LLM-facing "what's available" query can't accidentally change
        resolve_by_tags's existing contract. Never touches a backend --
        this is a pure read over already-loaded Reference metadata."""
        return [
            ref for ref in self._data.values()
            if ref.project == project
            and (provider is None or ref.provider == provider)
            and (env is None or ref.env == env)
        ]

    def __contains__(self, name: object) -> bool:
        return name in self._data

    def __iter__(self) -> Iterator[Reference]:
        return iter(self._data.values())

    def __len__(self) -> int:
        return len(self._data)
