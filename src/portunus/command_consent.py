"""Exact-command secret consent (PANT-1792): approve secret use for ONE
exact invocation, not for a reference name in general.

The classic approval window (``broker.approve`` / GH #251) is scoped to a
reference name: while it is live, ANY resolve of that name by the bound
requester passes. This module adds the narrower grant the Infinitary-pattern
design asks for (pantheon-v2 docs/research/2026-12-02/infinitary-patterns-
design.md, "Portunus -- approve secret use for an exact command"): each grant
is bound to

  * the caller (``approval.requester_name``),
  * the resolved executable identity (canonical path + SHA-256 of its bytes),
  * the exact ordered argument vector, with ``{{secret:NAME}}`` placeholders
    intact -- never resolved values,
  * the canonical working directory,
  * the runtime identity (host, uid, interpreter), and
  * the exact set of secret references the argv names.

Flow:

    agent:  portunus consent request --scope once --exec vercel deploy \
                --token {{secret:vercel-token}}
            -> a value-free preview plus a pending grant id
    human:  portunus consent approve <id>   (TOTP factor when enrolled;
            an agent marker is refused, same as `portunus approve`)
    agent:  portunus consent exec --exec vercel deploy \
                --token {{secret:vercel-token}}
            -> the binding is rebuilt from the ACTUAL environment, matched
               exactly, vault policy rechecked, the grant consumed, and the
               values substituted only into the exec'd child's argv.

Scopes: ``once`` is consumed atomically (of N concurrent attempts exactly one
delivers); ``task`` permits repeated exact matches until the task ends
(``consent end-task``) or the grant is revoked/expires; ``persistent`` permits
exact matches until revoked or invalidated by an identity change (the
executable's bytes or the runtime changed under the same path).

This approval path refuses wildcard arguments and opaque shell evaluation
(a shell invoked with ``-c``): what the human reviewed must be exactly what
runs. Values never enter the preview, the grant record, the audit chain or
any return value -- the only sink is the boundary ``Resolver.resolve_exec``
hands them to (the child's argv), unchanged from the rest of OSTIARIUS.

Threat model, same as docs/access-control.md: this defends against honest
mistakes and prompt-injected instructions, not an adversarial co-resident
process running as the same OS user with unrestricted file access.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import List, Mapping, Optional, Sequence, Tuple

from .atomicio import atomic_write
from .filelock import flock_path
from .paths import home
from .resolver import PLACEHOLDER_RE, UnknownReference

SCOPES = ("once", "task", "persistent")

# A pending request expires like the classic approval requests (approval.py).
REQUEST_TTL = 15 * 60
# A once grant defaults to the classic single-use window; task/persistent
# grants default to no wall-clock expiry (they end by consumption, task end,
# revocation or invalidation instead). An explicit --ttl overrides any scope.
ONCE_WINDOW_SECONDS = 10 * 60

TEXT_MAX = 120

# Glob metacharacters: an argument containing one is not an exact argument --
# the shell (or the program) would expand it into something the human never
# reviewed. Fail closed; the caller must pass the expanded, literal argv.
_GLOB_CHARS = "*?[]"

# Shells whose `-c` (or `-lc`, `-xc`, ...) evaluates an opaque string instead
# of running a fixed, reviewable command.
_SHELL_NAMES = {"sh", "bash", "zsh", "dash", "fish", "ksh", "ash", "csh", "tcsh"}
_SHELL_EVAL_FLAG = re.compile(r"^-[A-Za-z]*c")


class ConsentError(RuntimeError):
    """The invocation cannot be bound or the grant cannot be used. Never
    contains a secret value."""


class ConsentRequired(RuntimeError):
    """No live grant matches this exact invocation. ``preview`` holds the
    value-free binding the caller would need approved."""

    def __init__(self, message: str, preview: Optional[dict] = None):
        super().__init__(message)
        self.preview = preview or {}


# --- the immutable command binding ------------------------------------------


def runtime_identity(hostname: Optional[str] = None, uid: Optional[int] = None,
                     executable: Optional[str] = None) -> str:
    """Where the boundary runs: host, OS user id, and the canonical Python
    interpreter executing Portunus. A grant approved on one runtime does not
    match another (a different machine, user or interpreter)."""
    host = socket.gethostname() if hostname is None else hostname
    user = os.getuid() if uid is None else uid
    interp = os.path.realpath(sys.executable if executable is None else executable)
    return f"{host}:{user}:{interp}"


def current_task(env: Optional[Mapping[str, str]] = None) -> str:
    env = os.environ if env is None else env
    return env.get("DOSTAL_TASK", "")


def validate_argv(argv: Sequence[str]) -> None:
    """Refuse what cannot be an exact, reviewable command: an empty argv,
    wildcard arguments, and opaque shell evaluation (shell + -c)."""
    if not argv or not argv[0]:
        raise ConsentError("consent needs a non-empty command (--exec cmd args...)")
    for arg in argv:
        if any(ch in arg for ch in _GLOB_CHARS):
            raise ConsentError(
                f"wildcard argument {arg!r}: this approval path binds the exact "
                "argument vector -- expand globs yourself and request the literal argv"
            )
    exe_name = os.path.basename(argv[0])
    if exe_name in _SHELL_NAMES and any(_SHELL_EVAL_FLAG.match(a) for a in argv[1:]):
        raise ConsentError(
            f"opaque shell evaluation ({exe_name} -c): this approval path cannot "
            "bind what a shell string will do -- run the fixed command directly"
        )


def resolve_executable(argv0: str, cwd: str,
                       env: Optional[Mapping[str, str]] = None) -> Tuple[str, str]:
    """Canonical executable path + SHA-256 of its bytes. A name is looked up
    on PATH (the caller's PATH); a path is resolved relative to the binding's
    working directory. Symlinks are resolved, so retargeting one changes the
    identity. The hash means editing the binary invalidates the grant."""
    env = os.environ if env is None else env
    if os.sep in argv0 or (os.altsep and os.altsep in argv0):
        candidate = Path(argv0)
        if not candidate.is_absolute():
            candidate = Path(cwd) / candidate
        if not candidate.exists():
            raise ConsentError(f"executable not found: {argv0!r}")
        found = str(candidate)
    else:
        found = shutil.which(argv0, path=env.get("PATH")) or ""
        if not found:
            raise ConsentError(f"executable not found: {argv0!r}")
    resolved = os.path.realpath(found)
    if not os.path.isfile(resolved):
        raise ConsentError(f"executable is not a file: {argv0!r}")
    if not os.access(resolved, os.X_OK):
        raise ConsentError(f"executable is not runnable: {argv0!r}")
    digest = hashlib.sha256()
    with open(resolved, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return resolved, digest.hexdigest()


@dataclass(frozen=True)
class CommandBinding:
    """Everything one grant is bound to. Immutable: a changed field is a
    different command and needs fresh consent. ``argv`` keeps placeholders
    intact -- a resolved value is never part of a binding."""

    caller: str
    exe_path: str
    exe_sha256: str
    argv: Tuple[str, ...]
    cwd: str
    runtime: str
    refs: Tuple[str, ...]

    def digest(self) -> str:
        """SHA-256 over the canonical JSON of every bound field -- the exact
        match key, and safe to record (placeholders, never values)."""
        return hashlib.sha256(
            json.dumps(asdict(self), sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()

    def mismatch_fields(self, other: "CommandBinding") -> List[str]:
        """Which bound fields differ (field names only -- safe metadata)."""
        return [f.name for f in self.__dataclass_fields__.values()
                if getattr(self, f.name) != getattr(other, f.name)]

    def to_dict(self) -> dict:
        return asdict(self)

    @staticmethod
    def from_dict(raw: dict) -> "CommandBinding":
        return CommandBinding(
            caller=raw["caller"], exe_path=raw["exe_path"], exe_sha256=raw["exe_sha256"],
            argv=tuple(raw["argv"]), cwd=raw["cwd"], runtime=raw["runtime"],
            refs=tuple(raw["refs"]),
        )


def build_binding(argv: Sequence[str], env: Optional[Mapping[str, str]] = None,
                  cwd: Optional[str] = None, runtime: Optional[str] = None) -> CommandBinding:
    """Bind the ACTUAL invocation: validate argv, resolve the executable,
    canonicalize the directory, capture caller/runtime, collect the exact
    secret references. Never fetches a value."""
    from .approval import requester_name

    validate_argv(argv)
    env = os.environ if env is None else env
    directory = os.path.realpath(os.getcwd() if cwd is None else cwd)
    exe_path, exe_sha256 = resolve_executable(argv[0], directory, env)
    if (os.path.basename(exe_path) in _SHELL_NAMES
            and any(_SHELL_EVAL_FLAG.match(a) for a in argv[1:])):
        raise ConsentError(
            f"opaque shell evaluation ({os.path.basename(exe_path)} -c): this approval "
            "path cannot bind what a shell string will do -- run the fixed command directly"
        )
    # Per argument, never across a join: a placeholder split over two args is
    # not a placeholder, and joining could fabricate a name no arg carries.
    refs = tuple(sorted({name for arg in argv for name in PLACEHOLDER_RE.findall(arg)}))
    return CommandBinding(
        caller=requester_name(env), exe_path=exe_path, exe_sha256=exe_sha256,
        argv=tuple(argv), cwd=directory,
        runtime=runtime_identity() if runtime is None else runtime, refs=refs,
    )


def preview(binding: CommandBinding, scope: str = "", task: str = "",
            purpose: str = "", expires_at: int = 0, status: str = "") -> dict:
    """The value-free view a human reviews: who runs what, where, with which
    secret REFERENCES. Placeholders stay placeholders; nothing is resolved."""
    out = binding.to_dict()
    out.update(scope=scope, task=task, purpose=purpose, expires_at=expires_at,
               status=status)
    return out


def format_preview(p: dict) -> str:
    """One value-free block for a terminal or a card. Never resolves."""
    lines = [
        f"caller:     {p['caller']}",
        f"executable: {p['exe_path']}",
        f"sha256:     {p['exe_sha256']}",
        f"argv:       {json.dumps(list(p['argv']))}",
        f"directory:  {p['cwd']}",
        f"runtime:    {p['runtime']}",
        f"secrets:    {', '.join(p['refs']) or '(none)'}",
    ]
    if p.get("scope"):
        lines.append(f"scope:      {p['scope']}" + (f" (task {p['task']})" if p.get("task") else ""))
    if p.get("purpose"):
        lines.append(f"purpose:    {p['purpose']}")
    if p.get("expires_at"):
        lines.append(f"expires_at: {int(p['expires_at'])}")
    return "\n".join(lines)


# --- grant records -----------------------------------------------------------


@dataclass
class CommandGrant:
    id: str
    binding: CommandBinding
    scope: str                      # once | task | persistent
    status: str = "pending"         # pending|active|consumed|revoked|expired|invalidated|denied
    task: str = ""
    purpose: str = ""
    created_at: int = 0
    expires_at: int = 0             # deadline of the CURRENT status; 0 = no expiry
    ttl_seconds: int = 0            # requested use window after approval (0 = scope default)
    decided_at: int = 0
    approver: str = ""
    channel: str = ""
    factor: str = ""
    marker: str = ""                # the agent marker seen at request time
    uses: int = 0
    last_used_at: int = 0

    def to_dict(self) -> dict:
        raw = asdict(self)
        raw["binding"] = self.binding.to_dict()
        return raw

    @staticmethod
    def from_dict(raw: dict) -> "CommandGrant":
        raw = dict(raw)
        raw["binding"] = CommandBinding.from_dict(raw["binding"])
        return CommandGrant(**raw)

    def proof(self) -> "ConsentProof":
        return ConsentProof(grant_id=self.id, scope=self.scope,
                            refs=self.binding.refs, expires_at=self.expires_at)


@dataclass(frozen=True)
class ConsentProof:
    """What the broker/resolver recheck per reference at delivery time: the
    grant covers this exact reference set and has not expired. Duck-typed by
    ``Broker.check_injectable`` (no import cycle); carries no value and no
    mutable state, so a consumed once grant still proves the claim that won
    the atomic consume."""

    grant_id: str
    scope: str
    refs: Tuple[str, ...]
    expires_at: int = 0

    def covers(self, name: str) -> bool:
        return name in self.refs

    def live(self, now: Optional[float] = None) -> bool:
        now = time.time() if now is None else now
        return not self.expires_at or now <= self.expires_at


def _grants_dir() -> Path:
    path = home() / "command-grants"
    path.mkdir(exist_ok=True)
    try:
        path.chmod(0o700)
    except OSError:
        pass
    return path


def _lock_path() -> Path:
    return home() / "command-grants.lock"


def _grant_path(grant_id: str) -> Path:
    if not re.fullmatch(r"[0-9a-f]{16}", grant_id or ""):
        raise ConsentError(f"no consent grant {grant_id!r}")
    return _grants_dir() / f"{grant_id}.json"


def _save(grant: CommandGrant) -> None:
    atomic_write(_grant_path(grant.id), json.dumps(grant.to_dict()))


def _load(grant_id: str, now: Optional[float] = None) -> CommandGrant:
    try:
        raw = json.loads(_grant_path(grant_id).read_text())
        grant = CommandGrant.from_dict(raw)
    except (OSError, ValueError, KeyError, TypeError):
        raise ConsentError(f"no consent grant {grant_id!r}")
    now = time.time() if now is None else now
    if grant.status in ("pending", "active") and grant.expires_at and now > grant.expires_at:
        grant.status = "expired"
        _save(grant)
    return grant


def _load_all(now: Optional[float] = None) -> List[CommandGrant]:
    out: List[CommandGrant] = []
    for path in sorted(_grants_dir().glob("*.json")):
        try:
            out.append(_load(path.stem, now))
        except ConsentError:
            continue
    return out


def parse_duration(raw: str) -> int:
    """Wall-clock seconds: a bare integer is seconds; 90s/30m/2h/1d also work.
    Unlike `approve --ttl`, a bare number here is never audit-clock ticks --
    an exact-command grant is bound to a real invocation, not access counts."""
    raw = (raw or "").strip().lower()
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    if raw.isdigit():
        return int(raw)
    if len(raw) >= 2 and raw[-1] in units and raw[:-1].isdigit():
        return int(raw[:-1]) * units[raw[-1]]
    raise ConsentError(f"invalid duration {raw!r}: use seconds (90) or 90s, 30m, 2h, 1d")


def _clean(text: str, label: str) -> str:
    flat = " ".join((text or "").split())
    if len(flat) > TEXT_MAX:
        raise ConsentError(f"{label} is longer than {TEXT_MAX} characters")
    return flat


def create_request(binding: CommandBinding, scope: str = "once", task: str = "",
                   purpose: str = "", ttl_seconds: Optional[int] = None,
                   env: Optional[Mapping[str, str]] = None,
                   now: Optional[float] = None) -> CommandGrant:
    """Record a PENDING grant for the exact binding. Nothing is approved yet
    and no value is touched. The pending request expires after REQUEST_TTL;
    the use window (once: 10 minutes by default, task/persistent: none unless
    --ttl) starts at approval, not here."""
    from .approval import agent_marker

    if scope not in SCOPES:
        raise ConsentError(f"unknown scope {scope!r}: use once, task or persistent")
    if not binding.refs:
        raise ConsentError(
            "the command names no {{secret:NAME}} placeholder -- nothing to consent to; "
            "run it directly"
        )
    task = _clean(task, "task")
    if scope == "task" and not task:
        raise ConsentError("task scope needs a task id (--task, or DOSTAL_TASK in the environment)")
    if ttl_seconds is not None and ttl_seconds <= 0:
        raise ConsentError("--ttl must be positive")
    now = int(time.time() if now is None else now)
    env = os.environ if env is None else env
    grant = CommandGrant(
        id=secrets.token_hex(8), binding=binding, scope=scope, task=task,
        purpose=_clean(purpose, "purpose"), created_at=now, expires_at=now + REQUEST_TTL,
        ttl_seconds=int(ttl_seconds or 0), marker=agent_marker(env),
    )
    with flock_path(_lock_path()):
        _save(grant)
    return grant


def load_grant(grant_id: str, now: Optional[float] = None) -> CommandGrant:
    with flock_path(_lock_path()):
        return _load(grant_id, now)


def decide(grant_id: str, status: str, approver: str, channel: str, factor: str = "",
           now: Optional[float] = None, scope: str = "",
           ttl_seconds: Optional[int] = None) -> CommandGrant:
    """Human decision on a pending grant: active (approved) or denied. The
    binding is NEVER recomputed here -- the human approves exactly what the
    requester's environment produced, even from a different terminal.

    `scope` and `ttl_seconds` let the approver pick how long it lasts
    (PANT-3856: once, this session, a number of days) instead of the
    requested scope; the binding stays exact either way."""
    if status not in ("active", "denied"):
        raise ConsentError(f"cannot decide a grant {status!r}")
    if scope and scope not in SCOPES:
        raise ConsentError(f"unknown scope {scope!r}: use once, task or persistent")
    if ttl_seconds is not None and ttl_seconds <= 0:
        raise ConsentError("--ttl must be positive")
    now = int(time.time() if now is None else now)
    with flock_path(_lock_path()):
        grant = _load(grant_id, now)
        if grant.status != "pending":
            raise ConsentError(f"grant {grant_id} is {grant.status}, not pending")
        grant.status = status
        grant.approver = approver
        grant.channel = channel
        grant.factor = factor
        grant.decided_at = now
        if status == "active" and scope:
            if scope == "task" and not grant.task:
                raise ConsentError("task scope needs a task id; this grant has none")
            grant.scope = scope
        if status == "active" and ttl_seconds is not None:
            grant.ttl_seconds = int(ttl_seconds)
        if status == "active":
            # The use window starts at approval, not at request time.
            if grant.scope == "once":
                grant.expires_at = now + (grant.ttl_seconds or ONCE_WINDOW_SECONDS)
            else:
                grant.expires_at = now + grant.ttl_seconds if grant.ttl_seconds else 0
        _save(grant)
    return grant


def list_grants(status: str = "", now: Optional[float] = None) -> List[CommandGrant]:
    with flock_path(_lock_path()):
        grants = _load_all(now)
    if status:
        grants = [g for g in grants if g.status == status]
    return sorted(grants, key=lambda g: (-g.created_at, g.id))


def revoke(grant_id: str, now: Optional[float] = None) -> CommandGrant:
    """Narrowing access is always allowed (it can only remove a grant)."""
    with flock_path(_lock_path()):
        grant = _load(grant_id, now)
        if grant.status not in ("pending", "active"):
            raise ConsentError(f"grant {grant_id} is {grant.status}; nothing to revoke")
        grant.status = "revoked"
        _save(grant)
    return grant


def end_task(task: str, now: Optional[float] = None) -> List[CommandGrant]:
    """The task ended: every pending/active grant bound to it is revoked.
    This is how `task` scope stops permitting repeats."""
    task = _clean(task, "task")
    if not task:
        raise ConsentError("end-task needs a task id")
    revoked: List[CommandGrant] = []
    with flock_path(_lock_path()):
        for grant in _load_all(now):
            if grant.task == task and grant.status in ("pending", "active"):
                grant.status = "revoked"
                _save(grant)
                revoked.append(grant)
    return revoked


# --- matching and atomic consumption -----------------------------------------

_SCOPE_RANK = {"once": 0, "task": 1, "persistent": 2}


def _matches(grant: CommandGrant, binding: CommandBinding, task: str) -> bool:
    if grant.status != "active" or grant.binding != binding:
        return False
    if grant.scope == "task":
        return bool(task) and grant.task == task
    return True


def _invalidate_stale(binding: CommandBinding, grants: List[CommandGrant],
                      now: Optional[float] = None, audit=None, registry=None) -> List[CommandGrant]:
    """A persistent grant whose executable bytes or runtime changed under the
    same path/caller/references is INVALIDATED permanently -- restoring the
    old binary does not resurrect it. Identity change means fresh consent."""
    stale: List[CommandGrant] = []
    for grant in grants:
        if (grant.scope == "persistent" and grant.status == "active"
                and grant.binding.caller == binding.caller
                and grant.binding.exe_path == binding.exe_path
                and grant.binding.refs == binding.refs
                and (grant.binding.exe_sha256 != binding.exe_sha256
                     or grant.binding.runtime != binding.runtime)):
            grant.status = "invalidated"
            _save(grant)
            stale.append(grant)
            if audit is not None:
                audit.append("consent_invalidated", secret_label(grant.binding.refs, registry),
                             f"identity-change grant:{grant.id}")
    return stale


def secret_label(refs: Sequence[str], registry=None) -> str:
    """Audit `secret` field: reference/SM names only, never a value."""
    if registry is not None:
        names = []
        for name in refs:
            ref = registry.get(name)
            names.append(ref.sm_name if ref is not None and ref.sm_name else name)
        return ",".join(names) or "-"
    return ",".join(refs) or "-"


def find_match(binding: CommandBinding, task: str = "", now: Optional[float] = None,
               audit=None, registry=None) -> CommandGrant:
    """The live grant bound to EXACTLY this invocation, or ConsentRequired.
    Narrowest scope wins (once before task before persistent), newest first.
    A near-miss on a persistent grant's identity invalidates it. When the
    exact binding exists but is not active, the error names its status
    (pending/consumed/expired/revoked/...) instead of a bare no-match."""
    with flock_path(_lock_path()):
        grants = _load_all(now)
        matches = [g for g in grants if _matches(g, binding, task)]
        if matches:
            return sorted(matches, key=lambda g: (_SCOPE_RANK[g.scope], -g.created_at))[0]
        _invalidate_stale(binding, grants, now, audit, registry)
        exact = [g for g in grants
                 if g.binding == binding
                 and (g.scope != "task" or (bool(task) and g.task == task))]
        pending = [g for g in exact if g.status == "pending"]
        if pending:
            latest = sorted(pending, key=lambda g: (-g.created_at, g.id))[0]
            raise ConsentRequired(
                f"grant {latest.id} is pending human approval -- a human runs "
                f"`portunus consent approve {latest.id}`",
                preview=preview(latest.binding, latest.scope, latest.task,
                                status=latest.status))
        spent = [g for g in exact if g.status != "pending"]
        if spent:
            latest = sorted(spent, key=lambda g: (-g.created_at, g.id))[0]
            raise ConsentRequired(
                f"grant {latest.id} is {latest.status} -- request fresh consent",
                preview=preview(latest.binding, latest.scope, latest.task,
                                status=latest.status))
    raise ConsentRequired(
        "no consent grant matches this exact command -- request fresh consent",
        preview=preview(binding, task=task),
    )


def consume(grant_id: str, now: Optional[float] = None) -> ConsentProof:
    """Atomically claim the grant for ONE delivery. Under the store lock:
    re-read, re-verify active/expiry, then mark a once grant consumed (so of
    N concurrent attempts exactly one wins) or record a use of a task/
    persistent grant. Returns the frozen proof the resolver rechecks per
    reference. A failed delivery does not restore a consumed once grant --
    fail closed, request again."""
    now = int(time.time() if now is None else now)
    with flock_path(_lock_path()):
        grant = _load(grant_id, now)
        if grant.status != "active":
            raise ConsentRequired(
                f"grant {grant_id} is {grant.status}",
                preview=preview(grant.binding, grant.scope, grant.task,
                                status=grant.status))
        if grant.scope == "once":
            grant.status = "consumed"
        grant.uses += 1
        grant.last_used_at = now
        _save(grant)
        return grant.proof()


# --- the execution boundary ---------------------------------------------------


def consent_exec(resolver, broker, argv: Sequence[str],
                 env: Optional[Mapping[str, str]] = None,
                 runner=None, cwd: Optional[str] = None,
                 runtime: Optional[str] = None, now: Optional[float] = None) -> object:
    """Resolve placeholders ONLY for an invocation a live grant covers
    exactly, then hand the argv to the exec boundary. Order matters:

      1. bind the actual invocation (validation, executable identity, cwd),
      2. find the exact-match grant (mismatch => fresh consent),
      3. recheck vault policy per reference (lifecycle, approval via the
         consent proof, roles) BEFORE anything is consumed,
      4. consume atomically (once) / record the use (task, persistent),
      5. audit the delivery with safe metadata, then substitute + exec.

    The audit records delivery INTO the boundary; with the default runner
    ``os.execvp`` replaces this process, so the child's own outcome is not
    observable here (a test runner's return value is)."""
    from .approval import requester_name
    from .broker import ApprovalRequired, Identity, NotAuthorized, NotInjectable

    binding = build_binding(argv, env=env, cwd=cwd, runtime=runtime)
    if not binding.refs:
        raise ConsentError(
            "the command names no {{secret:NAME}} placeholder -- nothing to consent to; "
            "run it directly"
        )
    env = os.environ if env is None else env
    task = current_task(env)
    label = secret_label(binding.refs, broker.registry)
    actor = requester_name(env)
    try:
        grant = find_match(binding, task=task, now=now, audit=broker.audit,
                           registry=broker.registry)
    except ConsentRequired as exc:
        reason = exc.preview.get("status") or "no-match"
        broker.audit.append("consent_exec", label, f"denied:{reason}", actor=actor, task=task)
        raise
    proof = grant.proof()
    try:
        for name in binding.refs:
            if name not in broker.registry:
                raise UnknownReference(name)
            broker.check_injectable(name, requester=Identity.from_env(),
                                    consume=False, command_grant=proof)
    except (NotInjectable, ApprovalRequired, NotAuthorized):
        broker.audit.append("consent_exec", label,
                            f"denied:policy grant:{grant.id}", actor=actor, task=task)
        raise
    try:
        proof = consume(grant.id, now=now)
    except ConsentRequired as exc:
        broker.audit.append("consent_exec", label,
                            f"denied:{exc.preview.get('status', 'unavailable')} grant:{grant.id}",
                            actor=actor, task=task)
        raise
    broker.audit.append("consent_exec", label,
                        f"ok grant:{grant.id} scope:{grant.scope}", actor=actor, task=task)
    # Exec the canonical path that was hashed, not whatever argv[0] resolves
    # to NOW: what the human approved is exactly what runs.
    exec_argv = [binding.exe_path, *argv[1:]]
    try:
        return resolver.resolve_exec(exec_argv, runner=runner, consent_proof=proof)
    except BaseException as exc:
        # The consent outcome above was real (verified + consumed); record
        # that delivery itself then failed. A once grant stays consumed --
        # fail closed, request again.
        broker.audit.append("consent_exec", label,
                            f"delivery-error:{type(exc).__name__} grant:{grant.id}",
                            actor=actor, task=task)
        raise
