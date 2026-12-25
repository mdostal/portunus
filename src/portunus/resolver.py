"""OSTIARIUS — the gatekeeper API: boundary-only ``{{secret:NAME}}`` substitution.

OSTIARIUS is the request/deposit boundary of Portunus — the only way to
request things from the vault store (ARCA) or hand things to it.

This is the heart of Portunus and the whole reason it exists. The LLM/agent
only ever emits a placeholder: ``{{secret:shared-anthropic}}``. The real value
is fetched from Secret Manager and substituted ONLY at the execution boundary
(the outbound API/tool/build call), which happens *after* the model produced
its output.

Non-negotiable invariants (see docs/harness-side-injection.md):
  * a resolved value is NEVER returned up the stack to a caller/model
  * a resolved value is NEVER written to the audit log or any normal-mode disk
  * the only sinks for a resolved value are: a caller-supplied boundary
    callable, a 0600 temp file the caller must delete (unclaimed ones are
    swept after PORTUNUS_TEMPFILE_TTL_SECONDS), or the argv of an exec'd
    subprocess

Every placeholder passes ``Broker.check_injectable`` before its value is
fetched, so lifecycle/approval policy is enforced at the point of use.
"""
from __future__ import annotations

import contextlib
import os
import re
import stat
import tempfile
import time
from typing import Callable, Iterator, List, Optional, Sequence

from . import totp as totp_mod
from .backend import SecretBackend
from .broker import Broker, Identity, NotInjectable

# {{secret:NAME}} where NAME is anything but a closing brace.
PLACEHOLDER_RE = re.compile(r"\{\{secret:([^}]+)\}\}")

# resolve_to_tempfile's own file names: mkstemp(prefix="portunus-") appends
# exactly 8 characters from [a-z0-9_]. Anchored so the other, longer
# Portunus prefixes (portunus-session-*, portunus-gcp-token-*, ...) and
# anything else in the temp dir never match.
TEMPFILE_PREFIX = "portunus-"
_TEMPFILE_NAME_RE = re.compile(r"^portunus-[a-z0-9_]{8}$")

# How long an unclaimed resolve temp file may live before Portunus removes it
# itself. The caller is still told to delete it right away; this bounds the
# damage when a caller (a script, an agent, a loop) never does.
TEMPFILE_TTL_ENV = "PORTUNUS_TEMPFILE_TTL_SECONDS"
DEFAULT_TEMPFILE_TTL_SECONDS = 60 * 60


def tempfile_ttl_seconds() -> int:
    """The configured lifetime of an unclaimed resolve temp file. 0 or a
    negative value turns the sweep off; junk falls back to the default."""
    raw = os.environ.get(TEMPFILE_TTL_ENV, "").strip()
    if not raw:
        return DEFAULT_TEMPFILE_TTL_SECONDS
    try:
        return int(raw)
    except ValueError:
        return DEFAULT_TEMPFILE_TTL_SECONDS


def sweep_stale_tempfiles(
    max_age_seconds: Optional[int] = None,
    directory: Optional[str] = None,
    now: Optional[float] = None,
) -> int:
    """Remove resolve temp files this user left behind; return how many.

    Only a file that looks exactly like one resolve_to_tempfile made is
    touched: name ``portunus-`` + 8 mkstemp characters, a regular file (never
    a symlink, never a directory), owned by the current user, mode 0600, last
    modified more than `max_age_seconds` ago. Never reads a file's contents.
    Never raises: a file that vanished or can't be removed is skipped.
    """
    ttl = tempfile_ttl_seconds() if max_age_seconds is None else max_age_seconds
    if ttl <= 0:
        return 0
    directory = directory or tempfile.gettempdir()
    now = time.time() if now is None else now
    uid = os.getuid() if hasattr(os, "getuid") else None
    removed = 0
    try:
        names = os.listdir(directory)
    except OSError:
        return 0
    for name in names:
        if not _TEMPFILE_NAME_RE.match(name):
            continue
        path = os.path.join(directory, name)
        try:
            st = os.lstat(path)
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        if uid is not None and st.st_uid != uid:
            continue
        if stat.S_IMODE(st.st_mode) != (stat.S_IRUSR | stat.S_IWUSR):
            continue
        if now - st.st_mtime <= ttl:
            continue
        try:
            os.unlink(path)
            removed += 1
        except OSError:
            continue
    return removed


class UnknownReference(KeyError):
    """A placeholder names a reference that is not in the registry."""


class TotpNotResolvable(NotInjectable):
    """A totp reference was named in a {{secret:NAME}} template. Its value is
    the seed, which never leaves Portunus -- only `portunus otp` hands out a
    code. Subclasses NotInjectable so every existing boundary's error path
    already catches it."""


class NotTotp(ValueError):
    """`otp` was asked for a reference that is not a totp secret."""


class Resolver:
    def __init__(
        self,
        registry,
        backend: SecretBackend,
        broker: Broker,
        backend_for: Optional[Callable[[object], SecretBackend]] = None,
    ):
        self.registry = registry
        self.backend = backend
        self.broker = broker
        # Per-reference backend router (portunus-vault-routing). None (the
        # default, every pre-epic call site) means every reference resolves
        # through the single `backend` above, byte-identical to before this
        # epic. When set, `_fetch` asks it which backend serves each
        # reference -- see cli.py's `_build()` for the real 3-level
        # precedence router (ref.backend override > project VaultBinding >
        # this global `backend`).
        self.backend_for = backend_for

    # --- introspection (safe: names only, never values) ------------------
    @staticmethod
    def find_refs(text: str) -> List[str]:
        """Return the unique, sorted reference names in `text`."""
        return sorted(set(PLACEHOLDER_RE.findall(text)))

    def _fetch(self, name: str, consent_proof=None) -> str:
        """Policy-gate then fetch one value. Caller must not leak the result.

        `consent_proof` (PANT-1792) is the frozen exact-command consent the
        boundary verified; it satisfies a gated reference's approval gate
        without touching the classic name-scoped approval token."""
        if name not in self.registry:
            raise UnknownReference(name)
        pre = self.registry.get(name)
        if pre is not None and pre.secret_type == totp_mod.SECRET_TYPE_TOTP:
            # Checked BEFORE the gate so a refused seed never consumes an
            # approval or shows up as an "ok" resolve.
            self.broker.audit.append("resolve", pre.sm_name, "denied-totp-seed")
            raise TotpNotResolvable(
                f"{pre.sm_name} is a TOTP seed -- it never resolves into a template; "
                f"use `portunus otp {name}` (MCP: portunus_otp) for the current code"
            )
        ref = self.broker.check_injectable(
            name, requester=Identity.from_env(),
            consume=consent_proof is None, command_grant=consent_proof,
        )   # raises on dropped/revoked/gated
        value = self._access(ref)  # the only place a value appears
        self.broker.audit.append("resolve", ref.sm_name, "ok")
        if ref.secret_type == totp_mod.SECRET_TYPE_RECOVERY_CODE:
            # One-time use: burn it the moment it has been handed out.
            self.registry.set_state(ref.name, "used")
            self.broker.audit.append("recovery_code", ref.sm_name, "used")
        return value

    def _access(self, ref) -> str:
        backend = self.backend_for(ref) if self.backend_for is not None else self.backend
        return backend.access(ref.sm_name, project=ref.project)

    # --- TOTP (PANT-1404) ---------------------------------------------------
    def otp(self, name: str, now: Optional[float] = None) -> dict:
        """Current TOTP code for a totp reference: {"code", "seconds_left",
        "period", "digits"}. Same gate as any resolve (lifecycle, approval,
        roles) and one audit line per code handed out. The seed itself never
        leaves this method -- not in the return value, not in an exception."""
        if name not in self.registry:
            raise UnknownReference(name)
        pre = self.registry.require(name)
        if pre.secret_type != totp_mod.SECRET_TYPE_TOTP:
            raise NotTotp(f"{name} is not a totp secret (secret_type={pre.secret_type or 'opaque'})")
        ref = self.broker.check_injectable(name, requester=Identity.from_env())
        seed_uri = self._access(ref)
        try:
            result = totp_mod.current(seed_uri, now=now)
        except totp_mod.TotpError as exc:
            self.broker.audit.append("otp", ref.sm_name, "error:unreadable-seed")
            raise totp_mod.TotpError(f"{ref.sm_name}: stored seed is unusable ({exc})") from None
        finally:
            del seed_uri
        self.broker.audit.append("otp", ref.sm_name, "issued")
        return result

    def _substitute(self, text: str, consent_proof=None) -> str:
        """Return `text` with every placeholder replaced by its live value.

        Private on purpose: the plaintext result must only flow into a boundary
        sink, never be handed back to arbitrary caller code.
        """
        cache: dict[str, str] = {}

        def repl(match: "re.Match[str]") -> str:
            name = match.group(1)
            if name not in cache:
                cache[name] = self._fetch(name, consent_proof)
            return cache[name]

        return PLACEHOLDER_RE.sub(repl, text)

    # --- boundary sinks --------------------------------------------------
    def resolve_call(self, template: str, boundary: Callable[[str], object]) -> object:
        """Resolve `template` and hand the plaintext ONLY to `boundary`.

        Returns whatever `boundary` returns (e.g. an HTTP response). The
        resolved text is scrubbed from the local frame and never returned.
        """
        resolved = self._substitute(template)
        try:
            return boundary(resolved)
        finally:
            del resolved  # drop our reference promptly

    def resolve_exec(
        self,
        argv: Sequence[str],
        runner: Optional[Callable[[Sequence[str]], object]] = None,
        consent_proof=None,
    ) -> object:
        """Resolve placeholders inside argv, then exec (default) or run.

        Plaintext exists only in the argv of the replacement process. With the
        default runner this call does not return (``os.execvp`` replaces the
        process); tests pass a fake runner that captures argv.

        `consent_proof` (PANT-1792) carries the exact-command consent the
        caller already verified and consumed; each placeholder's gate check
        rechecks it per reference. None (every pre-PANT-1792 caller) keeps
        the classic lifecycle/approval/roles path byte-identical."""
        if not argv:
            raise ValueError("resolve_exec requires a non-empty argv")
        resolved = [self._substitute(arg, consent_proof) for arg in argv]
        if runner is not None:
            return runner(resolved)
        os.execvp(resolved[0], resolved)  # noqa: does not return

    def resolve_to_tempfile(self, text: str) -> str:
        """Resolve `text` into a fresh 0600 temp file; return its path.

        The path — never the value — is returned. The caller is responsible for
        reading and deleting the file. Mirrors ``secrets resolve`` text mode.

        Resolution happens in memory first, so a refused or failed resolve
        never creates a file at all; a failure while writing removes the file
        before re-raising. Each call also sweeps this user's own unclaimed
        resolve temp files older than PORTUNUS_TEMPFILE_TTL_SECONDS (default
        one hour), so a caller that never deletes its file can't pile them up.
        Python callers that want the file gone the moment they're done should
        use ``resolved_tempfile()`` instead.
        """
        sweep_stale_tempfiles()
        resolved = self._substitute(text)
        try:
            fd, path = tempfile.mkstemp(prefix=TEMPFILE_PREFIX)
            try:
                os.fchmod(fd, stat.S_IRUSR | stat.S_IWUSR)  # 0600
                fh = os.fdopen(fd, "w")
            except BaseException:
                os.close(fd)
                os.unlink(path)
                raise
            try:
                with fh:
                    fh.write(resolved)
            except BaseException:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(path)
                raise
        finally:
            del resolved  # drop our reference promptly
        return path

    @contextlib.contextmanager
    def resolved_tempfile(self, text: str) -> Iterator[str]:
        """Context manager over resolve_to_tempfile: yields the path and
        removes the file on exit, whether the block returned or raised."""
        path = self.resolve_to_tempfile(text)
        try:
            yield path
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(path)
