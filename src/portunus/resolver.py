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
    callable, a 0600 temp file the caller must delete, or the argv of an
    exec'd subprocess

Every placeholder passes ``Broker.check_injectable`` before its value is
fetched, so lifecycle/approval policy is enforced at the point of use.
"""
from __future__ import annotations

import os
import re
import stat
import tempfile
from typing import Callable, List, Optional, Sequence

from . import totp as totp_mod
from .backend import SecretBackend
from .broker import Broker, Identity, NotInjectable
from .request_view import command

# {{secret:NAME}} where NAME is anything but a closing brace.
PLACEHOLDER_RE = re.compile(r"\{\{secret:([^}]+)\}\}")


class UnknownReference(KeyError):
    """A placeholder names a reference that is not in the registry."""


class TotpNotResolvable(NotInjectable):
    """A totp reference was named in a {{secret:NAME}} template. Its value is
    the seed, which never leaves Portunus -- only `portunus otp` hands out a
    code. Subclasses NotInjectable so every existing boundary's error path
    already catches it."""


class ExecTimeout(Exception):
    """run_redacted: the command ran past its timeout and was killed."""


class ExecFailed(Exception):
    """run_redacted: the command could not be started (not found, not executable)."""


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
                f"use `{command('otp', name)}` (MCP: portunus_otp) for the current code"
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
        value = backend.access(ref.sm_name, project=ref.project)
        self.broker.check_after_read(ref)
        return value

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

    def _substitute(self, text: str, consent_proof=None, cache: Optional[dict] = None) -> str:
        """Return `text` with every placeholder replaced by its live value.

        Private on purpose: the plaintext result must only flow into a boundary
        sink, never be handed back to arbitrary caller code. A caller-owned
        `cache` shares fetched values across several texts (one fetch, one
        audit line per reference) and lets `run_redacted` scrub them later.
        """
        if cache is None:
            cache = {}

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

    def run_redacted(self, argv: Sequence[str], timeout: float = 30.0) -> dict:
        """Resolve placeholders inside argv, run the command with its output
        captured, and return {"stdout", "stderr", "returncode", "redacted"}.

        For callers that hand the output to a model (the Paperclip plug-in):
        every resolved value, and its common encodings, is replaced with
        ``[redacted:NAME]`` in stdout and stderr before it is returned.
        `redacted` counts the replacements. That catches a command that
        echoes its key; it cannot catch one that transforms it first (see
        redact.py). A timeout or a failure to start raises ExecTimeout or
        ExecFailed with no argv attached, because the subprocess errors
        carry the resolved command line."""
        import subprocess

        from .redact import redact

        if not argv:
            raise ValueError("run_redacted requires a non-empty argv")
        cache: dict[str, str] = {}
        resolved = [self._substitute(arg, cache=cache) for arg in argv]
        try:
            proc = subprocess.run(
                resolved, capture_output=True, stdin=subprocess.DEVNULL, timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            raise ExecTimeout(timeout) from None
        except OSError:
            raise ExecFailed() from None
        finally:
            del resolved
        stdout = proc.stdout.decode("utf-8", errors="replace")
        stderr = proc.stderr.decode("utf-8", errors="replace")
        stdout, n_out = redact(stdout, cache)
        stderr, n_err = redact(stderr, cache)
        cache.clear()
        return {"stdout": stdout, "stderr": stderr,
                "returncode": proc.returncode, "redacted": n_out + n_err}

    def resolve_to_tempfile(self, text: str) -> str:
        """Resolve `text` into a fresh 0600 temp file; return its path.

        The path — never the value — is returned. The caller is responsible for
        reading and deleting the file. Mirrors ``secrets resolve`` text mode.
        """
        fd, path = tempfile.mkstemp(prefix="portunus-")
        try:
            os.fchmod(fd, stat.S_IRUSR | stat.S_IWUSR)  # 0600
            with os.fdopen(fd, "w") as fh:
                fh.write(self._substitute(text))
        except BaseException:
            os.unlink(path)
            raise
        return path
