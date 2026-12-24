"""Approval windows (GH #251): an agent asks to use a gated reference, a
human approves with a factor the agent cannot reach, and exactly one
resolve goes through.

    agent:  portunus request-approval visa-work --purpose "domain renewal" \
                --amount '$12.00' --merchant Namecheap
            -> a pending request recording who asked and why, plus a
               handoff for the channel the human will answer on
    human:  types the 6-digit code from their authenticator app into the
            T3 Code card / desktop dialog, or runs
            `portunus approve visa-work --request <id>` at their terminal
    then:   ONE resolve of visa-work, by the requester, within the window

The factor is a TOTP authenticator (RFC 6238: HMAC-SHA1, 6 digits, 30 s)
enrolled with `portunus approval enroll`. Its secret is kept encrypted
under the vault's master key; a code is accepted once (the step it
belongs to is recorded) so a code an agent sees in passing cannot be
replayed. Wrong codes make the next try wait, and damaged factor files are
an error: they never count as "no factor enrolled".

What this does and does not stop: an agent that only uses Portunus
through its CLI and MCP tools cannot approve its own request -- it does
not have the code, and `portunus approve` refuses a caller whose
environment marks it as an agent. An agent that runs as the same OS user
with unrestricted file access could still read Portunus's state files
directly; that needs OS-level separation (a different user, a sandbox)
and is out of scope here, as docs/access-control.md says.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Mapping, Optional
from urllib.parse import quote

from .atomicio import atomic_write
from .filelock import LockTimeout, flock_path
from .paths import home

# --- who is asking ----------------------------------------------------------

# Environment variables an agent runtime sets for the processes it starts.
# Best effort: a hostile agent can unset them, which is why approving also
# needs the factor once one is enrolled.
AGENT_MARKERS = (
    "DOSTAL_AGENT",           # Portunus's own agent identity (audit actor)
    "PORTUNUS_AGENT",
    "AI_AGENT",
    "CLAUDECODE",             # Claude Code
    "CLAUDE_CODE_ENTRYPOINT",
    "T3CODE_THREAD_ID",       # T3 Code
    "MULTICA_AGENT_ID",       # Multica agent runtime
)


def agent_marker(env: Optional[Mapping[str, str]] = None) -> str:
    """The first agent marker set in `env`, or "" for a human's shell."""
    env = os.environ if env is None else env
    for name in AGENT_MARKERS:
        if env.get(name):
            return name
    return ""


def requester_name(env: Optional[Mapping[str, str]] = None) -> str:
    """Who is asking, as recorded on a request and checked on resolve."""
    env = os.environ if env is None else env
    for name in ("DOSTAL_AGENT", "PORTUNUS_AGENT", "MULTICA_AGENT_NAME"):
        if env.get(name):
            return env[name]
    user = env.get("USER", "unknown")
    return f"agent:{user}" if agent_marker(env) else user


# --- TOTP factor ------------------------------------------------------------

TOTP_STEP = 30
TOTP_DIGITS = 6
TOTP_WINDOW = 1  # accept the previous / next step too (clock drift)
_FACTOR_KEY = "approval-totp"


class FactorError(RuntimeError):
    """Enrolling or checking the factor failed. Never contains a code.
    `reason` is a stable word for the audit log and for JSON output."""

    def __init__(self, message: str, reason: str = "factor-error"):
        super().__init__(message)
        self.reason = reason


def totp(secret_b32: str, step: int) -> str:
    key = base64.b32decode(secret_b32.upper() + "=" * (-len(secret_b32) % 8))
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 10 ** TOTP_DIGITS
    return f"{code:0{TOTP_DIGITS}d}"


def _vault_path() -> Path:
    return home() / "approval-factor.enc.json"


def _factor_vault():
    from .localvault import LocalEncryptedBackend, MasterKeyError

    try:
        return LocalEncryptedBackend(vault_path=_vault_path())
    except MasterKeyError as exc:   # the factor's own files may be fine
        raise FactorError(str(exc), "master-key-damaged") from None


def _state_path() -> Path:
    return home() / "approval-factor.json"


def _damaged(what: str) -> FactorError:
    """There is deliberately no command that clears a damaged factor: anything
    that can damage a file could then run it and approve without a code."""
    return FactorError(
        f"the approval factor is damaged ({what}), so nothing that needs an authenticator code "
        "can go ahead. This is for the owner to fix, never an agent: find out what changed the "
        f"files, delete both {_state_path()} and {_vault_path()} by hand, then run "
        "`portunus approval enroll`.", "factor-damaged")


@contextmanager
def _factor_locked():
    """One lock around every read-check-save of the factor."""
    try:
        with flock_path(home() / "approval-factor.lock"):
            yield
    except LockTimeout:
        raise FactorError("another command is checking an authenticator code; try again",
                          "factor-busy") from None
    except OSError as exc:
        raise FactorError(f"cannot save the approval factor's state ({exc.strerror}); nothing "
                          "was accepted", "factor-unsaved") from None


def _is_count(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _load_state() -> dict:
    """The factor's state, or {} when no factor was ever enrolled. Only a
    missing file can mean that: anything else we cannot read is an error."""
    try:
        state = json.loads(_state_path().read_text(encoding="utf-8"))
    except FileNotFoundError:
        if _secret_left_behind():
            raise _damaged("its state file is missing") from None
        return {}
    except (OSError, ValueError, RecursionError):
        raise _damaged("its state file cannot be read") from None
    if (not isinstance(state, dict) or state.get("enrolled") is not True
            or not _is_count(state.get("last_step"))
            or not all(_is_count(state.get(k, 0)) for pair in _COUNTS.values() for k in pair)):
        raise _damaged("its state file is not valid")
    return state


def _secret_left_behind() -> bool:
    try:
        # Older versions of `approval remove` left an empty {} here.
        return json.loads(_vault_path().read_text(encoding="utf-8")) != {}
    except FileNotFoundError:
        return False
    except (OSError, ValueError, RecursionError):
        return True


def _save_state(state: dict) -> None:
    atomic_write(_state_path(), json.dumps(state))


def factor_enrolled() -> bool:
    """False only when no factor was ever enrolled (or it was removed).
    Raises FactorError when the files are damaged."""
    return bool(_load_state())


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def provisioning_uri(secret_b32: str, account: str) -> str:
    return (f"otpauth://totp/Portunus:{quote(account)}?secret={secret_b32}"
            f"&issuer=Portunus&digits={TOTP_DIGITS}&period={TOTP_STEP}")


def _matching_step(secret_b32: str, code: str, now: float, after: int) -> Optional[int]:
    code = re.sub(r"\s", "", code or "")
    if not re.fullmatch(rf"[0-9]{{{TOTP_DIGITS}}}", code):
        return None
    current = int(now) // TOTP_STEP
    for step in range(current - TOTP_WINDOW, current + TOTP_WINDOW + 1):
        if step > after and hmac.compare_digest(totp(secret_b32, step), code):
            return step
    return None


def enroll(secret_b32: str, code: str, now: Optional[float] = None) -> None:
    """Save `secret_b32` as the approval factor once the human has proved
    their app has it by typing a current code."""
    now = time.time() if now is None else now
    step = _matching_step(secret_b32, code, now, after=-1)
    if step is None:
        raise FactorError("that code does not match -- check the app's clock and try again")
    with _factor_locked():
        _factor_vault().store(_FACTOR_KEY, secret_b32)
        _save_state({"enrolled": True, "enrolled_at": int(now), "last_step": step})


def remove_factor() -> None:
    """The state file goes last: a crash halfway reads as damaged, not as
    "no factor enrolled"."""
    with _factor_locked():
        _vault_path().unlink(missing_ok=True)
        _state_path().unlink(missing_ok=True)


# Wrong codes make the next try wait. Codes the owner types (terminal, dialog,
# dashboard) and codes in a file an agent hands over are counted apart, so an
# agent that hands over wrong codes only slows its own path. A good code clears
# only the count of the path it came in on.
#
# Worst case, someone guessing on both paths without a break: 102 guesses per
# path on the first day, then 96 a day (one per 15 minutes). A guess hits one of
# the 3 live codes out of 1,000,000, so that is about 1 in 1,600 for a day and
# 19% for a year. Every wrong code is in the audit log. A good code gives its
# own path about 7 extra quick guesses.
#
# Known limit: an agent that hides its markers can run `portunus approve` as if
# it were the owner, or put a fake dialog program on its PATH. Its wrong codes
# then count as the owner's, and one each time the wait ends keeps the owner
# waiting for as long as it runs. Only a separate OS user stops that.
OWNER, CODE_FILE = "owner", "code-file"
_COUNTS = {OWNER: ("failures", "failed_at"), CODE_FILE: ("file_failures", "file_failed_at")}
FREE_TRIES = 3
FIRST_WAIT = 30
MAX_WAIT = 15 * 60


def _wait(state: dict, now: float, source: str = OWNER) -> int:
    """Seconds until the next try is allowed. A clock that was set back
    counts as no wait, or it could last for days."""
    count, last = _COUNTS[source]
    failures = state.get(count, 0)
    if failures < FREE_TRIES:
        return 0
    wait = min(MAX_WAIT, FIRST_WAIT * 2 ** min(failures - FREE_TRIES, 10))
    waited = int(now) - state.get(last, 0)
    return max(0, wait - waited) if waited >= 0 else 0


def _read_secret() -> str:
    try:
        secret_b32 = _factor_vault().access(_FACTOR_KEY)
        totp(secret_b32, 0)
        return secret_b32
    except (LockTimeout, FactorError):
        raise
    except Exception:   # another master key, bad JSON, bad token: all mean damaged
        raise _damaged("its secret cannot be decrypted") from None


def verify_code(code: str, now: Optional[float] = None, source: str = OWNER) -> bool:
    """True once per valid code: the step it belongs to is recorded and an
    older-or-equal step is never accepted again. The read, the check and the
    save are one locked step, so two callers cannot both use one code.
    `source` says whose wrong codes count here: CODE_FILE for a file an agent
    hands over. Raises FactorError when no code can be checked now."""
    count, last = _COUNTS[source]
    now = time.time() if now is None else now
    with _factor_locked():
        state = _load_state()
        if not state:
            raise FactorError("no approval factor enrolled -- the human runs "
                              "`portunus approval enroll`", "no-factor")
        wait = _wait(state, now, source)
        if wait:    # not judged and not counted, so trying now never adds to the wait
            raise FactorError(f"too many wrong authenticator codes; try again in {wait} seconds"
                              + (", or the owner can answer at their own terminal now"
                                 if source == CODE_FILE else ""), "too-many-codes")
        if not re.fullmatch(rf"[0-9]{{{TOTP_DIGITS}}}", re.sub(r"\s", "", code or "")):
            return False    # not a guess: it could never match
        step = _matching_step(_read_secret(), code, now, after=state["last_step"])
        if step is None:
            state.update({count: state.get(count, 0) + 1, last: int(now)})
        else:
            state.update({count: 0, "last_step": step})
        _save_state(state)
        return step is not None


# --- requests ---------------------------------------------------------------

REQUEST_TTL = 15 * 60       # a pending request expires after this
WINDOW_SECONDS = 10 * 60    # an approved request must be used within this
TEXT_MAX = 120


class RequestError(RuntimeError):
    pass


@dataclass
class ApprovalRequest:
    id: str
    name: str
    requester: str
    marker: str
    purpose: str
    amount: str = ""
    merchant: str = ""
    created_at: int = 0
    expires_at: int = 0
    status: str = "pending"      # pending | approved | denied | expired
    approver: str = ""
    channel: str = ""
    decided_at: int = 0
    extra: Dict[str, str] = field(default_factory=dict)

    def summary(self) -> str:
        """One line for the human: who wants what, for what."""
        what = f"pay {self.amount} to {self.merchant}" if self.amount and self.merchant else (
            f"pay {self.amount}" if self.amount else (
                f"pay {self.merchant}" if self.merchant else f"use {self.name}"))
        line = f"{self.requester} asks to {what}"
        if self.purpose:
            line += f" for {self.purpose}"
        if what != f"use {self.name}":
            line += f" (with {self.name})"
        return line

    def to_dict(self) -> dict:
        return asdict(self)


def _requests_dir() -> Path:
    path = home() / "approval-requests"
    path.mkdir(exist_ok=True)
    try:
        path.chmod(0o700)
    except OSError:
        pass
    return path


def _clean(text: str, label: str) -> str:
    flat = " ".join((text or "").split())
    if len(flat) > TEXT_MAX:
        raise RequestError(f"{label} is longer than {TEXT_MAX} characters")
    return flat


def _write(req: ApprovalRequest) -> None:
    path = _requests_dir() / f"{req.id}.json"
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(req.to_dict()))
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def create_request(name: str, purpose: str, amount: str = "", merchant: str = "",
                   env: Optional[Mapping[str, str]] = None,
                   now: Optional[float] = None) -> ApprovalRequest:
    now = int(time.time() if now is None else now)
    purpose = _clean(purpose, "purpose")
    if not purpose:
        raise RequestError("say what the approval is for (--purpose)")
    req = ApprovalRequest(
        id=secrets.token_hex(4), name=name, requester=requester_name(env),
        marker=agent_marker(env), purpose=purpose, amount=_clean(amount, "amount"),
        merchant=_clean(merchant, "merchant"), created_at=now, expires_at=now + REQUEST_TTL,
    )
    _write(req)
    return req


def load_request(request_id: str, now: Optional[float] = None) -> ApprovalRequest:
    if not re.fullmatch(r"[0-9a-f]{8}", request_id or ""):
        raise RequestError(f"no approval request {request_id!r}")
    try:
        raw = json.loads((_requests_dir() / f"{request_id}.json").read_text())
    except (OSError, ValueError):
        raise RequestError(f"no approval request {request_id!r}")
    req = ApprovalRequest(**raw)
    now = time.time() if now is None else now
    if req.status == "pending" and now > req.expires_at:
        req.status = "expired"
        _write(req)
    return req


def decide(req: ApprovalRequest, status: str, approver: str, channel: str,
           now: Optional[float] = None) -> ApprovalRequest:
    req.status = status
    req.approver = approver
    req.channel = channel
    req.decided_at = int(time.time() if now is None else now)
    _write(req)
    return req


def pending_requests(now: Optional[float] = None) -> List[ApprovalRequest]:
    out = []
    for path in sorted(_requests_dir().glob("*.json")):
        try:
            req = load_request(path.stem, now)
        except RequestError:
            continue
        if req.status == "pending":
            out.append(req)
    return out


# --- the request flow (CLI `request-approval`, MCP portunus_request_approval) -

MAX_BAD_CODES = 3
_CODE_FILE_PLACEHOLDER = "<file path returned by the card>"


def _grant(broker, req: ApprovalRequest, approver: str, channel: str, factor: str) -> dict:
    broker.approve(req.name, ttl_seconds=WINDOW_SECONDS, approver=approver, once=True,
                   requester=req.requester, channel=channel, request_id=req.id,
                   factor=factor)
    decide(req, "approved", approver, channel)
    return {"approved": True, "request_id": req.id, "name": req.name,
            "channel": channel, "uses": 1, "window_seconds": WINDOW_SECONDS,
            "note": f"one resolve of {req.name} by {req.requester} within "
                    f"{WINDOW_SECONDS // 60} minutes"}


def _deny(broker, req: ApprovalRequest, approver: str, channel: str, why: str) -> None:
    ref = broker.registry.get(req.name)
    broker.audit.append("approve", ref.sm_name if ref else req.name,
                        f"denied:{why} requester:{req.requester} channel:{channel} "
                        f"request:{req.id}")
    decide(req, "denied", approver, channel)


def _bad_code(broker, req: ApprovalRequest, channel: str) -> dict:
    tries = int(req.extra.get("bad_codes", "0")) + 1
    req.extra["bad_codes"] = str(tries)
    if tries >= MAX_BAD_CODES:
        _deny(broker, req, "", channel, "bad-code")
        return {"error": "the code did not match three times; the request is denied",
                "request_id": req.id, "approved": False}
    _write(req)
    ref = broker.registry.get(req.name)
    broker.audit.append("approve", ref.sm_name if ref else req.name,
                        f"refused:bad-code requester:{req.requester} channel:{channel} "
                        f"request:{req.id}")
    return {"error": "the code did not match; nothing approved", "request_id": req.id,
            "approved": False, "tries_left": MAX_BAD_CODES - tries}


def _cannot_check(broker, req: ApprovalRequest, channel: str, exc: FactorError) -> dict:
    """The code was not judged (damaged factor, or too many wrong codes), so
    the request stays pending."""
    ref = broker.registry.get(req.name)
    broker.audit.append("approve", ref.sm_name if ref else req.name,
                        f"refused:{exc.reason} requester:{req.requester} channel:{channel} "
                        f"request:{req.id}")
    return {"error": str(exc), "request_id": req.id, "approved": False}


def human_instruction(req: ApprovalRequest) -> str:
    return f"portunus approve {req.name} --request {req.id}"


def _t3_handoff(req: ApprovalRequest, cli: bool) -> dict:
    from .prompt import T3_CARD_TOOL, T3_LABEL_MAX, T3_SURFACE, _one_line

    then: dict = {"tool": "portunus_request_approval",
                  "arguments": {"name": req.name, "request_id": req.id,
                                "code_file": _CODE_FILE_PLACEHOLDER}}
    if cli:
        then["cli"] = ["portunus", "request-approval", req.name, "--request", req.id,
                       "--code-file", _CODE_FILE_PLACEHOLDER]
    return {
        "approved": False, "pending": True, "surface": T3_SURFACE, "request_id": req.id,
        "name": req.name, "summary": req.summary(),
        "card": {"tool": T3_CARD_TOOL, "arguments": {
            "label": _one_line(req.summary(), T3_LABEL_MAX),
            "reason": "To allow this ONCE, type the 6-digit code from your authenticator "
                      "app. Dismiss the card to refuse.",
            "delivery": "file"}},
        "then": then,
        "note": "Call the card tool, then call portunus_request_approval again with "
                "code_file set to the path it returned. Do not read that file. If the "
                "human dismisses the card, the request stays pending and expires.",
    }


def _ask_by_dialog(broker, req: ApprovalRequest, surface: str, *, runner=None, which=None,
                   timeout: int = 300) -> dict:
    channel = f"dialog:{surface}"
    try:
        result = dialog_decision(req.summary(), surface, runner=runner, which=which,
                                 timeout=timeout)
    except FactorError as exc:
        return _cannot_check(broker, req, channel, exc)
    if result == "grant":
        return _grant(broker, req, os.environ.get("USER", "unknown"), channel, "totp")
    if result == "cancelled":
        _deny(broker, req, os.environ.get("USER", "unknown"), channel, "cancelled")
        return {"approved": False, "denied": True, "request_id": req.id,
                "channel": channel}
    _deny(broker, req, "", channel, "bad-code")
    return {"error": "the code did not match three times; the request is denied",
            "request_id": req.id, "approved": False}


def dialog_decision(summary: str, surface: str, *, permission="allow this ONCE",
                    runner=None, which=None, timeout: int = 300) -> str:
    """Collect an owner decision without issuing a grant or returning the code."""
    import shutil
    import subprocess

    from .prompt import PromptCancelled, _ask_dialog

    runner = runner or subprocess.run
    which = which or shutil.which
    text = (f"{summary}.\n\nTo {permission}, type the 6-digit code from your "
            "authenticator app. Cancel to refuse.")
    for _ in range(MAX_BAD_CODES):
        try:
            code = _ask_dialog(surface, text, "Portunus approval", runner, timeout, which)
        except PromptCancelled:
            return "cancelled"
        if verify_code(code):
            return "grant"
        text = (f"{summary}.\n\nThat code did not match. Type the current 6-digit "
                "code from your authenticator app, or Cancel to refuse.")
    return "bad-code"


def complete_with_code_file(broker, req: ApprovalRequest, code_file: str) -> dict:
    """Step two of the t3 channel: the card saved what the human typed."""
    from .prompt import PromptError, read_value_file

    try:
        code = read_value_file(code_file).strip()
    except PromptError as exc:
        return {"error": str(exc), "request_id": req.id, "approved": False}
    try:
        os.unlink(code_file)
    except OSError:
        pass
    try:
        valid = verify_code(code, source=CODE_FILE)
    except FactorError as exc:
        return _cannot_check(broker, req, "t3", exc)
    if valid:
        return _grant(broker, req, os.environ.get("USER", "unknown"), "t3", "totp")
    return _bad_code(broker, req, "t3")


def run_request(registry, broker, name: str, purpose: str = "", amount: str = "",
                merchant: str = "", surface: str = "auto", request_id: str = "",
                code_file: str = "", cli: bool = False, env=None, **dialog_kwargs) -> dict:
    """Ask the human to allow ONE use of a gated reference. Never returns a
    value. See the module docstring for the flow."""
    from .prompt import (DIALOG_SURFACES, T3_SURFACE, PromptError, available_surfaces,
                         choose_surface)

    ref = registry.get(name)
    if ref is None:
        return {"error": f"unknown reference: {name}"}
    if request_id:
        try:
            req = load_request(request_id)
        except RequestError as exc:
            return {"error": str(exc)}
        if req.name != name:
            return {"error": f"request {request_id} is for {req.name}, not {name}"}
        if req.status != "pending":
            return {"error": f"request {request_id} is {req.status}", "request_id": req.id,
                    "approved": req.status == "approved"}
        if not code_file:
            return {"error": "code_file is required to complete a request "
                             "(the path the T3 Code card returned)"}
        return complete_with_code_file(broker, req, code_file)
    if code_file:
        return {"error": "code_file completes a request; pass request_id too"}
    if ref.approval != "required":
        return {"approved": True, "needed": False, "name": name,
                "note": f"{name} is not gated; no approval is needed"}
    try:
        req = create_request(name, purpose, amount, merchant, env=env)
    except RequestError as exc:
        return {"error": str(exc)}
    broker.audit.append("approval_request", ref.sm_name,
                        f"requested:{req.id} requester:{req.requester}")
    pending = {"approved": False, "pending": True, "request_id": req.id, "name": name,
               "summary": req.summary(), "expires_in_seconds": REQUEST_TTL,
               "ask_human_to_run": human_instruction(req)}
    try:
        surface = choose_surface(surface, env)
    except PromptError as exc:
        return {**pending, "warning": str(exc)}
    try:
        enrolled = factor_enrolled()
    except FactorError as exc:
        return _cannot_check(broker, req, surface, exc)
    if surface == "cli" or not enrolled:
        if surface not in ("auto", "cli"):
            pending["warning"] = ("no approval factor is enrolled, so only the human's own "
                                  "terminal can approve: they run `portunus approval enroll` "
                                  "once to approve from T3 Code or a dialog")
        pending["surface"] = "cli"
        return pending
    if surface == T3_SURFACE:
        return _t3_handoff(req, cli)
    if surface == "auto":
        options = [s for s in available_surfaces(env=env) if s in DIALOG_SURFACES]
        if not options:
            pending["surface"] = "cli"
            return pending
        surface = options[0]
    if surface not in DIALOG_SURFACES:
        pending["surface"] = "cli"
        pending["warning"] = f"{surface} cannot take an approval; ask the human instead"
        return pending
    return _ask_by_dialog(broker, req, surface, **dialog_kwargs)
