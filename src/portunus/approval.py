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
import shlex
import struct
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import quote

from . import origin, request_view
from .atomicio import atomic_write
from .filelock import LockTimeout, flock_path
from .paths import home
from .plaintext import clean, word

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
    "CODEX_THREAD_ID",        # Codex: every command it starts
    "CODEX_CI",               # Codex: its long-running shells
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
    """Who is asking, as recorded on a request and checked on resolve. Plain
    text: it ends up in terminals, windows and the audit log."""
    env = os.environ if env is None else env
    names = [clean(env.get(name), 100)
             for name in ("DOSTAL_AGENT", "PORTUNUS_AGENT", "MULTICA_AGENT_NAME")]
    user = clean(env.get("USER"), 100) or "unknown"
    return next(filter(None, names), f"agent:{user}" if agent_marker(env) else user)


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
            or not all(_is_count(state.get(k, 0)) for pair in _COUNTS.values() for k in pair)
            or not all(_is_count(state.get(k, 0)) for k in _DAY)):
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


def factor_entry() -> str:
    """The account part of the authenticator entry, so a prompt can name the
    exact entry to read. "" when it was enrolled before this was recorded."""
    try:
        return str(_load_state().get("account") or "")
    except FactorError:
        return ""


def enroll(secret_b32: str, code: str, now: Optional[float] = None, account: str = "") -> None:
    """Save `secret_b32` as the approval factor once the human has proved
    their app has it by typing a current code. `account` is the name its entry
    has in the app."""
    now = time.time() if now is None else now
    step = _matching_step(secret_b32, code, now, after=-1)
    if step is None:
        raise FactorError("that code does not match -- check the app's clock and try again",
                          "bad-code")
    with _factor_locked():
        _factor_vault().store(_FACTOR_KEY, secret_b32)
        _save_state({"enrolled": True, "enrolled_at": int(now), "last_step": step,
                     **({"account": account} if account else {})})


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
# The agent's path also stops after FILE_DAILY wrong codes a day, whatever came
# in between. A guess hits one of the 3 live codes out of 1,000,000, so guessing
# there without a break works out at about 1 in 16,700 for a day and 2.2% for a
# year. The owner's path has no daily stop, or an agent could lock the owner
# out: 102 guesses on the first day, then 96 a day (one per 15 minutes). Both
# paths together: about 1 in 2,700 for a day and 12% for a year. Every wrong code
# is in the audit log. A good code gives its own path about 7 extra quick guesses.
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
FILE_DAILY = 20
DAY = 24 * 60 * 60
_DAY = ("file_day_from", "file_day_failures")


def _wait(state: dict, now: float, source: str = OWNER) -> int:
    """Seconds until the next try is allowed. A clock that was set back
    counts as no wait, or it could last for days."""
    if source == CODE_FILE:
        start, today = _file_day(state, now)
        if today >= FILE_DAILY:
            return start + DAY - int(now)
    count, last = _COUNTS[source]
    failures = state.get(count, 0)
    if failures < FREE_TRIES:
        return 0
    wait = min(MAX_WAIT, FIRST_WAIT * 2 ** min(failures - FREE_TRIES, 10))
    waited = int(now) - state.get(last, 0)
    return max(0, wait - waited) if waited >= 0 else 0


def _file_day(state: dict, now: float) -> tuple:
    """(start, wrong codes) of the running day on the agent's path."""
    start, failures = (state.get(k, 0) for k in _DAY)
    return (start, failures) if 0 <= int(now) - start < DAY else (int(now), 0)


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
            if source == CODE_FILE:
                start, today = _file_day(state, now)
                state.update(zip(_DAY, (start, today + 1)))
        else:
            state.update({count: 0, "last_step": step})
        _save_state(state)
        return step is not None


# --- requests ---------------------------------------------------------------

REQUEST_TTL = 15 * 60       # a pending request expires after this
WINDOW_SECONDS = 10 * 60    # an approved request must be used within this
TEXT_MAX = 200


class RequestError(RuntimeError):
    """Something about a request stops this step. `status` is its state when
    that is the reason, `reason` a word for the audit log."""

    def __init__(self, message: str, status: str = "", reason: str = ""):
        super().__init__(message)
        self.status, self.reason = status, reason


def already(req) -> RequestError:
    """The answer to a second answer. Works for either kind of request."""
    if req.status == "expired":
        return RequestError(f"request {req.id} has expired; nothing changed", req.status)
    word_ = {"granted": "approved", "denied": "refused"}.get(req.status, req.status)
    who = clean(getattr(req, "decided_by", "") or req.approver, 60)
    return RequestError(f"request {req.id} was already {word_}{f' by {who}' if who else ''}; "
                        "this answer changed nothing", req.status)


@contextmanager
def deciding():
    """The one lock for every answer to a request of either kind. Inside it a
    request is read again, judged and saved, so what somebody saw minutes ago
    never decides (GH #345)."""
    try:
        with flock_path(home() / "requests.lock"):
            yield
    except LockTimeout:
        raise RequestError("another answer is being saved; try again", reason="busy") from None


def check_item(broker, req, shown: str = "") -> None:
    """Only what the owner was shown may be approved: the item must be the same
    as when the request was made and, with `shown`, as on the owner's screen."""
    broker.registry.reload()
    ref = broker.registry.get(req.name)
    now = request_view.item_hash(ref) if ref else ""
    if (ref is None or (req.sm_name and ref.sm_name != req.sm_name)
            or (req.item_hash and req.item_hash != now) or (shown and shown != now)):
        raise RequestError(f"{clean(req.name, 80)} changed after this was shown; nothing was "
                           "approved. Refuse this request and let the agent ask again.",
                           req.status, "item-changed")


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
    # Newer details live in here too, because an older build fails on a request
    # file with a field it does not know: action, if_refused, links, origin, sm_name
    # and item_hash (what the item looked like when the request was made, GH #345).
    extra: Dict[str, object] = field(default_factory=dict)

    @property
    def action(self) -> str:
        return "rotate" if self.extra.get("action") == "rotate" else "read"

    @property
    def if_refused(self) -> str:
        return str(self.extra.get("if_refused") or "")

    @property
    def links(self) -> list:
        links = self.extra.get("links")
        return links if isinstance(links, list) else []

    @property
    def origin(self) -> dict:
        origin = self.extra.get("origin")
        return origin if isinstance(origin, dict) else {}

    @property
    def sm_name(self) -> str:
        return str(self.extra.get("sm_name") or "")

    @property
    def item_hash(self) -> str:
        return str(self.extra.get("item_hash") or "")

    @property
    def command(self) -> str:
        """The exact command the approval is for, placeholders intact
        (PANT-3856); empty for a request on the reference name alone."""
        return str(self.extra.get("command") or "")

    @property
    def argv(self) -> List[str]:
        try:
            argv = json.loads(str(self.extra.get("argv") or "[]"))
        except ValueError:
            return []
        return [str(a) for a in argv] if isinstance(argv, list) else []

    @property
    def choice(self) -> str:
        """How long the owner allowed it: once, session or Nd (PANT-3856)."""
        return str(self.extra.get("choice") or "once")

    def summary(self) -> str:
        """One line for a log or a list. What a person decides on is the
        shared view (request_view.py)."""
        amount, merchant = clean(self.amount, 40), clean(self.merchant, 80)
        name = clean(self.name, 80)
        use = "change" if self.action == "rotate" else "use"
        what = f"pay {amount} to {merchant}" if amount and merchant else (
            f"pay {amount}" if amount else (
                f"pay {merchant}" if merchant else f"{use} {name}"))
        line = f"{clean(self.requester, 60)} asks to {what}"
        if self.purpose:
            line += f" for {clean(self.purpose)}"
        if what != f"{use} {name}":
            line += f" (with {name})"
        if self.command:
            line += f", running: {clean(self.command, 300)}"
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
    flat = clean(text, 10_000)
    if len(flat) > TEXT_MAX:
        raise RequestError(f"{label} is longer than {TEXT_MAX} characters")
    return flat


def _write(req: ApprovalRequest) -> None:
    atomic_write(_requests_dir() / f"{req.id}.json", json.dumps(req.to_dict()))


def explain_problem(purpose: str, if_refused: str, env=None, strict: bool = False) -> str:
    """What an agent still has to explain, or "". A person at their own
    terminal is not stopped: the prompt then says the reason is unclear.
    `strict` is for MCP callers. They can read the answer and try again, while
    a script that never knew --if-refused keeps working and is only told."""
    if not (strict or agent_marker(env)):
        return ""
    problem = request_view.reason_problem(purpose)
    if problem:
        return request_view.reason_help(problem)
    if strict and not if_refused:
        return ("say in if_refused what happens when the owner says no, for example "
                f'"{request_view.IF_REFUSED_EXAMPLE}"')
    return ""


IF_REFUSED_HINT = ("Add --if-refused with what happens when the owner says no. The prompt now says "
                   "you did not tell them.")


def create_request(name: str, purpose: str, amount: str = "", merchant: str = "",
                   env: Optional[Mapping[str, str]] = None,
                   now: Optional[float] = None, if_refused: str = "", links=(),
                   strict: bool = False, ref=None, action: str = "read",
                   command: Sequence[str] = ()) -> ApprovalRequest:
    """`ref` is the item as it is now; without it the request is not tied to
    what the item looks like.

    `command` (PANT-3856) asks for one exact command instead of the
    reference name: the human sees that command, and whatever they allow --
    once, this session, or a number of days -- covers only it. It rides on
    an exact-command consent grant (command_consent), so the agent then runs
    it with `portunus consent exec --exec ...`."""
    if action not in ("read", "rotate"):
        raise RequestError("action must be read or rotate")
    now = int(time.time() if now is None else now)
    purpose = _clean(purpose, "purpose")
    if not purpose:
        raise RequestError("say what the approval is for (--purpose)")
    if_refused = _clean(if_refused, "if-refused")
    problem = explain_problem(purpose, if_refused, env, strict)
    if problem:
        raise RequestError(problem)
    try:
        links = request_view.check_links(links)
    except request_view.LinkError as exc:
        raise RequestError(str(exc)) from None
    binding: Dict[str, str] = {}
    if command:
        if action != "read":
            raise RequestError("an exact command is approved to read; ask without --exec "
                               "to rotate")
        from . import command_consent as cc

        try:
            consent = cc.build_binding(list(command), env=env)
            if name not in consent.refs:
                raise RequestError(
                    f"the command must use {{{{secret:{name}}}}} where the value goes")
            grant = cc.create_request(consent, scope="once", task=cc.current_task(env),
                                      purpose=purpose, env=env, now=now)
        except cc.ConsentError as exc:
            raise RequestError(str(exc)) from None
        binding = {"command": shlex.join(command), "argv": json.dumps(list(command)),
                   "grant": grant.id}
    req = ApprovalRequest(
        id=secrets.token_hex(4), name=name, requester=requester_name(env),
        marker=agent_marker(env), purpose=purpose, amount=_clean(amount, "amount"),
        merchant=_clean(merchant, "merchant"), created_at=now, expires_at=now + REQUEST_TTL,
        extra={**({"if_refused": if_refused} if if_refused else {}),
               **({"action": action} if action != "read" else {}),
               **({"links": links} if links else {}), "origin": origin.detect(env),
               **({"sm_name": ref.sm_name, "item_hash": request_view.item_hash(ref)}
                  if ref else {}), **binding},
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
    known = {f.name for f in fields(ApprovalRequest)}
    try:
        req = ApprovalRequest(**{k: v for k, v in raw.items() if k in known})
    except (AttributeError, TypeError):
        raise RequestError(f"no approval request {request_id!r}") from None
    if not isinstance(req.extra, dict):
        req.extra = {}
    now = time.time() if now is None else now
    # Not saved: a reader must never overwrite an answer that is just being given.
    if req.status == "pending" and now > req.expires_at:
        req.status = "expired"
    return req


def answer(broker, request_id: str, status: str, approver: str, channel: str, *,
           factor: str = "", why: str = "refused", shown: str = "",
           now: Optional[float] = None, choice: str = "once",
           check: Optional[Callable[["ApprovalRequest"], Optional[str]]] = None
           ) -> ApprovalRequest:
    """The one place where a request is approved or denied, on every surface.
    The caller has checked the factor. Raises RequestError, and changes nothing,
    when the request was already answered, has expired or its item changed.

    `choice` (PANT-3856) is how long: once, session or Nd. A lasting approval
    of a name lets every resolve of it by the requester through; one of an
    exact command covers only that command.

    `check` (PANT-4150) judges the request as it is read again here, inside
    the lock, and raises RequestError to stop the answer: Human Review's
    passkey answer is checked against exactly the request being decided. What
    it returns, if anything, is the factor that proved the answer."""
    label, seconds = parse_choice(choice)
    with deciding():
        req = load_request(request_id, now)
        if req.status != "pending":
            raise already(req)
        if check is not None:
            factor = check(req) or factor
        if status == "approved":
            if seconds and req.action == "rotate":
                raise RequestError("a rotation is approved once; nothing changed",
                                   req.status, "rotate-once")
            try:
                check_item(broker, req, shown)
            except RequestError as exc:
                _audit(broker, req, f"refused:{exc.reason}", channel)
                raise
            req.extra["choice"] = label
        _save_answer(broker, req, status, approver, channel, why, now)
        if status == "approved" and req.extra.get("grant"):
            _approve_command(broker, req, approver, channel, factor, seconds)
        elif status == "approved":
            broker.approve(req.name, ttl_seconds=seconds or WINDOW_SECONDS, approver=approver,
                           once=not seconds, requester=req.requester, channel=channel,
                           request_id=req.id, factor=factor, action=req.action,
                           item=req.item_hash)
        return req


def _approve_command(broker, req: ApprovalRequest, approver: str, channel: str, factor: str,
                     seconds: Optional[int]) -> None:
    """Approve the exact command behind `req`: its consent grant goes active
    for the chosen length, and nothing else about the reference opens."""
    from . import command_consent as cc

    scope = "once"
    if seconds:
        scope = "task" if cc.load_grant(str(req.extra["grant"])).task else "persistent"
    try:
        grant = cc.decide(str(req.extra["grant"]), "active", approver=approver,
                          channel=channel, factor=factor, scope=scope, ttl_seconds=seconds)
    except cc.ConsentError as exc:
        raise RequestError(f"{exc}; nothing was approved", "approved", "consent") from None
    broker.audit.append("consent_approve", cc.secret_label(grant.binding.refs, broker.registry),
                        f"approve:{grant.id} approver:{word(approver)} scope:{grant.scope} "
                        f"request:{req.id} channel:{channel}"
                        + (f" factor:{factor}" if factor else ""))


def _save_answer(broker, req, status, approver, channel, why, now=None) -> None:
    """Inside `deciding()` only. An approval is saved before it is granted, so a
    crash in between leaves nothing granted."""
    req.status, req.approver, req.channel = status, approver, channel
    req.decided_at = int(time.time() if now is None else now)
    _write(req)
    if status == "denied":
        _audit(broker, req, f"denied:{why}", channel)


def _audit(broker, req: ApprovalRequest, result: str, channel: str) -> None:
    ref = broker.registry.get(req.name)
    broker.audit.append("approve", ref.sm_name if ref else req.name,
                        f"{result} requester:{word(req.requester)} channel:{channel} "
                        f"request:{req.id}")


def pending_requests(now: Optional[float] = None) -> List[ApprovalRequest]:
    return [r for r in all_requests(now) if r.status == "pending"]


def all_requests(now: Optional[float] = None) -> List[ApprovalRequest]:
    out = []
    for path in sorted(_requests_dir().glob("*.json")):
        try:
            req = load_request(path.stem, now)
        except RequestError:
            continue
        out.append(req)
    return out


# --- the request flow (CLI `request-approval`, MCP portunus_request_approval) -

MAX_BAD_CODES = 3
_CODE_FILE_PLACEHOLDER = "<file path returned by the card>"

# --- how long an approval lasts (PANT-3856) ----------------------------------
# The human picks: once (the default), this session, or a number of days.
# A lasting approval on a reference name lets every resolve of it by the
# requester through; one on an exact command covers only that command.

SESSION_SECONDS = 12 * 3600
MAX_DAYS = 90
CHOICE_HINT = ("The code alone allows it ONCE. For this session (12 hours), type the code, "
               "a space and s; for a number of days, the code, a space and e.g. 7d.")
SETUP_AUTHENTICATOR = (
    "One-time setup, so you can approve with a code instead of being asked for the "
    "password: in your own terminal run `portunus approval enroll`. It shows a QR code "
    "and a setup key: scan it with an authenticator app, or type the key into a desktop "
    "authenticator or password manager (1Password, Bitwarden, KeePassXC, Authy), then "
    "type the 6-digit code it shows. From then on you approve by typing a code from the app "
    "in the T3 Code card, a dialog or `portunus approve`, and no agent can approve for you."
)


def parse_choice(raw: str) -> Tuple[str, Optional[int]]:
    """once / session / Nd -> (label, lasting seconds or None for once)."""
    raw = (raw or "once").strip().lower()
    if raw in ("once", "o", "1x"):
        return "once", None
    if raw in ("session", "s"):
        return "session", SESSION_SECONDS
    match = re.fullmatch(r"(\d+)\s*(?:d|day|days)", raw)
    if match:
        days = int(match.group(1))
        if not 1 <= days <= MAX_DAYS:
            raise RequestError(f"a lasting approval runs 1 to {MAX_DAYS} days")
        return f"{days}d", days * 86400
    raise RequestError(f"unknown approval length {clean(raw, 20)!r}: use once, session, or "
                       "days such as 7d")


def describe_choice(label: str) -> str:
    if label == "once":
        return f"one use within {WINDOW_SECONDS // 60} minutes"
    if label == "session":
        return f"this session ({SESSION_SECONDS // 3600} hours)"
    return f"{label[:-1]} day" + ("" if label == "1d" else "s")


def split_code_reply(text: str) -> Tuple[str, str]:
    """What the human typed into a card or dialog: the code, then optionally
    how long ("123456", "123456 s", "123456 7d")."""
    parts = (text or "").split()
    if not parts:
        return "", "once"
    return parts[0], " ".join(parts[1:]) or "once"


def approval_options(req: ApprovalRequest) -> dict:
    """The human's choices for a pending request, each with the exact
    terminal command (PANT-3856)."""
    base = human_instruction(req)
    if req.action == "rotate":
        return {"choices": [{"choice": "once", "means": "one rotation within "
                             f"{WINDOW_SECONDS // 60} minutes", "command": base}],
                "limited_to": "a rotation is approved once"}
    out = {
        "choices": [
            {"choice": "once", "means": describe_choice("once"), "command": base},
            {"choice": "session", "means": describe_choice("session"),
             "command": f"{base} --for session"},
            {"choice": "days", "means": f"a number of days, up to {MAX_DAYS}",
             "command": f"{base} --for 7d"},
        ],
    }
    if req.command:
        out["command"] = req.command
        out["limited_to"] = ("every choice covers only this exact command; anything else "
                             "needs a new approval")
    else:
        out["limited_to"] = (f"a lasting approval lets every use of {req.name} by "
                             f"{req.requester} through. To limit it to exact commands, "
                             "ask with the command instead (request-approval --exec, or "
                             "the MCP `command` argument)")
    return out


def granted(req: ApprovalRequest, channel: str) -> dict:
    """The result of an approved request, by what the owner chose."""
    label = req.choice
    _, seconds = parse_choice(label)
    out = {"approved": True, "request_id": req.id, "name": req.name, "channel": channel,
           "choice": label, "window_seconds": seconds or WINDOW_SECONDS}
    if req.command:
        return {**out, "command": req.command,
                "run_with": ["portunus", "consent", "exec", "--exec", *req.argv],
                "note": f"{req.command} by {req.requester}, {describe_choice(label)}; "
                        "nothing else is approved. Run it with `portunus consent exec "
                        "--exec ...`"}
    if not seconds:
        what = "rotation" if req.action == "rotate" else "resolve"
        return {**out, "uses": 1,
                "note": f"one {what} of {req.name} by {req.requester} within "
                        f"{WINDOW_SECONDS // 60} minutes"}
    return {**out, "note": f"every resolve of {req.name} by {req.requester} for "
                           f"{describe_choice(label)}"}


def _not_done(req: ApprovalRequest, exc: RequestError) -> dict:
    return {"error": str(exc), "request_id": req.id, "approved": exc.status == "approved"}


def _owner() -> str:
    return clean(os.environ.get("USER"), 60) or "unknown"


def _grant(broker, req: ApprovalRequest, channel: str, shown: str = "",
           choice: str = "once") -> dict:
    try:
        req = answer(broker, req.id, "approved", _owner(), channel, factor="totp",
                     shown=shown, choice=choice)
    except RequestError as exc:
        return _not_done(req, exc)
    return granted(req, channel)


def _bad_code(broker, req: ApprovalRequest, channel: str) -> dict:
    try:
        with deciding():
            req = load_request(req.id)
            if req.status != "pending":
                raise already(req)
            tries = int(req.extra.get("bad_codes", "0")) + 1
            req.extra["bad_codes"] = str(tries)
            if tries >= MAX_BAD_CODES:
                _save_answer(broker, req, "denied", "", channel, "bad-code")
                return {"error": "the code did not match three times; the request is denied",
                        "request_id": req.id, "approved": False}
            _write(req)
    except RequestError as exc:
        return _not_done(req, exc)
    _audit(broker, req, "refused:bad-code", channel)
    return {"error": "the code did not match; nothing approved", "request_id": req.id,
            "approved": False, "tries_left": MAX_BAD_CODES - tries}


def _cannot_check(broker, req: ApprovalRequest, channel: str, exc: FactorError) -> dict:
    """The code was not judged (damaged factor, or too many wrong codes), so
    the request stays pending."""
    _audit(broker, req, f"refused:{exc.reason}", channel)
    return {"error": str(exc), "request_id": req.id, "approved": False}


def human_instruction(req: ApprovalRequest) -> str:
    # The request knows its item. A name that a shell or this command line could
    # read as something else is left out.
    plain = clean(req.name, 200) == req.name and not req.name.startswith("-")
    return request_view.command("approve", *([req.name] if plain else []), "--request", req.id)


def t3_card(view: dict, choices: bool = False) -> dict:
    """The arguments of T3 Code's secret card. Its buttons are Save and Decline.
    With `choices` the owner may add how long after the code (CHOICE_HINT)."""
    from .prompt import T3_CARD_TOOL, T3_LABEL_MAX

    label = request_view.label(view, T3_LABEL_MAX)
    closing = [*([CHOICE_HINT] if choices else []), request_view.entry_line(factor_entry()),
               request_view.refuse_line("Choose Decline")]
    return {"tool": T3_CARD_TOOL, "arguments": {
        "label": label, "reason": request_view.paragraph(view, label, closing),
        "delivery": "file"}}


def _t3_handoff(req: ApprovalRequest, view: dict, cli: bool) -> dict:
    from .prompt import T3_SURFACE

    then: dict = {"tool": "portunus_request_approval",
                  "arguments": {"name": req.name, "request_id": req.id,
                                "code_file": _CODE_FILE_PLACEHOLDER}}
    if cli:
        then["cli"] = ["portunus", "request-approval", req.name, "--request", req.id,
                       "--code-file", _CODE_FILE_PLACEHOLDER]
    return {
        "approved": False, "pending": True, "surface": T3_SURFACE, "request_id": req.id,
        "name": req.name, "summary": req.summary(), "view": view,
        "card": t3_card(view, choices=req.action == "read"),
        "then": then, "options": approval_options(req),
        "note": "Call the card tool, then call portunus_request_approval again with "
                "code_file set to the path it returned. Do not read that file. If the "
                "human declines the card, make no second call: the request expires.",
    }


def _ask_by_dialog(broker, req: ApprovalRequest, view: dict, surface: str, *, runner=None, which=None,
                   timeout: int = 300) -> dict:
    channel = f"dialog:{surface}"
    try:
        result = dialog_decision(view, surface, runner=runner, which=which,
                                 timeout=timeout, choices=req.action == "read")
    except FactorError as exc:
        return _cannot_check(broker, req, channel, exc)
    if result.startswith("grant"):
        return _grant(broker, req, channel, view["item_hash"],
                      result.partition(":")[2] or "once")
    cancelled = result == "cancelled"
    try:
        answer(broker, req.id, "denied", _owner() if cancelled else "", channel, why=result)
    except RequestError as exc:
        return _not_done(req, exc)
    if cancelled:
        return {"approved": False, "denied": True, "request_id": req.id,
                "channel": channel}
    return {"error": "the code did not match three times; the request is denied",
            "request_id": req.id, "approved": False}


def dialog_text(view: dict, surface: str, retry: bool = False, choices: bool = False,
                problem: str = "") -> str:
    """What the desktop window says. kdialog cannot rename the buttons of its
    password window, so there the text says which button refuses."""
    refuse = "Choose Cancel" if surface == "kdialog" else "Choose Refuse"
    lead = f"{problem}. " if problem else ("That code did not match. " if retry else "")
    return "\n".join((request_view.render(view, aligned=False, width=88), "",
                      *([CHOICE_HINT] if choices else []),
                      lead + request_view.entry_line(factor_entry()),
                      request_view.refuse_line(refuse)))


def dialog_decision(view: dict, surface: str, *, runner=None, which=None,
                    timeout: int = 300, choices: bool = False) -> str:
    """Collect an owner decision without issuing a grant or returning the code.
    With `choices`, the owner may add how long after the code (CHOICE_HINT);
    a grant then comes back as "grant" (once) or "grant:<session|Nd>"."""
    import shutil
    import subprocess

    from .prompt import PromptCancelled, _ask_dialog

    runner = runner or subprocess.run
    which = which or shutil.which
    problem = ""
    for attempt in range(MAX_BAD_CODES):
        try:
            reply = _ask_dialog(surface, dialog_text(view, surface, retry=attempt > 0,
                                                     choices=choices, problem=problem),
                                view["title"], runner, timeout, which,
                                ok="Approve", cancel="Refuse")
        except PromptCancelled:
            return "cancelled"
        code, choice = split_code_reply(reply) if choices else (reply, "once")
        try:
            label, _ = parse_choice(choice)
        except RequestError as exc:
            problem = str(exc)      # a typo in the length is not a wrong code
            continue
        problem = ""
        if verify_code(code):
            return "grant" if label == "once" else f"grant:{label}"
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
    code, choice = split_code_reply(code)
    try:
        parse_choice(choice)
    except RequestError as exc:
        return {"error": f"{exc}; nothing approved", "request_id": req.id, "approved": False}
    try:
        valid = verify_code(code, source=CODE_FILE)
    except FactorError as exc:
        return _cannot_check(broker, req, "t3", exc)
    if valid:
        return _grant(broker, req, "t3", choice=choice)
    return _bad_code(broker, req, "t3")


def run_request(registry, broker, name: str, purpose: str = "", amount: str = "",
                merchant: str = "", surface: str = "auto", request_id: str = "",
                code_file: str = "", cli: bool = False, env=None, if_refused: str = "",
                links=(), strict: bool = False, action: str = "read",
                command: Sequence[str] = (), **dialog_kwargs) -> dict:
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
            return _not_done(req, already(req))
        if not code_file:
            return {"error": "code_file is required to complete a request "
                             "(the path the T3 Code card returned)"}
        return complete_with_code_file(broker, req, code_file)
    if code_file:
        return {"error": "code_file completes a request; pass request_id too"}
    if ref.approval != "required" and not command:
        return {"approved": True, "needed": False, "name": name,
                "note": f"{name} is not gated; no approval is needed"}
    try:
        req = create_request(name, purpose, amount, merchant, env=env, if_refused=if_refused,
                             links=links, strict=strict, ref=ref, action=action,
                             command=command)
    except RequestError as exc:
        return {"error": str(exc)}
    broker.audit.append("approval_request", ref.sm_name,
                        f"requested:{req.id} requester:{word(req.requester)}")
    from . import request_log

    view = request_log.view(req, registry, request_view.details_url(req.id))
    pending = {"approved": False, "pending": True, "request_id": req.id, "name": name,
               "summary": req.summary(), "view": view, "expires_in_seconds": REQUEST_TTL,
               "ask_human_to_run": human_instruction(req), "options": approval_options(req)}
    if req.command:
        pending["command"] = req.command
    if not req.if_refused:
        pending["improve"] = IF_REFUSED_HINT
    from . import human_review

    # Off by default; never raises, so the terminal path below always works.
    review = human_review.offer(broker, req)
    pending.update(review)
    try:
        surface = choose_surface(surface, env)
    except PromptError as exc:
        return {**pending, "warning": str(exc)}
    try:
        enrolled = factor_enrolled()
    except FactorError as exc:
        return _cannot_check(broker, req, surface, exc)
    if not enrolled:
        # The first approval is where the human learns the factor exists.
        pending["setup_authenticator"] = SETUP_AUTHENTICATOR
    if surface == "cli" or not enrolled:
        if surface not in ("auto", "cli"):
            pending["warning"] = ("no approval factor is enrolled, so only the human's own "
                                  "terminal can approve: they run `portunus approval enroll` "
                                  "once to approve from T3 Code or a dialog")
        pending["surface"] = "cli"
        return pending
    if surface == T3_SURFACE:
        return {**_t3_handoff(req, view, cli), **review}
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
    result = _ask_by_dialog(broker, req, view, surface, **dialog_kwargs)
    if result.get("pending"):
        result.update(review)
    return result
