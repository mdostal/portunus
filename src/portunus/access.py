"""Access requests for password-manager items (GH #291, PANT-2977): an agent
asks for an item it has not been granted, an external approver decides, and
every step lands in the audit chain.

    agent:    portunus access request bw-github --purpose "renew deploy key" \
                  --duration 30m
              -> a request recording requester, item, purpose and duration
                 (never a value), sent to the configured approver
    approver: granted (scope + expiry) | denied | escalated
    owner:    the human answers by dialog, T3 card or
              `portunus access decide <id> grant|deny` at their own terminal
              (refused inside an agent; needs the authenticator code once
              one is enrolled, the same factor `portunus approve` uses)
    then:     a read grant is a time-boxed approval of ONE item for ONE
              requester; a rotate grant lets that requester run
              `portunus access rotate <id>` once

The approver is a plugin (``Approver``: ``decide(request, context)``).
With nothing configured every request escalates to the owner. Configure one
in ``PORTUNUS_HOME/approver.json``:

    {"type": "owner"}
    {"type": "votum", "command": ["votum", "decide", "--json"], "timeout": 10}
    {"type": "python", "factory": "my_pkg.approvers:make", ...}

The Votum adapter runs a command (Votum's planned surface is a CLI; it has no
released API yet, so this contract is Portunus's side of it, documented in
docs/access-requests.md). It writes the request metadata as JSON on stdin and
reads a verdict as JSON on stdout. Anything else -- a missing binary, a
timeout, a non-zero exit, unreadable output -- is "approver unreachable",
which escalates to the owner and grants nothing: the request fails closed.

Whatever the approver says, some requests always go to the owner (the
floor, ``must_escalate``): a rotation, a financial item, and the first
request a requester ever makes. An approver can deny those, never grant
them on its own.

Nothing in this module reads a secret value except ``rotate``, which reads
none either: it generates the new value, hands it to the provider rotator
and the password manager, and drops it. No value appears in a request, a
decision, an audit line, an error or a return value.
"""
from __future__ import annotations

import importlib
import json
import os
import re
import secrets
import string
import subprocess
import time
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Callable, Dict, List, Mapping, Optional, Protocol

from . import approval, prompt, request_view
from . import origin as origin_mod
from .approval import agent_marker, requester_name
from .paths import home
from .plaintext import clean, word

DEFAULT_DURATION = 60 * 60          # a grant lasts an hour unless asked otherwise
MAX_DURATION = 24 * 60 * 60         # and never more than a day
ESCALATION_TTL = 24 * 60 * 60       # an unanswered escalation expires after this
TEXT_MAX = 200
ACTIONS = ("read", "rotate")
OUTCOMES = ("granted", "denied", "escalated")
# Items the floor always escalates: anything that moves money.
FINANCIAL_KINDS = ("card", "bank", "financial", "payment")
FINANCIAL_TAGS = ("financial", "payment", "bank", "billing")


class AccessError(RuntimeError):
    """A request could not be made, found or acted on. Never holds a value."""


class ApproverUnavailable(AccessError):
    """The approver could not be reached or answered nonsense. Fails closed."""


# --- records ----------------------------------------------------------------

@dataclass
class AccessRequest:
    id: str
    name: str
    sm_name: str
    requester: str
    marker: str
    purpose: str
    action: str = "read"
    duration_seconds: int = DEFAULT_DURATION
    created_at: int = 0
    # pending | granted | denied | escalated | expired | used
    status: str = "pending"
    approver: str = ""            # which plugin decided ("owner", "votum", ...)
    decided_by: str = ""          # who: the approver's name or the owner's user
    decided_at: int = 0
    reason: str = ""
    escalated: bool = False       # went to the owner at some point
    expires_at: int = 0           # grant expiry, or escalation expiry while waiting
    scope: str = ""               # "<action>:<item>:<requester>" once granted
    # What the owner is shown (GH #345).
    amount: str = ""
    merchant: str = ""
    if_refused: str = ""
    links: list = field(default_factory=list)
    origin: dict = field(default_factory=dict)
    item_hash: str = ""           # what the item looked like when this was asked

    def to_dict(self) -> dict:
        return asdict(self)

    def summary(self) -> str:
        verb = "rotate" if self.action == "rotate" else "read"
        return (f"{clean(self.requester, 60)} asks to {verb} {self.name} for {clean(self.purpose)} "
                f"({_human_duration(self.duration_seconds)})")


@dataclass
class Decision:
    outcome: str                  # granted | denied | escalated
    reason: str = ""
    ttl_seconds: Optional[int] = None
    decided_by: str = ""


def _human_duration(seconds: int) -> str:
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds >= size and seconds % size == 0:
            return f"{seconds // size}{unit}"
    return f"{seconds}s"


def parse_duration(text) -> int:
    """"90s", "30m", "2h", "1d" or plain seconds -> seconds, capped."""
    if isinstance(text, int):
        seconds = text
    else:
        m = re.fullmatch(r"\s*(\d+)\s*([smhd]?)\s*", str(text or ""))
        if not m:
            raise AccessError(f"duration {text!r} is not like 30m, 2h or 1d")
        seconds = int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
    if seconds <= 0:
        raise AccessError("duration must be positive")
    if seconds > MAX_DURATION:
        raise AccessError(f"duration is capped at {_human_duration(MAX_DURATION)}")
    return seconds


def _dir() -> Path:
    path = home() / "access-requests"
    path.mkdir(parents=True, exist_ok=True)
    try:
        path.chmod(0o700)
    except OSError:
        pass
    return path


def _write(req: AccessRequest) -> None:
    path = _dir() / f"{req.id}.json"
    tmp = path.with_suffix(f".{secrets.token_hex(4)}.tmp")
    tmp.write_text(json.dumps(req.to_dict()))
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def _clean(text: str, label: str) -> str:
    flat = clean(text, 10_000)
    if len(flat) > TEXT_MAX:
        raise AccessError(f"{label} is longer than {TEXT_MAX} characters")
    return flat


def load(request_id: str, now: Optional[float] = None) -> AccessRequest:
    if not re.fullmatch(r"[0-9a-f]{12}", request_id or ""):
        raise AccessError(f"no access request {request_id!r}")
    try:
        raw = json.loads((_dir() / f"{request_id}.json").read_text())
        known = {f.name for f in fields(AccessRequest)}
        req = AccessRequest(**{k: v for k, v in raw.items() if k in known})
    except (OSError, ValueError, TypeError, AttributeError):
        raise AccessError(f"no access request {request_id!r}")
    now = time.time() if now is None else now
    if req.status in ("granted", "escalated", "pending") and req.expires_at and now > req.expires_at:
        req.status = "expired"      # not saved: a reader must not overwrite an answer
    return req


def list_requests(now: Optional[float] = None, include_closed: bool = True) -> List[AccessRequest]:
    """Every request, newest first. Expiry is applied as it is read."""
    out = []
    for path in _dir().glob("*.json"):
        try:
            req = load(path.stem, now)
        except AccessError:
            continue
        if include_closed or req.status in ("pending", "escalated", "granted"):
            out.append(req)
    out.sort(key=lambda r: (r.created_at, r.id), reverse=True)
    return out


def _seen_requester(requester: str, exclude: str) -> bool:
    for path in _dir().glob("*.json"):
        if path.stem == exclude:
            continue
        try:
            if json.loads(path.read_text()).get("requester") == requester:
                return True
        except (OSError, ValueError):
            continue
    return False


# --- approvers --------------------------------------------------------------

class Approver(Protocol):
    name: str

    def decide(self, request: AccessRequest, context: dict) -> Decision:
        """Return a Decision. Raise ApproverUnavailable when it cannot decide."""


class OwnerApprover:
    """No external approver: every request goes to the owner."""

    name = "owner"

    def decide(self, request: AccessRequest, context: dict) -> Decision:
        return Decision("escalated", "no approver configured", decided_by="owner")


Runner = Callable[..., subprocess.CompletedProcess]

# Votum's verdicts (README: approved / rejected / tied / no-quorum / pending)
# mapped onto ours; anything undecided goes to the owner.
_VERDICTS = {
    "approved": "granted", "granted": "granted", "allow": "granted",
    "rejected": "denied", "denied": "denied", "deny": "denied",
    "tied": "escalated", "no-quorum": "escalated", "pending": "escalated",
    "escalated": "escalated", "escalate": "escalated",
}


class CommandApprover:
    """An approver behind a command: request metadata as JSON on stdin, a
    verdict as JSON on stdout (``{"verdict": "approved", "ttl_seconds": 900,
    "rationale": "..."}``). The Votum adapter is this with Votum's CLI."""

    def __init__(self, command: List[str], name: str = "votum", timeout: float = 10,
                 runner: Optional[Runner] = None):
        if not command or not all(isinstance(c, str) for c in command):
            raise AccessError(f"{name} approver needs a command (a list of strings)")
        self.command = list(command)
        self.name = name
        self.timeout = timeout
        self.runner = runner or subprocess.run

    def decide(self, request: AccessRequest, context: dict) -> Decision:
        # Links go out as {label, url}, the shape Votum reads.
        links = request_view.labelled_links(request.links)
        payload = {"kind": "portunus.access_request", "version": 1,
                   "request": {**request.to_dict(), "links": links}, "context": context}
        try:
            proc = self.runner(self.command, input=json.dumps(payload), capture_output=True,
                               text=True, timeout=self.timeout)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ApproverUnavailable(f"{self.name}: {type(exc).__name__}") from None
        if proc.returncode != 0:
            raise ApproverUnavailable(f"{self.name}: exit {proc.returncode}")
        try:
            data = json.loads(proc.stdout or "")
            verdict = str(data.get("verdict") or data.get("decision") or "").lower()
        except (ValueError, AttributeError):
            raise ApproverUnavailable(f"{self.name}: unreadable verdict") from None
        if verdict not in _VERDICTS:
            raise ApproverUnavailable(f"{self.name}: unknown verdict {verdict[:40]!r}")
        ttl = data.get("ttl_seconds")
        ttl = int(ttl) if isinstance(ttl, (int, float)) and ttl > 0 else None
        reason = _clean(str(data.get("rationale") or data.get("reason") or verdict)[:TEXT_MAX],
                        "rationale")
        return Decision(_VERDICTS[verdict], reason, ttl, decided_by=self.name)


def _config_path() -> Path:
    return home() / "approver.json"


def load_approver(config: Optional[dict] = None, runner: Optional[Runner] = None) -> Approver:
    """The configured approver; the owner when nothing is configured. A
    config that names an approver but is broken raises -- it never quietly
    falls back to something more permissive (the owner is not more
    permissive, but a typo should be seen, not absorbed)."""
    if config is None:
        try:
            config = json.loads(_config_path().read_text())
        except FileNotFoundError:
            return OwnerApprover()
        except (OSError, ValueError) as exc:
            raise AccessError(f"approver.json is unreadable: {type(exc).__name__}") from None
    kind = (config or {}).get("type", "owner")
    if kind == "owner":
        return OwnerApprover()
    if kind in ("votum", "command"):
        return CommandApprover(config.get("command") or [], name=config.get("name", kind),
                               timeout=float(config.get("timeout", 10)), runner=runner)
    if kind == "python":
        target = config.get("factory", "")
        module, _, attr = target.partition(":")
        if not module or not attr:
            raise AccessError("python approver needs factory: 'module:callable'")
        factory = getattr(importlib.import_module(module), attr)
        return factory(config)
    raise AccessError(f"unknown approver type {kind!r}")


# --- the floor --------------------------------------------------------------

def item_context(ref, first_time: bool) -> dict:
    """What the approver sees about the item: metadata only. Votum shows the
    owner `description`, `kind`, `provider`, `project`, `env`, `card` and `account`."""
    card = ref.card if isinstance(ref.card, dict) else {}
    return {
        "first_time_requester": first_time,
        "item": {"name": ref.name, "provider": ref.provider, "kind": ref.kind,
                 "backend": getattr(ref, "backend", ""), "project": ref.project,
                 "env": ref.env, "account": request_view.account_of(ref),
                 "tags": dict(ref.tags),
                 "card": {k: str(card[k]) for k in ("brand", "last4") if card.get(k)},
                 "description": ref.description},
    }


def must_escalate(req: AccessRequest, ref, first_time: bool) -> str:
    """Why this request may not be granted without the owner, or ""."""
    if req.action == "rotate":
        return "changes a credential"
    tags = {str(k).lower(): str(v).lower() for k, v in (ref.tags or {}).items()}
    if (ref.kind or "").lower() in FINANCIAL_KINDS or any(
            t in FINANCIAL_TAGS for t in (tags.get("category", ""), tags.get("type", ""))) \
            or tags.get("financial") in ("1", "true", "yes"):
        return "financial item"
    if first_time:
        return "first request from this requester"
    return ""


# --- the flow ---------------------------------------------------------------

def _audit(broker, action: str, req: AccessRequest, result: str) -> None:
    broker.audit.append(action, req.sm_name or req.name,
                        f"{result} request:{req.id} requester:{word(req.requester)} "
                        f"action:{req.action}")


def _view(req: AccessRequest) -> dict:
    out = req.to_dict()
    out["request_id"] = req.id
    return out


def _apply_grant(broker, req: AccessRequest, ttl: int, approver: str, decided_by: str,
                 reason: str, now: int) -> None:
    ttl = min(int(ttl), req.duration_seconds)
    req.status = "granted"
    req.approver = approver
    req.decided_by = decided_by
    req.decided_at = now
    req.reason = reason
    req.expires_at = now + ttl
    req.scope = f"{req.action}:{req.name}:{req.requester}"
    _write(req)     # before the grant, so a crash in between leaves nothing granted
    if req.action == "read":
        # The broker's gate does the enforcing: a wall-clock approval bound to
        # this requester, which expires on its own.
        broker.approve(req.name, ttl_seconds=ttl, approver=decided_by,
                       requester=req.requester, channel=f"access:{approver}",
                       request_id=req.id, action="read")
    _audit(broker, "access_decision", req,
           f"granted by:{word(decided_by)} via:{approver} ttl:{ttl}s")


def _apply_deny(broker, req: AccessRequest, approver: str, decided_by: str, reason: str,
                now: int) -> None:
    req.status = "denied"
    req.approver = approver
    req.decided_by = decided_by
    req.decided_at = now
    req.reason = reason
    req.expires_at = 0
    _write(req)
    _audit(broker, "access_decision", req, f"denied by:{word(decided_by)} via:{approver}")


def _apply_escalate(broker, req: AccessRequest, approver: str, reason: str, now: int) -> None:
    req.status = "escalated"
    req.escalated = True
    req.approver = approver
    req.reason = reason
    req.expires_at = now + ESCALATION_TTL
    _write(req)
    _audit(broker, "access_escalate", req,
           f"escalated via:{approver} why:{reason.replace(' ', '-')}")


def _settle(broker, request_id: str, outcome: str, *, approver: str, decided_by: str = "",
            reason: str = "", ttl: Optional[int] = None, shown: str = "", owner: bool = False,
            now: int, check: Optional[Callable[[AccessRequest], Optional[str]]] = None) -> AccessRequest:
    """The one place where a request is granted, denied or escalated. It is read
    again under the lock that approval.answer uses too, and an answer that was
    already given stands."""
    try:
        with approval.deciding():
            req = load(request_id, now)
            if req.status != "pending" and not (owner and req.status == "escalated"):
                raise approval.already(req)
            if check is not None:
                # PANT-4150: judged as read again, inside the lock. What it
                # returns says how the answer was proven (which passkey).
                proven = check(req)
                if proven:
                    approver = f"{approver}:{proven}"
            if owner:
                req.escalated = True
            if outcome == "granted":
                try:
                    approval.check_item(broker, req, shown)
                except approval.RequestError as exc:
                    _audit(broker, "access_decision", req, f"refused:{exc.reason} via:{approver}")
                    raise
                _apply_grant(broker, req, ttl or req.duration_seconds, approver, decided_by,
                             reason, now)
            elif outcome == "denied":
                _apply_deny(broker, req, approver, decided_by, reason, now)
            else:
                _apply_escalate(broker, req, approver, reason, now)
            return req
    except approval.RequestError as exc:
        raise AccessError(str(exc)) from None


def owner_instruction(req: AccessRequest) -> str:
    return request_view.command("access", "decide", req.id, "grant") + "   (or: deny)"


def submit(broker, name: str, purpose: str, duration=DEFAULT_DURATION, action: str = "read",
           approver: Optional[Approver] = None, env: Optional[Mapping[str, str]] = None,
           now: Optional[float] = None, *, amount: str = "", merchant: str = "",
           if_refused: str = "", links=(), strict: bool = False) -> dict:
    """File an access request and get it decided. Never returns a value."""
    now = int(time.time() if now is None else now)
    ref = broker.registry.get(name)
    if ref is None:
        return {"error": f"unknown reference: {name}"}
    if action not in ACTIONS:
        return {"error": f"action must be one of {', '.join(ACTIONS)}"}
    try:
        purpose = _clean(purpose, "purpose")
        if not purpose:
            raise AccessError("say what the access is for (--purpose)")
        seconds = parse_duration(duration)
        amount, merchant = _clean(amount, "amount"), _clean(merchant, "merchant")
        if_refused = _clean(if_refused, "if-refused")
        links = request_view.check_links(links)
    except (AccessError, request_view.LinkError) as exc:
        return {"error": str(exc)}
    if action == "read" and ref.approval != "required":
        return {"granted": True, "needed": False, "name": name,
                "note": f"{name} is not gated, so it resolves without a request. Gate it "
                        f"with `{request_view.command('gate', name)}` to put it behind requests."}
    problem = approval.explain_problem(purpose, if_refused, env, strict)
    if problem:
        return {"error": problem}
    try:
        approver = approver or load_approver()
    except AccessError as exc:
        return {"error": str(exc)}
    req = AccessRequest(
        id=secrets.token_hex(6), name=name, sm_name=ref.sm_name,
        requester=requester_name(env), marker=agent_marker(env), purpose=purpose,
        action=action, duration_seconds=seconds, created_at=now, amount=amount,
        merchant=merchant, if_refused=if_refused, links=links, origin=origin_mod.detect(env),
        item_hash=request_view.item_hash(ref),
    )
    first_time = not _seen_requester(req.requester, exclude=req.id)
    _write(req)
    _audit(broker, "access_request", req, f"requested duration:{seconds}s")

    try:
        decision = approver.decide(req, {**item_context(ref, first_time),
                                         "view": _request_view(broker, req)})
        if decision.outcome not in OUTCOMES:
            raise ApproverUnavailable(f"{approver.name}: unknown outcome")
    except ApproverUnavailable as exc:
        _audit(broker, "access_decision", req,
               f"approver-unreachable via:{approver.name} error:{str(exc)[:80].replace(' ', '-')}")
        decision = Decision("escalated", "approver unreachable", decided_by=approver.name)

    floor = must_escalate(req, ref, first_time)
    if decision.outcome == "granted" and floor:
        decision = Decision("escalated", f"owner must decide: {floor}",
                            decided_by=approver.name)

    try:
        req = _settle(broker, req.id, decision.outcome, approver=approver.name,
                      decided_by=decision.decided_by or approver.name, reason=decision.reason,
                      ttl=decision.ttl_seconds, now=now)
    except AccessError as exc:
        return {"error": str(exc), "request_id": req.id}

    if req.status == "escalated":
        return _prompt_owner(broker, req, env)
    return _result(req)


def _result(req: AccessRequest) -> dict:
    out = _view(req)
    out["summary"] = req.summary()
    if req.status == "granted" and req.action == "rotate":
        out["then"] = request_view.command("access", "rotate", req.id)
    return out


def _request_view(broker, req: AccessRequest, details_url: str = "") -> dict:
    from . import request_log

    return request_log.view(req, broker.registry, details_url)


def _answer(broker, req, granted, channel, shown=""):
    try:
        return _result(owner_decide(broker, req.id, "grant" if granted else "deny",
                                    factor=f"totp:{channel}", shown=shown))
    except AccessError as exc:
        return {"error": str(exc), "request_id": req.id}


def _audit_refused(broker, req, reason, channel):
    _audit(broker, "access_decision", req, f"refused:{reason} channel:{channel}")


def _prompt_owner(broker, req, env):
    view = _request_view(broker, req, request_view.details_url(req.id))
    shown = dict(_result(req), view=view)
    if not req.if_refused:
        shown["improve"] = approval.IF_REFUSED_HINT
    from . import human_review

    # Off by default; never raises, so the terminal still answers (PANT-4150).
    shown.update(human_review.offer(broker, req))
    fallback = dict(shown, surface="cli", ask_human_to_run=owner_instruction(req))
    surface = "cli"
    try:
        if not approval.factor_enrolled():
            return fallback
        surface = prompt.choose_surface("auto", env)
        if surface == "auto":
            surface = next((s for s in prompt.available_surfaces(env=env)
                            if s in prompt.DIALOG_SURFACES), "cli")
        if surface == prompt.T3_SURFACE:
            path = "<file path returned by the card>"
            return dict(shown, pending=True, surface=surface, card=approval.t3_card(view),
                then={"tool": "portunus_access_request",
                      "arguments": {"name": req.name, "request_id": req.id, "code_file": path},
                      "cli": ["portunus", "access", "request", req.name, "--request", req.id,
                              "--code-file", path]},
                note="Pass the returned file path to the follow-up command without reading it.",
                ask_human_to_run=owner_instruction(req))
        if surface in prompt.DIALOG_SURFACES:
            decision = approval.dialog_decision(view, surface)
            if decision == "bad-code":
                _audit_refused(broker, req, "bad-code", f"dialog:{surface}")
            return _answer(broker, req, decision == "grant", f"dialog:{surface}",
                           view["item_hash"])
    except approval.FactorError as exc:
        _audit_refused(broker, req, exc.reason,
                       f"dialog:{surface}" if surface in prompt.DIALOG_SURFACES else surface)
        fallback["warning"] = str(exc)
    except prompt.PromptError:
        fallback["warning"] = "Owner prompt unavailable. Use the terminal."
    return fallback


def complete_card(broker, name: str, request_id: str, code_file: str) -> dict:
    """Finish only the calling requester's outstanding escalation."""
    try:
        req = load(request_id)
    except AccessError as exc:
        return {"error": str(exc)}
    try:
        if (req.status != "escalated" or req.name != name
                or req.requester != requester_name()):
            return {"error": "no matching escalation"}
        code = prompt.read_value_file(code_file).strip()
        try:
            os.unlink(code_file)
        except OSError:
            pass
        valid = approval.verify_code(code, source=approval.CODE_FILE)
    except approval.FactorError as exc:
        _audit_refused(broker, req, exc.reason, "t3")
        return {"error": str(exc), "request_id": req.id}
    except prompt.PromptError:
        return {"error": "could not verify the owner code", "request_id": req.id}
    if not valid:
        _audit_refused(broker, req, "bad-code", "t3")
    return _answer(broker, req, valid, "t3")


def owner_decide(broker, request_id: str, outcome: str, owner: str = "",
                 ttl: Optional[int] = None, factor: str = "",
                 now: Optional[float] = None, shown: str = "",
                 check: Optional[Callable[[AccessRequest], Optional[str]]] = None) -> AccessRequest:
    """The owner's answer to an escalated (or still pending) request. The
    caller has already refused agents and checked the factor. `shown` is the
    item_hash of the view the owner answered."""
    if outcome not in ("grant", "deny"):
        raise AccessError("decide with grant or deny")
    owner = owner or clean(os.environ.get("USER"), 60) or "unknown"
    result = "granted" if outcome == "grant" else "denied"
    return _settle(broker, request_id, result, approver="owner" + (f":{factor}" if factor else ""),
                   decided_by=owner, reason=f"owner {result}", ttl=ttl, shown=shown, owner=True,
                   now=int(time.time() if now is None else now), check=check)


# --- rotation ---------------------------------------------------------------

# provider -> rotator(ref, new_value) that changes the credential at the
# provider itself. Without one Portunus refuses to rotate: changing only the
# stored copy would lock the owner out of the account.
SiteRotator = Callable[[object, str], None]
SITE_ROTATORS: Dict[str, SiteRotator] = {}

PASSWORD_ALPHABET = string.ascii_letters + string.digits + "!#%+-.:=?@_~"


def generate_password(length: int = 32) -> str:
    while True:
        value = "".join(secrets.choice(PASSWORD_ALPHABET) for _ in range(length))
        if (any(c.islower() for c in value) and any(c.isupper() for c in value)
                and any(c.isdigit() for c in value) and any(not c.isalnum() for c in value)):
            return value


def _bitwarden_item(ref):
    from . import bitwarden

    if not (ref.sm_name or "").startswith(bitwarden.SM_PREFIX):
        raise AccessError(f"{ref.name} is not a Bitwarden item; no password-manager write-back")
    return bitwarden.parse_sm_name(ref.sm_name)


def _default_writeback(ref, new_value: str) -> None:
    from . import bitwarden

    item_id, fld = _bitwarden_item(ref)
    bitwarden.set_field(item_id, fld, new_value)


def _default_revert(ref) -> None:
    from . import bitwarden

    item_id, fld = _bitwarden_item(ref)
    bitwarden.restore_previous_password(item_id, fld)


def rotate(broker, request_id: str, env: Optional[Mapping[str, str]] = None,
           rotators: Optional[Mapping[str, SiteRotator]] = None,
           writeback: Optional[Callable[[object, str], None]] = None,
           revert: Optional[Callable[[object], None]] = None,
           now: Optional[float] = None) -> dict:
    """Use a granted rotate request, once: write a new value to the password
    manager (the old one stays in its password history), then change it at
    the provider. If the provider refuses, the password-manager entry is put
    back, so the stored value always matches the live one or the owner is
    told exactly which step to fix."""
    now = int(time.time() if now is None else now)
    try:
        req = load(request_id, now)
    except AccessError as exc:
        return {"error": str(exc)}
    who = requester_name(env)
    if req.action != "rotate":
        return {"error": f"request {req.id} is for {req.action}, not rotate"}
    if req.status != "granted":
        return {"error": f"request {req.id} is {req.status}; nothing to rotate",
                "status": req.status}
    if req.requester != who:
        _audit(broker, "access_rotate", req, f"refused:not-requester caller:{word(who)}")
        return {"error": f"request {req.id} was granted to {req.requester}, not {who}"}
    ref = broker.registry.get(req.name)
    if ref is None:
        return {"error": f"unknown reference: {req.name}"}
    from . import bitwarden

    if ref.sm_name != req.sm_name or req.item_hash not in ("", request_view.item_hash(ref)):
        return {"error": "the registered item changed; request access again",
                "request_id": req.id}
    if ref.sm_name.startswith(bitwarden.SM_PREFIX):
        try:
            _, field = _bitwarden_item(ref)
        except bitwarden.BitwardenError:
            return {"error": "invalid Bitwarden item"}
        if field != "password":
            _audit(broker, "access_rotate", req, "refused:no-password-history")
            return {"error": "only the Bitwarden password field supports rollback",
                    "request_id": req.id}
    rotators = SITE_ROTATORS if rotators is None else rotators
    site = rotators.get(ref.provider or "")
    if site is None:
        _audit(broker, "access_rotate", req, f"refused:no-provider-rotator provider:{ref.provider}")
        return {"error": f"no provider rotation for {ref.provider or 'this item'}; Portunus "
                         "will not change only the stored copy (that would lock the owner "
                         "out). The owner rotates it by hand.", "request_id": req.id}
    # Claim the grant before touching anything, so it cannot be used twice.
    try:
        with approval.deciding():
            req = load(request_id, now)
            if req.status != "granted":
                raise approval.already(req)
            req.status = "used"
            _write(req)
    except approval.RequestError as exc:
        return {"error": str(exc), "request_id": req.id}
    new_value = generate_password()
    try:
        (writeback or _default_writeback)(ref, new_value)
    except Exception as exc:  # noqa: BLE001 -- the message must not carry the value
        _audit(broker, "access_rotate", req, f"failed:writeback error:{type(exc).__name__}")
        return {"error": f"writing to the password manager failed ({type(exc).__name__}); "
                         "nothing changed at the provider", "request_id": req.id}
    try:
        site(ref, new_value)
    except Exception as exc:  # noqa: BLE001
        try:
            (revert or _default_revert)(ref)
            reverted = "yes"
        except Exception:  # noqa: BLE001
            reverted = "no"
        _audit(broker, "access_rotate", req,
               f"failed:provider error:{type(exc).__name__} writeback-reverted:{reverted}")
        msg = f"provider rotation failed ({type(exc).__name__}); "
        msg += ("the password manager was put back" if reverted == "yes" else
                "putting the password manager back ALSO failed: the previous password is "
                "in the item's password history")
        return {"error": msg, "request_id": req.id, "writeback_reverted": reverted == "yes"}
    _audit(broker, "access_rotate", req, "rotated writeback:ok")
    return {"rotated": True, "request_id": req.id, "name": req.name}
