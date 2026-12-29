"""Approve Portunus requests in Human Review, with a passkey (PANT-4150, GH #360).

Off by default. Once a person switches it on (`portunus review config`, at
their own terminal or with a passkey), a request that waits for the owner --
`request-approval`, or an `access request` that the approver plugin escalated
-- is also offered to Human Review. The agent is told it is waiting for the
owner, with a link to the page.

Human Review pulls, the same way it pulls from Votum, but through this CLI
instead of a socket: Portunus listens on no port and holds no Human Review
token.

    portunus review list --json            the requests waiting there
    portunus review get <requestHash>      the exact request document
    portunus passkey challenge ...         (existing) a challenge for one answer
    portunus review decide < decision      the signed answer

**Portunus checks the signature itself.** Human Review saying "approved" is
never enough: `decide` reads the request again under the lock every answer
takes, rebuilds its document, and only accepts a passkey assertion made by a
configured approver over exactly

    payloadHash = sha256(canonical_json({requestHash, choice, reason?, person}))

where requestHash = sha256(canonical_json(document)). The document holds the
request id, the item, the requester, the scope and the deadline, so a change
to any of them changes the hash and the answer is refused. The challenge is
used up before anything is judged, so an answer can't be replayed.

The passkeys are the ones in this Portunus home (`portunus passkey`), which
is also the home that holds the secret: Human Review's verifier command must
run with the same PORTUNUS_HOME, or every challenge is unknown and refused.

What this does not protect against: anything that runs as the same OS user
can edit this home's files (the settings, the requests, the passkeys). See
docs/human-review-approvals.md.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from contextlib import contextmanager
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from . import approval, passkey, request_view
from .atomicio import atomic_write
from .filelock import LockTimeout, flock_path
from .paths import home
from .plaintext import clean, word

CONFIG_NAME = "human-review.json"
STATE_NAME = "human-review-offers.json"
LOCK_NAME = "human-review.lock"
REQUEST_FORMAT = "portunus.human-request/1"
DECISION_FORMAT = "portunus.human-decision/1"
SETUP_PURPOSE = "portunus.human-review-setup/1"
CHANNEL = "human-review"
CHOICES = ("approve", "reject")

DEFAULT_ANSWER_MINUTES = 60     # long enough to find the phone, unlock it and read
MIN_ANSWER_MINUTES = 5
MAX_ANSWER_MINUTES = 24 * 60
MAX_APPROVERS = 10
MAX_NAMES = 200

# The most powerful items stay terminal-only unless the owner lifts that for
# one named item (`review config --allow-powerful NAME`). Approving one of
# these from a phone is the one answer that hands over the whole machine or
# every other account, and a phone is the device most likely to be lost,
# shoulder-surfed or approved by reflex. The terminal costs a walk to the desk.
POWERFUL_KINDS = re.compile(
    r"^(?:system|sudo|root|admin|master|os|login[_ -]?keychain|keychain|disk|"
    r"full[_ -]?disk|vault|recovery)[_ -]?(?:password|pass|key|code|codes|passphrase)?$|"
    r"^recovery[_ -]?codes?$", re.I)
POWERFUL_TAGS = ("system_password", "master_password", "root")


class ReviewError(RuntimeError):
    """A refusal: a stable `reason` word and a message that is safe to show."""

    def __init__(self, reason: str, message: str):
        super().__init__(message)
        self.reason = reason


def _now() -> float:
    """Wall clock, a seam so tests can pin it."""
    return time.time()


# --- settings -----------------------------------------------------------------

_DEFAULTS: Dict[str, Any] = {"enabled": False, "url": "", "approvers": [],
                             "answer_minutes": DEFAULT_ANSWER_MINUTES,
                             "terminal_only": [], "allow_powerful": []}


def load_config() -> dict:
    """The settings, or the defaults (off) when there is no file. A damaged
    file is an error, never "off" read as "on" or the other way round."""
    path = home() / CONFIG_NAME
    try:
        raw = json.loads(path.read_text())
    except FileNotFoundError:
        return dict(_DEFAULTS)
    except (OSError, ValueError):
        raise ReviewError("bad_config", f"{path} cannot be read; fix it with "
                                        "`portunus review config` at your terminal") from None
    if not isinstance(raw, dict):
        raise ReviewError("bad_config", f"{path} is not a JSON object")
    config = {**_DEFAULTS, **{k: raw[k] for k in _DEFAULTS if k in raw}}
    try:
        return check_config(config)
    except ReviewError as exc:
        raise ReviewError("bad_config", f"{path}: {exc}") from None


def check_config(config: dict) -> dict:
    """Refuse settings that could not work, so a mistake never reads as "on"."""
    if not isinstance(config.get("enabled"), bool):
        raise ReviewError("bad_config", "enabled must be true or false")
    for key in ("approvers", "terminal_only", "allow_powerful"):
        value = config.get(key)
        if (not isinstance(value, list) or len(value) > MAX_NAMES
                or not all(isinstance(v, str) and v for v in value)):
            raise ReviewError("bad_config", f"{key} must be a list of names")
    if len(config["approvers"]) > MAX_APPROVERS:
        raise ReviewError("bad_config", f"at most {MAX_APPROVERS} approvers")
    if not all(passkey._is_person(p) for p in config["approvers"]):
        raise ReviewError("bad_config", "an approver name has hidden or doubled characters")
    minutes = config.get("answer_minutes")
    if (not isinstance(minutes, int) or isinstance(minutes, bool)
            or not MIN_ANSWER_MINUTES <= minutes <= MAX_ANSWER_MINUTES):
        raise ReviewError("bad_config", f"answer_minutes must be {MIN_ANSWER_MINUTES} to "
                                        f"{MAX_ANSWER_MINUTES}")
    url = config.get("url")
    if not isinstance(url, str):
        raise ReviewError("bad_config", "url must be text")
    if url:
        config["url"] = check_url(url)
    if config["enabled"]:
        if not config["url"]:
            raise ReviewError("bad_config", "set the Human Review address (--url) first")
        if not config["approvers"]:
            raise ReviewError("bad_config", "name who may approve (--approver) first")
    return config


def check_url(url: str) -> str:
    """The page's origin: https, or http on this machine only."""
    parts = urlsplit(url.strip())
    local = parts.hostname in ("localhost", "127.0.0.1", "::1")
    if (parts.scheme not in ("https", "http") or (parts.scheme == "http" and not local)
            or not parts.hostname or parts.username or parts.password
            or parts.query or parts.fragment or parts.path not in ("", "/")):
        raise ReviewError("bad_url", "the address must be the page's origin, like "
                                     "https://review.example.com (http only on localhost)")
    return f"{parts.scheme}://{parts.netloc}"


def config_change(config: dict, *, enable: Optional[bool] = None, url: Optional[str] = None,
                  add_approvers=(), remove_approvers=(), answer_minutes: Optional[int] = None,
                  terminal_only=(), not_terminal_only=(), allow_powerful=(),
                  disallow_powerful=()) -> dict:
    """The settings after a change, checked. Nothing is saved."""
    new = json.loads(json.dumps(config))
    if enable is not None:
        new["enabled"] = enable
    if url is not None:
        new["url"] = check_url(url) if url else ""
    for key, add, drop in (("approvers", add_approvers, remove_approvers),
                           ("terminal_only", terminal_only, not_terminal_only),
                           ("allow_powerful", allow_powerful, disallow_powerful)):
        items = [v for v in new[key] if v not in set(drop)]
        items += [v for v in add if v not in items]
        new[key] = items
    if answer_minutes is not None:
        new["answer_minutes"] = answer_minutes
    check_config(new)
    if new["enabled"] and new["url"]:
        origins = passkey.load_config().origins if _passkeys_configured() else ()
        if new["url"] not in origins:
            raise ReviewError("origin_mismatch", f"{new['url']} is not one of the passkey "
                              "origins in passkey-config.json, so no passkey made on that "
                              "page could be checked here")
    return new


def _passkeys_configured() -> bool:
    try:
        passkey.load_config()
        return True
    except passkey.PasskeyError:
        return False


def setup_hash(config: dict) -> str:
    """What an approver's passkey signs to allow exactly these settings."""
    body = {k: config[k] for k in _DEFAULTS}
    return hashlib.sha256(passkey.canonical_json(
        {"purpose": SETUP_PURPOSE, "settings": body})).hexdigest()


def check_setup_passkey(audit, request: Any, new: dict) -> str:
    """Allow a settings change by the passkey of an approver of the CURRENT
    settings, signed for exactly the new settings. Returns who signed."""
    current = load_config()
    if not isinstance(request, dict):
        raise ReviewError("needs_person", "a passkey proof (votum.verify/1) must come on stdin")
    if not current["approvers"] or request.get("person") not in current["approvers"]:
        raise ReviewError("needs_person", "only the passkey of an approver already named at "
                                          "the terminal can change these settings")
    if request.get("payloadHash") != setup_hash(new):
        raise ReviewError("needs_person", "that passkey proof was made for other settings; get "
                                          "the hash from `portunus review config ... --hash`")
    verdict = passkey.verify(audit, json.dumps(request))
    if verdict.get("verified") is not True:
        raise ReviewError("needs_person", "the passkey check said no")
    return request["person"]


def save_config(audit, config: dict, by: str) -> None:
    atomic_write(home() / CONFIG_NAME, json.dumps(config, indent=2) + "\n", mode=0o600)
    audit.append("review_config", "human-review",
                 f"changed by:{word(by)} enabled:{str(config['enabled']).lower()} "
                 f"approvers:{len(config['approvers'])} answer:{config['answer_minutes']}m "
                 f"settings:{setup_hash(config)[:16]}")


# --- which items may be answered there ----------------------------------------

def powerful(ref) -> bool:
    tags = ref.tags if isinstance(getattr(ref, "tags", None), dict) else {}
    kinds = [str(getattr(ref, "secret_type", "") or ""), str(getattr(ref, "kind", "") or "")]
    return (any(k and POWERFUL_KINDS.fullmatch(k.strip()) for k in kinds)
            or any(tags.get(t) for t in POWERFUL_TAGS))


def terminal_only(ref, config: dict, action: str = "read") -> str:
    """Why this request must be answered at the terminal, or "" if Human
    Review may answer it too."""
    tags = ref.tags if isinstance(getattr(ref, "tags", None), dict) else {}
    if action == "rotate":
        return "a rotation replaces the credential, so it is approved at the terminal"
    if ref.name in config["terminal_only"] or str(tags.get("approval_channel", "")) == "terminal" \
            or tags.get("terminal_only"):
        return "the owner keeps this item terminal-only"
    if powerful(ref) and ref.name not in config["allow_powerful"]:
        return "this is one of the most powerful items, which stay terminal-only by default"
    return ""


# --- offers: what Human Review may list ---------------------------------------

@contextmanager
def _locked():
    try:
        with flock_path(home() / LOCK_NAME):
            yield
    except LockTimeout:
        raise ReviewError("busy", "another Human Review step is running; try again") from None


def _load_state() -> dict:
    try:
        raw = json.loads((home() / STATE_NAME).read_text())
    except FileNotFoundError:
        return {"offers": {}}
    except (OSError, ValueError):
        raise ReviewError("bad_state", "the Human Review offers file cannot be read") from None
    if not isinstance(raw, dict) or not isinstance(raw.get("offers"), dict):
        raise ReviewError("bad_state", "the Human Review offers file is damaged")
    return raw


def _save_state(state: dict) -> None:
    atomic_write(home() / STATE_NAME, json.dumps(state, indent=2) + "\n", mode=0o600)


def _kind(req) -> str:
    return "approval" if isinstance(req, approval.ApprovalRequest) else "access"


def _load(kind: str, request_id: str, now: Optional[float] = None):
    from . import access

    try:
        return (approval.load_request(request_id, now) if kind == "approval"
                else access.load(request_id, now))
    except (approval.RequestError, access.AccessError):
        return None


def _waiting(req) -> bool:
    return req is not None and req.status in request_view.WAITING


def document(req, ref, offer: dict) -> dict:
    """The exact request Human Review shows and the passkey answer is bound
    to. Metadata only: never a value. Every field is part of the hash."""
    item = {k: v for k, v in request_view._item(ref).items() if k != "sites"}
    is_approval = offer["kind"] == "approval"
    action = getattr(req, "action", "read")
    seconds = approval.WINDOW_SECONDS if is_approval else int(req.duration_seconds)
    scope = {"action": action, "once": is_approval,
             "access": request_view._access(action, seconds, is_approval),
             "seconds": seconds, "startsWhen": "approved",
             "command": clean(getattr(req, "command", ""), 300)}
    origin = req.origin if isinstance(getattr(req, "origin", None), dict) else {}
    return {
        "format": REQUEST_FORMAT,
        "requestId": req.id, "kind": offer["kind"],
        "question": request_view._question(request_view._item(ref), action),
        "item": item, "itemHash": req.item_hash or request_view.item_hash(ref),
        "reason": clean(req.purpose), "ifRefused": clean(req.if_refused),
        "requester": {"name": clean(req.requester, 60) or "unknown", "verified": False,
                      "note": "the name the agent gave; Portunus cannot verify it",
                      "program": clean(origin.get("program"), 160),
                      "agent": clean(origin.get("agent"), 160)},
        "amount": clean(req.amount, 40), "merchant": clean(req.merchant, 80),
        "scope": scope,
        "links": [dict(x) for x in request_view.labelled_links(req.links)],
        "approvers": list(offer["approvers"]),
        "vault": request_view.test_vault(),
        "createdAt": int(req.created_at), "expiresAt": int(offer["expires_at"]),
        "terminal": request_view.command("requests", "show", req.id),
    }


def request_hash(doc: dict) -> str:
    return hashlib.sha256(passkey.canonical_json(doc)).hexdigest()


def page_url(config: dict, requestHash: str) -> str:
    return f"{config['url']}/portunus/{requestHash}"


def offer(broker, req) -> dict:
    """Offer a request that waits for the owner to Human Review too. Returns
    what to tell the agent; {} when Human Review is off. Never raises: if
    anything here fails, the terminal still answers, and the agent is told so."""
    try:
        config = load_config()
        if not config["enabled"]:
            return {}
        ref = broker.registry.get(req.name)
        if ref is None:
            return {}
        why = terminal_only(ref, config, getattr(req, "action", "read"))
        if why:
            return {"human_review": {"offered": False, "why": why}}
        now = int(_now())
        deadline = now + config["answer_minutes"] * 60
        kind = _kind(req)
        with approval.deciding():
            fresh = _load(kind, req.id)
            if not _waiting(fresh):
                return {}
            if kind == "approval" and fresh.expires_at < deadline:
                # The phone gets the time it needs; the window to use the
                # approval still starts only when it is given.
                fresh.expires_at = deadline
                approval._write(fresh)
            elif kind == "access" and fresh.expires_at and fresh.expires_at < deadline:
                deadline = fresh.expires_at
            entry = {"kind": kind, "offered_at": now, "expires_at": deadline,
                     "approvers": list(config["approvers"])}
            doc = document(fresh, ref, entry)
            entry["hash"] = request_hash(doc)
            with _locked():
                state = _load_state()
                _drop_closed(state)
                state["offers"][req.id] = entry
                _save_state(state)
        broker.audit.append("review_offer", ref.sm_name or ref.name,
                            f"offered request:{req.id} hash:{entry['hash'][:16]} "
                            f"until:{deadline}")
        url = page_url(config, entry["hash"])
        return {"human_review": {"offered": True, "url": url, "request_hash": entry["hash"],
                                 "answer_by": deadline},
                "waiting_for": "the owner",
                "message": f"Waiting for the owner. They can answer in Human Review ({url}) "
                           "with a passkey, or at their terminal."}
    except Exception as exc:    # an offer that failed must never stop the terminal path
        reason = exc.reason if isinstance(exc, (ReviewError, approval.RequestError)) else "error"
        return {"human_review": {"offered": False,
                                 "why": f"could not offer it to Human Review ({reason}); "
                                        "the terminal still works"}}


def _drop_closed(state: dict) -> None:
    now = _now()
    for rid, entry in list(state["offers"].items()):
        req = _load(entry.get("kind", ""), rid)
        if not _waiting(req) or now >= entry.get("expires_at", 0):
            del state["offers"][rid]


def listing() -> dict:
    """What Human Review shows as waiting. A request answered anywhere else,
    or past its deadline, is gone from here, which closes it there."""
    config = load_config()
    if not config["enabled"]:
        return {"requests": [], "enabled": False}
    with _locked():
        state = _load_state()
        before = len(state["offers"])
        _drop_closed(state)
        if len(state["offers"]) != before:
            _save_state(state)
    out = []
    for rid, entry in sorted(state["offers"].items(), key=lambda kv: kv[1]["offered_at"]):
        req = _load(entry["kind"], rid)
        out.append({"requestHash": entry["hash"], "requestId": rid, "kind": entry["kind"],
                    "title": f"{clean(req.requester, 60)} asks for {clean(req.name, 80)}",
                    "approvers": entry["approvers"], "createdAt": int(req.created_at),
                    "expiresAt": entry["expires_at"], "url": page_url(config, entry["hash"])})
    return {"requests": out, "enabled": True}


def _find(request_hash_: str):
    state = _load_state()
    for rid, entry in state["offers"].items():
        if entry.get("hash") == request_hash_:
            return rid, entry
    return None, None


def get(broker, request_hash_: str) -> dict:
    if not passkey._is_hash(request_hash_):
        raise ReviewError("malformed_request", "requestHash must be 64 lowercase hex characters")
    if not load_config()["enabled"]:
        raise ReviewError("off", "Human Review approvals are off")
    rid, entry = _find(request_hash_)
    req = _load(entry["kind"], rid) if rid else None
    if not _waiting(req) or _now() >= entry["expires_at"]:
        raise ReviewError("not_waiting", "Portunus no longer waits for this answer")
    ref = broker.registry.get(req.name)
    doc = document(req, ref, entry) if ref else None
    if doc is None or request_hash(doc) != request_hash_:
        raise ReviewError("request_changed", "this request changed after it was offered; it "
                                             "can only be answered at the terminal")
    return {"requestHash": request_hash_, "request": doc}


# --- the answer ---------------------------------------------------------------

_DECISION_KEYS = {"format", "requestHash", "choice", "person", "proof"}
_DECISION_OPTIONAL = {"reason", "decidedAt"}


def decide(broker, text: str) -> dict:
    """Human Review's signed answer, `portunus.human-decision/1`, on stdin.
    Accepted only with a passkey assertion this home checks itself. Never
    raises on bad input; every outcome is audited."""
    seen: Dict[str, str] = {}
    try:
        result = _decide(broker, text, seen)
        broker.audit.append("review_decide", seen.get("target", "-"),
                            f"ok choice:{result['choice']} by:{word(result['person'])} "
                            f"passkey:{result['credentialId']} channel:{CHANNEL} "
                            f"request:{result['requestId']}")
        return result
    except ReviewError as exc:
        reason, message = exc.reason, str(exc)
    except Exception:
        reason, message = "internal_error", "unexpected error; nothing was approved"
    try:
        broker.audit.append("review_decide", seen.get("target", "-"),
                            f"refused:{reason} channel:{CHANNEL}"
                            + (f" request:{seen['request']}" if seen.get("request") else ""))
    except Exception:
        pass
    return {"accepted": False, "reason": reason, "message": message}


def _decide(broker, text: str, seen: Dict[str, str]) -> dict:
    from . import access

    try:
        body = passkey.parse_object(text)
    except (ValueError, passkey.PasskeyError):
        raise ReviewError("malformed_decision", f"expected one {DECISION_FORMAT} object") from None
    keys = set(body)
    if (not _DECISION_KEYS <= keys or keys - _DECISION_KEYS - _DECISION_OPTIONAL
            or body["format"] != DECISION_FORMAT or not passkey._is_hash(body["requestHash"])
            or body["choice"] not in CHOICES or not passkey._is_person(body["person"])
            or not isinstance(body["proof"], dict)
            or ("reason" in body and not (isinstance(body["reason"], str)
                                          and len(body["reason"]) <= 2000))):
        raise ReviewError("malformed_decision", f"expected one {DECISION_FORMAT} object")
    config = load_config()
    if not config["enabled"]:
        raise ReviewError("off", "Human Review approvals are off; nothing was approved")
    with _locked():
        rid, entry = _find(body["requestHash"])
    if not rid:
        raise ReviewError("unknown_request", "Portunus did not offer that request, or no "
                                             "longer waits for it")
    seen["request"] = rid
    person, choice = body["person"], body["choice"]
    reason = body.get("reason")
    verdict: Dict[str, Any] = {}
    refusal: List[ReviewError] = []

    def judge(req) -> str:
        """Inside the lock every answer takes, on the request as read again."""
        def stop(error: ReviewError):
            refusal.append(error)
            raise approval.RequestError(str(error), req.status, error.reason)

        ref = broker.registry.get(req.name)
        seen["target"] = (ref.sm_name or ref.name) if ref else clean(req.name, 80)
        current = load_config()
        if not current["enabled"]:
            stop(ReviewError("off", "Human Review approvals are off; nothing was approved"))
        if person not in current["approvers"] or person not in entry["approvers"]:
            stop(ReviewError("unknown_approver", "that person may not approve this here"))
        if _now() >= entry["expires_at"]:
            stop(ReviewError("late", "the time to answer is over; ask the agent to ask again"))
        if ref is None or terminal_only(ref, current, getattr(req, "action", "read")):
            stop(ReviewError("terminal_only", "this request can only be answered at the "
                                              "terminal"))
        if request_hash(document(req, ref, entry)) != body["requestHash"]:
            stop(ReviewError("request_changed", "the request changed after it was shown; "
                                                "nothing was approved"))
        out = passkey.verify(broker.audit, json.dumps({
            "format": passkey.VERIFY_FORMAT, "person": person, "proof": body["proof"],
            "payloadHash": passkey.payload_hash(body["requestHash"], choice, reason, person)}))
        if out.get("verified") is not True:
            stop(ReviewError(out.get("reason") or "bad_proof",
                             "the passkey answer did not check out: "
                             + str(out.get("message") or "refused")))
        verdict.update(out)
        return str(out["credentialId"]) if entry["kind"] == "access" else \
            f"passkey:{out['credentialId']}"

    status = "approved" if choice == "approve" else "denied"
    try:
        if entry["kind"] == "approval":
            # The identity is checked by the passkey, not by the agent marker.
            req = approval.answer(broker, rid, status, person, CHANNEL,
                                  factor="passkey",
                                  why=f"refused-in-{CHANNEL}", check=judge)
        else:
            req = access.owner_decide(broker, rid, "grant" if choice == "approve" else "deny",
                                      owner=person, factor=f"{CHANNEL}:passkey",
                                      shown="", check=judge)
    except (approval.RequestError, access.AccessError) as exc:
        if refusal:
            raise refusal[0] from None
        status_ = getattr(exc, "status", "")
        late = status_ == "expired" or "expired" in str(exc)
        raise ReviewError("late" if late else "not_waiting",
                          "Portunus no longer waits for this answer: "
                          + clean(str(exc), 200)) from None
    with _locked():
        state = _load_state()
        state["offers"].pop(rid, None)
        _save_state(state)
    return {"accepted": True, "choice": choice, "requestId": rid, "status": req.status,
            "person": person, "credentialId": verdict["credentialId"], "channel": CHANNEL,
            "kind": entry["kind"]}
