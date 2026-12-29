"""Approval proofs: prove who answered in a chat, a text or a call.

A passkey (passkey.py) proves that a person approved one exact payload, but it
needs a browser. A channel (a chat bot, a phone agent, a mobile app) that
carries a Human Review question needs the same guarantee from other methods:

    channel:       portunus proof ask      (master pass: which parts to ask for)
    channel:       portunus proof issue    (stdin: the challenge payload + what the person entered)
    Human Review:  portunus proof verify --json   (stdin: human-review.proof-verify/1)
    any caller:    portunus proof methods --json  (which methods exist, how strong, which are on)
    owner:         portunus proof enroll / remove / config   (own terminal or own passkey)
    anyone:        portunus proof off --method M   (after a leak: off, and forgotten, everywhere)

Methods are adapters, each with a strength:

    totp           code from an authenticator app                         strength 1
    hardware-code  code from a hardware token (HOTP counter or TOTP)      strength 2
    key-pair       signature by a key the person holds (Ed25519/ECDSA/RSA) strength 3
    passkey        WebAuthn in a browser: `portunus passkey`, not here    strength 3
    master-pass    master pass in three parts, said on a call (PANT-3806)  strength 1,
                   off until an independent security review (master_pass.py)

The owner turns methods on, and may ask for several together (``together``).
A proof is bound to one payload: Portunus recomputes payloadHash from the
payload the channel hands over (Human Review's canonical JSON), so the answer
can name the request hash, choice, person, channel and expiry. One payload gets
one proof, and a proof is checked once, within its expiry.

What the person entered travels on stdin only. It is never in an argument
list, an answer, an error or the audit chain. Seeds live in an encrypted vault
file; the state file holds public keys, counters, open proofs and failure
counts, nothing that lets a reader approve.

Wrong answers count per person across every method and channel here, and each
one past FREE_TRIES makes the person wait longer. Three wrong answers to one
challenge end it, and the owner's alert command (``notify``) is told. Passkeys are a separate
module that never reads this count, so an attacker on a channel cannot lock
the owner out of the passkey on the page.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import subprocess
import time
from contextlib import contextmanager
from typing import Any, Callable, Dict, List, Optional, Tuple

from .atomicio import atomic_write
from .audit import AuditChain
from .filelock import LockTimeout, flock_path
from . import master_pass as mp
from .passkey import (CHOICES, MAX_INPUT, canonical_json, _is_hash, _is_id, _is_person,
                      _is_text, _unb64)
from .paths import home

STATE_NAME = "proofs.json"
CONFIG_NAME = "proof-config.json"
VAULT_NAME = "proof-methods.enc.json"
ISSUE_FORMAT = "portunus.proof-issue/1"
VERIFY_FORMAT = "human-review.proof-verify/1"
SETUP_PURPOSE = "portunus.proof-setup/1"
KEY_PAIR_CONTEXT = b"portunus.key-pair-proof/1\n"
PROOF_TYPE = "portunus-proof"
CHECKED_BY = "portunus"

PROOF_TTL = 5 * 60              # seconds a proof stays usable, at most
MAX_PAYLOAD_LIFETIME = 10 * 60  # a payload that claims to live longer is refused
FREE_TRIES = 3                  # wrong answers before the waiting starts
BASE_WAIT = 30                  # seconds after the first counted wrong answer past FREE_TRIES
MAX_WAIT = 60 * 60
TOTP_WINDOW = 1                 # previous and next step too (clock drift)
HOTP_LOOKAHEAD = 10             # presses of a counter token that never reached us
MAX_ANSWERS = 3
TRIES_PER_CHALLENGE = 3         # wrong answers to one challenge before it is ended
MAX_PART = 200                  # characters in one master pass part
PASS_ENTRIES = ("voice", "private-field")   # how a master pass may reach the channel
NOTIFY_TIMEOUT = 10
ALERT_FORMAT = "portunus.proof-alert/1"
# Flip only after an independent security review of master_pass.py and the
# master-pass paths here (PANT-3806). Until then `config --enable master-pass`
# needs --before-review, and the method says reviewed: false.
MASTER_PASS_REVIEWED = False


class ProofError(RuntimeError):
    """A refusal: a stable `reason` word and a message that is safe to show.
    Never contains what the person entered."""

    def __init__(self, reason: str, message: str, counts: bool = False):
        super().__init__(message)
        self.reason = reason
        self.counts = counts    # a wrong answer: counts toward the person's wait


# --- the methods ---------------------------------------------------------------

METHODS: Dict[str, dict] = {
    "totp": {
        "strength": 1, "phishingResistant": False, "state": "available", "via": "proof issue",
        "description": "6-digit code from an authenticator app. The seed sits on a phone, "
                       "often backed up, and a code can be read out to a caller."},
    "hardware-code": {
        "strength": 2, "phishingResistant": False, "state": "available", "via": "proof issue",
        "description": "Code from a hardware token (counter or time based). The seed cannot "
                       "be copied off the token, but a code can still be read out."},
    "key-pair": {
        "strength": 3, "phishingResistant": True, "state": "available", "via": "proof issue",
        "description": "Signature over the exact payload by a key the person holds, such as "
                       "an RSA, ECDSA or Ed25519 key on a security key."},
    "passkey": {
        "strength": 3, "phishingResistant": True, "state": "available", "via": "portunus passkey",
        "description": "WebAuthn passkey on Human Review's page: fingerprint, face or PIN. "
                       "Needs a browser; channels cannot carry it."},
    "master-pass": {
        "strength": 1, "phishingResistant": False,
        "state": "available" if MASTER_PASS_REVIEWED else "needs-review", "via": "proof issue",
        "description": "Master pass in three parts (an image in words, a number, a phrase), "
                       "said on a call. Can be overheard: ask for two parts at a time, or "
                       "for a rolling code as well."},
}
CHANNEL_METHODS = ("totp", "hardware-code", "key-pair", "master-pass")
CODE_METHODS = ("totp", "hardware-code")
MAX_STRENGTH = 4


def combined_strength(methods: List[str]) -> int:
    """The strongest method, plus one for each other method given together,
    at most MAX_STRENGTH. Only a combination reaches 4."""
    if not methods:
        return 0
    strengths = sorted((METHODS[m]["strength"] for m in set(methods)), reverse=True)
    return min(MAX_STRENGTH, strengths[0] + len(strengths) - 1)


def method_name(methods: List[str]) -> str:
    """One method name for one or more methods, as Human Review's settings
    name it: lowercase words joined by dashes (key-pair-and-totp)."""
    return "-and-".join(sorted(set(methods)))


# --- small helpers -------------------------------------------------------------

def _now() -> float:
    """Wall clock, a seam so tests can pin it."""
    return time.time()


def _need_person(person: Any) -> str:
    if not _is_person(person):
        raise ProofError("bad_person", "person must be visible text in Unicode NFC form, with "
                                       "no space at either end and never two spaces together")
    return person


def _need_method(method: Any, channel_only: bool = True) -> str:
    if method not in (CHANNEL_METHODS if channel_only else METHODS):
        names = CHANNEL_METHODS if channel_only else tuple(METHODS)
        raise ProofError("unknown_method", f"method must be one of {', '.join(names)}")
    return method


def _is_channel(value: Any) -> bool:
    return _is_text(value) and len(value) <= 60


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def parse_object(text: str) -> dict:
    try:
        if len(text) > MAX_INPUT:
            raise ValueError
        value = json.loads(text)
        if not isinstance(value, dict):
            raise ValueError
    except (ValueError, RecursionError):
        raise ProofError("malformed_request", "stdin must be one JSON object") from None
    return value


# --- configuration (which methods are on) --------------------------------------

_CONFIG_DEFAULTS = {"methods": [], "together": 1, "owners": [], "passWithCode": False,
                    "notify": []}


def load_config() -> dict:
    """{"methods": [...], "together": n, "owners": [...], "passWithCode": bool,
    "notify": [argv]}; nothing is on until the owner turns it on."""
    path = home() / CONFIG_NAME
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return json.loads(json.dumps(_CONFIG_DEFAULTS))
    except (OSError, ValueError, RecursionError):
        raise ProofError("bad_config", f"{path} cannot be read as JSON; nothing was accepted")
    ok = (isinstance(raw, dict) and set(raw) <= set(_CONFIG_DEFAULTS)
          and isinstance(raw.get("methods", []), list)
          and all(m in CHANNEL_METHODS for m in raw.get("methods", []))
          and isinstance(raw.get("together", 1), int) and not isinstance(raw.get("together", 1), bool)
          and 1 <= raw.get("together", 1) <= len(CHANNEL_METHODS)
          and isinstance(raw.get("owners", []), list)
          and all(_is_person(p) for p in raw.get("owners", []))
          and isinstance(raw.get("passWithCode", False), bool)
          and isinstance(raw.get("notify", []), list)
          and all(isinstance(a, str) and a for a in raw.get("notify", [])))
    if not ok:
        raise ProofError("bad_config", f"{path} is not valid; expected like "
                         '{"methods": ["totp", "key-pair"], "together": 1, '
                         '"owners": ["olive@example.com"]}')
    return {"methods": list(raw.get("methods", [])), "together": raw.get("together", 1),
            "owners": list(raw.get("owners", [])),
            "passWithCode": raw.get("passWithCode", False), "notify": list(raw.get("notify", []))}


def _save_config(config: dict) -> None:
    atomic_write(home() / CONFIG_NAME, json.dumps(config, indent=2))


# --- state -----------------------------------------------------------------------

_SECTIONS = ("enrolled", "used", "proofs", "failures")
_NEWER_SECTIONS = ("asks", "attempts")     # absent in files from before PANT-3806


def _load() -> dict:
    path = home() / STATE_NAME
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"version": 1, **{name: {} for name in _SECTIONS + _NEWER_SECTIONS}}
    except (OSError, ValueError, RecursionError):
        state = None
    if (not isinstance(state, dict) or state.get("version") != 1
            or not all(isinstance(state.get(name), dict) for name in _SECTIONS)):
        # No command clears it: anything that can damage the file could then
        # wipe failure counts and used payloads.
        raise ProofError("state_unreadable", f"{path} is damaged or from a newer Portunus; "
                         "nothing was accepted. The owner must look at it by hand.")
    for name in _NEWER_SECTIONS:
        if not isinstance(state.setdefault(name, {}), dict):
            raise ProofError("state_unreadable", f"{path} is damaged; nothing was accepted. "
                             "The owner must look at it by hand.")
    return state


def _save(state: dict) -> None:
    atomic_write(home() / STATE_NAME, json.dumps(state, indent=2))


@contextmanager
def _locked():
    try:
        with flock_path(home() / "proofs.lock"):
            yield
    except LockTimeout:
        raise ProofError("busy", "another proof command is running; try again") from None


def _drop_expired(state: dict) -> None:
    now = _now()
    state["used"] = {k: v for k, v in state["used"].items() if v > now}
    state["proofs"] = {k: v for k, v in state["proofs"].items() if v["expires_at"] / 1000 > now}
    state["attempts"] = {k: v for k, v in state["attempts"].items() if v["until"] > now}


def _vault():
    from .localvault import LocalEncryptedBackend
    return LocalEncryptedBackend(vault_path=home() / VAULT_NAME)


def _seed_key(person: str, method: str) -> str:
    return f"proof:{method}:{hashlib.sha256(person.encode('utf-8')).hexdigest()}"


# --- the wait after wrong answers ----------------------------------------------

def _wait_for(count: int) -> int:
    if count < FREE_TRIES:
        return 0
    return min(MAX_WAIT, BASE_WAIT * 2 ** (count - FREE_TRIES))


def _check_not_waiting(state: dict, person: str) -> None:
    entry = state["failures"].get(person)
    if entry and entry["until"] > _now():
        left = int(entry["until"] - _now()) + 1
        raise ProofError("too_many_failures", f"too many wrong answers for this person; try again "
                         f"in {left} s, or answer on the page with the passkey")


def _count_failure(state: dict, person: str) -> int:
    entry = state["failures"].get(person) or {"count": 0, "until": 0}
    entry["count"] += 1
    entry["until"] = _now() + _wait_for(entry["count"])
    state["failures"][person] = entry
    return entry["count"]


# --- audit -----------------------------------------------------------------------

def _target(person: Any) -> str:
    return f"proof:{person}" if _is_person(person) else "proof:-"


def _detail(**fields: Any) -> str:
    """Audit detail from safe values only: fixed words, hashes, ids and
    validated names. Never anything the person entered."""
    parts = []
    for key, value in fields.items():
        if value in (None, ""):
            continue
        parts.append(f"{key}:{value}")
    return " ".join(parts)


def record_refusal(audit: AuditChain, action: str, person: Any, detail: str) -> None:
    audit.append(action, _target(person), f"refused:{detail}")


# --- payload ---------------------------------------------------------------------

def _check_payload(payload: Any, claimed_hash: Any) -> Tuple[str, dict]:
    """The payloadHash of a challenge payload, after checking it names one
    request, one choice, one person, one channel and a short expiry."""
    if not isinstance(payload, dict):
        raise ProofError("malformed_request", "payload must be the challenge's payload object")
    purpose, request_hash, choice = (payload.get(k) for k in ("purpose", "requestHash", "choice"))
    person, channel, nonce, expires = (payload.get(k) for k in ("person", "channel", "nonce",
                                                                  "expiresAt"))
    if not (isinstance(purpose, str) and re.fullmatch(r"[a-z0-9.-]{1,60}/[0-9]{1,3}", purpose)):
        raise ProofError("malformed_request", "payload.purpose must name a format, like "
                                              "human-review.channel-answer/1")
    if not _is_hash(request_hash):
        raise ProofError("malformed_request", "payload.requestHash must be 64 lowercase hex")
    if choice not in CHOICES:
        raise ProofError("malformed_request", f"payload.choice must be one of {', '.join(CHOICES)}")
    _need_person(person)
    if not _is_channel(channel):
        raise ProofError("malformed_request", "payload.channel must be a channel name")
    if not (isinstance(nonce, str) and 16 <= len(nonce) <= 200):
        raise ProofError("malformed_request", "payload.nonce must be the challenge's nonce")
    if not (isinstance(expires, int) and not isinstance(expires, bool)):
        raise ProofError("malformed_request", "payload.expiresAt must be milliseconds since 1970")
    now_ms = int(_now() * 1000)
    if expires <= now_ms:
        raise ProofError("too_late", "that challenge has expired; ask for a new one")
    if expires > now_ms + MAX_PAYLOAD_LIFETIME * 1000:
        raise ProofError("expiry_too_far", "a challenge may live at most "
                         f"{MAX_PAYLOAD_LIFETIME // 60} minutes")
    try:
        digest = hashlib.sha256(canonical_json(payload)).hexdigest()
    except (ValueError, RecursionError):
        raise ProofError("malformed_request", "payload cannot be hashed as canonical JSON") from None
    if claimed_hash is not None and claimed_hash != digest:
        raise ProofError("hash_mismatch", "payloadHash is not the hash of payload")
    return digest, {"requestHash": request_hash, "choice": choice, "person": person,
                    "channel": channel, "expiresAt": expires}


# --- checking one answer ---------------------------------------------------------

def _code(answer: dict) -> str:
    code = answer.get("code")
    code = re.sub(r"[\s-]", "", code) if isinstance(code, str) else ""
    if not re.fullmatch(r"[0-9]{6,10}", code):
        raise ProofError("bad_code", "the code is wrong", counts=True)
    return code


def _seed(person: str, method: str) -> bytes:
    from .backend import BackendError
    try:
        raw = _vault().access(_seed_key(person, method))
    except BackendError:
        raise ProofError("state_unreadable", "the method's seed cannot be read; nothing was "
                                             "accepted") from None
    return base64.b32decode(raw + "=" * (-len(raw) % 8))


def _hotp(secret: bytes, counter: int, digits: int, algorithm: str) -> str:
    from .totp import hotp
    return hotp(secret, counter, digits, algorithm)


def _check_time_code(entry: dict, secret: bytes, code: str) -> None:
    period, digits, algo = entry["period"], entry["digits"], entry["algorithm"]
    current = int(_now()) // period
    for step in range(current - TOTP_WINDOW, current + TOTP_WINDOW + 1):
        if step > entry["last"] and hmac.compare_digest(_hotp(secret, step, digits, algo), code):
            entry["last"] = step
            return
    raise ProofError("bad_code", "the code is wrong or was used already", counts=True)


def _check_counter_code(entry: dict, secret: bytes, code: str) -> None:
    digits, algo = entry["digits"], entry["algorithm"]
    for counter in range(entry["last"] + 1, entry["last"] + 1 + HOTP_LOOKAHEAD):
        if hmac.compare_digest(_hotp(secret, counter, digits, algo), code):
            entry["last"] = counter
            return
    raise ProofError("bad_code", "the code is wrong or was used already", counts=True)


def _check_signature(entry: dict, answer: dict, payload_hash: str) -> None:
    if answer.get("keyId") != entry["key_id"]:
        raise ProofError("unknown_key", "that key is not this person's", counts=True)
    try:
        signature = _unb64(answer.get("signature"))
    except ValueError:
        raise ProofError("bad_signature", "the signature cannot be read", counts=True) from None
    if not verify_signature(entry["public_key"], signature, KEY_PAIR_CONTEXT + payload_hash.encode()):
        raise ProofError("bad_signature", "the signature does not match", counts=True)


def verify_signature(public_pem: str, signature: bytes, message: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

    key = serialization.load_pem_public_key(public_pem.encode("ascii"))
    try:
        if isinstance(key, ed25519.Ed25519PublicKey):
            key.verify(signature, message)
            return True
        if isinstance(key, ec.EllipticCurvePublicKey):
            digest = hashes.SHA384() if key.curve.key_size >= 384 else hashes.SHA256()
            key.verify(signature, message, ec.ECDSA(digest))
            return True
        if isinstance(key, rsa.RSAPublicKey):
            for pad in (padding.PKCS1v15(),
                        padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                                    salt_length=padding.PSS.AUTO)):
                try:
                    key.verify(signature, message, pad, hashes.SHA256())
                    return True
                except InvalidSignature:
                    continue
    except (InvalidSignature, ValueError):
        return False
    return False


def _pass_record(person: str) -> dict:
    from .backend import BackendError
    try:
        record = json.loads(_vault().access(_seed_key(person, "master-pass")))
        if not isinstance(record, dict) or record.get("kdf") != "scrypt":
            raise ValueError
    except (BackendError, ValueError):
        raise ProofError("state_unreadable", "the master pass record cannot be read; nothing "
                                             "was accepted") from None
    return record


def _asked_parts(state: dict, person: str, entry: dict) -> List[str]:
    """The parts to ask for now. All three, or for a person set up with
    --ask 2 a pair that stays the same until it is answered right: dropping
    a call and calling again does not draw a new pair."""
    if entry["ask"] == 3:
        return list(mp.PARTS)
    asked = state["asks"].get(person)
    if not asked:
        last = entry.get("last_parts")
        pairs = [list(p) for p in mp.subsets(2)[1:] if list(p) != last]
        asked = {"parts": pairs[secrets.randbelow(len(pairs))]}
        state["asks"][person] = asked
    return asked["parts"]


def _check_master_pass(state: dict, person: str, entry: dict, answer: dict) -> None:
    if answer.get("entry") not in PASS_ENTRIES:
        raise ProofError("needs_private_entry", "a master pass may only be spoken, or typed in a "
                         "private field that is not kept (entry: voice or private-field); in a "
                         "written chat use another method")
    parts = answer.get("parts")
    if not (isinstance(parts, dict) and set(answer) <= {"method", "entry", "parts"}
            and all(isinstance(v, str) and len(v) <= MAX_PART for v in parts.values())):
        raise ProofError("malformed_request", "a master-pass answer is {method, entry, parts}")
    wanted = _asked_parts(state, person, entry)
    if sorted(parts) != sorted(wanted):
        raise ProofError("wrong_parts", f"ask for exactly these parts: {', '.join(wanted)} "
                                        "(`portunus proof ask`)")
    # One yes or no for the whole pass: the answer never says which part.
    if not mp.matches(_pass_record(person), parts):
        raise ProofError("bad_pass", "the master pass is wrong", counts=True)
    entry["last_parts"] = sorted(wanted)
    state["asks"].pop(person, None)
    if entry["ask"] == 2:
        _asked_parts(state, person, entry)  # the next pair differs from this one


def _check_answer(state: dict, person: str, answer: Any, payload_hash: str) -> str:
    if not isinstance(answer, dict):
        raise ProofError("malformed_request", "each answer must be an object with a method")
    method = _need_method(answer.get("method"))
    entry = state["enrolled"].get(person, {}).get(method)
    if not entry:
        raise ProofError("not_enrolled", "that person has no such method set up", counts=True)
    if method == "master-pass":
        _check_master_pass(state, person, entry, answer)
    elif method == "key-pair":
        _check_signature(entry, answer, payload_hash)
    else:
        code = _code(answer)
        secret = _seed(person, method)
        if entry.get("kind") == "counter":
            _check_counter_code(entry, secret, code)
        else:
            _check_time_code(entry, secret, code)
    entry["last_used_at"] = int(_now())
    return method


# --- issue: a channel asks for a proof -------------------------------------------

def issue(audit: AuditChain, text: str) -> dict:
    """`portunus.proof-issue/1` in, a proof for exactly that payload out.
    Raises ProofError; every outcome is in the audit log."""
    seen: dict = {}
    try:
        result = _issue(audit, text, seen)
    except ProofError as exc:
        refusal = exc
    except OSError:
        refusal = ProofError("home_unusable", "the Portunus home cannot be read or written; "
                                              "nothing was accepted")
    except Exception:
        refusal = ProofError("internal_error", "unexpected error; nothing was accepted")
    else:
        return result
    try:
        audit.append("proof_issue", _target(seen.get("person")), "refused:" + _detail(
            reason=refusal.reason, method=seen.get("method"), channel=seen.get("channel"),
            payload=seen.get("payload"), failures=seen.get("failures"),
            ended="yes" if seen.get("ended") else None))
    except OSError:
        pass
    if seen.get("alert"):
        notify(audit, seen["alert"])
    raise refusal from None


def _issue(audit: AuditChain, text: str, seen: dict) -> dict:
    request = parse_object(text)
    if request.get("format") != ISSUE_FORMAT or not set(request) <= {"format", "payload",
                                                                       "payloadHash", "answers"}:
        raise ProofError("malformed_request", f"expected a {ISSUE_FORMAT} request")
    payload_hash, facts = _check_payload(request.get("payload"), request.get("payloadHash"))
    person, channel = facts["person"], facts["channel"]
    seen.update(person=person, channel=channel, payload=payload_hash)
    answers = request.get("answers")
    if not isinstance(answers, list) or not 1 <= len(answers) <= MAX_ANSWERS:
        raise ProofError("malformed_request", f"answers must be a list of 1 to {MAX_ANSWERS}")
    methods = [a.get("method") if isinstance(a, dict) else None for a in answers]
    seen["method"] = method_name([m for m in methods if m in CHANNEL_METHODS]) or None
    if len(set(methods)) != len(methods):
        raise ProofError("malformed_request", "each method may be given once")
    config = load_config()
    for m in methods:
        _need_method(m)
        if m not in config["methods"]:
            raise ProofError("method_off", f"the owner has not turned on {m}")
    if len(methods) < config["together"]:
        raise ProofError("not_enough_methods", f"the owner asks for {config['together']} methods "
                                               "together")
    if "master-pass" in methods and config["passWithCode"] and not set(methods) & set(
            CODE_METHODS):
        raise ProofError("needs_code", "the owner asks for a rolling code (totp or "
                                       "hardware-code) with the master pass")
    with _locked():
        state = _load()
        _drop_expired(state)
        _check_not_waiting(state, person)
        try:
            # One proof per payload: a second one is a replay.
            if payload_hash in state["used"]:
                if state["attempts"].get(payload_hash, {}).get("count", 0) >= TRIES_PER_CHALLENGE:
                    raise ProofError("attempt_ended", "too many wrong answers to this challenge; "
                                                      "ask for a new one")
                raise ProofError("replayed", "a proof was already given for this challenge",
                                 counts=True)
            checked = [_check_answer(state, person, a, payload_hash) for a in answers]
        except ProofError as exc:
            if exc.counts:
                seen["failures"] = _count_failure(state, person)
                if exc.reason != "replayed":
                    _count_try(state, payload_hash, facts["expiresAt"], seen)
                if seen.get("ended") or seen["failures"] >= FREE_TRIES:
                    seen["alert"] = {
                        "event": "attempt_ended" if seen.get("ended") else "waiting",
                        "person": person, "channel": channel, "method": seen.get("method"),
                        "failures": seen["failures"],
                        "waitSeconds": _wait_for(seen["failures"]), "reason": exc.reason}
            _save(state)    # burned codes and the count stick, whatever the answer
            if seen.get("ended"):
                raise ProofError("attempt_ended", "the answer is wrong, and that was the third "
                                 "wrong answer to this challenge; ask for a new one") from None
            raise
        state["failures"].pop(person, None)
        state["attempts"].pop(payload_hash, None)
        now_ms = int(_now() * 1000)
        expires = min(facts["expiresAt"], now_ms + PROOF_TTL * 1000)
        proof_id = secrets.token_hex(16)
        name = method_name(checked)
        state["used"][payload_hash] = expires / 1000 + PROOF_TTL
        state["proofs"][proof_id] = {
            "person": person, "channel": channel, "payload_hash": payload_hash,
            "request_hash": facts["requestHash"], "choice": facts["choice"],
            "method": name, "factors": sorted(set(checked)), "checked_at": now_ms,
            "expires_at": expires}
        # Recorded before the proof is saved: an unlogged proof never works.
        audit.append("proof_issue", _target(person), "ok " + _detail(
            method=name, channel=channel, payload=payload_hash, request=facts["requestHash"],
            choice=facts["choice"], proof=proof_id))
        _save(state)
    return {"proof": {"type": PROOF_TYPE, "proofId": proof_id},
            "payloadHash": payload_hash, "person": person, "channel": channel,
            "requestHash": facts["requestHash"], "choice": facts["choice"],
            "method": name, "factors": sorted(set(checked)),
            "strength": combined_strength(checked), "checkedAt": now_ms, "expiresAt": expires}


def _count_try(state: dict, payload_hash: str, expires_ms: int, seen: dict) -> None:
    """One more wrong answer to this challenge. The third ends it: the
    payload is burned like a used one, so the channel must ask for a new
    challenge (and the person's wait applies to that)."""
    entry = state["attempts"].get(payload_hash) or {"count": 0, "until": expires_ms / 1000 + PROOF_TTL}
    entry["count"] += 1
    state["attempts"][payload_hash] = entry
    if entry["count"] >= TRIES_PER_CHALLENGE:
        state["used"][payload_hash] = entry["until"]
        seen["ended"] = True


# --- alerts: the owner is told on another channel ---------------------------------

def notify(audit: AuditChain, event: dict) -> bool:
    """Run the owner's alert command (``proof config --notify-command``) with
    one portunus.proof-alert/1 object on stdin: who, which channel, which
    method, how many wrong answers, never what was entered. The command should
    reach the owner somewhere other than the channel under attack (a text to
    their own phone, an email). Best effort: a failure is audited, and never
    changes the answer."""
    try:
        command = load_config()["notify"]
    except ProofError:
        command = []
    if not command:
        return False
    body = {"format": ALERT_FORMAT, "at": int(_now() * 1000), **event}
    try:
        done = subprocess.run(command, input=json.dumps(body), text=True, capture_output=True,
                              timeout=NOTIFY_TIMEOUT)
        ok = done.returncode == 0
    except (OSError, subprocess.SubprocessError, ValueError):
        ok = False
    try:
        audit.append("proof_notify", _target(event.get("person")),
                     ("ok " if ok else "refused:reason:notify_failed ") + _detail(event=event.get("event"), method=event.get("method"),
                               channel=event.get("channel")))
    except OSError:
        pass
    return ok


# --- verify: Human Review checks a proof -----------------------------------------

def verify(audit: AuditChain, text: str) -> dict:
    """`human-review.proof-verify/1` in, a verdict out. Never raises. The
    proof is used up whatever the answer, and verified is True only once the
    audit entry is on disk."""
    seen: dict = {}
    try:
        result = _verify(text, seen)
        audit.append("proof_verify", _target(result["person"]), "ok " + _detail(
            method=result["method"], channel=result["channel"], payload=result["payloadHash"],
            request=result["requestHash"], choice=result["choice"], proof=seen["proof"]))
        return result
    except ProofError as exc:
        reason, message = exc.reason, str(exc)
    except Exception:
        reason, message = "internal_error", "unexpected error; nothing was accepted"
    try:
        audit.append("proof_verify", _target(seen.get("person")), "refused:" + _detail(
            reason=reason, channel=seen.get("channel"), payload=seen.get("payload"),
            proof=seen.get("proof")))
    except Exception:
        pass
    return {"verified": False, "reason": reason, "message": message}


def _verify(text: str, seen: dict) -> dict:
    request = parse_object(text)
    person, channel, payload, proof = (request.get(k) for k in ("person", "channel",
                                                                 "payloadHash", "proof"))
    if _is_person(person):
        seen["person"] = person
    if _is_channel(channel):
        seen["channel"] = channel
    if _is_hash(payload):
        seen["payload"] = payload
    proof_id = proof.get("proofId") if isinstance(proof, dict) else None
    with _locked():
        state = _load()
        entry = None
        if _is_id(proof_id):
            seen["proof"] = proof_id
            # Use it up first, and on disk, before judging anything.
            entry = state["proofs"].pop(proof_id, None)
            if entry:
                _save(state)
    if (set(request) != {"format", "payloadHash", "person", "channel", "proof"}
            or request["format"] != VERIFY_FORMAT or not _is_hash(payload)
            or not _is_person(person) or not _is_channel(channel)):
        raise ProofError("malformed_request", f"expected a {VERIFY_FORMAT} request")
    if not isinstance(proof, dict) or proof.get("type") != PROOF_TYPE or set(proof) != {
            "type", "proofId"} or not _is_id(proof_id):
        raise ProofError("malformed_proof", f"expected a {PROOF_TYPE} proof")
    if not entry:
        raise ProofError("unknown_proof", "that proof is unknown or already used")
    if entry["expires_at"] <= int(_now() * 1000):
        raise ProofError("proof_expired", "that proof has expired")
    if entry["payload_hash"] != payload:
        raise ProofError("payload_mismatch", "that proof was given for another payload")
    if entry["person"] != person:
        raise ProofError("person_mismatch", "that proof was given for another person")
    if entry["channel"] != channel:
        raise ProofError("channel_mismatch", "that proof was given on another channel")
    return {"verified": True, "payloadHash": payload, "person": person, "channel": channel,
            "method": entry["method"], "checkedBy": CHECKED_BY,
            "requestHash": entry["request_hash"], "choice": entry["choice"],
            "factors": entry["factors"], "strength": combined_strength(entry["factors"]),
            "checkedAt": entry["checked_at"], "expiresAt": entry["expires_at"]}


# --- methods: what a caller may ask ----------------------------------------------

def methods(person: Optional[str] = None) -> dict:
    """Every method with its strength, and which are on. Nothing secret."""
    config = load_config()
    enrolled: Dict[str, Any] = {}
    if person is not None:
        _need_person(person)
        enrolled = _load()["enrolled"].get(person, {})
    out = []
    for name, info in METHODS.items():
        row = {"method": name, **info,
               "enabled": name in config["methods"] or name == "passkey",
               "reviewed": MASTER_PASS_REVIEWED if name == "master-pass" else True}
        if person is not None and name in CHANNEL_METHODS:
            row["enrolled"] = name in enrolled
        out.append(row)
    return {"checkedBy": CHECKED_BY, "together": config["together"], "maxStrength": MAX_STRENGTH,
            "passWithCode": config["passWithCode"], "methods": out}


# --- ask: which master pass parts a channel asks for -------------------------------

def ask(audit: AuditChain, person: str) -> dict:
    """The parts of the master pass the channel should ask `person` for now:
    all three, or for a person set up with --ask 2 a pair, kept until it is
    answered right and never the pair answered last time. Nothing secret."""
    def step():
        _need_person(person)
        config = load_config()
        if "master-pass" not in config["methods"]:
            raise ProofError("method_off", "the owner has not turned on master-pass")
        with _locked():
            state = _load()
            entry = state["enrolled"].get(person, {}).get("master-pass")
            if not entry:
                raise ProofError("not_enrolled", "that person has no master pass set up")
            parts = _asked_parts(state, person, entry)
            _save(state)
        audit.append("proof_ask", _target(person), "ok " + _detail(parts="+".join(parts)))
        return {"person": person, "method": "master-pass", "parts": parts,
                "entries": list(PASS_ENTRIES), "withCode": config["passWithCode"]}
    return _audited(audit, "proof_ask", person, step)


def strength(method: str) -> dict:
    """How strong one method name is, including combined names such as
    key-pair-and-totp. Unknown names are refused."""
    parts = method.split("-and-") if isinstance(method, str) else []
    if not parts or not all(p in METHODS for p in parts) or method_name(parts) != method:
        raise ProofError("unknown_method", f"unknown method {method!r}" if isinstance(method, str)
                         and _is_text(method) else "unknown method")
    return {"method": method, "factors": sorted(parts), "strength": combined_strength(parts),
            "phishingResistant": any(METHODS[p]["phishingResistant"] for p in parts),
            "maxStrength": MAX_STRENGTH}


# --- setup: the owner, at their terminal or with their passkey -------------------

def setup_hash(action: str, person: str, method: str, key_id: str = "") -> str:
    """The payloadHash a passkey must sign to allow one setup step."""
    body = {"purpose": SETUP_PURPOSE, "action": action, "person": person, "method": method}
    if key_id:
        body["keyId"] = key_id
    return hashlib.sha256(canonical_json(body)).hexdigest()


def check_setup_passkey(audit: AuditChain, request: Any, action: str, person: str,
                        method: str, key_id: str = "") -> str:
    """Allow a setup step by a passkey of one of the configured owners,
    signed for exactly this step. Returns the owner who signed."""
    from . import passkey as pk

    if not isinstance(request, dict):
        raise ProofError("needs_owner", "a passkey proof (votum.verify/1) must come on stdin")
    owners = load_config()["owners"]
    if request.get("person") not in owners:
        raise ProofError("needs_owner", "only a passkey of an owner set at the terminal "
                                        "(`portunus proof config --owner`) can do this")
    if request.get("payloadHash") != setup_hash(action, person, method, key_id):
        raise ProofError("needs_owner", "that passkey proof was made for another step; get the "
                                        "hash from `portunus proof setup-hash`")
    verdict = pk.verify(audit, json.dumps(request))
    if verdict.get("verified") is not True:
        raise ProofError("needs_owner", "the passkey check said no")
    return request["person"]


def _enroll_meta(method: str, kind: str, digits: int, period: int, algorithm: str,
                 last: int) -> dict:
    return {"kind": kind, "digits": digits, "period": period, "algorithm": algorithm,
            "last": last, "enrolled_at": int(_now()), "last_used_at": None}


def enroll_code_method(audit: AuditChain, person: str, method: str, seed_b32: str,
                       confirm_code: str, kind: str = "time", digits: int = 6, period: int = 30,
                       algorithm: str = "SHA1", by: str = "terminal") -> dict:
    """Set up totp or hardware-code for `person`. The owner proves the app or
    token holds the seed by giving a current code. The caller has already
    checked that the owner is asking."""
    def step():
        _need_person(person)
        if method not in ("totp", "hardware-code"):
            raise ProofError("unknown_method", "only totp and hardware-code use a seed")
        if kind not in ("time", "counter") or (method == "totp" and kind != "time"):
            raise ProofError("bad_kind", "kind must be time, or counter for a hardware token")
        if algorithm not in ("SHA1", "SHA256", "SHA512") or not 6 <= digits <= 10 \
                or not 1 <= period <= 3600:
            raise ProofError("bad_parameters", "digits 6-10, period 1-3600 s, SHA1/SHA256/SHA512")
        cleaned = re.sub(r"[\s-]", "", seed_b32 or "").upper().rstrip("=")
        try:
            secret = base64.b32decode(cleaned + "=" * (-len(cleaned) % 8))
        except (ValueError, TypeError):
            raise ProofError("bad_seed", "the seed is not valid base32") from None
        if len(secret) < 10:
            raise ProofError("bad_seed", "the seed is too short (need at least 80 bits)")
        meta = _enroll_meta(method, kind, digits, period, algorithm, -1)
        code = re.sub(r"[\s-]", "", confirm_code or "")
        try:
            if not re.fullmatch(r"[0-9]{6,10}", code):
                raise ProofError("bad_code", "the code is wrong")
            if kind == "counter":
                _check_counter_code(meta, secret, code)    # a fresh token starts at 1
            else:
                meta["last"] = int(_now()) // period - TOTP_WINDOW - 1
                _check_time_code(meta, secret, code)
        except ProofError:
            raise ProofError("bad_code", "that code does not match; check the token or the "
                                         "app's clock and try again") from None
        with _locked():
            state = _load()
            _vault().store(_seed_key(person, method), base64.b32encode(secret).decode("ascii"))
            state["enrolled"].setdefault(person, {})[method] = meta
            audit.append("proof_enroll", _target(person), "ok " + _detail(
                method=method, kind=kind, by=by))
            _save(state)
        return {"enrolled": True, "person": person, "method": method, "kind": kind}
    return _audited(audit, "proof_enroll", person, step)


def key_id_of(public_pem: str) -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

    try:
        key = serialization.load_pem_public_key(public_pem.encode("ascii"))
    except (ValueError, UnicodeEncodeError, TypeError):
        raise ProofError("bad_key", "that is not a PEM public key") from None
    if isinstance(key, rsa.RSAPublicKey):
        if key.key_size < 2048:
            raise ProofError("bad_key", "an RSA key must have at least 2048 bits")
    elif isinstance(key, ec.EllipticCurvePublicKey):
        if key.curve.name not in ("secp256r1", "secp384r1"):
            raise ProofError("bad_key", "an ECDSA key must be on P-256 or P-384")
    elif not isinstance(key, ed25519.Ed25519PublicKey):
        raise ProofError("bad_key", "the key must be RSA, ECDSA (P-256/P-384) or Ed25519")
    der = key.public_bytes(serialization.Encoding.DER,
                           serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()[:32]


def enroll_key_pair(audit: AuditChain, person: str, public_pem: str, by: str = "terminal") -> dict:
    """Set up key-pair for `person` with their public key. Replaces an older
    key. The caller has already checked that the owner is asking."""
    def step():
        _need_person(person)
        kid = key_id_of(public_pem)
        from cryptography.hazmat.primitives import serialization
        key = serialization.load_pem_public_key(public_pem.encode("ascii"))
        pem = key.public_bytes(serialization.Encoding.PEM,
                               serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")
        with _locked():
            state = _load()
            state["enrolled"].setdefault(person, {})["key-pair"] = {
                "key_id": kid, "public_key": pem, "enrolled_at": int(_now()),
                "last_used_at": None}
            audit.append("proof_enroll", _target(person), "ok " + _detail(
                method="key-pair", key=kid, by=by))
            _save(state)
        return {"enrolled": True, "person": person, "method": "key-pair", "keyId": kid}
    return _audited(audit, "proof_enroll", person, step)


def remove(audit: AuditChain, person: str, method: str, by: str = "terminal") -> dict:
    """Forget one method of `person`, seed included."""
    def step():
        _need_person(person)
        _need_method(method)
        with _locked():
            state = _load()
            mine = state["enrolled"].get(person, {})
            if method not in mine:
                raise ProofError("not_enrolled", "that person has no such method set up")
            del mine[method]
            if not mine:
                state["enrolled"].pop(person, None)
            if method == "master-pass":
                state["asks"].pop(person, None)
            _save(state)
            if method != "key-pair":
                _vault().remove(_seed_key(person, method))
        audit.append("proof_remove", _target(person), "ok " + _detail(method=method, by=by))
        return {"removed": True, "person": person, "method": method}
    return _audited(audit, "proof_remove", person, step)


def enroll_master_pass(audit: AuditChain, person: str, parts: Dict[str, str], ask: int = 3,
                       by: str = "terminal") -> dict:
    """Set up, or change, the master pass of `person`. Weak parts are refused
    with a message that names the part and the rule, never the part. Only the
    slow, salted hashes are kept, in the encrypted vault. The caller has
    already checked that the owner is asking, at their own terminal."""
    def step():
        _need_person(person)
        if ask not in (2, 3):
            raise ProofError("bad_parameters", "ask must be 3 (every part) or 2 (two parts a call)")
        try:
            norm = mp.check_strength(parts)
        except mp.WeakPart as exc:
            raise ProofError("weak_pass", str(exc)) from None
        record = mp.make_record(norm, ask)
        with _locked():
            state = _load()
            _vault().store(_seed_key(person, "master-pass"), json.dumps(record))
            changed = "master-pass" in state["enrolled"].get(person, {})
            state["enrolled"].setdefault(person, {})["master-pass"] = {
                "ask": ask, "last_parts": None, "enrolled_at": int(_now()), "last_used_at": None}
            state["asks"].pop(person, None)
            audit.append("proof_enroll", _target(person), "ok " + _detail(
                method="master-pass", ask=ask, changed="yes" if changed else None, by=by))
            _save(state)
        return {"enrolled": True, "person": person, "method": "master-pass", "ask": ask}
    return _audited(audit, "proof_enroll", person, step)


def off(audit: AuditChain, method: str, reason: str = "") -> dict:
    """The switch for a suspected leak: turn `method` off and forget it for
    every person, with the open proofs and asks that used it. Anyone may
    pull it (it can only make Portunus accept less) and it is audited and
    sent to the owner's alert command. Turning the method back on and setting
    it up again needs the owner at their terminal."""
    def step():
        _need_method(method)
        config = load_config()
        config["methods"] = sorted(set(config["methods"]) - {method})
        _save_config(config)
        with _locked():
            state = _load()
            people = [p for p, mine in state["enrolled"].items() if method in mine]
            for person in people:
                del state["enrolled"][person][method]
                if not state["enrolled"][person]:
                    del state["enrolled"][person]
            if method == "master-pass":
                state["asks"] = {}
            dropped = [k for k, v in state["proofs"].items() if method in v["factors"]]
            for k in dropped:
                del state["proofs"][k]
            _save(state)
            if method != "key-pair":
                vault = _vault()
                for person in people:
                    vault.remove(_seed_key(person, method))
        return ({"off": True, "method": method, "forgotten": len(people),
                 "proofsDropped": len(dropped)},
                _detail(method=method, forgotten=len(people), proofs=len(dropped),
                        why=reason if re.fullmatch(r"[a-z0-9-]{1,40}", reason or "") else None))
    out = _audited(audit, "proof_off", None, step, detail_from_step=True)
    notify(audit, {"event": "method_off", "method": method, "forgotten": out["forgotten"]})
    return out


def configure(audit: AuditChain, enable: List[str], disable: List[str],
              together: Optional[int], owners_add: List[str], owners_remove: List[str],
              pass_with_code: Optional[bool] = None, notify_command: Optional[List[str]] = None,
              before_review: bool = False) -> dict:
    """Turn methods on and off, set how many go together, and name owners
    whose passkey may do setup. Also: whether a master pass must come with a
    rolling code, and the alert command. Terminal only: the caller checks."""
    def step():
        config = load_config()
        for m in enable + disable:
            _need_method(m)
        for p in owners_add + owners_remove:
            _need_person(p)
        if "master-pass" in enable and not MASTER_PASS_REVIEWED and not before_review:
            raise ProofError("needs_review", "master-pass has not had its independent security "
                             "review yet; it must not approve anything real. To try it anyway, "
                             "add --before-review")
        if pass_with_code is not None:
            config["passWithCode"] = pass_with_code
        if notify_command is not None:
            if not all(isinstance(a, str) and a for a in notify_command):
                raise ProofError("bad_parameters", "the alert command must be a program and "
                                                   "its arguments")
            config["notify"] = list(notify_command)
        config["methods"] = sorted((set(config["methods"]) | set(enable)) - set(disable))
        config["owners"] = sorted((set(config["owners"]) | set(owners_add)) - set(owners_remove))
        if together is not None:
            if not 1 <= together <= len(CHANNEL_METHODS):
                raise ProofError("bad_parameters", f"together must be 1 to {len(CHANNEL_METHODS)}")
            config["together"] = together
        _save_config(config)
        return config, _detail(methods=",".join(config["methods"]) or "none",
                               together=config["together"], owners=len(config["owners"]),
                               passWithCode="yes" if config["passWithCode"] else "no",
                               notify="set" if config["notify"] else "none",
                               review="skipped" if "master-pass" in enable
                               and not MASTER_PASS_REVIEWED else None)
    return _audited(audit, "proof_config", None, step, detail_from_step=True)


def _audited(audit: AuditChain, action: str, person: Any, step: Callable[[], Any],
             detail_from_step: bool = False) -> dict:
    try:
        out = step()
    except Exception as exc:
        if isinstance(exc, ProofError):
            refusal = exc
        elif isinstance(exc, OSError):
            refusal = ProofError("home_unusable", "the Portunus home cannot be read or written")
        else:
            refusal = ProofError("internal_error", "unexpected error; nothing was changed")
        try:
            audit.append(action, _target(person), f"refused:{refusal.reason}")
        except OSError:
            pass
        raise refusal from None
    if detail_from_step:
        result, detail = out
        audit.append(action, _target(person), f"ok {detail}")
        return result
    return out


def new_seed() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def provisioning_uri(seed_b32: str, person: str) -> str:
    from urllib.parse import quote
    return (f"otpauth://totp/Portunus%20approvals:{quote(person)}?secret={seed_b32}"
            "&issuer=Portunus%20approvals&digits=6&period=30")
