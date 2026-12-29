"""Passkeys (WebAuthn): prove that a specific person approved an exact payload.

    human:  portunus passkey enroll-code --person P    (their own terminal)
    page:   register-begin / register-finish           (needs that code)
    page:   challenge --payload-hash H --person P
    votum:  verify --json                              (the verifier command)

Human Review serves the page and passes the browser's answers along. Only
`verify` decides whether a proof is good. The WebAuthn challenge is
SHA-256(nonce || payload hash), so an assertion covers one payload and cannot
be moved to another. A challenge is deleted from disk before anything about
the attempt is judged, so it can never be tried twice.

Signatures are checked by the `fido2` library (the `passkey` extra), never
here. The state file holds public keys, hashes of enrolment codes and open
challenges: nothing in it lets a reader approve anything. As with
approval.py, an agent running as the same OS user with full file access could
edit that file; that needs OS-level separation.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import time
import unicodedata
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Callable, Optional, Tuple

from .atomicio import atomic_write
from .audit import AuditChain
from .filelock import LockTimeout, flock_path
from .paths import home

CONFIG_NAME = "passkey-config.json"
STATE_NAME = "passkeys.json"
CODE_TTL = 10 * 60
CEREMONY_TTL = 5 * 60           # a challenge, or an open registration
MAX_INPUT = 256 * 1024
TEXT_MAX = 200
PROOF_TYPE = "portunus-passkey"
VERIFY_FORMAT = "votum.verify/1"
CHOICES = ("approve", "reject", "abstain", "overrule")
ALGORITHMS = (-7, -8, -257)     # ES256, EdDSA, RS256 (Windows Hello)
INSTALL_HINT = ("passkeys need the optional `fido2` library: "
                "pip install 'pantheon-portunus[passkey]' "
                "(with pipx: pipx inject pantheon-portunus 'fido2>=2.2.1,<3')")

_PROOF_REQUIRED = ("type", "challengeId", "credentialId", "clientDataJSON",
                   "authenticatorData", "signature")


class PasskeyError(RuntimeError):
    """A refusal: a stable `reason` code and a message that is safe to show."""

    def __init__(self, reason: str, message: str):
        super().__init__(message)
        self.reason = reason


# --- the shared contract: canonical JSON and payloadHash ----------------------

def canonical_json(value: Any) -> bytes:
    """UTF-8, keys sorted by UTF-16 code unit, no spaces, integers only."""
    return _canonical(value).encode("utf-8")


def _canonical(value: Any) -> str:
    if value is None or isinstance(value, bool):
        return json.dumps(value)
    if isinstance(value, int):
        if abs(value) > 2 ** 53 - 1:
            raise ValueError("integer is outside the range JavaScript holds exactly")
        return str(value)
    if isinstance(value, str):
        value.encode("utf-8")   # a lone surrogate raises UnicodeEncodeError (a ValueError)
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_canonical(v) for v in value) + "]"
    if isinstance(value, dict):
        if not all(isinstance(k, str) for k in value):
            raise ValueError("object keys must be strings")
        keys = sorted(value, key=lambda k: k.encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(f"{_canonical(k)}:{_canonical(value[k])}" for k in keys) + "}"
    raise ValueError(f"canonical JSON cannot hold a {type(value).__name__}")


def payload_hash(request_hash: str, choice: str, reason: Optional[str], person: str) -> str:
    """payloadHash of a human decision. reason=None means the key is absent."""
    if not _is_hash(request_hash):
        raise ValueError("requestHash must be 64 lowercase hex characters")
    if choice not in CHOICES:
        raise ValueError(f"choice must be one of {', '.join(CHOICES)}")
    if not isinstance(person, str) or not person:
        raise ValueError("person must be a non-empty string")
    body = {"requestHash": request_hash, "choice": choice, "person": person}
    if reason is not None:
        if not isinstance(reason, str):
            raise ValueError("reason must be a string")
        body["reason"] = reason
    return hashlib.sha256(canonical_json(body)).hexdigest()


# --- small helpers ------------------------------------------------------------

def _now() -> float:
    """Wall clock, a seam so tests can pin it."""
    return time.time()


def _is_hash(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _is_text(value: Any) -> bool:
    """One visible line. isprintable() refuses control and format characters
    (Cc, Cf), line and paragraph separators, and every space but U+0020."""
    return (isinstance(value, str) and 0 < len(value) <= TEXT_MAX
            and value.isprintable() and value == value.strip())


# Characters isprintable() accepts although they show nothing: Hangul fillers,
# the braille blank, the grapheme joiner, Khmer inherent vowels, variation
# selectors and the musical null notehead.
_INVISIBLE = re.compile("[\u115f\u1160\u3164\uffa0\u2800\u034f\u17b4\u17b5\u180b-\u180f"
                        "\ufe00-\ufe0f\U000e0100-\U000e01ef\U0001d159]")


def _is_person(value: Any) -> bool:
    """A name is compared exactly, so two names that look the same because of
    hidden characters, a different encoding or doubled spaces (a web page shows
    them as one) must not both exist."""
    return (_is_text(value) and unicodedata.is_normalized("NFC", value)
            and not _INVISIBLE.search(value) and "  " not in value)


def _is_id(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{32}", value) is not None


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64(text: Any) -> bytes:
    """Strict base64url without padding: one spelling per value."""
    if not isinstance(text, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", text):
        raise ValueError("not base64url")
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if _b64(raw) != text:
        raise ValueError("not canonical base64url")
    return raw


def _need_person(person: Any) -> str:
    if not _is_person(person):
        raise PasskeyError("bad_person", f"person must be 1 to {TEXT_MAX} visible characters in "
                                         "Unicode NFC form, with no space at either end "
                                         "and never two spaces together")
    return person


def _hash_code(code: Any) -> str:
    bare = re.sub(r"[\s-]", "", code).upper() if isinstance(code, str) else ""
    return hashlib.sha256(b"portunus-passkey-code:" + bare.encode("utf-8", "replace")).hexdigest()


def parse_object(text: str) -> dict:
    """Parse one JSON object from stdin text."""
    try:
        if len(text) > MAX_INPUT:
            raise ValueError
        value = json.loads(text)
        if not isinstance(value, dict):
            raise ValueError
    except (ValueError, RecursionError):
        raise PasskeyError("malformed_request", "stdin must be one JSON object") from None
    return value


# --- configuration ------------------------------------------------------------

@dataclass(frozen=True)
class Config:
    rp_id: str
    origins: Tuple[str, ...]


def load_config() -> Config:
    path = home() / CONFIG_NAME

    def bad(why: str) -> PasskeyError:
        return PasskeyError("bad_config", f"{path}: {why}. Expected like "
                            '{"rp_id": "review.example.com", '
                            '"origins": ["https://review.example.com"]}')

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise bad("no such file, so passkeys are not configured") from None
    except (OSError, ValueError):
        raise bad("cannot be read as JSON") from None
    if not isinstance(raw, dict) or set(raw) != {"rp_id", "origins"}:
        raise bad("must hold exactly rp_id and origins")
    rp_id, origins = raw["rp_id"], raw["origins"]
    label = r"[a-z0-9]([a-z0-9-]*[a-z0-9])?"
    if not isinstance(rp_id, str) or not (
            rp_id == "localhost" or re.fullmatch(rf"({label}\.)+[a-z][a-z0-9-]*[a-z0-9]", rp_id)):
        raise bad("rp_id must be a lowercase domain name, with no scheme or port")
    if not isinstance(origins, list) or not origins:
        raise bad("origins must be a non-empty list")
    for origin in origins:
        if not isinstance(origin, str) or not _origin_fits(origin, rp_id):
            raise bad("each origin must be exactly what the browser sends: https://host[:port] "
                      "(http only for localhost), on rp_id or a subdomain of it, "
                      "with no path and no default port")
    return Config(rp_id, tuple(origins))


def _origin_fits(origin: str, rp_id: str) -> bool:
    m = re.fullmatch(r"(https?)://([a-z0-9.-]+)(?::([1-9][0-9]{0,4}))?", origin)
    if not m:
        return False
    scheme, host, port = m.groups()
    if port in ("443" if scheme == "https" else "80",) or (port and int(port) > 65535):
        return False
    if scheme == "http" and host != "localhost" and not host.endswith(".localhost"):
        return False
    return host == rp_id or host.endswith("." + rp_id)


# --- the fido2 library --------------------------------------------------------

def _server(config: Config):
    """A Fido2Server for `config`, or a refusal that says how to install it."""
    _need_fido2()
    from fido2 import server as fido2_server
    from fido2.webauthn import PublicKeyCredentialRpEntity

    kwargs: dict = {"verify_origin": lambda origin: origin in config.origins}
    # Added in fido2 2.3; _check_client refuses the same thing on every version.
    if hasattr(fido2_server, "reject_cross_origin"):
        kwargs["verify_top_origin"] = fido2_server.reject_cross_origin
    return fido2_server.Fido2Server(
        PublicKeyCredentialRpEntity(id=config.rp_id, name="Portunus"), **kwargs)


def _need_fido2() -> None:
    try:
        import fido2.server  # noqa: F401
    except ImportError:
        raise PasskeyError("fido2_missing", INSTALL_HINT) from None


def _check_client(raw: bytes, auth_data, kind: str, challenge: bytes, config: Config) -> None:
    """Name the exact problem. The library checks all of this again, with the
    signature, so a gap here cannot let a bad answer through (except the
    cross-origin rule, which fido2 before 2.3 does not have)."""
    client = json.loads(raw)
    if client.get("type") != kind:
        raise PasskeyError("wrong_type", "the browser answered a different kind of request")
    if client.get("origin") not in config.origins:
        raise PasskeyError("wrong_origin", "the page's origin is not one of the allowed origins")
    if client.get("crossOrigin") not in (None, False) or client.get("topOrigin") is not None:
        raise PasskeyError("cross_origin", "the passkey was used inside a frame on another site")
    if not secrets.compare_digest(_unb64(client.get("challenge")), challenge):
        raise PasskeyError("wrong_challenge", "the answer is for a different challenge")
    if auth_data.rp_id_hash != hashlib.sha256(config.rp_id.encode()).digest():
        raise PasskeyError("wrong_relying_party", "the passkey belongs to a different site")
    if not auth_data.is_user_present():
        raise PasskeyError("user_not_present", "the passkey did not confirm a person was there")
    if not auth_data.is_user_verified():
        raise PasskeyError("user_not_verified",
                           "the passkey did not check the person (PIN, fingerprint or face)")


# --- state --------------------------------------------------------------------

_SECTIONS = ("credentials", "codes", "registrations", "challenges")


def _load() -> dict:
    path = home() / STATE_NAME
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"version": 1, **{name: {} for name in _SECTIONS}}
    except (OSError, ValueError):
        state = None
    if (not isinstance(state, dict) or state.get("version") != 1
            or not all(isinstance(state.get(name), dict) for name in _SECTIONS)):
        raise PasskeyError("state_unreadable",
                           f"{path} is damaged or from a newer Portunus; nothing was changed")
    return state


def _save(state: dict) -> None:
    atomic_write(home() / STATE_NAME, json.dumps(state, indent=2))


@contextmanager
def _locked():
    """Every read-modify-write of the state happens under this one lock."""
    try:
        with flock_path(home() / "passkeys.lock"):
            yield
    except LockTimeout:
        raise PasskeyError("busy", "another passkey command is running; try again") from None


def _drop_expired(state: dict) -> None:
    now = _now()
    for name in ("codes", "registrations", "challenges"):
        state[name] = {k: v for k, v in state[name].items() if v["expires_at"] > now}


def _credentials_of(state: dict, person: str) -> dict:
    return {cid: c for cid, c in state["credentials"].items() if c["person"] == person}


def _descriptors(credentials: dict) -> list:
    return [{"type": "public-key", "id": cid,
             **({"transports": c["transports"]} if c["transports"] else {})}
            for cid, c in credentials.items()]


# --- audit --------------------------------------------------------------------

def _target(person: Any) -> str:
    return f"passkey:{person}" if _is_person(person) else "passkey:-"


def _audited(audit: AuditChain, action: str, person: Any,
             step: Callable[[], Tuple[dict, Optional[str]]]) -> dict:
    """Run `step` -> (result, audit detail) and record it, refusals included.
    A detail of None means the step sees to its own entry."""
    try:
        result, detail = step()
    except Exception as exc:
        if isinstance(exc, PasskeyError):
            refusal = exc
        elif isinstance(exc, OSError):
            refusal = PasskeyError("home_unusable", "the Portunus home cannot be read or "
                                                    "written; nothing was accepted")
        else:
            refusal = PasskeyError("internal_error", "unexpected error; nothing was accepted")
        try:
            audit.append(action, _target(person), f"refused:{refusal.reason}")
        except OSError:
            pass    # still a refusal, and its reason matters more than the entry
        raise refusal from None
    if detail is not None:
        audit.append(action, _target(person), f"ok {detail}".rstrip())
    return result


def record_refusal(audit: AuditChain, action: str, person: Any, detail: str) -> None:
    """A refusal decided by the caller (the CLI's human-only rule)."""
    audit.append(action, _target(person), f"refused:{detail}")


# --- enrolment ----------------------------------------------------------------

# How the caller proved a person asked for a code (GH #362). "terminal" alone
# is allowed only while no passkey exists at all: anything with a terminal of
# its own can pass it. Once one passkey exists, adding another needs that
# passkey ("passkey") or the authenticator code ("totp").
BY = ("terminal", "totp", "passkey")
OWNER_STEP_PURPOSE = "portunus.passkey-setup/1"
OWNER_STEPS = ("enroll-code", "remove", "approval-enroll")


def any_passkey() -> bool:
    """True once any passkey is registered, for anyone. Works without fido2."""
    return bool(_load()["credentials"])


def mint_code(audit: AuditChain, person: str, by: str = "terminal", signer: str = "") -> dict:
    """A one-time enrolment code. The caller has already checked that a human
    is asking, and says how in `by`; for a passkey, `signer` is whose it was.
    It replaces any code still open for the same person."""
    def step():
        _need_person(person)
        if by not in BY:
            raise PasskeyError("bad_parameters", "unknown proof of the owner")
        _need_fido2()
        load_config()
        raw = base64.b32encode(secrets.token_bytes(10)).decode("ascii")   # 80 bits
        code = "-".join(raw[i:i + 4] for i in range(0, 16, 4))
        expires = int(_now()) + CODE_TTL
        with _locked():
            state = _load()
            # Checked under the lock, so a passkey registered a moment ago counts.
            if by == "terminal" and state["credentials"]:
                raise PasskeyError("needs_passkey", NEEDS_PASSKEY)
            # check_owner_passkey decided outside the lock: if this person got
            # a passkey since, only one of their own may add another.
            if by == "passkey" and signer and signer != person \
                    and _credentials_of(state, person):
                raise PasskeyError("needs_passkey",
                                   "only one of this person's own passkeys can do this")
            _drop_expired(state)
            state["codes"] = {k: v for k, v in state["codes"].items() if v["person"] != person}
            state["codes"][_hash_code(code)] = {"person": person, "expires_at": expires, "by": by}
            _save(state)
        return {"person": person, "code": code, "expiresAt": expires}, f"by:{by}"
    return _audited(audit, "passkey_enroll_code", person, step)


NEEDS_PASSKEY = (
    "a passkey is already set up, so adding or removing one needs it (or the authenticator "
    "code, if you set one up with `portunus approval enroll`). Get the hash to sign with "
    "`portunus passkey setup-hash --step <step> --person <person>`, sign it with your "
    "passkey on the review page, and pass the proof on stdin with --passkey.")


def owner_step_hash(action: str, person: str, credential_id: str = "") -> str:
    """The payloadHash a passkey signs to allow one setup step. `person` is
    "" for a step that is not about one person (approval-enroll);
    `credential_id` names the passkey a remove is for."""
    if action not in OWNER_STEPS:
        raise PasskeyError("bad_parameters", f"the step is one of {', '.join(OWNER_STEPS)}")
    if person:
        _need_person(person)
    body = {"purpose": OWNER_STEP_PURPOSE, "action": action, "person": person}
    if credential_id:
        body["credentialId"] = credential_id
    return hashlib.sha256(canonical_json(body)).hexdigest()


def check_owner_passkey(audit: AuditChain, request: Any, action: str, person: str,
                        owners: Tuple[str, ...] = (), credential_id: str = "") -> str:
    """Allow one setup step by an existing passkey, signed for exactly this
    step. A person who has passkeys can only be changed by one of their own;
    anyone else (a new person, or the approval factor) by any passkey, or by
    an owner's when `owners` names some. Returns who signed."""
    if not isinstance(request, dict):
        raise PasskeyError("needs_passkey", "a passkey proof (votum.verify/1) must come on stdin")
    signer = request.get("person")
    if request.get("payloadHash") != owner_step_hash(action, person, credential_id):
        raise PasskeyError("needs_passkey", "that passkey proof was made for another step; get "
                                            "the hash from `portunus passkey setup-hash`")
    state = _load()
    theirs = _credentials_of(state, person) if person else {}
    if theirs and signer != person:
        raise PasskeyError("needs_passkey", "only one of this person's own passkeys can do this")
    if not theirs and owners and signer not in owners:
        raise PasskeyError("needs_passkey", "only an owner's passkey can do this")
    if not _is_person(signer) or not _credentials_of(state, signer):
        raise PasskeyError("needs_passkey", "that person has no passkey")
    verdict = verify(audit, json.dumps(request))
    if verdict.get("verified") is not True or verdict.get("person") != signer:
        raise PasskeyError("needs_passkey", "the passkey check said no")
    return signer


def _check_code(entry: Optional[dict], person: str) -> None:
    if not entry or entry["person"] != person or entry["expires_at"] <= _now():
        raise PasskeyError("bad_enrolment_code", "that enrolment code is wrong, used, expired or "
                           "for someone else; mint a new one with `portunus passkey enroll-code`")


def register_begin(audit: AuditChain, body: dict) -> dict:
    """{"person", "code"} -> creation options for the browser. The code stays
    valid until a finish is attempted, so a cancelled prompt can be retried."""
    def step():
        person = _need_person(body.get("person"))
        _need_fido2()
        config = load_config()
        code_hash = _hash_code(body.get("code"))
        with _locked():
            state = _load()
            _check_code(state["codes"].get(code_hash), person)
            _drop_expired(state)
            mine = _credentials_of(state, person)
            # One random handle per person: it says nothing about who they are.
            handle = next((c["user_handle"] for c in mine.values()),
                          _b64(secrets.token_bytes(32)))
            rid, challenge = secrets.token_hex(16), _b64(secrets.token_bytes(32))
            expires = int(_now()) + CEREMONY_TTL
            state["registrations"][rid] = {
                "person": person, "code_hash": code_hash, "challenge": challenge,
                "user_handle": handle, "expires_at": expires}
            _save(state)
        return {"registrationId": rid, "person": person, "expiresAt": expires, "publicKey": {
            "rp": {"id": config.rp_id, "name": "Portunus"},
            "user": {"id": handle, "name": person, "displayName": person},
            "challenge": challenge,
            "pubKeyCredParams": [{"type": "public-key", "alg": alg} for alg in ALGORITHMS],
            "timeout": CEREMONY_TTL * 1000,
            "excludeCredentials": _descriptors(mine),
            "authenticatorSelection": {"residentKey": "preferred",
                                       "userVerification": "required"},
            "attestation": "none"}}, f"registration:{rid}"
    return _audited(audit, "passkey_register_begin", body.get("person"), step)


def register_finish(audit: AuditChain, body: dict) -> dict:
    """{"person", "code", "registrationId", "credential", "label"?}: store the
    public key. Any attempt uses up the registration and the code."""
    def step():
        person = _need_person(body.get("person"))
        _need_fido2()
        label = body.get("label", "")
        if label != "" and not _is_text(label):
            raise PasskeyError("bad_label", f"label must be up to {TEXT_MAX} printable characters")
        code_hash, rid = _hash_code(body.get("code")), body.get("registrationId")
        with _locked():
            state = _load()
            code = state["codes"].pop(code_hash, None)
            reg = state["registrations"].pop(rid, None) if _is_id(rid) else None
            _save(state)
            _check_code(code, person)
            if (not reg or reg["person"] != person or reg["code_hash"] != code_hash
                    or reg["expires_at"] <= _now()):
                raise PasskeyError("unknown_registration",
                                   "that registration is unknown, used or expired")
            cid, record = _check_registration(body.get("credential"), reg, load_config())
            if cid in state["credentials"]:
                raise PasskeyError("already_registered", "that passkey is already registered")
            # Recorded before it is stored: if the log cannot be written, the
            # passkey never becomes usable.
            audit.append("passkey_register_finish", _target(person), f"ok credential:{cid}")
            state["credentials"][cid] = {
                "person": person, "user_handle": reg["user_handle"], "label": label,
                "created_at": int(_now()), "last_used_at": None, **record}
            # Codes minted at a bare terminal were only good while no passkey
            # existed. Now one does, so none of them can bring in another
            # (GH #362). Codes from before this rule carry no "by".
            open_codes = {k for k, v in state["codes"].items() if v.get("by", "terminal") == "terminal"}
            state["codes"] = {k: v for k, v in state["codes"].items() if k not in open_codes}
            state["registrations"] = {k: v for k, v in state["registrations"].items()
                                      if v["code_hash"] not in open_codes}
            _save(state)
        return {"registered": True, "person": person, "credentialId": cid, "label": label}, None
    return _audited(audit, "passkey_register_finish", body.get("person"), step)


def _check_registration(credential: Any, reg: dict, config: Config) -> Tuple[str, dict]:
    server = _server(config)
    try:
        from fido2.webauthn import AttestationObject

        raw_id = _unb64(credential["rawId"])
        response = credential["response"]
        client = _unb64(response["clientDataJSON"])
        attestation = _unb64(response["attestationObject"])
        _check_client(client, AttestationObject(attestation).auth_data, "webauthn.create",
                      _unb64(reg["challenge"]), config)
        auth_data = server.register_complete(
            {"challenge": reg["challenge"], "user_verification": "required"},
            {"rawId": _b64(raw_id), "type": credential["type"],
             "response": {"clientDataJSON": _b64(client),
                          "attestationObject": _b64(attestation)}})
        data = auth_data.credential_data
        if data.credential_id != raw_id or data.public_key[3] not in ALGORITHMS:
            raise ValueError
        transports = response.get("transports") or []
        if not isinstance(transports, list) or not all(
                isinstance(t, str) and re.fullmatch(r"[a-z-]{1,20}", t) for t in transports):
            raise ValueError
    except PasskeyError:
        raise
    except Exception:   # the library raises many types on bad input; all mean no
        raise PasskeyError("bad_registration", "the browser's registration answer is not "
                                               "valid") from None
    return _b64(raw_id), {"data": _b64(bytes(data)), "sign_count": auth_data.counter,
                          "transports": transports[:8]}


# --- challenge and verify -----------------------------------------------------

def create_challenge(audit: AuditChain, payload: str, person: str) -> dict:
    """Request options for the browser, bound to one payload and one person."""
    def step():
        _need_person(person)
        if not _is_hash(payload):
            raise PasskeyError("bad_payload_hash", "payload hash must be 64 lowercase hex "
                                                   "characters")
        _need_fido2()
        config = load_config()
        with _locked():
            state = _load()
            mine = _credentials_of(state, person)
            if not mine:
                raise PasskeyError("no_passkey", "that person has no passkey; enrol one with "
                                                 "`portunus passkey enroll-code`")
            _drop_expired(state)
            nonce, cid = secrets.token_bytes(32), secrets.token_hex(16)
            expires = int(_now()) + CEREMONY_TTL
            state["challenges"][cid] = {"person": person, "payload_hash": payload,
                                        "nonce": _b64(nonce), "expires_at": expires}
            _save(state)
        return {"challengeId": cid, "person": person, "payloadHash": payload,
                "nonce": _b64(nonce), "expiresAt": expires, "publicKey": {
                    "challenge": _b64(_challenge_bytes(nonce, payload)),
                    "rpId": config.rp_id,
                    "allowCredentials": _descriptors(mine),
                    "userVerification": "required",
                    "timeout": CEREMONY_TTL * 1000}}, f"challenge:{cid} payload:{payload}"
    return _audited(audit, "passkey_challenge", person, step)


def _challenge_bytes(nonce: bytes, payload: str) -> bytes:
    return hashlib.sha256(nonce + bytes.fromhex(payload)).digest()


def verify(audit: AuditChain, text: str) -> dict:
    """The verifier command: `votum.verify/1` JSON in, a verdict out. Never
    raises on bad input. verified is True only after the audit entry is on
    disk, and the challenge is gone whatever the answer."""
    seen: dict = {}
    try:
        result = _verify(text, seen)
        detail = (f"payload:{result['payloadHash']} challenge:{seen['challenge']} "
                  f"credential:{result['credentialId']}")
        audit.append("passkey_verify", _target(result["person"]), f"ok {detail}")
        return result
    except PasskeyError as exc:
        reason, message = exc.reason, str(exc)
    except Exception:
        reason, message = "internal_error", "unexpected error; nothing was accepted"
    extra = f" challenge:{seen['challenge']}" if seen.get("challenge") else ""
    try:
        audit.append("passkey_verify", _target(seen.get("person")), f"refused:{reason}{extra}")
    except Exception:
        pass    # still a refusal, and saying so matters more than the entry
    return {"verified": False, "reason": reason, "message": message}


def _verify(text: str, seen: dict) -> dict:
    _need_fido2()
    request = parse_object(text)
    person, payload, proof = (request.get(k) for k in ("person", "payloadHash", "proof"))
    seen["person"] = person
    challenge_id = proof.get("challengeId") if isinstance(proof, dict) else None
    with _locked():
        state = _load()
        # Use the challenge up first, and on disk, before judging anything.
        entry = None
        if _is_id(challenge_id):
            seen["challenge"] = challenge_id
            entry = state["challenges"].pop(challenge_id, None)
            if entry:
                _save(state)
        if (set(request) != {"format", "payloadHash", "person", "proof"}
                or request["format"] != VERIFY_FORMAT or not _is_hash(payload)
                or not _is_person(person) or not isinstance(proof, dict)):
            raise PasskeyError("malformed_request", f"expected a {VERIFY_FORMAT} request")
        if (proof.get("type") != PROOF_TYPE or set(proof) - {"userHandle"} != set(_PROOF_REQUIRED)
                or not _is_id(challenge_id)):
            raise PasskeyError("malformed_proof", f"expected a {PROOF_TYPE} proof")
        if not entry:
            raise PasskeyError("unknown_challenge", "that challenge is unknown or already used")
        if entry["expires_at"] <= _now():
            raise PasskeyError("challenge_expired", "that challenge has expired; ask again")
        if entry["payload_hash"] != payload:
            raise PasskeyError("payload_mismatch", "that challenge was made for another payload")
        if entry["person"] != person:
            raise PasskeyError("person_mismatch", "that challenge was made for another person")
        config = load_config()
        credential_id = proof["credentialId"]
        try:
            _unb64(credential_id)
        except ValueError:
            raise PasskeyError("malformed_proof", "credentialId is not base64url") from None
        credential = _credentials_of(state, person).get(credential_id)
        if not credential:
            raise PasskeyError("unknown_credential", "that is not a passkey of this person")
        challenge = _challenge_bytes(_unb64(entry["nonce"]), payload)
        count = _check_assertion(proof, credential, challenge, config)
        # Synced passkeys always report 0. Any other counter must go up:
        # standing still or going back means a second copy of the key exists.
        if (count or credential["sign_count"]) and count <= credential["sign_count"]:
            raise PasskeyError("counter_regression", "the passkey's use counter did not go up, so "
                               "it may have been copied; remove it and enrol again")
        credential.update(sign_count=count, last_used_at=int(_now()))
        _save(state)
    # Votum refuses an answer with any field besides these six.
    return {"verified": True, "payloadHash": payload, "person": person, "userVerified": True,
            "method": "passkey", "credentialId": credential_id}


def _check_assertion(proof: dict, credential: dict, challenge: bytes, config: Config) -> int:
    """Check one assertion and return its use counter, or refuse."""
    server = _server(config)
    try:
        from fido2.webauthn import AttestedCredentialData, AuthenticatorData

        client, auth_raw, signature = (
            _unb64(proof[k]) for k in ("clientDataJSON", "authenticatorData", "signature"))
        handle = proof.get("userHandle")
        if handle is not None:
            _unb64(handle)
        auth_data = AuthenticatorData(auth_raw)
        _check_client(client, auth_data, "webauthn.get", challenge, config)
    except PasskeyError:
        raise
    except Exception:
        raise PasskeyError("malformed_proof", "the browser's answer cannot be read") from None
    if handle is not None and handle != credential["user_handle"]:
        raise PasskeyError("wrong_user_handle", "the passkey names a different user")
    try:
        server.authenticate_complete(
            {"challenge": _b64(challenge), "user_verification": "required"},
            [AttestedCredentialData(_unb64(credential["data"]))],
            {"rawId": proof["credentialId"], "type": "public-key", "response": {
                "clientDataJSON": _b64(client), "authenticatorData": _b64(auth_raw),
                "signature": _b64(signature)}})
    except Exception:
        raise PasskeyError("bad_signature", "the passkey's signature does not match") from None
    return auth_data.counter


# --- list and remove ----------------------------------------------------------

def list_passkeys(audit: AuditChain, person: Optional[str] = None) -> dict:
    """Works without fido2, so a lost passkey can always be found."""
    def step():
        if person is not None:
            _need_person(person)
        credentials = _load()["credentials"]
        return {"passkeys": [
            {"person": c["person"], "credentialId": cid, "label": c["label"],
             "transports": c["transports"], "createdAt": c["created_at"],
             "lastUsedAt": c["last_used_at"],
             # A letter from another alphabet can look like a Latin one.
             "nonAsciiName": not c["person"].isascii()}
            for cid, c in credentials.items() if person in (None, c["person"])]}, ""
    return _audited(audit, "passkey_list", person, step)


def remove(audit: AuditChain, person: str, credential_id: str) -> dict:
    """Forget one passkey, and cancel the person's enrolment codes and open
    registrations, so none of them can bring a new one in afterwards. The
    caller has already checked a human is asking."""
    def step():
        _need_person(person)
        with _locked():
            state = _load()
            if credential_id not in _credentials_of(state, person):
                raise PasskeyError("unknown_credential", "that is not a passkey of this person")
            del state["credentials"][credential_id]
            for name in ("codes", "registrations"):
                state[name] = {k: v for k, v in state[name].items() if v["person"] != person}
            try:
                _save(state)
            except OSError:
                raise PasskeyError("not_removed", "the change could not be saved, so assume this "
                                   "passkey still works; fix the Portunus home (is the disk "
                                   "full?) and run this again") from None
        return {"removed": True, "person": person, "credentialId": credential_id}, None
    result = _audited(audit, "passkey_remove", person, step)
    # The opposite order to register_finish, on purpose. A missing log line is
    # safer than a lost passkey that still works, so a broken log must not stop
    # a removal. The owner is told about the gap instead.
    try:
        audit.append("passkey_remove", _target(person), f"ok credential:{credential_id}")
    except OSError:
        raise PasskeyError("removed_not_audited", "the passkey was removed and no longer works, "
                           "but this could not be written to the audit log; check the log "
                           "with `portunus verify`") from None
    return result
