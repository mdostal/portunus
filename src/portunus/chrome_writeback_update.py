"""Chrome saved-login write-back, end to end: deliver, verify by digest, audit
(portunus-chrome-credential-writeback, Story 05).

``update()`` runs what ``portunus browser update <chrome-ref> --from <ref>``
does once ``chrome_writeback.plan()`` has produced a plan:

1. Portunus-side consent (operator Q5): an interactive confirm or ``--yes``.
   Chrome applies an update with no prompt of its own (spike F1), so this is
   the only human gate. A decline resolves, launches and writes nothing.
2. Resolve ``--from`` once, at the resolver boundary, and hand the value to
   the delivery driver (driver B, ``chrome_writeback_cdp``; the only driver
   built in this epic).
3. Verify inside that same boundary: re-read the row through
   ``ChromeBackend.access()`` and compare SHA-256 digests in-process. Only a
   boolean (plus the store checked and a row count) leaves ``verify_digest``.
   ``read_password_blob`` is ``LIMIT 1``, so verify also requires that exactly
   one row holds (origin, username) in the store it checked (spike F7 / §5).
4. Append exactly one ``chrome.writeback`` audit entry, whatever happened:
   ``secret`` is the target reference name, ``result`` is
   ``stored|dismissed|verify_failed|error`` plus names and codes, never a value.

A value lives in three places, in memory, for one call: the resolver boundary,
the CDP argument the driver sends, and the ChromeBackend read-back. Neither it
nor the read-back is returned, logged, printed, audited or put in an exception.

``--also-update-chrome`` on ``rotation run`` / ``rotation roll`` (the story's
optional rotation sink, deferred by operator Q4 and built in PANT-2973) calls
``update()`` after the rotation stored its new value; see ``cli._chrome_sink_push``.
"""
from __future__ import annotations

import hashlib
import hmac
import shlex
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Optional

from . import chrome_discovery, chrome_writeback_cdp
from .backend import BackendError, ChromeBackend
from .chrome_writeback import DRIVER_CDP_TEST_PROFILE, WritebackError, WritePlan

AUDIT_ACTION = "chrome.writeback"

RESULT_STORED = "stored"
RESULT_DISMISSED = "dismissed"
RESULT_VERIFY_FAILED = "verify_failed"
RESULT_ERROR = "error"

CONSENT_YES_FLAG = "yes-flag"
CONSENT_INTERACTIVE = "interactive"
CONSENT_DECLINED = "declined"
CONSENT_NONE = "none"

# The store verify reads: ChromeBackend.access() decrypts from Login Data only.
VERIFY_STORE = "profile"
_STORE_FILES = chrome_discovery.LOGIN_DATA_FILES


@dataclass(frozen=True)
class VerifyResult:
    """What the read-back showed. Never carries either value or a digest."""

    matched: bool
    store: str = VERIFY_STORE
    rows: int = 0
    detail: str = ""

    @property
    def store_file(self) -> str:
        return _STORE_FILES.get(self.store, self.store)

    def as_dict(self) -> dict:
        return {**asdict(self), "store_file": self.store_file}


@dataclass(frozen=True)
class UpdateResult:
    result: str
    target: str
    target_ref: str
    source_ref: str
    consent: str
    delivery: Optional[chrome_writeback_cdp.DeliveryOutcome] = None
    verify: Optional[VerifyResult] = None
    error: str = ""
    audit_result: str = ""

    @property
    def ok(self) -> bool:
        return self.result == RESULT_STORED

    def retry_command(self) -> str:
        return f"portunus browser update {shlex.quote(self.target)} --from {shlex.quote(self.source_ref)}"

    def as_dict(self) -> dict:
        return {
            "result": self.result,
            "target": self.target,
            "target_ref": self.target_ref,
            "source_ref": self.source_ref,
            "consent": self.consent,
            "delivery": self.delivery.as_dict() if self.delivery else None,
            "verify": self.verify.as_dict() if self.verify else None,
            "error": self.error,
            "audit_result": self.audit_result,
        }


def _sha256(text: str) -> bytes:
    return hashlib.sha256(text.encode("utf-8")).digest()


def _scrub(text: str, *values: str) -> str:
    for v in values:
        if v and len(v) >= 3:
            text = text.replace(v, "[redacted]")
    return text


def count_rows(write_plan: WritePlan, user_data_dir, store: str = VERIFY_STORE) -> int:
    """How many rows in ``store`` hold (origin, username). Metadata only."""
    root = Path(user_data_dir) if user_data_dir is not None else None
    profile = next((p for p in chrome_discovery.discover_profiles(root) if p.dir_name == write_plan.profile), None)
    if profile is None:
        return 0
    return sum(
        1 for login in chrome_discovery.list_logins(profile, store=store)
        if login.origin_url == write_plan.origin and login.username_value == write_plan.username
    )


def verify_digest(write_plan: WritePlan, value: str, user_data_dir,
                  backend: Optional[ChromeBackend] = None) -> VerifyResult:
    """Does Chrome's saved password for the plan's row now equal ``value``?

    Reads back through ``ChromeBackend.access()`` and compares SHA-256 digests
    in-process. The read-back, the value and both digests stay in this frame.
    """
    rows = count_rows(write_plan, user_data_dir)
    if rows != 1:
        return VerifyResult(False, rows=rows, detail=(
            f"expected exactly one row for {write_plan.username!r} at {write_plan.origin!r} in "
            f"{_STORE_FILES[VERIFY_STORE]}, found {rows}"))
    backend = backend or ChromeBackend(user_data_dir=Path(user_data_dir) if user_data_dir is not None else None)
    try:
        readback = backend.access(write_plan.target_ref)
    except BackendError as exc:
        return VerifyResult(False, rows=rows, detail=_scrub(f"read-back failed: {exc}", value))
    try:
        matched = hmac.compare_digest(_sha256(readback), _sha256(value))
    finally:
        del readback
    return VerifyResult(matched, rows=rows, detail="" if matched else (
        f"Chrome's {_STORE_FILES[VERIFY_STORE]} still does not hold the new value for this row"))


def _audit_result(result: str, source_ref: str, consent: str, *,
                  code: str = "", verify: Optional[VerifyResult] = None) -> str:
    parts = [result]
    if code:
        parts.append(code)
    if verify is not None and result == RESULT_VERIFY_FAILED:
        parts.append(f"store={verify.store}")
        parts.append(f"rows={verify.rows}")
    parts.append(f"from={source_ref}")
    parts.append(f"consent={consent}")
    return ":".join(parts)


def update(
    resolver,
    write_plan: WritePlan,
    user_data_dir,
    audit,
    *,
    yes: bool = False,
    confirm: Optional[Callable[[WritePlan], bool]] = None,
    target_name: str = "",
    backend: Optional[ChromeBackend] = None,
    deliver_value: Optional[Callable[..., chrome_writeback_cdp.DeliveryOutcome]] = None,
    **driver_kwargs,
) -> UpdateResult:
    """Deliver ``write_plan.source_ref``'s value into Chrome, verify it by
    digest, and append exactly one ``chrome.writeback`` audit entry.

    Consent: ``yes=True`` is ``--yes``; otherwise ``confirm(plan)`` is asked
    once before anything is resolved. With neither, nothing is delivered (an
    update needs consent). ``target_name`` is the name the operator used (a
    registered reference or the raw ``chrome:`` sm_name); it is the audit
    entry's ``secret``. ``deliver_value`` and ``backend`` are test seams.
    Exceptions still produce the one audit entry (``error:<ExceptionClass>``)
    before they propagate.
    """
    target = target_name or write_plan.target_ref
    deliver_value = deliver_value or chrome_writeback_cdp.deliver_value
    state = {"consent": CONSENT_YES_FLAG if yes else CONSENT_NONE}
    outcome: dict = {}

    def finish(result: str, *, code: str = "", error: str = "", delivery=None, verify=None) -> UpdateResult:
        audit_result = _audit_result(result, write_plan.source_ref, state["consent"], code=code, verify=verify)
        outcome["done"] = True  # set first: a failing append must not be retried below
        audit.append(AUDIT_ACTION, target, audit_result)
        return UpdateResult(result, target, write_plan.target_ref, write_plan.source_ref, state["consent"],
                            delivery=delivery, verify=verify, error=error, audit_result=audit_result)

    try:
        if write_plan.driver != DRIVER_CDP_TEST_PROFILE:
            return finish(RESULT_ERROR, code="no-driver", error=(
                f"chrome write-back: the plan names driver {write_plan.driver!r}: {write_plan.driver_note}"))
        try:
            chrome_writeback_cdp._preflight(user_data_dir)
        except WritebackError as exc:
            return finish(RESULT_ERROR, code=f"preflight-{type(exc).__name__}", error=str(exc))

        if not yes:
            if confirm is None:
                return finish(RESULT_ERROR, code="no-consent", error=(
                    "chrome write-back: an update needs consent -- confirm interactively or pass --yes"))
            if not confirm(write_plan):
                state["consent"] = CONSENT_DECLINED
                return finish(RESULT_DISMISSED, error="declined at the Portunus confirm; nothing was written")
            state["consent"] = CONSENT_INTERACTIVE

        def boundary(raw: str):
            delivered = deliver_value(user_data_dir, write_plan.origin, write_plan.username, raw, **driver_kwargs)
            if not delivered.ok:
                return delivered, None
            return delivered, verify_digest(write_plan, raw, user_data_dir, backend=backend)

        delivered, verified = resolver.resolve_call(f"{{{{secret:{write_plan.source_ref}}}}}", boundary)
        if not delivered.ok:
            code = delivered.outcome.split(":", 1)[1] if delivered.outcome.startswith("error:") else delivered.outcome
            return finish(RESULT_ERROR, code=code, error=delivered.detail or delivered.outcome, delivery=delivered)
        if not verified.matched:
            return finish(RESULT_VERIFY_FAILED, error=verified.detail, delivery=delivered, verify=verified)
        return finish(RESULT_STORED, delivery=delivered, verify=verified)
    except BaseException as exc:
        if not outcome.get("done"):
            # Names only: the exception class, never its message.
            finish(RESULT_ERROR, code=type(exc).__name__)
        raise
