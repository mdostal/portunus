"""Petitio — the approval-gate wrapper: grant / gate / approve + the lifecycle guard.

Petitio wraps every OSTIARIUS request so access is always gated.

Ported from the approval + lifecycle layer of ``bin/secrets``. The broker
owns the *policy* decisions; the resolver asks it one question before every
fetch: ``check_injectable(name)``. If the answer is no, nothing is fetched.

  * lifecycle guard  — dropped/revoked references fail closed
  * gate/approve     — a reference can require a time-boxed human approval
  * grant            — an explicit, audited widening of access

Every decision is written to the audit chain.
"""
from __future__ import annotations

import os
import secrets
import time
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Literal, Optional
from urllib.parse import quote as url_quote, unquote

from . import places, roles
from .audit import AuditChain
from .paths import home
from .plaintext import word
from .registry import Registry, Reference
from .request_view import command


def _label(name: str, sm_name: str) -> str:
    """`ref-name (vault-key)`, or just the name when the two are the same."""
    return name if not sm_name or sm_name == name else f"{name} ({sm_name})"


class NotInjectable(RuntimeError):
    """Raised when a reference's lifecycle state forbids injection."""


class ApprovalRequired(RuntimeError):
    """Raised when a gated reference has no valid (unexpired) approval."""


class NotAuthorized(RuntimeError):
    """Raised when enforcement is on (portunus-petitio-rbac Story 03,
    `portunus roles enforce on`) and roles.evaluate() denies the requester.
    Distinct from NotInjectable (wrong lifecycle state) and ApprovalRequired
    (needs a human approval) -- this is specifically "wrong identity/scope"."""


@dataclass(frozen=True)
class Identity:
    """A principal that might request a secret -- the seam Petitio's future
    access-level enforcement will consume. Not enforced anywhere yet (see
    Broker.check_injectable's requester parameter); this exists so every
    call site already threads an identity through, ahead of the policy
    engine that will eventually read it.

    from_env() resolves the same way AuditChain's own actor resolution
    already does (DOSTAL_AGENT for agents, USER for humans) -- no new
    resolution mechanism, reuses the existing seed.
    """

    name: str
    kind: Literal["human", "agent", "system"]

    @staticmethod
    def from_env() -> "Identity":
        agent = os.environ.get("DOSTAL_AGENT")
        if agent:
            return Identity(name=agent, kind="agent")
        return Identity(name=os.environ.get("USER", "unknown"), kind="human")


class Broker:
    def __init__(self, registry: Registry, audit: Optional[AuditChain] = None,
                 approvals_dir: Optional[Path] = None):
        self.registry = registry
        self.audit = audit or AuditChain()
        self.approvals_dir = Path(approvals_dir) if approvals_dir else home() / "approvals"
        # The bindings the caller's router uses. None: read them from disk.
        self.bindings = None
        # The Infisical mappings that this caller's reads use. None: from disk.
        self.mappings = None
        self._rotating = ""         # the reference that an approved rotation is changing
        self._shared: dict = {}     # which gated references each checked one shares a value with
        self.approvals_dir.mkdir(parents=True, exist_ok=True)
        try:
            self.approvals_dir.chmod(0o700)
        except OSError:
            pass

    # --- lifecycle guard -------------------------------------------------
    def check_injectable(self, name: str, requester: Optional[Identity] = None,
                         consume: bool = True, command_grant=None,
                         read_as: Optional[Reference] = None,
                         action: str = "read") -> Reference:
        """Return the Reference iff it may be injected right now, else raise.

        Enforces the lifecycle state and the approval gate. This is the
        single chokepoint the resolver calls before any value is fetched.

        `requester` feeds a policy evaluation (portunus-petitio-rbac
        Story 02, design-discussion.md §4/§6): every call with a real
        `requester` gets a `would-allow`/`would-deny` audit line reflecting
        what `roles.evaluate()` decided. Whether that decision can also
        raise `NotAuthorized` depends entirely on
        `roles.enforcement_is_on()` (Story 03, `portunus roles enforce`) --
        default off, so a fresh vault's behavior is unchanged. Even with
        enforcement on, a scope with zero configured policies still always
        allows -- enforcement only ever denies within a scope that has at
        least one policy, for a principal not named there
        (design-discussion.md §5, "permissive-if-unconfigured").

        A single-use approval (an approved request, GH #251) is used up by
        the call that passes the gate. Bulk callers that only look (leak
        scan, sync) pass ``consume=False``: a single-use approval then
        counts as no approval, so they can neither use it up nor read
        through it.

        `command_grant` (PANT-1792, exact-command consent) is a frozen
        ``command_consent.ConsentProof`` duck-typed here (covers()/live()):
        when present it is the ONLY authority for the approval gate -- it
        must cover this exact reference and be unexpired, and the classic
        name-scoped approval token is neither consulted nor consumed. The
        full binding (caller, executable identity, argv, directory, runtime)
        was already verified by the consent boundary before this call;
        lifecycle and roles policy still apply unchanged. With no proof
        (every pre-PANT-1792 caller) behavior is byte-identical.

        For an agent the gate belongs to the value, not to the name (GH
        #345): when `name` reads from the same place as another gated
        reference, or Portunus cannot tell them apart, that reference must be
        approved as well. `read_as` is for a caller that reads the value from
        another store or project than the reference says. `action` is "read" or
        "rotate": an approval that answered a request covers only the one the
        owner was shown.
        """
        ref = self.registry.require(name)
        state = ref.state or "enabled"
        # Positive allowlist, not a denylist: any state other than
        # enabled/locked fails closed by default, including states added
        # after this check was written (e.g. "requested"). A denylist would
        # silently treat an unrecognized future state as injectable.
        if state not in ("enabled", "locked"):
            self.audit.append("resolve", ref.sm_name, f"denied-{state}")
            vault_key = ref.sm_name or "<vault-key>"
            hints = {
                "dropped": f"re-enable it: {command('state', name, 'enabled')}",
                "requested": (
                    "a human must fulfill it with "
                    f"`{command('drop', name, vault_key, '--stdin')}`, then run "
                    f"`{command('state', name, 'enabled')}`"
                ),
                "used": "a one-time recovery code that was already handed out",
            }
            # Lead with the reference name the caller typed (GH #257): the
            # vault key alone is hard to match back to `{{secret:NAME}}`.
            raise NotInjectable(
                f"{_label(name, ref.sm_name)} is {state} — not injectable "
                f"({hints.get(state, 'contact the owner')})"
            )
        same = self._same_value(ref, read_as)
        self._shared[name] = {item.name for item in same}
        gated = [item for item in ([ref] if ref.approval == "required" else []) + same
                 if item.name != self._rotating]
        tokens = [item for item in gated if not self._check_consent(ref, item, command_grant)]
        # With several, look at all of them first, so that a missing approval
        # does not use up the others.
        if consume and len(tokens) > 1:
            for item in tokens:
                self._check_approval(ref, item, peek=True, action=action)
        for item in tokens:
            self._check_approval(ref, item, consume=consume, action=action)
        if requester is not None:
            decision = roles.evaluate(roles.load_policies(), requester, ref)
            verb = "would-allow" if decision.allow else "would-deny"
            self.audit.append("resolve", ref.sm_name, f"{verb}:{decision.reason}")
            if not decision.allow and roles.enforcement_is_on():
                raise NotAuthorized(
                    f"{ref.sm_name} is not authorized for {requester.name} "
                    f"— no policy record grants this scope to this identity"
                )
        return ref

    def _same_value(self, ref: Reference, read_as: Optional[Reference]) -> list:
        """The other gated references whose value this agent would get."""
        if not self.registry.agent():
            return []
        from .bitwarden import item_id

        gated = self.registry.gated()
        found = {g.name: g for r in (ref, read_as) if r is not None
                 for g in places.sharing(r, gated, self.bindings, item_id, self.mappings)}
        return [found[name] for name in sorted(found)]

    def check_after_read(self, ref: Reference) -> None:
        """Raise when the value of a gated reference turned up, while `ref` was
        being read, in a place that `ref` reads from: a local copy, for example.
        What was read is then not handed out."""
        for item in self._same_value(ref, None):
            if item.name not in self._shared.get(ref.name, ()) and item.name != self._rotating:
                self._refuse(ref, item)

    @contextmanager
    def rotation(self, ref: Reference):
        """Everything that rotates an item or sends its value on runs inside
        this (GH #345). For an agent, a gated item needs the owner's approval
        first, once for the whole rotation. The adapters read the local value
        directly, so the check looks at that one too."""
        if not self.registry.agent():
            yield
            return
        others = self._same_value(ref, replace(ref, backend="local"))
        if others:      # its own tags say where the value goes, and nobody approved those
            self.audit.append("rotate", ref.sm_name, f"refused:same-value-as:{word(others[0].name)}")
            raise ApprovalRequired(
                f"{_label(ref.name, ref.sm_name)} has the same stored value as "
                f"{_label(others[0].name, others[0].sm_name)}, which is gated. Rotate that one, "
                "with the owner's approval.")
        if ref.approval == "required":
            self.check_injectable(ref.name, requester=Identity.from_env(), action="rotate")
            self._rotating = ref.name
        else:
            self.registry.check_agent_store(ref)
        self.registry.recording = ref.name
        try:
            yield
        finally:
            self._rotating = self.registry.recording = ""

    def _check_consent(self, ref: Reference, item: Reference, grant) -> bool:
        """True when the exact-command consent covers `item`, False when it
        needs an approval of its own."""
        if grant is None or (item is not ref and not grant.covers(item.name)):
            return False
        if not grant.covers(item.name):
            self.audit.append("resolve", ref.sm_name,
                              f"consent-not-for:{ref.name} grant:{grant.grant_id}")
            raise ApprovalRequired(
                f"{_label(ref.name, ref.sm_name)} is not covered by command consent "
                f"{grant.grant_id} — fresh consent is needed for this reference"
            )
        if not grant.live():
            self.audit.append("resolve", item.sm_name, f"consent-expired grant:{grant.grant_id}")
            raise ApprovalRequired(
                f"{_label(item.name, item.sm_name)}: command consent "
                f"{grant.grant_id} has expired — request fresh consent"
            )
        self.audit.append("resolve", item.sm_name, f"consent:{grant.grant_id}")
        return True

    def _check_approval(self, ref: Reference, item: Reference, consume: bool = False,
                        peek: bool = False, action: str = "read") -> None:
        if not self._has_valid_approval(item.name, consume=consume, peek=peek, action=action):
            self._refuse(ref, item, action)

    def _refuse(self, ref: Reference, item: Reference, action: str = "read") -> None:
        self.audit.append("resolve", item.sm_name, "pending-approval")
        if item is ref:
            ask = (f". To ask for it: {command('request-approval', ref.name)} --action rotate"
                   if action == "rotate" else "")
            raise ApprovalRequired(
                f"{_label(ref.name, ref.sm_name)} needs approval{' to rotate' if ask else ''} — "
                f"a human must run: {command('approve', ref.name)}{ask}"
            )
        self.audit.append("resolve", ref.sm_name, f"refused:same-value-as:{word(item.name)}")
        hint = (" If they are different items, name both by their Bitwarden id."
                if ref.sm_name.startswith("bitwarden:") else "")
        raise ApprovalRequired(
            f"{_label(ref.name, ref.sm_name)} reads the same stored value as "
            f"{_label(item.name, item.sm_name)}, which is gated, or Portunus cannot tell them "
            f"apart.{hint} It needs approval — a human must run: {command('approve', item.name)}"
        )

    # --- session access gate (portunus-session-access-gate) --------------
    def check_session_access(
        self,
        site: str,
        account: str,
        *,
        org: str = "",
        project: str = "",
        env: str = "",
        repo: str = "",
        requester: Optional[Identity] = None,
    ) -> None:
        """Gate a session's fetch boundary (`session load`) through the
        exact same roles.evaluate() seam check_injectable() already uses.
        A session isn't a Registry Reference (no sm_name/state/approval
        lifecycle) -- roles.evaluate()/_scope_matches() are fully
        duck-typed, so a synthetic, in-memory Reference (never persisted)
        is all that's needed, no second gating mechanism.

        Same posture as check_injectable() exactly: `requester is None`
        fails open; a real requester always gets a would-allow/would-deny
        audit line; NotAuthorized is raised only when the decision denies
        AND roles.enforcement_is_on() (permissive-if-unconfigured holds
        the same way). Only `session load` calls this -- store/remove/
        inspect/list stay ungated, mirroring check_injectable's own
        write/metadata-view exemption (drop/retag/reg show aren't gated
        either).
        """
        if requester is None:
            return
        synthetic_ref = Reference(
            name=f"session:{site}:{account}", sm_name="",
            org=org, project=project, env=env, repo=repo,
        )
        decision = roles.evaluate(roles.load_policies(), requester, synthetic_ref)
        verb = "would-allow" if decision.allow else "would-deny"
        self.audit.append("session_access", f"{site}:{account}", f"{verb}:{decision.reason}")
        if not decision.allow and roles.enforcement_is_on():
            raise NotAuthorized(
                f"session {site}/{account} is not authorized for {requester.name} "
                f"— no policy record grants this scope to this identity"
            )

    # --- gate / approve --------------------------------------------------
    def gate(self, name: str, on: bool = True) -> Reference:
        ref = self.registry.set_approval(name, on)
        self.audit.append("gate", ref.sm_name, "required" if on else "off")
        return ref

    def approve(self, name: str, ttl: int = 3, approver: Optional[str] = None,
                ttl_seconds: Optional[int] = None, once: bool = False,
                requester: str = "", channel: str = "", request_id: str = "",
                factor: str = "", action: str = "", item: str = "") -> Path:
        """Grant a time-boxed approval. By default it lasts `ttl` audit-clock
        ticks; pass `ttl_seconds` instead for a wall-clock window (e.g. a
        two-hour sudo session), which isn't capped by access count.

        `once` makes it single-use: exactly one resolve passes the gate,
        then the approval is gone. `requester` binds it to that requester
        (see approval.requester_name); anyone else is refused. `action` limits
        it to "read" or "rotate", and `item` (an item_hash) to the item as the
        owner saw it. `channel`,
        `request_id` and `factor` are recorded in the audit entry."""
        ref = self.registry.require(name)
        approver = approver or os.environ.get("USER", "unknown")
        token = self.approvals_dir / name
        if ttl_seconds is not None:
            expiry = f"exp_at={int(time.time()) + int(ttl_seconds)}"
        else:
            expiry = f"exp={self._clock_now() + ttl}"
        # Quoted, so that a name with a space in it cannot add a field.
        fields = [f"approved_by={url_quote(approver, safe='@:')}", expiry]
        if once:
            fields.append("uses=1")
        if requester:
            fields.append(f"for={url_quote(requester, safe='@:')}")
        for key, val in (("req", request_id), ("act", action), ("item", item)):
            if val:
                fields.append(f"{key}={val}")
        tmp = self.approvals_dir / f".{name}.{secrets.token_hex(4)}.tmp"
        tmp.write_text(" ".join(fields) + "\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, token)
        result = f"approved:{word(approver)}"
        for key, val in (("requester", requester), ("channel", channel),
                         ("request", request_id), ("factor", factor)):
            if val:
                result += f" {key}:{word(val)}"
        if once:
            result += " uses:1"
        self.audit.append("approve", ref.sm_name, result)
        return token

    def approval_status(self, name: str) -> dict:
        """Read-only view of one reference's gate (GH #257, the UI's gate
        controls): whether it is gated, whether an approval is live and
        until when, and whether an access is waiting on a human. Never
        deletes an expired token (unlike ``_has_valid_approval``), never
        touches a value.

        ``pending`` is true when the gate is on, no approval is live, and
        the audit log holds a ``pending-approval`` denial newer than the
        last ``approve`` of this reference -- someone tried and is waiting.
        """
        ref = self.registry.require(name)
        status = {
            "name": ref.name,
            "sm_name": ref.sm_name,
            "state": ref.state or "enabled",
            "gated": ref.approval == "required",
            "approved": False,
            "approved_by": "",
            "expires_at": None,   # epoch seconds, wall-clock approvals
            "ticks_left": None,   # audit-clock approvals
            "single_use": False,  # one resolve, then the approval is gone
            "approved_for": "",   # the only requester the approval works for
            "pending": False,
            "last_requested_seq": None,
            "last_requested_ts": None,
        }
        token = self.approvals_dir / name
        try:
            fields = self._parse_token(token.read_text())
        except OSError:
            fields = {}
        try:
            exp = int(fields["exp"]) if "exp" in fields else None
            exp_at = int(fields["exp_at"]) if "exp_at" in fields else None
        except ValueError:
            exp = exp_at = None
        if exp_at is not None:
            if time.time() <= exp_at:
                status["approved"] = True
                status["expires_at"] = exp_at
        elif exp is not None:
            left = exp - self._clock_now()
            if left >= 0:
                status["approved"] = True
                status["ticks_left"] = left
        if status["approved"]:
            status["approved_by"] = fields.get("approved_by", "")
            # A single-use approval lets one resolve through; a bound one
            # only works for the requester it names (GH #251).
            status["single_use"] = "uses" in fields
            status["approved_for"] = fields.get("for", "")
        last_approve = -1
        last_pending = None
        for entry in self.audit.entries():
            if entry.get("secret") != ref.sm_name:
                continue
            if entry.get("action") == "approve":
                last_approve = int(entry.get("seq", 0))
            elif entry.get("action") == "resolve" and entry.get("result") == "pending-approval":
                last_pending = entry
        if last_pending is not None and int(last_pending.get("seq", 0)) > last_approve:
            status["last_requested_seq"] = last_pending.get("seq")
            status["last_requested_ts"] = last_pending.get("ts")
            status["pending"] = status["gated"] and not status["approved"]
        return status

    @staticmethod
    def _parse_token(text: str) -> dict:
        out: dict = {}
        for part in text.split():
            key, _, raw = part.partition("=")
            out[key] = unquote(raw)
        return out

    def _has_valid_approval(self, name: str, consume: bool = True, peek: bool = False,
                            action: str = "read") -> bool:
        """`peek` counts a single-use approval without using it up."""
        from .approval import requester_name
        from .request_view import item_hash

        token = self.approvals_dir / name
        try:
            fields = self._parse_token(token.read_text())
        except OSError:
            return False
        try:
            exp = int(fields.get("exp", "0"))
            exp_at = int(fields["exp_at"]) if "exp_at" in fields else None
            uses = int(fields["uses"]) if "uses" in fields else None
        except ValueError:
            token.unlink(missing_ok=True)
            return False
        if exp_at is not None:
            live = time.time() <= exp_at
        else:
            live = exp >= self._clock_now()
        if not live:
            token.unlink(missing_ok=True)
            return False
        bound = fields.get("for", "")
        if bound and bound != requester_name():
            ref = self.registry.get(name)
            self.audit.append("resolve", ref.sm_name if ref else name,
                              f"approval-not-for:{word(requester_name())}")
            return False
        if fields.get("act", action) != action:
            return False
        if fields.get("item") and fields["item"] != item_hash(self.registry.require(name)):
            return False
        if uses is None or peek:
            return True
        if not consume:
            return False
        # Single use: claim the token with an atomic rename so that of two
        # concurrent resolves exactly one gets through.
        claimed = self.approvals_dir / f".{name}.claimed.{os.getpid()}.{secrets.token_hex(4)}"
        try:
            os.rename(token, claimed)
        except OSError:
            return False
        claimed.unlink(missing_ok=True)
        return True

    def _clock_now(self) -> int:
        # Same recovery as AuditChain._tick(): a missing/corrupt .clock falls
        # back to the log's highest seq, so approval expiry doesn't shift.
        return self.audit.current_seq()

    # --- grant -----------------------------------------------------------
    def grant(self, name: str, member: str) -> Reference:
        """Record an intended widening of access in the audit log -- ONLY.

        This makes no IAM change anywhere: it does not call ``gcloud secrets
        add-iam-policy-binding`` or any other provider API, and it does not
        touch roles.json. The ``grant`` audit line records intent; applying
        the actual permission is up to the caller.
        """
        ref = self.registry.require(name)
        self.audit.append("grant", ref.sm_name, f"granted:{member}")
        return ref
