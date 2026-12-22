"""portunus share -- the GCP handover sink (#331).

Copies the references a share plan selected into Secret Manager in a
TARGET project the recipient owns, then lets the operator verify the copy
and remove their own access.

Secret-boundary rules, all pinned in tests/test_share.py:

- a value is fetched through Resolver._fetch (lifecycle, approval, roles
  and audit all apply), held only in a local variable, handed to gcloud on
  stdin (GcloudBackend.add_version/create_secret), and deleted;
- the target's current value is read only to compare SHA-256 digests with
  hmac.compare_digest; neither value nor digest is returned or printed;
- results, audit lines and output carry names, statuses and version ids only.
"""
from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import asdict, dataclass
from typing import Callable, Iterable, List, Optional, Sequence

from .backend import BackendError, GcloudBackend, is_not_found
from .share import Plan

ACCESSOR_ROLE = "roles/secretmanager.secretAccessor"
MEMBER_RE = re.compile(r"(user|group|serviceAccount|domain):[^\s,]+")


def _digest(value: str) -> bytes:
    return hashlib.sha256(value.encode()).digest()


def _same(a: str, b: str) -> bool:
    return hmac.compare_digest(_digest(a), _digest(b))


def validate_member(member: str) -> str:
    if not MEMBER_RE.fullmatch(member or ""):
        raise ValueError(
            f"invalid IAM member {member!r}: want user:EMAIL, group:EMAIL, "
            "serviceAccount:EMAIL or domain:DOMAIN")
    return member


@dataclass
class EntryResult:
    ref: str
    export_name: str
    status: str            # created | updated | unchanged | error | match | differs | missing
    detail: str = ""       # version id or error text; never a value

    def to_dict(self) -> dict:
        return asdict(self)


def _target_value(target: GcloudBackend, name: str, project: str) -> Optional[str]:
    """The target's latest value, or None when it has no secret/version."""
    try:
        return target.access(name, project=project)
    except BackendError as exc:
        if is_not_found(exc):
            return None
        raise


def push(plan: Plan, fetch: Callable[[str], str], target: GcloudBackend, project: str,
         labels: dict, readers: Sequence[str] = (), audit=None) -> List[EntryResult]:
    """Write every plan row into `project`. Idempotent: a row whose target
    value already matches is left alone (no new version). `fetch(ref_name)`
    returns the local value through the gated resolver path."""
    results: List[EntryResult] = []
    for row in plan.rows:
        res = EntryResult(row.ref, row.export_name, "error")
        results.append(res)
        value = None
        current = None
        try:
            value = fetch(row.ref)
            if not value:
                raise BackendError("local value is empty")
            current = _target_value(target, row.export_name, project)
            if current is not None and _same(current, value):
                res.status = "unchanged"
            else:
                try:
                    res.detail = target.add_version(row.export_name, value, project=project)
                    res.status = "updated" if current is not None else "created"
                except BackendError as exc:
                    if not is_not_found(exc):
                        raise
                    res.detail = target.create_secret(row.export_name, value, project=project)
                    res.status = "created"
                target.update_labels(row.export_name, labels, project=project)
            for member in readers:
                target.add_secret_iam_binding(row.export_name, member, ACCESSOR_ROLE,
                                              project=project)
        except Exception as exc:  # noqa: BLE001 - per-entry, reported, never the value
            res.status = "error"
            res.detail = _safe_error(exc)
        finally:
            del value, current
        if audit is not None:
            audit.append("share-push", row.ref,
                         f"{plan.share_id}:{project}/{row.export_name}:{res.status}"
                         + (f" readers:{','.join(readers)}" if readers and res.status != "error"
                            else ""))
    return results


def verify(plan: Plan, fetch: Callable[[str], str], target: GcloudBackend, project: str,
           audit=None) -> List[EntryResult]:
    """Compare each local value with the target's latest version by digest."""
    results: List[EntryResult] = []
    for row in plan.rows:
        res = EntryResult(row.ref, row.export_name, "error")
        results.append(res)
        value = None
        current = None
        try:
            value = fetch(row.ref)
            current = _target_value(target, row.export_name, project)
            if current is None:
                res.status = "missing"
            else:
                res.status = "match" if _same(current, value) else "differs"
        except Exception as exc:  # noqa: BLE001
            res.detail = _safe_error(exc)
        finally:
            del value, current
        if audit is not None:
            audit.append("share-verify", row.ref,
                         f"{plan.share_id}:{project}/{row.export_name}:{res.status}")
    return results


def _safe_error(exc: BaseException) -> str:
    # Backend/broker errors never contain a value (gcloud stderr, policy
    # text). Keep it short and one line.
    return " ".join(str(exc).split())[:240] or exc.__class__.__name__


# --- revoke-self --------------------------------------------------------------

@dataclass
class Removal:
    scope: str        # "secret" | "project"
    resource: str     # secret id or project id
    member: str
    role: str
    status: str = "planned"   # planned | removed | refused | error
    detail: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _bindings_for(policy: dict, members: Iterable[str]):
    wanted = set(members)
    for binding in policy.get("bindings", []) or []:
        for m in binding.get("members", []) or []:
            if m in wanted:
                yield m, binding


def plan_revoke_self(target: GcloudBackend, project: str, members: Sequence[str],
                     secret_names: Sequence[str]) -> List[Removal]:
    """Every IAM binding `members` hold on the share's secrets and on the
    project. Secret-level first: removing the project-level role first
    would take away the right to remove the rest."""
    removals: List[Removal] = []
    for name in secret_names:
        try:
            policy = target.secret_iam_policy(name, project=project)
        except BackendError as exc:
            if is_not_found(exc):
                continue
            raise
        seen = set()
        for member, binding in _bindings_for(policy, members):
            key = (member, binding.get("role", ""))
            if key not in seen:
                seen.add(key)
                removals.append(Removal("secret", name, member, binding.get("role", "")))
    policy = target.project_iam_policy(project=project)
    seen = set()
    for member, binding in _bindings_for(policy, members):
        role = binding.get("role", "")
        if (member, role) in seen:
            continue
        seen.add((member, role))
        removal = Removal("project", project, member, role)
        if role == "roles/owner" and not binding.get("condition"):
            owners = {m for b in policy.get("bindings", []) or []
                      if b.get("role") == "roles/owner" and not b.get("condition")
                      for m in b.get("members", []) or []}
            if owners <= set(members):
                removal.status = "refused"
                removal.detail = ("would leave the project with no owner; make the "
                                  "recipient an owner first")
        removals.append(removal)
    return removals


def apply_revoke_self(target: GcloudBackend, project: str, removals: List[Removal],
                      audit=None) -> List[Removal]:
    for r in removals:
        if r.status != "refused":
            try:
                if r.scope == "secret":
                    target.remove_secret_iam_binding(r.resource, r.member, r.role,
                                                     project=project)
                else:
                    target.remove_project_iam_binding(r.member, r.role, project=project)
                r.status = "removed"
            except Exception as exc:  # noqa: BLE001
                r.status = "error"
                r.detail = _safe_error(exc)
        if audit is not None:
            audit.append("share-revoke-self", r.resource,
                         f"{project}:{r.scope}:{r.role}:{r.member}:{r.status}")
    return removals


def operator_members(target: GcloudBackend, project: str) -> List[str]:
    """Who 'self' is on the target: the binding's impersonated service
    account and/or account, else gcloud's active account."""
    binding = target.bindings.get(project)
    members: List[str] = []
    if binding is not None and binding.impersonate_service_account:
        members.append(f"serviceAccount:{binding.impersonate_service_account}")
    if binding is not None and binding.account:
        members.append(_as_member(binding.account))
    if not members:
        account = target.active_account(project=project)
        if account and account != "(unset)":
            members.append(_as_member(account))
    return members


def _as_member(account: str) -> str:
    kind = "serviceAccount" if account.endswith(".gserviceaccount.com") else "user"
    return f"{kind}:{account}"
