"""Both kinds of request behind one id (GH #345): the one-use approvals of
approval.py (8 hex digits) and the access requests of access.py (12). Used by
`portunus requests list|show|refuse` and the dashboard's details page.
"""
from __future__ import annotations

import os
import re
from typing import List, Optional

from . import access, approval, request_view
from .registry import Reference


class UnknownRequest(LookupError):
    pass


def load(request_id: str):
    try:
        if re.fullmatch(r"[0-9a-f]{12}", request_id or ""):
            return access.load(request_id)
        return approval.load_request(request_id)
    except (access.AccessError, approval.RequestError):
        raise UnknownRequest("no request with that id in this vault") from None


def known() -> list:
    """Every request of either kind. Reads all the files, so a list of views
    reads them once and passes them on."""
    return access.list_requests() + approval.all_requests()


def _is_access(req) -> bool:
    return isinstance(req, access.AccessRequest)


def view(req, registry, details_url: str = "", others: Optional[list] = None) -> dict:
    """The shared request view for either kind."""
    others = known() if others is None else others
    ref = registry.get(req.name) or Reference(name=req.name, sm_name="")
    earlier = any(r.requester == req.requester and r.id != req.id
                  and r.created_at <= req.created_at for r in others)
    is_access = _is_access(req)
    return request_view.build(
        req, ref, kind="access" if is_access else "approval", once=not is_access,
        seconds=req.duration_seconds if is_access else approval.WINDOW_SECONDS,
        first_request=not earlier, details_url=details_url)


def waiting(req) -> bool:
    return req.status in request_view.WAITING


def approve_command(req) -> str:
    return (request_view.command("access", "decide", req.id, "grant") if _is_access(req)
            else approval.human_instruction(req))


def _entries(audit, request_id: str) -> List[dict]:
    mark = re.compile(rf"\b(?:request|requested):{request_id}\b")
    return [{k: e.get(k) for k in ("seq", "ts", "actor", "action", "result")}
            for e in audit.entries() if mark.search(str(e.get("result", "")))]


def details(req, registry, audit) -> dict:
    """Everything the details page shows. Metadata only, never a value."""
    others = known()
    earlier = sorted((r for r in others if r.requester == req.requester and r.id != req.id
                      and r.created_at <= req.created_at),
                     key=lambda r: r.created_at, reverse=True)
    problem = ""
    try:
        enrolled = approval.factor_enrolled()
    except approval.FactorError as exc:
        enrolled, problem = False, str(exc)
    return {
        "view": view(req, registry, others=others), "waiting": waiting(req),
        "approver": getattr(req, "decided_by", "") or req.approver,
        "decided_at": req.decided_at, "factor_enrolled": enrolled, "factor_error": problem,
        "authenticator_entry": approval.factor_entry(), "approve_command": approve_command(req),
        "refuse_command": request_view.command("requests", "refuse", req.id),
        "earlier": [{"id": r.id, "name": request_view.clean(r.name, 80), "status": r.status,
                     "reason": request_view.clean(r.purpose), "created_at": r.created_at}
                    for r in earlier[:10]],
        "earlier_count": len(earlier), "audit": _entries(audit, req.id),
    }


def refuse(broker, req, channel: str = "cli") -> None:
    """Say no. Needs no code: refusing shares nothing."""
    owner = request_view.clean(os.environ.get("USER"), 60) or "unknown"
    try:
        if _is_access(req):
            access.owner_decide(broker, req.id, "deny", owner=owner, factor=channel)
        else:
            approval.answer(broker, req.id, "denied", owner, channel)
    except (access.AccessError, approval.RequestError) as exc:
        raise UnknownRequest(str(exc)) from None
