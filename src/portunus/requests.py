"""Requested-reference state -- how a `state=requested` placeholder is doing.

A requested reference is an agent-initiated ASK for a secret a human has not
supplied yet (``Registry.request``). Nothing resolves it until someone fills
it; each failed resolve is recorded in the audit log as a
``resolve``/``denied-requested`` entry. This module turns the registry + the
audit log into the facts the operational surfaces need:

  * which references are stuck in ``requested``,
  * how many times agents tried to resolve each one (the ask count), and
  * how long it has been requested and who asked last.

Pure, read-only data shaping: never resolves or stores a value, and never
constructs ``Registry``/``AuditChain`` (their constructors touch state on
disk) -- it only shapes reference objects and audit entries the caller has
already loaded.
"""
from __future__ import annotations

import time
from typing import Iterable, List

# Ask-count threshold at which `portunus health` escalates a stuck requested
# reference from an advisory warning to a degraded failure.
ESCALATION_ASK_THRESHOLD = 3


def format_age(ts) -> str:
    """A coarse human age ("3m", "7h", "2d") for an epoch-seconds timestamp."""
    seconds = int(time.time() - ts)
    if seconds < 60:
        return f"{seconds}s"
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds >= size:
            return f"{seconds // size}{unit}"
    return f"{seconds}s"


def _ts(entry: dict):
    ts = entry.get("ts")
    return ts if isinstance(ts, (int, float)) else None


def request_states(refs: Iterable, entries: Iterable) -> List[dict]:
    """One dict per ``state=requested`` reference: ``name``, ``sm_name``,
    ``ask_count``, ``first_ts`` (the earliest audit entry naming it -- None
    when none do, so the request time is unknown), ``last_asked_ts`` and
    ``last_actor``.

    ``ask_count`` is the number of ``resolve``/``denied-requested`` audit
    entries that name the reference -- one per time an agent tried (and
    failed) to resolve it while it was requested. Callers derive the request
    ``age`` from ``first_ts``. Sorted most-asked first, then by name.
    """
    refs = [r for r in refs if getattr(r, "state", "") == "requested"]
    if not refs:
        return []

    by_secret: dict = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        by_secret.setdefault(entry.get("secret", ""), []).append(entry)

    out: List[dict] = []
    for ref in refs:
        names = {n for n in (ref.name, ref.sm_name) if n}
        matches: List[dict] = []
        for name in names:
            matches.extend(by_secret.get(name, []))

        asks = [e for e in matches
                if e.get("action") == "resolve" and e.get("result") == "denied-requested"]

        first_ts = None
        ask_latest_ts = None
        ask_ts_list: List[float] = []
        for e in matches:
            t = _ts(e)
            if t is not None and (first_ts is None or t < first_ts):
                first_ts = t
        for e in asks:
            t = _ts(e)
            if t is not None:
                ask_ts_list.append(t)
        if ask_ts_list:
            ask_latest_ts = max(ask_ts_list)
        last_actor = None
        if asks:
            last_actor = asks[-1].get("actor") or None

        out.append({
            "name": ref.name,
            "sm_name": ref.sm_name,
            "ask_count": len(asks),
            "first_ts": first_ts,
            "last_asked_ts": ask_latest_ts,
            "last_actor": last_actor,
        })

    out.sort(key=lambda s: (-s["ask_count"], s["name"]))
    return out