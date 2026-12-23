"""Keepalive for GCP-backed references (PANT-1553).

Three jobs, all metadata-only (no value is ever printed, logged, returned or
written anywhere except the local encrypted cache tier that already holds
synced copies):

1. **Promote** -- a ``state=requested`` reference routed to GCP whose upstream
   copy exists and is readable gets its value synced (cached-mode projects)
   or read-checked (direct-mode projects) and is promoted to ``enabled``.
   ``discover --register`` deliberately leaves discovered secrets
   ``requested``; that left live, readable secrets uninjectable for weeks
   because nothing ever promoted them. A reference tagged
   ``auto_promote=false`` is never promoted.
2. **Refresh** -- every ``enabled`` cached-mode reference is recency-checked
   and re-synced when stale, so a timer (``portunus keepalive run --every``)
   keeps the local cache live.
3. **Alert** -- when GCP refuses because a sign-in expired, the account is
   named and ONE alert is raised per outage (not per secret, not per run)
   carrying the one command that fixes it. The alert clears itself the
   next time that account reads successfully.

Every run writes ``keepalive-status.json`` (per-entry status, host name);
``build_host_report`` turns that plus the registry into a per-host report and
can compare it with another host's exported report to find entries missing
on a host that needs them.
"""
from __future__ import annotations

import json
import os
import shlex
import shutil
import socket
import subprocess
import sys
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional

from .atomicio import atomic_write
from .backend import (
    BackendError,
    GcloudBackend,
    GcpReauthRequired,
    LocalFallbackBackend,
    SyncingBackend,
    VaultBinding,
    is_gcloud_reauth_error,
    is_not_found,
)
from .paths import home
from .registry import Reference, Registry

# --- per-entry statuses ---------------------------------------------------
PROMOTED = "promoted"                       # requested -> enabled this run
AVAILABLE = "requested-available-upstream"  # would be promoted (dry run / opted out)
UNREADABLE = "upstream-unreadable"          # credentials expired / permission denied
MISSING_UPSTREAM = "missing-upstream"       # GCP has no such secret / no versions
NO_UPSTREAM = "requested-no-upstream"       # requested, not routed to GCP at all
UNBOUND = "unbound-project"                 # provider=gcp but no vault binding for project
SYNCED = "synced"                           # enabled, cache refreshed from a newer version
FRESH = "fresh"                             # enabled, cache already current
LIVE = "live"                               # enabled direct-mode, readable
STALE = "stale"                             # enabled, refresh failed (non-auth)
ERROR = "error"

# Statuses that mean "needs attention" in a report.
ATTENTION = (AVAILABLE, UNREADABLE, MISSING_UPSTREAM, NO_UPSTREAM, UNBOUND, STALE, ERROR)

STATUS_FILE = "keepalive-status.json"
ALERTS_FILE = "keepalive-alerts.json"
OPT_OUT_TAG = "auto_promote"


def host_name() -> str:
    """This host's label in reports: PORTUNUS_HOST_NAME, else the short hostname."""
    return os.environ.get("PORTUNUS_HOST_NAME") or socket.gethostname().split(".")[0]


@dataclass
class EntryResult:
    name: str
    sm_name: str
    project: str
    state: str          # registry state AFTER this run
    status: str
    detail: str = ""
    account: str = ""   # identity used for the GCP call, when known

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Alert:
    """One open backend sign-in problem. Names an identity and a command,
    never a credential."""
    key: str
    account: str
    projects: List[str]
    reason: str
    fix: str
    since: str
    alerted_at: str = ""

    def message(self) -> str:
        return (f"Portunus on {host_name()}: GCP sign-in for {self.account} has expired "
                f"({self.reason}); secrets in {', '.join(sorted(self.projects))} cannot be "
                f"read or kept fresh. Fix: {self.fix}")


@dataclass
class RunReport:
    host: str
    checked_at: str
    entries: List[EntryResult] = field(default_factory=list)
    new_alerts: List[Alert] = field(default_factory=list)
    open_alerts: List[Alert] = field(default_factory=list)
    cleared_alerts: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "host": self.host,
            "checked_at": self.checked_at,
            "entries": [e.to_dict() for e in self.entries],
            "new_alerts": [asdict(a) for a in self.new_alerts],
            "open_alerts": [asdict(a) for a in self.open_alerts],
            "cleared_alerts": list(self.cleared_alerts),
        }

    def count(self, status: str) -> int:
        return sum(1 for e in self.entries if e.status == status)


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# --- routing --------------------------------------------------------------
def _gcp_route(route) -> tuple:
    """(gcloud backend, syncing wrapper or None) when `route` reaches GCP,
    else (None, None)."""
    if isinstance(route, SyncingBackend):
        remote = route.remote
        if isinstance(remote, LocalFallbackBackend):
            remote = remote.remote
        if isinstance(remote, GcloudBackend):
            return remote, route
        return None, None
    if isinstance(route, LocalFallbackBackend) and isinstance(route.remote, GcloudBackend):
        return route.remote, None
    if isinstance(route, GcloudBackend):
        return route, None
    return None, None


def _classify_failure(exc: BackendError) -> tuple:
    """(status, reason) for a GCP failure; never inspects or carries a value."""
    text = str(exc)
    if isinstance(exc, GcpReauthRequired) or is_gcloud_reauth_error(text):
        return UNREADABLE, "auth-expired"
    if is_not_found(exc):
        return MISSING_UPSTREAM, "not-found"
    if "PERMISSION_DENIED" in text or "Permission denied" in text or "permission" in text.lower():
        return UNREADABLE, "permission-denied"
    if "gcloud CLI not found" in text:
        return ERROR, "gcloud-missing"
    return ERROR, "error"


def _default_runner(cmd, **kwargs):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=30, **kwargs)


def _ambient_account(runner) -> str:
    """The account gcloud considers active (metadata only), or ""."""
    if shutil.which("gcloud") is None:
        return ""
    try:
        proc = runner(["gcloud", "config", "get-value", "account"])
    except (subprocess.TimeoutExpired, OSError):
        return ""
    if getattr(proc, "returncode", 1) != 0:
        return ""
    return (proc.stdout or "").strip()


def account_for(binding: Optional[VaultBinding], runner=None) -> str:
    """Human-readable identity a project's GCP calls run as."""
    if binding is not None:
        if binding.wif_audience:
            sa = binding.impersonate_service_account
            return f"wif:{sa}" if sa else "wif"
        if binding.credential_file:
            return f"credential-file:{binding.credential_file}"
        if binding.account:
            return binding.account
    return _ambient_account(runner or _default_runner) or "(active gcloud account)"


def fix_command(binding: Optional[VaultBinding], account: str, project: str) -> str:
    """The one command that clears an expired sign-in for this binding."""
    if binding is not None and binding.wif_audience:
        return ("refresh the harness OIDC token, then `portunus auth gcp --project "
                f"{project}` to confirm")
    if binding is not None and binding.credential_file:
        return (f"issue a new key and `portunus bindings set {shlex.quote(project)} --credential-file "
                "<path>`")
    if binding is not None and binding.account:
        # --account is pinned per call, so the active account need not change.
        return f"gcloud auth login {binding.account} --no-activate"
    if account and not account.startswith("("):
        return f"gcloud auth login {account}"
    return "gcloud auth login <account>"


# --- alerts ---------------------------------------------------------------
def _alerts_path() -> Path:
    return home() / ALERTS_FILE


def load_alerts() -> Dict[str, Alert]:
    path = _alerts_path()
    if not path.exists():
        return {}
    try:
        raw = json.loads(path.read_text() or "{}")
    except json.JSONDecodeError:
        return {}
    return {k: Alert(**v) for k, v in raw.items()}


def _save_alerts(alerts: Dict[str, Alert]) -> None:
    atomic_write(_alerts_path(), json.dumps({k: asdict(a) for k, a in alerts.items()}, indent=2))


Notifier = Callable[[Alert], None]


def default_notifier(alert: Alert) -> None:
    """Deliver one alert: stderr always; PORTUNUS_ALERT_CMD (gets the message
    on stdin, e.g. a script that posts to chat); a desktop notification when
    a notifier exists. Each channel is best-effort; none ever sees a value."""
    msg = alert.message()
    print(f"portunus: ALERT: {msg}", file=sys.stderr)
    cmd = os.environ.get("PORTUNUS_ALERT_CMD", "").strip()
    if cmd:
        try:
            subprocess.run(shlex.split(cmd), input=msg, text=True, timeout=30,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except (OSError, subprocess.TimeoutExpired, ValueError):
            pass
    if os.environ.get("PORTUNUS_NO_DESKTOP_NOTIFY") or "PYTEST_CURRENT_TEST" in os.environ:
        return
    title = "Portunus: GCP sign-in expired"
    try:
        if sys.platform == "darwin" and shutil.which("osascript"):
            script = (f"display notification {json.dumps(alert.fix)} "
                      f"with title {json.dumps(title)} subtitle {json.dumps(alert.account)}")
            subprocess.run(["osascript", "-e", script], timeout=10,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif shutil.which("notify-send"):
            subprocess.run(["notify-send", title, msg], timeout=10,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        pass


# --- the run --------------------------------------------------------------
def run_keepalive(
    registry: Registry,
    router: Callable[[Reference], object],
    bindings: Dict[str, VaultBinding],
    *,
    audit=None,
    projects: Iterable[str] = (),
    promote: bool = True,
    refresh: bool = True,
    notifier: Optional[Notifier] = None,
    runner=None,
) -> RunReport:
    """One keepalive pass. See the module docstring. `router` is the CLI's
    per-reference backend router; `projects` (optional) scopes the pass."""
    notifier = notifier or default_notifier
    scope = set(projects)
    report = RunReport(host=host_name(), checked_at=_now())
    # project -> (status, reason, account) once its credential failed: the
    # rest of that project's entries are reported without another gcloud call.
    dead_projects: Dict[str, tuple] = {}
    accounts: Dict[str, str] = {}
    ok_accounts: set = set()
    probed: set = set()                # projects whose credential was probed this run
    failed: Dict[str, dict] = {}   # account -> {"projects", "reason", "fix"}

    def _account(project: str) -> str:
        if project not in accounts:
            accounts[project] = account_for(bindings.get(project), runner)
        return accounts[project]

    for ref in sorted(registry, key=lambda r: r.name):
        if scope and ref.project not in scope:
            continue
        state = ref.state or "enabled"
        if state == "requested":
            pass
        elif state == "enabled" and refresh:
            pass
        else:
            continue
        gcloud, syncing = _gcp_route(router(ref))
        if gcloud is None:
            if state == "requested":
                status = UNBOUND if (ref.provider == "gcp" and ref.project
                                     and ref.project not in bindings) else NO_UPSTREAM
                detail = (f"no vault binding for GCP project {ref.project}: "
                          f"`portunus bindings set {shlex.quote(ref.project)} --account <email>`"
                          if status == UNBOUND else
                          "not routed to GCP -- a human supplies it via `portunus drop`")
                report.entries.append(EntryResult(ref.name, ref.sm_name, ref.project,
                                                  state, status, detail))
            continue

        project = ref.project or gcloud.project
        account = _account(project)
        if project in dead_projects:
            status, reason, _acct = dead_projects[project]
            report.entries.append(EntryResult(ref.name, ref.sm_name, project, state,
                                              status, f"{reason} ({account})", account))
            continue

        try:
            if syncing is not None and project not in probed:
                # SyncingBackend serves the cached copy when GCP refuses
                # (stale-offline), which would hide an expired sign-in. One
                # metadata-only probe per project surfaces it.
                gcloud.latest_version(ref.sm_name, project=ref.project)
                probed.add(project)
            if syncing is not None:
                syncing.access(ref.sm_name, project=ref.project)  # value stays in the cache tier
                result = syncing.last_sync_result
            else:
                gcloud.access(ref.sm_name, project=ref.project)   # read-check; value discarded
                result = "remote"
        except BackendError as exc:
            status, reason = _classify_failure(exc)
            if state == "enabled" and status == ERROR:
                status = STALE
            if reason in ("auth-expired", "permission-denied"):
                dead_projects[project] = (UNREADABLE, reason, account)
                entry = failed.setdefault(account, {
                    "projects": set(), "reason": reason,
                    "fix": fix_command(bindings.get(project), account, project),
                })
                entry["projects"].add(project)
            report.entries.append(EntryResult(ref.name, ref.sm_name, project, state,
                                              status, f"{reason} ({account})", account))
            continue

        if result in ("local-only", "stale-offline"):
            # Served from a local copy: upstream availability was not proven.
            status = ERROR if state == "requested" else STALE
            report.entries.append(EntryResult(ref.name, ref.sm_name, project, state, status,
                                              f"upstream not confirmed ({result})", account))
            continue
        ok_accounts.add(account)

        if state == "requested":
            opted_out = str(ref.tags.get(OPT_OUT_TAG, "")).lower() in ("false", "no", "0")
            if promote and not opted_out:
                registry.set_state(ref.name, "enabled")
                if audit is not None:
                    audit.append("keepalive", ref.sm_name, "promoted:requested->enabled")
                report.entries.append(EntryResult(ref.name, ref.sm_name, project, "enabled",
                                                  PROMOTED, f"readable in GCP ({result})",
                                                  account))
            else:
                why = f"{OPT_OUT_TAG}=false" if opted_out else "dry run"
                report.entries.append(EntryResult(ref.name, ref.sm_name, project, state,
                                                  AVAILABLE, why, account))
        else:
            status = {"synced": SYNCED, "fresh": FRESH}.get(result, LIVE)
            report.entries.append(EntryResult(ref.name, ref.sm_name, project, state,
                                              status, "", account))

    _settle_alerts(report, failed, ok_accounts, notifier, audit)
    write_status(report)
    return report


def _settle_alerts(report: RunReport, failed: Dict[str, dict], ok_accounts: set,
                   notifier: Notifier, audit) -> None:
    """Raise each newly-failing account once; clear accounts that read OK."""
    alerts = load_alerts()
    for account, info in failed.items():
        key = f"gcp:{account}"
        existing = alerts.get(key)
        if existing is not None:
            existing.projects = sorted(set(existing.projects) | info["projects"])
            continue
        alert = Alert(key=key, account=account, projects=sorted(info["projects"]),
                      reason=info["reason"], fix=info["fix"], since=report.checked_at)
        try:
            notifier(alert)
        finally:
            alert.alerted_at = _now()
        alerts[key] = alert
        report.new_alerts.append(alert)
        if audit is not None:
            audit.append("keepalive", account, f"alert:{info['reason']}")
    for key in list(alerts):
        account = alerts[key].account
        if account in ok_accounts and account not in failed:
            del alerts[key]
            report.cleared_alerts.append(account)
            if audit is not None:
                audit.append("keepalive", account, "alert-cleared")
    report.open_alerts = list(alerts.values())
    _save_alerts(alerts)


# --- status + per-host report --------------------------------------------
def _status_path() -> Path:
    return home() / STATUS_FILE


def write_status(report: RunReport) -> None:
    atomic_write(_status_path(), json.dumps(report.to_dict(), indent=2))


def load_status() -> dict:
    path = _status_path()
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text() or "{}")
    except json.JSONDecodeError:
        return {}


def build_host_report(registry: Registry, peers: Iterable[dict] = ()) -> dict:
    """Per-host, metadata-only report: every reference's state plus the last
    keepalive status, the entries needing attention, open alerts, and -- for
    each peer report given (another host's `portunus keepalive report --json`)
    -- what that host has that this one lacks and vice versa.

    "Missing on a host that needs it": a reference that is live (enabled or
    requested) on one host and absent, or not enabled, on the other."""
    host = host_name()
    last = load_status()
    last_by_name = {e["name"]: e for e in last.get("entries", [])}
    entries = []
    for ref in sorted(registry, key=lambda r: r.name):
        prev = last_by_name.get(ref.name, {})
        entries.append({
            "name": ref.name, "sm_name": ref.sm_name, "project": ref.project,
            "provider": ref.provider, "state": ref.state or "enabled",
            "status": prev.get("status", "unchecked"), "detail": prev.get("detail", ""),
        })
    attention = [e for e in entries
                 if e["state"] == "requested" or e["status"] in ATTENTION]
    report = {
        "host": host,
        "generated_at": _now(),
        "last_run_at": last.get("checked_at", ""),
        "entries": entries,
        "attention": attention,
        "open_alerts": [asdict(a) for a in load_alerts().values()],
        "hosts": {},
    }
    mine = {e["name"]: e for e in entries}
    for peer in peers:
        peer_host = peer.get("host") or "peer"
        theirs = {e["name"]: e for e in peer.get("entries", [])}
        report["hosts"][peer_host] = {
            "missing_here": sorted(n for n in theirs if n not in mine),
            "missing_there": sorted(n for n in mine if n not in theirs),
            "enabled_there_not_here": sorted(
                n for n in theirs if n in mine and theirs[n].get("state") == "enabled"
                and mine[n]["state"] != "enabled"),
            "enabled_here_not_there": sorted(
                n for n in mine if n in theirs and mine[n]["state"] == "enabled"
                and theirs[n].get("state") != "enabled"),
        }
    return report
