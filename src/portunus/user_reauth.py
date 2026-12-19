"""Probe pinned gcloud user accounts and ask a human to reauth once.

Only bindings that still use a human user account (no WIF audience, no
credential file) are probed. The minted token is discarded. A hit is cached
briefly so resolve does not probe on every call. A miss raises
GcpReauthRequired ("waiting on human reauth") and opens at most one prompt
per account until the next successful probe.
"""
from __future__ import annotations

import json
import os
import subprocess
import time
from typing import Callable, Dict, Optional

from .atomicio import atomic_write
from .backend import GcpReauthRequired, VaultBinding, gcp_reauth_remediation, is_gcloud_reauth_error
from .filelock import flock_path
from .paths import home
from .prompt import available_surfaces

CACHE_FILE = "gcloud-account-probe.json"
OPEN_FILE = "gcloud-reauth-prompts.json"
PROBE_TTL_SECONDS = 60
PROBE_TIMEOUT = 8

OK = "ok"
REAUTH = "reauth-needed"
SKIP = "skip"

Prompter = Callable[[str], None]


def uses_user_account(binding: Optional[VaultBinding]) -> bool:
    if binding is None or not binding.account:
        return False
    if binding.wif_audience or binding.credential_file:
        return False
    return True


def _cache_path():
    return home() / CACHE_FILE


def _open_path():
    return home() / OPEN_FILE


def _load(path) -> dict:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text() or "{}")
    except json.JSONDecodeError:
        return {}
    return data if isinstance(data, dict) else {}


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def last_ok_at(account: str) -> str:
    entry = _load(_cache_path()).get(account) or {}
    return entry.get("last_ok_at") or "never"


def _lock(path):
    return flock_path(path.with_name(path.name + ".lock"))


def probe_account(account: str, runner=None, timeout: float = PROBE_TIMEOUT, now: Optional[float] = None) -> str:
    """Return ok or reauth-needed. Uses a short-lived cache. Never returns the token."""
    runner = runner or subprocess.run
    now = time.time() if now is None else now
    path = _cache_path()
    with _lock(path):
        cache = _load(path)
        entry = cache.get(account) or {}
        checked = float(entry.get("checked_at") or 0)
        # Only a successful mint is cached. A reauth result is not, so a human
        # who just ran `gcloud auth login` is picked up on the next resolve.
        if entry.get("state") == OK and now - checked < PROBE_TTL_SECONDS:
            return OK
        state = _mint(account, runner, timeout)
        last = entry.get("last_ok_at") or ""
        if state == OK:
            last = _now()
            cache[account] = {"state": OK, "checked_at": now, "last_ok_at": last}
            atomic_write(path, json.dumps(cache, indent=2))
            _clear_open(account)
        elif last and account not in cache:
            cache[account] = {"state": state, "checked_at": 0, "last_ok_at": last}
            atomic_write(path, json.dumps(cache, indent=2))
        return state


def _mint(account: str, runner, timeout: float) -> str:
    cmd = ["gcloud", "auth", "print-access-token", f"--account={account}"]
    try:
        proc = runner(cmd, capture_output=True, text=True, timeout=timeout)
    except (subprocess.TimeoutExpired, OSError):
        return REAUTH
    stderr = getattr(proc, "stderr", "") or ""
    if getattr(proc, "returncode", 1) == 0 and not is_gcloud_reauth_error(stderr):
        return OK
    if is_gcloud_reauth_error(stderr):
        return REAUTH
    return SKIP


def _clear_open(account: str) -> None:
    path = _open_path()
    with _lock(path):
        open_prompts = _load(path)
        if account in open_prompts:
            del open_prompts[account]
            atomic_write(path, json.dumps(open_prompts, indent=2))


def prompt_once(account: str, prompter: Optional[Prompter] = None) -> bool:
    """Open one prompt for `account`. Returns True if this call opened it."""
    path = _open_path()
    with _lock(path):
        open_prompts = _load(path)
        if account in open_prompts:
            return False
        open_prompts[account] = _now()
        atomic_write(path, json.dumps(open_prompts, indent=2))
    (prompter or default_prompter)(account)
    return True


def default_prompter(account: str) -> None:
    if "PYTEST_CURRENT_TEST" in os.environ:
        return
    text = (
        f"gcloud sign-in for {account} needs reauth.\n"
        f"Run: gcloud auth login {account} --no-activate"
    )
    title = "Portunus: gcloud reauth"
    surface = next(iter(available_surfaces()), "")
    argv = _notify_argv(surface, title, text)
    if not argv:
        return
    try:
        subprocess.Popen(
            argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
        )
    except OSError:
        return


def _notify_argv(surface: str, title: str, text: str):
    if surface == "osascript":
        script = (
            f'display dialog "{text.replace(chr(34), "")}" buttons {{"OK"}} '
            f'default button "OK" with title "{title}"'
        )
        return ["osascript", "-e", script]
    if surface == "kdialog":
        return ["kdialog", "--title", title, "--msgbox", text]
    if surface == "zenity":
        return ["zenity", "--info", "--title", title, "--text", text]
    if surface in ("terminal-app", "konsole", "gnome-terminal", "xterm"):
        return None
    return None


def waiting_message(account: str, project: str = "", binding: Optional[VaultBinding] = None) -> str:
    login = f"gcloud auth login {account} --no-activate"
    head = f"waiting on human reauth for {account}: run `{login}`"
    if project or binding is not None:
        return f"{head} -- {gcp_reauth_remediation(project, binding)}"
    return head


def guard_user_account(
    account: str,
    *,
    runner=None,
    prompter: Optional[Prompter] = None,
    timeout: float = PROBE_TIMEOUT,
    project: str = "",
    binding: Optional[VaultBinding] = None,
) -> None:
    """Probe, prompt once on failure, and raise a structured waiting error."""
    state = probe_account(account, runner=runner, timeout=timeout)
    if state != REAUTH:
        return
    prompt_once(account, prompter)
    raise GcpReauthRequired(waiting_message(account, project, binding))


def account_states(bindings: Dict[str, VaultBinding], runner=None, prompter: Optional[Prompter] = None) -> list:
    """Probe each distinct pinned user account. Prompts once per reauth."""
    accounts = sorted({b.account for b in bindings.values() if uses_user_account(b)})
    rows = []
    for account in accounts:
        state = probe_account(account, runner=runner)
        if state == REAUTH:
            prompt_once(account, prompter)
        shown = state if state in (OK, REAUTH) else OK
        rows.append({"account": account, "state": shown, "last_ok_at": last_ok_at(account)})
    return rows
