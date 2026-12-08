"""Chrome saved-login discovery (portunus-chrome-credential-broker, Story 01).

Metadata only. This module never selects, stores, or returns Chrome's
``password_value`` column -- it is architecturally incapable of exposing a
secret. Decryption lives entirely in ``chrome_crypto.py``; the metadata-only
CLI commands (``portunus browser profiles``/``list``) call straight into this
module and never import ``chrome_crypto``, so that end-to-end surface stays
structurally unable to leak a password.

``Login Data`` is always copied to a temp file before it's opened -- Chrome
may hold it locked while running, and Portunus must never risk a write-mode
open against a file the real browser owns.
"""
from __future__ import annotations

import json
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import List


def _default_user_data_dir() -> Path:
    home = Path.home()
    if sys.platform == "darwin":
        return home / "Library" / "Application Support" / "Google" / "Chrome"
    return home / ".config" / "google-chrome"


@dataclass(frozen=True)
class ChromeProfile:
    dir_name: str
    display_name: str
    user_data_dir: Path


@dataclass(frozen=True)
class ChromeLogin:
    origin_url: str
    username_value: str


class MalformedChromeRef(ValueError):
    """A string that is not a well-formed ``chrome:<profile>:<origin>:<username>``."""


@dataclass(frozen=True)
class ChromeRef:
    profile: str
    origin: str
    username: str


# Chrome keeps the local ("profile") store and the Google-account store in two
# SQLite files side by side in the profile directory.
LOGIN_DATA_FILES = {"profile": "Login Data", "account": "Login Data For Account"}


def parse_chrome_ref(sm_name: str) -> ChromeRef:
    """Split ``chrome:<profile>:<origin>:<username>`` into its parts.

    The one parser for this format: ChromeBackend.access() (read) and
    chrome_writeback.plan() (write-back preflight) both call it. It can't
    naively ``str.split(":")`` -- an origin URL contains its own colons
    ("https://", an optional port). Profile names never contain ":", so the
    profile is split off first; the username never contains ":" either, so
    the remainder is split at its LAST colon, which keeps a ported origin
    (``https://example.com:8443``) whole.
    """
    malformed = MalformedChromeRef(
        f"sm_name must be 'chrome:<profile>:<origin>:<username>', got {sm_name!r}"
    )
    if not isinstance(sm_name, str) or not sm_name.startswith("chrome:"):
        raise malformed
    profile, _, remainder = sm_name[len("chrome:"):].partition(":")
    origin, _, username = remainder.rpartition(":")
    if not profile or not origin or not username:
        raise malformed
    return ChromeRef(profile=profile, origin=origin, username=username)


_PROFILE_DIR_RE = re.compile(r"^(Default|Profile \d+)$")


def discover_profiles(user_data_dir: Path | None = None) -> List[ChromeProfile]:
    """List Chrome's profiles from Local State's profile.info_cache.

    Returns an empty list when Chrome isn't installed (no User Data dir) or
    Local State is missing/unreadable -- "no Chrome" is a normal, non-fatal
    state for every caller (CLI, ChromeBackend), never an error.
    """
    if user_data_dir is None:
        user_data_dir = _default_user_data_dir()
    user_data_dir = Path(user_data_dir)

    local_state_path = user_data_dir / "Local State"
    if not local_state_path.is_file():
        return []

    try:
        local_state = json.loads(local_state_path.read_text())
    except (OSError, json.JSONDecodeError):
        return []

    info_cache = local_state.get("profile", {}).get("info_cache", {})
    if not info_cache:
        # Headless Chrome (seen on 158, macOS) never writes profile.info_cache,
        # so a profile it created would be invisible. Fall back to Chrome's own
        # profile directory names that already hold profile files.
        info_cache = {
            d.name: {"name": d.name}
            for d in sorted(user_data_dir.iterdir())
            if _PROFILE_DIR_RE.match(d.name)
            and ((d / "Preferences").is_file() or (d / "Login Data").is_file())
        }
    profiles = []
    for dir_name, info in info_cache.items():
        display_name = info.get("name", dir_name) if isinstance(info, dict) else dir_name
        profiles.append(
            ChromeProfile(dir_name=dir_name, display_name=display_name, user_data_dir=user_data_dir)
        )
    return profiles


def list_logins(profile: ChromeProfile, store: str = "profile") -> List[ChromeLogin]:
    """List (origin_url, username_value) pairs for a profile's saved logins.

    ``store`` picks the file: ``"profile"`` (``Login Data``, the default) or
    ``"account"`` (``Login Data For Account``, the Google-account store).

    Never selects password_value -- see module docstring. Operates on a
    temp-file copy of Login Data, never the live file, since Chrome may hold
    it open while running.
    """
    try:
        file_name = LOGIN_DATA_FILES[store]
    except KeyError:
        raise ValueError(f"unknown Chrome login store {store!r}; expected one of {sorted(LOGIN_DATA_FILES)}")
    login_data_path = profile.user_data_dir / profile.dir_name / file_name
    if not login_data_path.is_file():
        return []

    with tempfile.TemporaryDirectory(prefix="portunus-chrome-") as tmp_dir:
        tmp_copy = Path(tmp_dir) / file_name
        shutil.copy2(login_data_path, tmp_copy)

        conn = sqlite3.connect(str(tmp_copy))
        try:
            cursor = conn.execute("SELECT origin_url, username_value FROM logins")
            rows = cursor.fetchall()
        finally:
            conn.close()

    return [ChromeLogin(origin_url=row[0], username_value=row[1]) for row in rows]


def _process_running(name: str) -> bool:
    try:
        result = subprocess.run(["pgrep", "-x", name], capture_output=True, text=True)
    except FileNotFoundError:
        return False
    return result.returncode == 0


# Process names Chrome runs under: Linux Google Chrome and Chrome for Testing
# both show as "chrome"; distro Chromium as "chromium"/"chromium-browser";
# macOS as "Google Chrome".
_CHROME_PROCESS_NAMES = ("chrome", "chromium", "chromium-browser", "Google Chrome")


def chrome_running() -> bool:
    """Best-effort: is any Chrome/Chromium process running for this user's
    machine? Display only (the write-back preflight reports it); never a
    gate on reading, since list_logins() always works on a copy."""
    return any(_process_running(name) for name in _CHROME_PROCESS_NAMES)


def classify_store(profile: ChromeProfile) -> str:
    """Best-effort, side-effect-free label for which OS secret store likely
    protects this profile's saved logins -- display only, for `portunus
    browser profiles`. Never touches chrome_crypto and never fetches any
    key or secret material: on Linux this only checks for a running keyring
    daemon process, the same desktop-environment signal Chromium itself
    uses to auto-select a backend (research-brief.md Sec 1), not a probe of
    stored data. ChromeBackend.access() is the real, authoritative decrypt
    path -- this is a label, not a guarantee of which key it will use.
    """
    if sys.platform == "darwin":
        return "Keychain"
    if _process_running("kwalletd6") or _process_running("kwalletd5") or _process_running("kwalletd"):
        return "KWallet"
    if _process_running("gnome-keyring-daemon"):
        return "Secret Service"
    return "unprotected -- no keyring"
