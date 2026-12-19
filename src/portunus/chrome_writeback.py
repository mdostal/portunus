"""Chrome saved-login write-back: plan + preflight (portunus-chrome-credential-writeback,
Story 02).

``plan(target_ref, source_ref)`` answers "what would ``portunus browser update``
do?" from metadata alone: which profile, origin and username, which of
Chrome's stores hold that row, whether Chrome is running, and which delivery
driver would carry the new value.

Like ``chrome_discovery``, this module is structurally incapable of touching a
password. It never imports ``chrome_crypto``, the backends or the resolver,
and never resolves ``source_ref``: the source is carried as a name only, and
is resolved (in a later story) by the delivery driver at the boundary. Every
read of ``Login Data`` goes through ``chrome_discovery.list_logins()``, which
copies the file and selects only ``origin_url, username_value``. The AST and
sqlite-trace tests in ``tests/test_chrome_writeback_plan.py`` enforce this.

Driver choice follows the operator's 2026-12-08 decisions (design-discussion
§6): only Portunus-owned test profiles (a custom ``--user-data-dir``) are in
scope, through the CDP driver. Chrome's default profile root gets no driver.
"""
from __future__ import annotations

import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Optional, Tuple

from . import chrome_discovery

DRIVER_CDP_TEST_PROFILE = "cdp-test-profile"
DRIVER_NONE = "none"


class WritebackError(Exception):
    """Base error for Chrome write-back. Messages carry names, never values."""


class NoSuchProfile(WritebackError):
    pass


class NoSuchSavedLogin(WritebackError):
    pass


@dataclass(frozen=True)
class WritePlan:
    target_ref: str
    source_ref: str
    profile: str
    origin: str
    username: str
    # Which stores hold the (origin, username) row: "profile" (Login Data)
    # and/or "account" (Login Data For Account).
    stores: Tuple[str, ...]
    account_store_match: bool
    chrome_running: bool
    driver: str
    driver_note: str = field(default="")

    def as_dict(self) -> dict:
        d = asdict(self)
        d["stores"] = list(self.stores)
        return d


def _is_default_root(user_data_dir: Optional[Path]) -> bool:
    if user_data_dir is None:
        return True
    # os.path.realpath, not Path.resolve(): the structural test bans any
    # `.resolve` attribute in this module so a secret-resolving call can't hide.
    default = chrome_discovery._default_user_data_dir()
    return os.path.realpath(os.path.expanduser(user_data_dir)) == os.path.realpath(os.path.expanduser(default))


def _choose_driver(user_data_dir: Optional[Path]) -> Tuple[str, str]:
    if _is_default_root(user_data_dir):
        return DRIVER_NONE, (
            "Chrome's default profile root: real Chrome profiles are out of scope for write-back "
            "(design-discussion §6 Q1); use a Portunus-owned --user-data-dir"
        )
    return DRIVER_CDP_TEST_PROFILE, (
        "CDP into the Portunus-owned profile at --user-data-dir (Chrome's own password store)"
    )


def plan(target_ref: str, source_ref: str, user_data_dir: Optional[Path] = None) -> WritePlan:
    """Metadata-only preflight for writing ``source_ref``'s value into the saved
    login named by ``target_ref`` (``chrome:<profile>:<origin>:<username>``).

    Raises ``WritebackError`` for a malformed ref, ``NoSuchProfile`` when the
    profile directory is unknown, and ``NoSuchSavedLogin`` when neither store
    holds the (origin, username) row. ``source_ref`` is never resolved.
    """
    try:
        ref = chrome_discovery.parse_chrome_ref(target_ref)
    except chrome_discovery.MalformedChromeRef as exc:
        raise WritebackError(f"chrome write-back: {exc}") from exc

    root = Path(user_data_dir) if user_data_dir is not None else None
    profiles = chrome_discovery.discover_profiles(root)
    profile = next((p for p in profiles if p.dir_name == ref.profile), None)
    if profile is None:
        raise NoSuchProfile(f"chrome write-back: no Chrome profile named {ref.profile!r} found")

    stores = tuple(
        store
        for store in ("profile", "account")
        if any(
            login.origin_url == ref.origin and login.username_value == ref.username
            for login in chrome_discovery.list_logins(profile, store=store)
        )
    )
    if not stores:
        raise NoSuchSavedLogin(
            f"chrome write-back: no such saved login for {ref.username!r} at {ref.origin!r} "
            f"in profile {ref.profile!r}"
        )

    driver, note = _choose_driver(root)
    return WritePlan(
        target_ref=target_ref,
        source_ref=source_ref,
        profile=ref.profile,
        origin=ref.origin,
        username=ref.username,
        stores=stores,
        account_store_match="account" in stores,
        chrome_running=chrome_discovery.chrome_running(),
        driver=driver,
        driver_note=note,
    )
