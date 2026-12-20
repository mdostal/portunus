#!/usr/bin/env python3
"""Live proof for Chrome write-back (portunus-chrome-credential-writeback, Story 06).

Runs `portunus browser update`'s code path end to end against a throwaway
Chrome profile with dummy credentials, then writes a JSON artifact that holds
SHA-256 digests and metadata only:

1. Create a fresh ``--user-data-dir`` in a temp dir.
2. Seed (origin, username, OLD) through Chrome's own write path
   (``chrome.passwordsPrivate.addPassword`` on ``chrome://password-manager``).
   Nothing writes ``Login Data``.
3. ``chrome_writeback.plan()`` then ``chrome_writeback_update.update(yes=True)``
   with NEW: driver B delivers, ChromeBackend verifies by digest, one
   ``chrome.writeback`` audit entry is appended to a temp audit log.
4. Independent check: Chrome's own decrypt, inside the WebUI page, hashed in
   the page with ``crypto.subtle``. Only the hex digest crosses CDP.
5. Sentinel checks: neither value appears in the audit log or the artifact.

OLD and NEW are random ``dummy-*`` strings generated per run and never printed.
The temp profile is deleted afterwards. Usage::

    PYTHONPATH=src python3 scripts/chrome_writeback_live_proof.py --out proof.json \\
        [--chrome PATH] [--mock-keychain] [--chrome-arg=--no-sandbox ...]

``--mock-keychain`` (macOS) passes ``--use-mock-keychain`` to Chrome, for a
session whose login Keychain is locked. ChromeBackend still asks the real
Keychain, so its verify is expected to fail there. Step 3b is then the proof:
the row is decrypted with the mock Keychain's public key for the row's own
``v10``/``v11`` prefix and hashed; only the digest is kept (PANT-2975).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Iterable

ORIGIN = "http://localhost:8765/login"
USERNAME = "portunus-proof-user"

_HEX64 = re.compile(r"^[0-9a-f]{64}$")

# Runs in chrome://password-manager. Chrome decrypts the saved value into this
# page only; the page hashes it and returns the hex digest or a fixed code.
IN_BROWSER_DIGEST_FN = """async function (id) {
  let det;
  try { det = await chrome.passwordsPrivate.requestCredentialsDetails([id]); }
  catch (e) { return 'details-refused'; }
  if (!det || det.length !== 1 || typeof det[0].password !== 'string') { return 'no-details'; }
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(det[0].password));
  det = null;
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}"""

_SEED_FN = """async function (u, n, p) {
  try { await chrome.passwordsPrivate.addPassword({url: u, username: n, password: p, note: '', useAccountStore: false}); }
  catch (e) { return 'seed-refused'; }
  return 'ok';
}"""


class ArtifactLeak(Exception):
    """The artifact holds a value, or a digest field that is not a SHA-256."""


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def new_artifact(*, platform: str, browser: str) -> dict:
    return {
        "proof": "portunus-chrome-credential-writeback live proof (Story 06, PANT-1427)",
        "platform": platform,
        "browser": browser,
        "origin": ORIGIN,
        "username": USERNAME,
        "values": "dummy, random per run, never recorded; only SHA-256 digests below",
    }


def _walk(node, path=""):
    if isinstance(node, dict):
        for k, v in node.items():
            yield f"{path}.{k}#key", k
            yield from _walk(v, f"{path}.{k}")
    elif isinstance(node, (list, tuple)):
        for i, v in enumerate(node):
            yield from _walk(v, f"{path}[{i}]")
    else:
        yield path, node


def check_artifact(artifact: dict, values: Iterable[str]) -> None:
    """Raise ArtifactLeak if any value appears anywhere (keys included), or a
    ``*_sha256`` field is not 64 lowercase hex. The message names the field only."""
    values = [v for v in values if v]
    for path, leaf in _walk(artifact):
        text = json.dumps(leaf) if not isinstance(leaf, str) else leaf
        if any(v in text for v in values):
            raise ArtifactLeak(f"artifact field {path} holds a value")
        if path.endswith("_sha256") and not (isinstance(leaf, str) and _HEX64.match(leaf)):
            raise ArtifactLeak(f"artifact field {path} is not a SHA-256 hex digest")


def write_artifact(artifact: dict, out: Path, values: Iterable[str]) -> None:
    values = list(values)
    check_artifact(artifact, values)
    text = json.dumps(artifact, indent=2, sort_keys=True) + "\n"
    if any(v and v in text for v in values):
        raise ArtifactLeak("serialized artifact holds a value")
    Path(out).write_text(text, encoding="utf-8")


class _StaticResolver:
    """Stands in for Portunus's resolver: hands one value to the boundary."""

    def __init__(self, value: str):
        self._value = value

    def resolve_call(self, template, boundary):
        return boundary(self._value)


def _open_password_manager(drv, chrome_bin, udd, extra):
    from portunus.cdp import CDPConnection

    chrome = drv.LaunchedChrome(drv.chrome_argv(chrome_bin, str(udd), extra_args=extra), str(udd))
    conn = CDPConnection(chrome.ws_url)
    return chrome, conn


def _clear_own_stale_lock(chrome, udd: Path) -> bool:
    """Headless Chrome 158 on macOS leaves SingletonLock behind on every exit
    (a crash on Browser.close, and even after a clean SIGTERM), which makes the
    next driver-B run refuse with ProfileInUse. The harness owns this throwaway
    profile, so it removes the lock, and only when it names the Chrome process
    the harness started and that process has exited. Driver B applies the same
    rule to its own Chrome since PANT-2976."""
    lock = udd / "SingletonLock"
    if chrome.proc.poll() is None or not os.path.islink(lock):
        return False
    if not os.readlink(lock).endswith(f"-{chrome.proc.pid}"):
        return False
    os.unlink(lock)
    return True


def _mock_keychain_digest(blob: bytes, new: str, old: str) -> dict:
    """Decrypt a --use-mock-keychain row and keep only its SHA-256."""
    from portunus import chrome_crypto

    try:
        digest = sha256_hex(chrome_crypto.decrypt_blob(chrome_crypto.macos_mock_keychain_key(blob[:3]), blob))
    except chrome_crypto.ChromeCryptoError as exc:
        return {"result": f"decrypt-failed: {exc}"}
    return {"result": "ok", "stored_sha256": digest,
            "equals_new": digest == sha256_hex(new), "equals_old": digest == sha256_hex(old)}


def run(chrome_bin: str, extra: list, tmp: Path) -> tuple:
    from portunus import chrome_writeback, chrome_writeback_cdp as drv, chrome_writeback_update as upd
    from portunus.audit import AuditChain

    old = "dummy-old-" + secrets.token_hex(12)
    new = "dummy-new-" + secrets.token_hex(12)
    values = [old, new]
    udd = tmp / "portunus-proof-profile"
    udd.mkdir()
    ref = f"chrome:Default:{ORIGIN}:{USERNAME}"

    # 1-2. seed through Chrome's own store
    chrome, conn = _open_password_manager(drv, chrome_bin, udd, extra)
    try:
        browser = conn.send("Browser.getVersion").get("product", "")
        page = drv._PasswordManagerPage(conn)
        seed = page.call(_SEED_FN, ORIGIN, USERNAME, old) if page.ready else "no-passwords-api"
        time.sleep(1.0)  # let the password store flush before Browser.close
    finally:
        chrome.stop(conn)
        conn.close()
    stale_locks = {"after_seed": _clear_own_stale_lock(chrome, udd), "seed_exit_code": chrome.proc.returncode}
    if (udd / "DevToolsActivePort").exists():
        os.unlink(udd / "DevToolsActivePort")

    artifact = new_artifact(platform=f"{sys.platform}-{platform.machine()}", browser=browser)
    artifact["chrome_args"] = [a for a in extra]
    artifact["digests"] = {"old_sha256": sha256_hex(old), "new_sha256": sha256_hex(new)}
    artifact["seed"] = {"result": seed}
    artifact["stale_singleton_lock"] = stale_locks
    if seed != "ok":
        return artifact, values
    # addPassword resolves even when Chrome could not encrypt (e.g. a locked
    # Keychain) and saved nothing, so count the row (metadata only).
    from portunus import chrome_discovery

    profile = next((p for p in chrome_discovery.discover_profiles(udd) if p.dir_name == "Default"), None)
    rows = sum(1 for login in (chrome_discovery.list_logins(profile) if profile else [])
               if login.origin_url == ORIGIN and login.username_value == USERNAME)
    artifact["seed"]["rows"] = rows
    if rows != 1:
        artifact["seed"]["result"] = "resolved-but-no-row-saved" if rows == 0 else "duplicate-rows"
        return artifact, values

    # Ciphertext digests: show the row was rewritten even where no decrypt is
    # possible (a locked Keychain). They say nothing about which value it holds.
    from portunus import chrome_crypto

    login_data = udd / "Default" / "Login Data"
    blob_before = chrome_crypto.read_password_blob(login_data, ORIGIN, USERNAME) or b""
    artifact["digests"]["ciphertext_before_sha256"] = hashlib.sha256(blob_before).hexdigest()

    # 3. the product path: plan -> deliver -> verify -> audit
    write_plan = chrome_writeback.plan(ref, "proof-new-pw", user_data_dir=udd)
    artifact["plan"] = {"driver": write_plan.driver, "stores": list(write_plan.stores)}
    audit_path = tmp / "audit.log"
    audit = AuditChain(path=audit_path, clock_path=tmp / ".clock")
    result = upd.update(_StaticResolver(new), write_plan, udd, audit, yes=True, target_name=ref,
                        binary=chrome_bin, extra_args=extra)
    delivery = result.delivery.as_dict() if result.delivery is not None else {}
    artifact["update"] = {
        "result": result.result,
        "delivery_outcome": delivery.get("outcome", ""),
        "stored_in": delivery.get("stored_in", ""),
        "verify_matched": bool(result.verify and result.verify.matched),
        "verify_rows": result.verify.rows if result.verify else None,
        "verify_detail": result.verify.detail if result.verify else "",
        "audit_result": result.audit_result,
    }
    blob_after = chrome_crypto.read_password_blob(login_data, ORIGIN, USERNAME) or b""
    artifact["digests"]["ciphertext_after_sha256"] = hashlib.sha256(blob_after).hexdigest()
    artifact["ciphertext_changed"] = blob_after != blob_before
    artifact["blob_prefix"] = {"before": blob_before[:3].decode("ascii", "replace"),
                               "after": blob_after[:3].decode("ascii", "replace")}

    # 3b. --use-mock-keychain only: decrypt with the mock Keychain's public key.
    if "--use-mock-keychain" in extra:
        artifact["mock_keychain_readback"] = _mock_keychain_digest(blob_after, new, old)
    audit_text = audit_path.read_text(encoding="utf-8")
    artifact["audit"] = {
        "chrome_writeback_entries": audit_text.count(upd.AUDIT_ACTION),
        "holds_old_value": old in audit_text,
        "holds_new_value": new in audit_text,
    }

    # The driver's own Chrome is not reachable from here; its lock names a PID
    # the harness did not start, so it is only reported.
    artifact["stale_singleton_lock"]["after_update_present"] = os.path.islink(udd / "SingletonLock")
    if artifact["stale_singleton_lock"]["after_update_present"]:
        os.unlink(udd / "SingletonLock")
    # A crashed Chrome also leaves DevToolsActivePort; LaunchedChrome accepts a
    # file up to 1s older than its launch, so a back-to-back relaunch can pick
    # up the dead port. Clear it on this throwaway profile.
    if (udd / "DevToolsActivePort").exists():
        os.unlink(udd / "DevToolsActivePort")

    # 4. independent check through Chrome's own decrypt, hashed in the page
    chrome, conn = _open_password_manager(drv, chrome_bin, udd, extra)
    try:
        page = drv._PasswordManagerPage(conn)
        entries = page.call(drv._LIST_FN) if page.ready else None
        matches = drv.match_entry(entries, ORIGIN, USERNAME) if isinstance(entries, list) else []
        artifact["in_browser"] = {"rows_matching": len(matches)}
        if len(matches) == 1:
            got = page.call(IN_BROWSER_DIGEST_FN, matches[0]["id"])
            got = got if isinstance(got, str) else "no-reply"
            if _HEX64.match(got):
                artifact["digests"]["in_browser_after_sha256"] = got
                artifact["in_browser"]["equals_new"] = got == sha256_hex(new)
                artifact["in_browser"]["equals_old"] = got == sha256_hex(old)
            else:
                artifact["in_browser"]["result"] = got
    finally:
        chrome.stop(conn)
        conn.close()
    return artifact, values


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--chrome", default="")
    ap.add_argument("--mock-keychain", action="store_true")
    ap.add_argument("--chrome-arg", action="append", default=[])
    args = ap.parse_args(argv)

    from portunus import chrome_writeback_cdp as drv

    chrome_bin = drv.find_chrome_binary(args.chrome)
    extra = list(args.chrome_arg) + (["--use-mock-keychain"] if args.mock_keychain else [])
    tmp = Path(tempfile.mkdtemp(prefix="portunus-proof-"))
    os.chmod(tmp, 0o700)
    try:
        artifact, values = run(chrome_bin, extra, tmp)
        write_artifact(artifact, args.out, values)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"wrote {args.out} (digests and metadata only)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
