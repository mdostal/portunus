"""Story 04 (portunus-chrome-credential-broker): ChromeBackend, its dispatch
through _make_backend_router (by ref.backend, the same mechanism OAuthBackend
is already selected by -- not by parsing sm_name text, which is how this
story's own planning doc originally (and incorrectly) described cli.py's
dispatch; corrected here against the real code), and the two metadata CLI
commands' structural zero-password-material guarantee.
"""
import json
import sqlite3
import sys
from types import SimpleNamespace

import pytest

from portunus import chrome_crypto
from portunus.audit import AuditChain
from portunus.backend import BackendError, ChromeBackend


def _write_local_state(user_data_dir, profiles):
    local_state = {"profile": {"info_cache": {name: {"name": display} for name, display in profiles.items()}}}
    (user_data_dir / "Local State").write_text(json.dumps(local_state))


def _write_login_data(path, rows):
    conn = sqlite3.connect(str(path))
    conn.execute(
        "CREATE TABLE logins (origin_url TEXT, username_value TEXT, password_value BLOB, "
        "signon_realm TEXT, date_created INTEGER)"
    )
    for origin, username, pw in rows:
        conn.execute(
            "INSERT INTO logins (origin_url, username_value, password_value, signon_realm, date_created) "
            "VALUES (?, ?, ?, ?, ?)",
            (origin, username, pw, origin, 0),
        )
    conn.commit()
    conn.close()


@pytest.fixture
def user_data_dir(tmp_path):
    d = tmp_path / "User Data"
    d.mkdir()
    _write_local_state(d, {"Default": "Person 1"})
    (d / "Default").mkdir()
    return d


def test_chrome_backend_access_happy_path_macos(user_data_dir, monkeypatch):
    key = b"0123456789abcdef"  # 16-byte fixture AES key

    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    padder = padding.PKCS7(algorithms.AES.block_size).padder()
    padded = padder.update(b"fixture-password-123") + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(b" " * 16)).encryptor()
    blob = b"v10" + encryptor.update(padded) + encryptor.finalize()

    _write_login_data(
        user_data_dir / "Default" / "Login Data",
        [("https://example.com", "alice@example.com", blob)],
    )

    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(chrome_crypto, "macos_key", lambda version=b"v10": key)

    backend = ChromeBackend(audit=AuditChain(), user_data_dir=user_data_dir)
    result = backend.access("chrome:Default:https://example.com:alice@example.com")

    assert result == "fixture-password-123"


def test_chrome_backend_asks_macos_key_for_the_blob_version(user_data_dir, monkeypatch):
    """PANT-2975: macOS Chrome writes v11 (salt "pepper") for a non-default
    --user-data-dir, so the key must be derived for the row's own prefix."""
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    keys = {b"v10": b"0123456789abcdef", b"v11": b"fedcba9876543210"}
    padder = padding.PKCS7(algorithms.AES.block_size).padder()
    padded = padder.update(b"fixture-password-123") + padder.finalize()
    encryptor = Cipher(algorithms.AES(keys[b"v11"]), modes.CBC(b" " * 16)).encryptor()
    blob = b"v11" + encryptor.update(padded) + encryptor.finalize()
    _write_login_data(
        user_data_dir / "Default" / "Login Data",
        [("https://example.com", "alice@example.com", blob)],
    )
    asked = []
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(chrome_crypto, "macos_key", lambda version=b"v10": asked.append(version) or keys[version])

    backend = ChromeBackend(audit=AuditChain(), user_data_dir=user_data_dir)

    assert backend.access("chrome:Default:https://example.com:alice@example.com") == "fixture-password-123"
    assert asked == [b"v11"]


@pytest.mark.parametrize("platform_name, key_fn", [("darwin", "macos_key"), ("linux", "linux_key")])
def test_chrome_backend_wraps_a_key_fetch_failure_in_backend_error(user_data_dir, monkeypatch,
                                                                  platform_name, key_fn):
    """PANT-1427 live proof: with the login Keychain locked, macos_key() raised
    ChromeCryptoError straight through access(), so write-back verify crashed
    instead of reporting verify_failed."""
    _write_login_data(
        user_data_dir / "Default" / "Login Data",
        [("https://example.com", "alice@example.com", b"v11" + b"x" * 16)],
    )
    monkeypatch.setattr(sys, "platform", platform_name)

    def _locked(*_a, **_kw):
        raise chrome_crypto.ChromeCryptoError("could not read the 'Chrome Safe Storage' Keychain item")

    monkeypatch.setattr(chrome_crypto, key_fn, _locked)
    backend = ChromeBackend(audit=AuditChain(), user_data_dir=user_data_dir)

    with pytest.raises(BackendError, match="Chrome Safe Storage"):
        backend.access("chrome:Default:https://example.com:alice@example.com")


def test_chrome_backend_raises_specific_error_when_no_matching_login(user_data_dir, monkeypatch):
    _write_login_data(user_data_dir / "Default" / "Login Data", [])
    monkeypatch.setattr(sys, "platform", "darwin")

    backend = ChromeBackend(audit=AuditChain(), user_data_dir=user_data_dir)

    with pytest.raises(BackendError, match="no saved login"):
        backend.access("chrome:Default:https://nope.example.com:nobody@example.com")


def test_chrome_backend_rejects_malformed_sm_name(user_data_dir):
    backend = ChromeBackend(audit=AuditChain(), user_data_dir=user_data_dir)

    with pytest.raises(BackendError):
        backend.access("chrome:not-enough-parts")


def test_chrome_backend_rejects_windows_with_a_clear_error_not_a_fallthrough_to_linux(
    user_data_dir, monkeypatch
):
    """Grill finding: sys.platform=="darwin" / else was a 2-way branch, so
    Windows silently fell through to the Linux (Secret Service/KWallet)
    path and would have hit a confusing 'unrecognized blob prefix' error
    instead of a clear, honest 'not supported yet' one. Windows must never
    reach linux_key() at all."""
    blob = b"v10" + b"fixture-plaintext-123"
    _write_login_data(
        user_data_dir / "Default" / "Login Data",
        [("https://example.com", "alice@example.com", blob)],
    )
    monkeypatch.setattr(sys, "platform", "win32")

    def _must_not_be_called(*_args, **_kwargs):
        raise AssertionError("Windows must never reach linux_key()")

    monkeypatch.setattr(chrome_crypto, "linux_key", _must_not_be_called)

    backend = ChromeBackend(audit=AuditChain(), user_data_dir=user_data_dir)

    with pytest.raises(BackendError, match="(?i)windows"):
        backend.access("chrome:Default:https://example.com:alice@example.com")


def test_chrome_backend_warns_in_audit_when_linux_key_is_none(user_data_dir, monkeypatch):
    """Story 03's deferred acceptance criterion: the no-keyring fallback must
    be loud. ChromeBackend is the real caller that must surface it."""
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    padder = padding.PKCS7(algorithms.AES.block_size).padder()
    padded = padder.update(b"fixture-plaintext-123") + padder.finalize()
    encryptor = Cipher(algorithms.AES(chrome_crypto.linux_basic_key()), modes.CBC(b" " * 16)).encryptor()
    blob = b"v10" + encryptor.update(padded) + encryptor.finalize()
    _write_login_data(
        user_data_dir / "Default" / "Login Data",
        [("https://example.com", "alice@example.com", blob)],
    )

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(chrome_crypto, "linux_key", lambda profile_dir: None)

    audit = AuditChain()
    backend = ChromeBackend(audit=audit, user_data_dir=user_data_dir)
    result = backend.access("chrome:Default:https://example.com:alice@example.com")

    assert result == "fixture-plaintext-123"
    entries = [e for e in audit.entries() if "no-keyring" in e.get("result", "")]
    assert entries, "expected an audit entry warning about the no-keyring fallback"


def test_chrome_backend_decrypts_a_linux_v10_row_with_peanuts_even_when_a_keyring_is_running(
    user_data_dir, monkeypatch
):
    """PANT-1427 live proof on example-host: a --password-store=basic profile on a
    desktop with KWallet running. linux_key() found the desktop's own keyring
    password and verify failed with 'invalid PKCS7 padding'. A Linux v10 blob
    is always the peanuts key, so the keyring is not consulted for it."""
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    padder = padding.PKCS7(algorithms.AES.block_size).padder()
    padded = padder.update(b"fixture-plaintext-123") + padder.finalize()
    encryptor = Cipher(algorithms.AES(chrome_crypto.linux_basic_key()), modes.CBC(b" " * 16)).encryptor()
    blob = b"v10" + encryptor.update(padded) + encryptor.finalize()
    _write_login_data(
        user_data_dir / "Default" / "Login Data",
        [("https://example.com", "alice@example.com", blob)],
    )
    monkeypatch.setattr(sys, "platform", "linux")

    def _keyring_must_not_be_asked(*_a, **_kw):
        raise AssertionError("a v10 row must not reach linux_key()")

    monkeypatch.setattr(chrome_crypto, "linux_key", _keyring_must_not_be_asked)
    audit = AuditChain()
    backend = ChromeBackend(audit=audit, user_data_dir=user_data_dir)

    assert backend.access("chrome:Default:https://example.com:alice@example.com") == "fixture-plaintext-123"
    assert any("no-keyring" in e.get("result", "") for e in audit.entries())


def test_make_backend_router_dispatches_chrome_by_ref_backend_field():
    from portunus.cli import _make_backend_router

    fallback = SimpleNamespace()
    router = _make_backend_router({}, AuditChain(), fallback_backend=fallback)
    ref = SimpleNamespace(backend="chrome", project="")

    resolved = router(ref)

    assert isinstance(resolved, ChromeBackend)
