"""Story 03 (portunus-chrome-credential-broker): Linux key fetch (Secret
Service / KWallet / no-keyring) and the key=None peanuts-key fallback path
through the shared decrypt_blob(). Not live-tested on a real Linux desktop in
this session (implementing machine is macOS) -- these are fixture/mock-only;
Story 05's closeout must disclose that honestly rather than claim a live
proof that didn't happen.

Secret-boundary invariant: same no-log/no-print discipline as Story 02,
extended to the no-keyring fallback path -- a password Chrome never "really"
encrypted is still never allowed to appear in Portunus's own output.
"""
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from portunus.chrome_crypto import ChromeCryptoError, decrypt_blob, linux_basic_key, linux_key


def _linux_key(password: bytes) -> bytes:
    # Linux Chromium: PBKDF2-HMAC-SHA1, salt "saltysalt", ONE iteration
    # (1003 is macOS-only) -- PANT-1613.
    kdf = PBKDF2HMAC(algorithm=hashes.SHA1(), length=16, salt=b"saltysalt", iterations=1)
    return kdf.derive(password)


def _encrypt_like_chrome_linux(key: bytes, plaintext: str, prefix: bytes = b"v10") -> bytes:
    padder = padding.PKCS7(algorithms.AES.block_size).padder()
    padded = padder.update(plaintext.encode("utf-8")) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(b" " * 16)).encryptor()
    return prefix + encryptor.update(padded) + encryptor.finalize()


def test_linux_key_uses_secret_service_when_available(monkeypatch):
    def fake_run(cmd, *args, **kwargs):
        assert cmd[0] == "secret-tool"
        return subprocess.CompletedProcess(cmd, 0, stdout="fixture-secret-service-password\n", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)

    key = linux_key(Path("/home/alice/.config/google-chrome/Default"))

    assert key == _linux_key(b"fixture-secret-service-password")


def test_linux_key_falls_back_to_kwallet_when_secret_service_unavailable(monkeypatch):
    def fake_run(cmd, *args, **kwargs):
        if cmd[0] == "secret-tool":
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="no result")
        if cmd[0] == "kwallet-query":
            return subprocess.CompletedProcess(cmd, 0, stdout="fixture-kwallet-password\n", stderr="")
        raise AssertionError(f"unexpected command {cmd}")

    monkeypatch.setattr(subprocess, "run", fake_run)

    key = linux_key(Path("/home/alice/.config/google-chrome/Default"))

    assert key == _linux_key(b"fixture-kwallet-password")


def test_linux_key_returns_none_when_neither_keyring_available(monkeypatch):
    def fake_run(cmd, *args, **kwargs):
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="no result")

    monkeypatch.setattr(subprocess, "run", fake_run)

    assert linux_key(Path("/home/alice/.config/google-chrome/Default")) is None


def test_linux_key_returns_none_when_tools_are_missing_entirely(monkeypatch):
    def fake_run(cmd, *args, **kwargs):
        raise FileNotFoundError(cmd[0])

    monkeypatch.setattr(subprocess, "run", fake_run)

    assert linux_key(Path("/home/alice/.config/google-chrome/Default")) is None


def test_linux_basic_key_is_peanuts_with_one_iteration():
    assert linux_basic_key() == _linux_key(b"peanuts")


def test_linux_basic_key_matches_known_chromium_vector():
    # Independent of `cryptography`: PBKDF2-HMAC-SHA1 with 1 iteration is a
    # single HMAC over salt || INT(1), truncated to 16 bytes.
    import hashlib
    import hmac

    expected = hmac.new(b"peanuts", b"saltysalt" + b"\x00\x00\x00\x01", hashlib.sha1).digest()[:16]
    assert linux_basic_key() == expected


def test_decrypt_blob_with_none_key_decrypts_v10_with_peanuts_key():
    """--password-store=basic: Chrome still AES-encrypts v10 values, with the
    public peanuts key. The old code decoded the ciphertext as plaintext."""
    blob = _encrypt_like_chrome_linux(_linux_key(b"peanuts"), "fixture-plaintext-value")

    assert decrypt_blob(None, blob) == "fixture-plaintext-value"


def test_decrypt_blob_with_none_key_rejects_raw_plaintext_v10():
    with pytest.raises(ChromeCryptoError):
        decrypt_blob(None, b"v10" + b"fixture-plaintext-value")


def test_decrypt_blob_round_trips_keyring_v11_blob():
    key = _linux_key(b"fixture-secret-service-password")
    blob = _encrypt_like_chrome_linux(key, "fixture-plaintext-value", prefix=b"v11")

    assert decrypt_blob(key, blob) == "fixture-plaintext-value"


def test_decrypt_blob_rejects_macos_iteration_count_on_linux_blob():
    wrong = PBKDF2HMAC(algorithm=hashes.SHA1(), length=16, salt=b"saltysalt", iterations=1003).derive(b"peanuts")
    blob = _encrypt_like_chrome_linux(_linux_key(b"peanuts"), "fixture-plaintext-value")

    with pytest.raises(ChromeCryptoError):
        decrypt_blob(wrong, blob)


def test_decrypt_blob_with_none_key_rejects_v11_blob():
    """v11 means Chrome actually encrypted it -- key=None (no keyring found)
    must never be silently treated as 'good enough' to decrypt a v11 blob."""
    blob = b"v11" + b"\x00" * 16

    with pytest.raises(ChromeCryptoError):
        decrypt_blob(None, blob)


def test_no_raw_value_ever_reaches_stdout_or_stderr(monkeypatch, capsys):
    def fake_run(cmd, *args, **kwargs):
        return subprocess.CompletedProcess(cmd, 0, stdout="fixture-secret-service-password\n", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)

    key = linux_key(Path("/home/alice/.config/google-chrome/Default"))
    decrypt_blob(None, _encrypt_like_chrome_linux(_linux_key(b"peanuts"), "fixture-plaintext-value"))  # no-keyring path

    captured = capsys.readouterr()
    assert "fixture-secret-service-password" not in captured.out
    assert "fixture-secret-service-password" not in captured.err
    assert "fixture-plaintext-value" not in captured.out
    assert "fixture-plaintext-value" not in captured.err
