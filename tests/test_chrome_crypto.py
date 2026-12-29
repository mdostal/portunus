"""Story 02/03 (portunus-chrome-credential-broker): Chrome's macOS Keychain key
derivation and the shared AES-CBC blob decryption both stories funnel through.

Secret-boundary invariant: nothing in this file prints, logs, or asserts-equal
against a raw decrypted value in a failure message -- every assertion either
checks structure/length or compares against an expected plaintext that is
itself test fixture data, never a real credential.
"""
import subprocess

import pytest
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from portunus.chrome_crypto import ChromeCryptoError, decrypt_blob, macos_key, macos_mock_keychain_key

MACOS_SALT = b"saltysalt"
MACOS_IV = b" " * 16


def _encrypt_like_chrome_macos(key: bytes, plaintext: str, prefix: bytes = b"v10") -> bytes:
    padder = padding.PKCS7(algorithms.AES.block_size).padder()
    padded = padder.update(plaintext.encode("utf-8")) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(MACOS_IV)).encryptor()
    return prefix + encryptor.update(padded) + encryptor.finalize()


def _derive_expected_key(password: bytes, salt: bytes = MACOS_SALT) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA1(), length=16, salt=salt, iterations=1003)
    return kdf.derive(password)


def test_macos_key_derives_from_keychain_password_via_pbkdf2(monkeypatch):
    def fake_run(*args, **kwargs):
        return subprocess.CompletedProcess(args, 0, stdout="fixture-safe-storage-password\n", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)

    key = macos_key()

    assert key == _derive_expected_key(b"fixture-safe-storage-password")
    assert len(key) == 16


def test_macos_key_raises_chrome_crypto_error_when_keychain_item_missing(monkeypatch):
    def fake_run(*args, **kwargs):
        raise subprocess.CalledProcessError(44, args[0] if args else ["security"])

    monkeypatch.setattr(subprocess, "run", fake_run)

    with pytest.raises(ChromeCryptoError):
        macos_key()


def test_decrypt_blob_round_trips_a_v10_blob():
    key = _derive_expected_key(b"fixture-safe-storage-password")
    blob = _encrypt_like_chrome_macos(key, "fixture-plaintext-value")

    assert decrypt_blob(key, blob) == "fixture-plaintext-value"


def test_decrypt_blob_rejects_unrecognized_prefix():
    key = _derive_expected_key(b"fixture-safe-storage-password")

    with pytest.raises(ChromeCryptoError):
        decrypt_blob(key, b"xx" + b"\x00" * 16)


def test_decrypt_blob_rejects_wrong_key_as_bad_padding_not_garbage():
    right_key = _derive_expected_key(b"fixture-safe-storage-password")
    wrong_key = _derive_expected_key(b"a-completely-different-password")
    blob = _encrypt_like_chrome_macos(right_key, "fixture-plaintext-value")

    with pytest.raises(ChromeCryptoError):
        decrypt_blob(wrong_key, blob)


def _keychain_returns(monkeypatch, password: str):
    def fake_run(*args, **kwargs):
        return subprocess.CompletedProcess(args, 0, stdout=password + "\n", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)


def test_macos_key_for_v11_uses_the_pepper_salt(monkeypatch):
    """PANT-2975: Chrome (KeychainKeyProvider, UserDataDirProtection) encrypts
    rows in a non-default --user-data-dir as v11, salt "pepper"."""
    _keychain_returns(monkeypatch, "fixture-safe-storage-password")

    assert macos_key(b"v11") == _derive_expected_key(b"fixture-safe-storage-password", b"pepper")
    assert macos_key(b"v11") != macos_key(b"v10")


def test_decrypt_blob_round_trips_a_macos_v11_blob(monkeypatch):
    _keychain_returns(monkeypatch, "fixture-safe-storage-password")
    blob = _encrypt_like_chrome_macos(
        _derive_expected_key(b"fixture-safe-storage-password", b"pepper"), "fixture-plaintext-value", b"v11")

    assert decrypt_blob(macos_key(blob[:3]), blob) == "fixture-plaintext-value"


def test_macos_key_refuses_an_unknown_version(monkeypatch):
    _keychain_returns(monkeypatch, "fixture-safe-storage-password")

    with pytest.raises(ChromeCryptoError):
        macos_key(b"v12")


def test_macos_mock_keychain_key_matches_chromiums_known_answer():
    """Known-answer vector from Chromium's keychain_key_provider_unittest.mm:
    PBKDF2-HMAC-SHA1("mock_password", "saltysalt", 1003)."""
    assert macos_mock_keychain_key(b"v10") == bytes.fromhex("af0f762aaf6d7d11581b7aa8ce7218de")
    assert macos_mock_keychain_key(b"v11") == _derive_expected_key(b"mock_password", b"pepper")
