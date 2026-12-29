"""Story 06 (portunus-chrome-credential-writeback, PANT-1427): the live-proof
harness's artifact holds SHA-256 digests and metadata only, never a value.

Only the artifact builder/checker is tested here; the harness itself launches
Chrome and is run by hand (see scripts/chrome_writeback_live_proof.py).
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parent.parent / "scripts" / "chrome_writeback_live_proof.py"
_spec = importlib.util.spec_from_file_location("chrome_writeback_live_proof", _PATH)
proof = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(proof)

OLD = "dummy-old-0123456789abcdef"
NEW = "dummy-new-fedcba9876543210"


def _artifact(**over):
    a = proof.new_artifact(platform="darwin-arm64", browser="Chrome/158.0.8127.108")
    a["seed"] = {"result": "ok", "rows": 1}
    a["digests"] = {"old_sha256": proof.sha256_hex(OLD), "new_sha256": proof.sha256_hex(NEW),
                    "in_browser_after_sha256": proof.sha256_hex(NEW)}
    a["update"] = {"result": "stored", "audit_entries": 1}
    a.update(over)
    return a


def test_sha256_hex_is_64_lowercase_hex():
    d = proof.sha256_hex(NEW)
    assert len(d) == 64 and d == d.lower() and int(d, 16) >= 0
    assert d != proof.sha256_hex(OLD)


def test_a_clean_artifact_passes():
    proof.check_artifact(_artifact(), [OLD, NEW])


def test_a_value_anywhere_in_the_artifact_is_refused():
    a = _artifact(update={"result": "stored", "detail": f"typed {NEW}"})
    with pytest.raises(proof.ArtifactLeak):
        proof.check_artifact(a, [OLD, NEW])


def test_a_value_in_a_key_is_refused():
    a = _artifact()
    a["seed"][OLD] = 1
    with pytest.raises(proof.ArtifactLeak):
        proof.check_artifact(a, [OLD, NEW])


def test_a_digest_field_that_is_not_a_sha256_is_refused():
    a = _artifact()
    a["digests"]["new_sha256"] = "not-a-digest"
    with pytest.raises(proof.ArtifactLeak, match="new_sha256"):
        proof.check_artifact(a, [OLD, NEW])


def test_write_artifact_checks_before_writing(tmp_path):
    out = tmp_path / "proof.json"
    with pytest.raises(proof.ArtifactLeak):
        proof.write_artifact(_artifact(note=OLD), out, [OLD, NEW])
    assert not out.exists()
    proof.write_artifact(_artifact(), out, [OLD, NEW])
    text = out.read_text()
    assert OLD not in text and NEW not in text
    assert json.loads(text)["digests"]["new_sha256"] == proof.sha256_hex(NEW)


def test_the_harness_never_returns_the_value_from_the_page():
    """The in-browser check hashes inside the page; only the digest crosses CDP."""
    fn = proof.IN_BROWSER_DIGEST_FN
    assert "crypto.subtle.digest" in fn
    assert "console." not in fn
    returns = [r.strip() for r in fn.split("return")[1:]]
    assert returns and all(not r.startswith(("d.password", "details", "pw")) for r in returns)


def _mock_keychain_blob(value: str, prefix: bytes) -> bytes:
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    from portunus import chrome_crypto

    padder = padding.PKCS7(algorithms.AES.block_size).padder()
    padded = padder.update(value.encode("utf-8")) + padder.finalize()
    enc = Cipher(algorithms.AES(chrome_crypto.macos_mock_keychain_key(prefix)), modes.CBC(b" " * 16)).encryptor()
    return prefix + enc.update(padded) + enc.finalize()


@pytest.mark.parametrize("prefix", [b"v10", b"v11"])
def test_mock_keychain_readback_keeps_only_the_digest(prefix):
    """PANT-2975: under --use-mock-keychain the stored row is decrypted with
    the mock key for its own prefix; the result holds digests, never the value."""
    got = proof._mock_keychain_digest(_mock_keychain_blob(NEW, prefix), NEW, OLD)

    assert got == {"result": "ok", "stored_sha256": proof.sha256_hex(NEW), "equals_new": True, "equals_old": False}
    proof.check_artifact(_artifact(mock_keychain_readback=got), [OLD, NEW])


def test_mock_keychain_readback_reports_a_wrong_key_without_the_value():
    blob = _mock_keychain_blob(NEW, b"v11")
    got = proof._mock_keychain_digest(b"v10" + blob[3:], NEW, OLD)

    assert got["result"].startswith("decrypt-failed")
    assert NEW not in json.dumps(got)
