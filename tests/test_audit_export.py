"""PANT-4943: `portunus audit export` -- an Ed25519-signed bundle that a third
party can verify offline with nothing but python3 (no Portunus, no
`cryptography`, no openssl). Ported from dostal-swarm
`dos-86-tamper-evident-audit-log`."""
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from portunus import AuditChain
from portunus import audit_verify_offline as offline
from portunus.cli import main

BUNDLE_FILES = {"audit.ndjson", "audit.sig", "audit.pub", "audit-manifest.json",
                "verify-offline.py"}


def _three(a):
    for s in ("x", "y", "z"):
        a.append("resolve", f"demo-{s}", "ok")


def _export(home, capsys, out="bundle"):
    dest = home / out
    rc = main(["audit", "export", "--out", str(dest), "--json"])
    return rc, dest, capsys.readouterr()


def _run_verifier(bundle, *extra):
    """Run the bundle's own script the way a third party would: isolated
    mode, no PYTHONPATH, cwd outside the repo."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    return subprocess.run(
        [sys.executable, "-I", str(bundle / "verify-offline.py"), str(bundle), *extra],
        capture_output=True, text=True, env=env, cwd=str(bundle.parent))


def test_export_writes_a_complete_bundle(home, capsys):
    a = AuditChain()
    _three(a)
    log_before = a.path.read_bytes()
    rc, dest, cap = _export(home, capsys)
    assert rc == 0, cap.err
    assert {p.name for p in dest.iterdir()} == BUNDLE_FILES
    assert (dest / "audit.ndjson").read_bytes() == log_before

    manifest = json.loads((dest / "audit-manifest.json").read_text())
    assert manifest["format"] == "portunus-audit-export/1"
    assert manifest["entry_count"] == 3
    assert manifest["chain_hash"] == json.loads(log_before.splitlines()[-1])["h"]
    assert manifest["content_hash"] == hashlib.sha256(log_before).hexdigest()
    assert manifest["sign_key_id"] == json.loads(cap.out)["sign_key_id"]
    assert manifest["hmac_key_ids"] == [AuditChain().entries()[0]["kid"]]
    # The export itself is audited after the copy is taken.
    assert AuditChain().entries()[-1]["action"] == "audit_export"


def test_offline_verifier_passes_without_portunus(home, capsys):
    _three(AuditChain())
    _rc, dest, _ = _export(home, capsys)
    shipped = home / "shipped"
    shutil.copytree(dest, shipped)  # a copy elsewhere, as a recipient would have it
    r = _run_verifier(shipped)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "PASS" in r.stdout
    src = (shipped / "verify-offline.py").read_text()
    assert "import portunus" not in src and "from portunus" not in src
    assert "cryptography" not in src.split('"""', 2)[2]  # no import outside the docstring
    assert "subprocess" not in src


def test_export_refuses_a_broken_chain(home, capsys):
    a = AuditChain()
    _three(a)
    lines = a.path.read_text().splitlines()
    del lines[1]
    a.path.write_text("\n".join(lines) + "\n")
    rc, dest, cap = _export(home, capsys)
    assert rc != 0
    assert "BROKEN at line 2" in cap.err
    assert not dest.exists()


def test_export_refuses_a_non_empty_out_dir(home, capsys):
    _three(AuditChain())
    (home / "bundle").mkdir()
    (home / "bundle" / "keep.txt").write_text("x")
    rc, _dest, cap = _export(home, capsys)
    assert rc != 0
    assert "not empty" in cap.err


def test_export_default_location(home, capsys):
    _three(AuditChain())
    assert main(["audit", "export", "--json"]) == 0
    out = Path(json.loads(capsys.readouterr().out)["out"])
    assert out.parent == home / "exports"
    assert {p.name for p in out.iterdir()} == BUNDLE_FILES


@pytest.fixture
def bundle(home, capsys):
    _three(AuditChain())
    rc, dest, cap = _export(home, capsys)
    assert rc == 0, cap.err
    return dest


def test_verifier_fails_on_an_edited_log(bundle):
    p = bundle / "audit.ndjson"
    p.write_text(p.read_text().replace('"demo-y"', '"demo-q"'))
    r = _run_verifier(bundle)
    assert r.returncode == 1
    assert "FAIL" in r.stdout and "content hash" in r.stdout


def test_verifier_fails_on_an_edited_manifest(bundle):
    p = bundle / "audit-manifest.json"
    p.write_text(p.read_text().replace('"entry_count": 3', '"entry_count": 2'))
    r = _run_verifier(bundle)
    assert r.returncode == 1
    assert "signature" in r.stdout


def test_verifier_fails_on_a_bad_signature(bundle):
    sig = bytearray(base64.b64decode((bundle / "audit.sig").read_text()))
    sig[0] ^= 1
    (bundle / "audit.sig").write_text(base64.b64encode(bytes(sig)).decode() + "\n")
    r = _run_verifier(bundle)
    assert r.returncode == 1
    assert "signature" in r.stdout


def test_verifier_catches_a_chain_break_even_when_resigned(bundle):
    """An attacker with their own key rewrites the log, re-signs, swaps the
    public key. The chain walk still catches a deleted line; a pinned key id
    catches the swap itself."""
    lines = (bundle / "audit.ndjson").read_text().splitlines()
    del lines[1]
    data = ("\n".join(lines) + "\n").encode()
    (bundle / "audit.ndjson").write_bytes(data)
    _resign(bundle, content=data)
    r = _run_verifier(bundle)
    assert r.returncode == 1
    assert "line 2" in r.stdout


def test_pinned_key_id_catches_a_swapped_key(bundle):
    original = json.loads((bundle / "audit-manifest.json").read_text())["sign_key_id"]
    assert _run_verifier(bundle, "--key-id", original).returncode == 0
    _resign(bundle)
    assert _run_verifier(bundle).returncode == 0  # self-consistent, so unpinned passes
    r = _run_verifier(bundle, "--key-id", original)
    assert r.returncode == 1
    assert "key id" in r.stdout


def _resign(bundle, content=None):
    attacker = Ed25519PrivateKey.generate()
    pub = attacker.public_key()
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    manifest = json.loads((bundle / "audit-manifest.json").read_text())
    if content is not None:
        manifest["content_hash"] = hashlib.sha256(content).hexdigest()
    manifest["sign_key_id"] = hashlib.sha256(raw).hexdigest()[:16]
    body = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode()
    (bundle / "audit-manifest.json").write_bytes(body)
    (bundle / "audit.sig").write_text(base64.b64encode(attacker.sign(body)).decode() + "\n")
    (bundle / "audit.pub").write_bytes(pub.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))


def test_verifier_handles_legacy_and_resealed_logs(home, capsys):
    a = AuditChain()
    _three(a)
    a.reseal(reason="test")
    a.append("resolve", "demo-after", "ok")
    rc, dest, cap = _export(home, capsys)
    assert rc == 0, cap.err
    r = _run_verifier(dest)
    assert r.returncode == 0, r.stdout


def test_verifier_rejects_path_traversal_in_manifest(bundle):
    manifest = json.loads((bundle / "audit-manifest.json").read_text())
    manifest["entries_file"] = "../../etc/passwd"
    (bundle / "audit-manifest.json").write_text(json.dumps(manifest))
    r = _run_verifier(bundle)
    assert r.returncode == 1


# --- the embedded pure-Python Ed25519 verifier ------------------------------

def test_pure_ed25519_rfc8032_vector():
    pub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555"
        "fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    assert offline.ed25519_verify(pub, b"", sig) is True
    assert offline.ed25519_verify(pub, b"x", sig) is False


def test_pure_ed25519_agrees_with_cryptography():
    for i in range(5):
        k = Ed25519PrivateKey.generate()
        raw = k.public_key().public_bytes(serialization.Encoding.Raw,
                                          serialization.PublicFormat.Raw)
        msg = os.urandom(40 + i)
        sig = k.sign(msg)
        assert offline.ed25519_verify(raw, msg, sig) is True
        assert offline.ed25519_verify(raw, msg + b"!", sig) is False
        bad = bytes([sig[0] ^ 1]) + sig[1:]
        assert offline.ed25519_verify(raw, msg, bad) is False


def test_offline_chain_rules_match_portunus_audit():
    from portunus import audit

    assert offline.HASHED_ORDER == audit._HASHED_ORDER
    assert offline.CHAIN_FIELDS == audit._CHAIN_FIELDS


def test_keygen_and_export_never_print_key_material(home, capsys):
    from portunus.cli import main as cli

    _three(AuditChain())
    assert cli(["audit", "keygen"]) == 0
    assert cli(["audit", "export", "--out", str(home / "b")]) == 0
    out = capsys.readouterr()
    printed = out.out + out.err
    for key_file in (home / "keys").glob("hmac-*.key"):
        assert key_file.read_text().strip() not in printed
    private = (home / "keys" / "audit-sign.key").read_text()
    assert "PRIVATE KEY" not in printed and private not in printed
    bundle_text = "".join(p.read_text() for p in (home / "b").iterdir())
    assert "PRIVATE KEY" not in bundle_text
    for key_file in (home / "keys").glob("hmac-*.key"):
        assert key_file.read_text().strip() not in bundle_text
