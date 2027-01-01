"""PANT-4943: keyed per-entry HMAC signatures on the audit chain.

Ported from dostal-swarm `dos-86-tamper-evident-audit-log`. The hash chain
alone only proves the log is self-consistent: anyone who can write
audit.log can edit an entry and recompute every later `h`. The HMAC `sig`
is keyed with a secret in the state home, so a rewrite without the key is
caught. `kid`/`sig` sit outside the hashed body, so every entry written
before signatures existed still verifies.
"""
import hashlib
import json
import stat

import pytest

from portunus import AuditChain
from portunus.audit import _body, verify_entries
from portunus.audit_keys import AuditKeys
from portunus.cli import main


def _three(a):
    for s in ("x", "y", "z"):
        a.append("resolve", f"demo-{s}", "ok")


def _lines(a):
    return [json.loads(line) for line in a.path.read_text().splitlines() if line.strip()]


def _write(a, entries):
    a.path.write_text("".join(json.dumps(e, separators=(",", ":")) + "\n" for e in entries))


def _rechain(entries, start=0):
    """What an attacker without the key can do: fix every `h` after an edit."""
    prev = entries[start - 1]["h"] if start else "genesis"
    for e in entries[start:]:
        e["prev"] = prev
        e["h"] = hashlib.sha256((prev + _body(e)).encode()).hexdigest()
        prev = e["h"]
    return entries


def _legacy_entry(seq, prev):
    """An entry as Portunus wrote it before signatures existed."""
    e = {"seq": seq, "ts": 1700000000 + seq, "actor": "old", "task": "", "action": "resolve",
         "secret": f"legacy-{seq}", "result": "ok", "prev": prev}
    e["h"] = hashlib.sha256((prev + _body(e)).encode()).hexdigest()
    return e


# --- signing on append ------------------------------------------------------

def test_append_adds_kid_and_sig_outside_the_hashed_body(home):
    a = AuditChain()
    e = a.append("resolve", "demo-x", "ok")
    assert set(e) >= {"kid", "sig", "h"}
    # h is computed exactly as before: kid/sig are not part of the body.
    assert e["h"] == hashlib.sha256((e["prev"] + _body(e)).encode()).hexdigest()
    assert "kid" not in _body(e) and "sig" not in _body(e)
    assert verify_entries(_lines(a)) is True


def test_sig_is_hmac_of_the_same_bytes_as_h(home):
    import hmac

    a = AuditChain()
    e = a.append("resolve", "demo-x", "ok")
    key = AuditKeys(home / "keys").hmac_key(e["kid"])
    want = hmac.new(key, (e["prev"] + _body(e)).encode(), hashlib.sha256).hexdigest()
    assert e["sig"] == want


def test_keys_are_created_private_on_first_append(home):
    AuditChain().append("resolve", "demo-x", "ok")
    keys = home / "keys"
    assert stat.S_IMODE(keys.stat().st_mode) == 0o700
    key_files = list(keys.glob("hmac-*.key"))
    assert len(key_files) == 1
    assert stat.S_IMODE(key_files[0].stat().st_mode) == 0o600


def test_key_material_never_reaches_the_log_and_kid_is_not_a_key_prefix(home):
    a = AuditChain()
    e = a.append("resolve", "demo-x", "ok")
    key_hex = next((home / "keys").glob("hmac-*.key")).read_text().strip()
    log = a.path.read_text()
    assert key_hex not in log
    assert key_hex[:8] not in log  # the original used the key's own prefix as kid
    assert not key_hex.startswith(e["kid"])


def test_reseal_entry_is_signed(home):
    a = AuditChain()
    _three(a)
    info = a.reseal(reason="test")
    assert info["entry"]["sig"] and info["entry"]["kid"]
    assert a.check()["ok"] is True


# --- verification -----------------------------------------------------------

def test_signed_chain_verifies_with_signature_counts(home):
    a = AuditChain()
    _three(a)
    r = a.check()
    assert r["ok"] is True
    assert r["signatures"] == "checked"
    assert (r["signed"], r["unsigned"]) == (3, 0)


def test_unsigned_entries_from_before_signing_still_verify(home):
    a = AuditChain()
    e1 = _legacy_entry(1, "genesis")
    e2 = _legacy_entry(2, e1["h"])
    _write(a, [e1, e2])
    a.clock_path.write_text("2")
    a.append("resolve", "demo-new", "ok")
    r = a.check()
    assert r["ok"] is True, r
    assert (r["entries"], r["signed"], r["unsigned"]) == (3, 1, 2)


def test_rewrite_without_the_key_passes_chain_but_fails_signature(home):
    a = AuditChain()
    _three(a)
    entries = _lines(a)
    entries[1]["result"] = "denied"
    _write(a, _rechain(entries, 1))

    assert a.check(signatures=False)["ok"] is True  # the chain alone is fooled
    r = a.check()
    assert (r["ok"], r["line"]) == (False, 2)
    assert "signature mismatch" in r["reason"]


def test_forged_sig_is_reported(home):
    a = AuditChain()
    _three(a)
    entries = _lines(a)
    entries[2]["sig"] = "0" * 64
    _write(a, entries)
    r = a.check()
    assert (r["ok"], r["line"]) == (False, 3)
    assert "signature mismatch" in r["reason"]


def test_deleted_line_is_reported(home):
    a = AuditChain()
    _three(a)
    entries = _lines(a)
    del entries[1]
    _write(a, entries)
    r = a.check()
    assert (r["ok"], r["line"]) == (False, 2)
    assert "prev hash" in r["reason"]


def test_stripping_signatures_after_signing_began_is_reported(home):
    a = AuditChain()
    _three(a)
    entries = _lines(a)
    for e in entries:
        e.pop("kid"), e.pop("sig")
    _write(a, entries)
    assert a.check(signatures=False)["ok"] is True
    r = a.check()
    assert (r["ok"], r["line"]) == (False, 1)
    assert "unsigned entry" in r["reason"]


def test_unknown_key_id_is_reported(home):
    a = AuditChain()
    _three(a)
    entries = _lines(a)
    entries[0]["kid"] = "deadbeefdeadbeef"
    _write(a, entries)
    r = a.check()
    assert (r["ok"], r["line"]) == (False, 1)
    assert "unknown key id" in r["reason"]


def test_without_keys_signatures_are_not_checked_but_chain_is(home):
    import shutil

    a = AuditChain()
    _three(a)
    shutil.rmtree(home / "keys")
    r = a.check()
    assert r["ok"] is True
    assert r["signatures"] == "no-key"


# --- rotation ---------------------------------------------------------------

def test_rotation_keeps_retired_keys_so_old_sigs_still_verify(home):
    a = AuditChain()
    old = a.append("resolve", "demo-x", "ok")["kid"]
    keys = AuditKeys(home / "keys")
    new = keys.rotate_hmac()
    assert new != old
    e = a.append("resolve", "demo-y", "ok")
    assert e["kid"] == new
    r = a.check()
    assert r["ok"] is True, r
    assert r["signed"] == 2
    assert sorted(keys.hmac_kids()) == sorted([old, new])


# --- CLI --------------------------------------------------------------------

def test_cli_verify_reports_signatures(home, capsys):
    _three(AuditChain())
    assert main(["verify"]) == 0
    out = capsys.readouterr().out
    assert "audit chain: INTACT (3 entries)" in out
    assert "signatures: OK (3 signed" in out


def test_cli_verify_broken_signature_uses_the_line_format(home, capsys):
    a = AuditChain()
    _three(a)
    entries = _lines(a)
    entries[1]["result"] = "denied"
    _write(a, _rechain(entries, 1))
    assert main(["verify"]) == 2
    out = capsys.readouterr().out
    assert "audit chain: BROKEN at line 2: HMAC signature mismatch" in out


def test_cli_verify_chain_only_skips_signatures(home, capsys):
    a = AuditChain()
    _three(a)
    entries = _lines(a)
    entries[1]["result"] = "denied"
    _write(a, _rechain(entries, 1))
    assert main(["verify", "--chain-only"]) == 0
    out = capsys.readouterr().out
    assert "INTACT (3 entries)" in out
    assert "signatures: not checked (--chain-only)" in out


def test_cli_keygen_and_rotate(home, capsys):
    assert main(["audit", "keygen", "--json"]) == 0
    first = json.loads(capsys.readouterr().out)
    assert first["hmac_kid"] and first["sign_key_id"]
    assert main(["audit", "keygen", "--json"]) == 0  # idempotent without --rotate
    again = json.loads(capsys.readouterr().out)
    assert again["hmac_kid"] == first["hmac_kid"]
    assert again["sign_key_id"] == first["sign_key_id"]

    assert main(["audit", "keygen", "--rotate", "--json"]) == 0
    rotated = json.loads(capsys.readouterr().out)
    assert rotated["hmac_kid"] != first["hmac_kid"]
    assert rotated["sign_key_id"] != first["sign_key_id"]
    assert first["hmac_kid"] in rotated["retired_hmac_kids"]
    # The old public key is kept so bundles signed with it can be checked.
    assert (home / "keys" / f"audit-sign-{first['sign_key_id']}.pub").exists()
    # keygen is audited (key ids only) and the log still verifies.
    actions = [e["action"] for e in AuditChain().entries()]
    assert actions.count("audit_keygen") == 2  # created once, rotated once
    assert main(["verify"]) == 0
