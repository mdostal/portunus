"""portunus share export/open/keygen (#331): file handover sinks that need no
cloud account. The age format is implemented in-process (portunus.agefile)
and checked against fixed vectors produced by the real `age` v1.4.0 binary,
so CI proves interoperability without installing age; when `age` IS on PATH
an extra round trip runs through it. Nothing touches the network or a real
vault -- every test runs in an isolated PORTUNUS_HOME."""
import json
import os
import shutil
import stat
import subprocess
from types import SimpleNamespace

import pytest

from portunus import agefile, share_file
from portunus.cli import main
from portunus.localvault import LocalEncryptedBackend
from portunus.registry import Registry

DB = "acme-db-value-0xDEADBEEF"
STRIPE = "acme-stripe-value-0xCAFEF00D"
MULTI = "line1\nit's \"quoted\" $HOME \\ end"
OTHER = "globex-analytics-value-0xBADC0DE"
VALUES = (DB, STRIPE, MULTI, OTHER)
PASSPHRASE = "acme correct horse battery"

# Produced by the real `age` v1.4.0 binary (2026-12-22): a throwaway X25519
# test identity, and a file encrypted to it with `age -a -r <recipient>`.
VECTOR_IDENTITY = "AGE-SECRET-KEY-1T7ST8D4C87YC7AKSMDH7RFGJ3VGCSEYVMK2KA99NZNY0JZ6HSS5SYG5DG9"
VECTOR_X25519 = """-----BEGIN AGE ENCRYPTED FILE-----
YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSBXZjRpTWxNV1VlaTBWOXlu
b0NlNS9XLzU2Y1h0ZVlGSTZSVzFiZWlDa0ZZCkFmUEFlY0x4WnJod3dUU3RubThU
UjlBdGptNFMzMG5GeHZFdHIwMVd0NkkKLS0tIDlONkxPY0JYak10SDAyVG5ZWmQ2
WjhPOER1akdUdUtmTS9TRFVJajRNencK5Z4+4MbTyM4eRW4NedQYrhh/f/f/bd+e
CQUjIHQNbBNfErZKUUobPB0Owmc8ieQ3OnvG
-----END AGE ENCRYPTED FILE-----
"""
# `AGE_PASSPHRASE=acme-test-passphrase AGE_PASSPHRASE_WORK_FACTOR=10 age -a -e -j batchpass`
VECTOR_SCRYPT = """-----BEGIN AGE ENCRYPTED FILE-----
YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IHNjcnlwdCBQdmRFMU05NHNVekFKMHdh
c21teEh3IDEwCk9VQk9FL0ZpRGxkbGZVVjRMTWhtc2FGWHNkMGtBcWtacmZaaUh1
aXd3Z1UKLS0tIFpGRFcwOG5FUTVRc3ljR3JGbk1vV2ZCcmlTeGZnQzlNWEttaUZT
UVo2WU0KBxZCmkY7Ht/lxfpotX1c6xHX5POv3q78gdEUYF+5PboBhUgyidBackR9
StCp1JFGght3qTdE
-----END AGE ENCRYPTED FILE-----
"""


@pytest.fixture(autouse=True)
def _fast_scrypt_and_local_backend(monkeypatch):
    monkeypatch.setattr(agefile, "SCRYPT_LOG_N", 10)
    monkeypatch.delenv("PORTUNUS_BACKEND", raising=False)


@pytest.fixture
def no_subprocess(monkeypatch):
    """Export/open never spawn anything, so no value can reach a child argv."""
    def boom(*a, **k):
        raise AssertionError(f"unexpected subprocess: {a!r}")
    monkeypatch.setattr(subprocess, "run", boom)
    monkeypatch.setattr(subprocess, "Popen", boom)


@pytest.fixture
def vault(home):
    reg = Registry()
    reg.add("acme-prod-db-url", "acme-prod-db-url", project="acme", env="prod",
            group="acme/db", provider="supabase", description="Acme prod Postgres URL",
            purpose="app database", repo="acme/web",
            source_files=["apps/web/.env.example"], injected_as={"DATABASE_URL": "env:DATABASE_URL"})
    reg.add("acme-stripe-key", "acme-stripe-key", project="acme", env="prod", provider="stripe")
    reg.add("acme-multiline", "acme-multiline", project="acme")
    reg.add("acme-analytics-key", "shared-analytics-slot", project="acme", env="prod")
    reg.add("globex-analytics-project-key", "shared-analytics-slot", project="globex")
    lv = LocalEncryptedBackend()
    lv.store("acme-prod-db-url", DB)
    lv.store("acme-stripe-key", STRIPE)
    lv.store("acme-multiline", MULTI)
    lv.store("shared-analytics-slot", OTHER)
    return reg


@pytest.fixture
def tty(monkeypatch):
    monkeypatch.setattr("sys.stdin", SimpleNamespace(isatty=lambda: True))


def _manifest(home, secrets, share_id="acme-handover"):
    path = home / "manifest.json"
    path.write_text(json.dumps({"share_id": share_id, "secrets": secrets}))
    return str(path)


def _home_text(home, skip=("vault.enc.json", "master.key")):
    blob = ""
    for p in home.rglob("*"):
        if p.is_file() and p.name not in skip and p.suffix not in (".age", ".pshare"):
            try:
                blob += p.read_text()
            except UnicodeDecodeError:
                blob += p.read_bytes().decode("latin-1")
    return blob


def _assert_no_values(text):
    for v in VALUES:
        assert v not in text
        assert v.encode().hex() not in text


def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


def _keyfile(home):
    ident, recipient = agefile.generate_identity()
    path = home / "acme-key.txt"
    path.write_text(f"# test key\n{ident}\n")
    return str(path), recipient


# --- agefile ---------------------------------------------------------------------

@pytest.mark.parametrize("size", [0, 1, 65535, 65536, 65537, 3 * 65536 + 5])
@pytest.mark.parametrize("armor", [False, True])
def test_age_round_trip_x25519(size, armor):
    a, ra = agefile.generate_identity()
    b, rb = agefile.generate_identity()
    pt = os.urandom(size)
    ct = agefile.encrypt(pt, [ra, rb], armor=armor)
    assert size < 16 or pt not in ct
    assert agefile.decrypt(ct, [agefile.parse_identity(a)]) == pt
    assert agefile.decrypt(ct, [agefile.parse_identity(b)]) == pt


def test_age_round_trip_passphrase_and_wrong_secrets():
    ct = agefile.encrypt(b"acme", passphrase=PASSPHRASE)
    assert b"-> scrypt " in ct
    assert agefile.decrypt(ct, passphrase=PASSPHRASE) == b"acme"
    with pytest.raises(agefile.AgeError, match="wrong passphrase"):
        agefile.decrypt(ct, passphrase="nope")
    with pytest.raises(agefile.AgeError, match="passphrase-encrypted"):
        agefile.decrypt(ct, [agefile.parse_identity(agefile.generate_identity()[0])])
    _ident, r = agefile.generate_identity()
    other, _r = agefile.generate_identity()
    ct = agefile.encrypt(b"acme", [r])
    with pytest.raises(agefile.AgeError, match="no identity matched"):
        agefile.decrypt(ct, [agefile.parse_identity(other)])
    with pytest.raises(agefile.AgeError, match="not a passphrase"):
        agefile.decrypt(ct, passphrase=PASSPHRASE)


def test_age_detects_tampering_and_truncation():
    ident, r = agefile.generate_identity()
    key = [agefile.parse_identity(ident)]
    ct = bytearray(agefile.encrypt(b"x" * 70000, [r]))
    flipped = bytes(ct[:-1]) + bytes([ct[-1] ^ 1])
    with pytest.raises(agefile.AgeError, match="payload authentication"):
        agefile.decrypt(flipped, key)
    with pytest.raises(agefile.AgeError):
        agefile.decrypt(bytes(ct[:-20]), key)
    mac_at = ct.index(b"--- ") + 4
    ct[mac_at] = ord("A") if ct[mac_at] != ord("A") else ord("B")
    with pytest.raises(agefile.AgeError):
        agefile.decrypt(bytes(ct), key)


def test_age_reads_files_written_by_real_age():
    """Fixed vectors from the real `age` binary: proves interop in CI."""
    assert agefile.decrypt(VECTOR_X25519.encode(), [agefile.parse_identity(VECTOR_IDENTITY)]) \
        == b"acme interop vector"
    assert agefile.decrypt(VECTOR_SCRYPT.encode(), passphrase="acme-test-passphrase") \
        == b"acme passphrase vector"


def test_age_key_parsing():
    ident, r = agefile.generate_identity()
    assert r.startswith("age1") and ident.startswith("AGE-SECRET-KEY-1")
    assert agefile.recipient_of(agefile.parse_identity(ident)) == r
    with pytest.raises(agefile.AgeError, match="checksum"):
        agefile.parse_recipient(r[:-1] + ("q" if r[-1] != "q" else "p"))
    for bad in ("age1pq1abcdef", "ssh-ed25519 AAAA", "AGE-SECRET-KEY-1XYZ", ""):
        with pytest.raises(agefile.AgeError):
            agefile.parse_recipient(bad)
    with pytest.raises(agefile.AgeError, match="pq=false"):
        agefile.identities_from_text("# pq only\nAGE-SECRET-KEY-PQ-1ABC\n")


@pytest.mark.skipif(shutil.which("age") is None, reason="age binary not installed")
def test_age_binary_round_trip(tmp_path):
    ident, r = agefile.generate_identity()
    key = tmp_path / "k.txt"
    key.write_text(ident + "\n")
    for armor in (False, True):
        ct = agefile.encrypt(b"acme via real age", [r], armor=armor)
        out = subprocess.run(["age", "-d", "-i", str(key)], input=ct, capture_output=True)
        assert out.returncode == 0 and out.stdout == b"acme via real age"
    ct = subprocess.run(["age", "-r", r], input=b"acme back", capture_output=True).stdout
    assert agefile.decrypt(ct, [agefile.parse_identity(ident)]) == b"acme back"


# --- export: encrypted -------------------------------------------------------------

def test_export_age_recipient_round_trip_and_no_leaks(vault, home, capsys, no_subprocess,
                                                      monkeypatch):
    keyfile, recipient = _keyfile(home)
    out = home / "acme.age"
    written = []
    real_write = share_file.write_private
    monkeypatch.setattr(share_file, "write_private",
                        lambda p, d: (written.append(d), real_write(p, d)))
    path = _manifest(home, {"acme-prod-db-url": "prod-database-url", "acme-stripe-key": None,
                            "acme-multiline": None})
    rc = main(["share", "export", "--manifest", path, "--format", "age", "--out", str(out),
               "--recipient", recipient, "--yes"])
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    assert _mode(out) == 0o600
    assert len(written) == 1 and written[0].startswith(agefile.INTRO)
    for v in VALUES:     # plaintext never reaches the disk
        assert v.encode() not in written[0]
    assert "prod-database-url  exported" in captured.out
    _assert_no_values(captured.out + captured.err + _home_text(home))
    audit = (home / "audit.log").read_text()
    assert "share-export" in audit and "acme-handover:age:prod-database-url:exported" in audit

    assert main(["share", "open", str(out), "--identity", keyfile]) == 0
    captured = capsys.readouterr()
    assert "prod-database-url" in captured.out and "Acme prod Postgres URL" in captured.out
    assert "stripe" in captured.out
    _assert_no_values(captured.out + captured.err)

    assert main(["share", "open", str(out), "-i", keyfile, "--json"]) == 0
    meta = json.loads(capsys.readouterr().out)
    db = next(s for s in meta["secrets"] if s["name"] == "prod-database-url")
    assert "value" not in db
    assert db["purpose"] == "app database" and db["provider"] == "supabase"
    assert db["where_used"]["repo"] == "acme/web"
    assert db["where_used"]["injected_as"] == {"DATABASE_URL": "env:DATABASE_URL"}
    # The file really holds the values: decrypt it directly.
    payload = share_file.load(out, identities=agefile.identities_from_text(open(keyfile).read()))
    assert {s["name"]: s["value"] for s in payload["secrets"]} == {
        "prod-database-url": DB, "acme-stripe-key": STRIPE, "acme-multiline": MULTI}


def test_export_bundle_passphrase_round_trip(vault, home, capsys, no_subprocess, tty,
                                             monkeypatch):
    prompts = []
    monkeypatch.setattr("getpass.getpass", lambda prompt="": (prompts.append(prompt), PASSPHRASE)[1])
    out = home / "acme.pshare"
    path = _manifest(home, {"acme-prod-db-url": None})
    assert main(["share", "export", "--manifest", path, "--format", "bundle", "--out", str(out),
                 "--passphrase-prompt", "--yes"]) == 0
    capsys.readouterr()
    text = out.read_text()
    assert text.startswith(agefile.ARMOR_BEGIN) and _mode(out) == 0o600
    assert len(prompts) == 2    # typed twice, via getpass
    assert main(["share", "open", str(out)]) == 0
    captured = capsys.readouterr()
    assert "acme-prod-db-url" in captured.out
    _assert_no_values(captured.out + captured.err + _home_text(home))


def test_export_passphrase_rejects_short_or_mismatched(vault, home, capsys, tty, monkeypatch):
    path = _manifest(home, {"acme-prod-db-url": None})
    out = home / "acme.age"
    args = ["share", "export", "--manifest", path, "--format", "age", "--out", str(out),
            "--passphrase-prompt", "--yes"]
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "short")
    assert main(args) == 1
    answers = iter([PASSPHRASE, PASSPHRASE + "x"])
    monkeypatch.setattr("getpass.getpass", lambda prompt="": next(answers))
    assert main(args) == 1
    assert "did not match" in capsys.readouterr().err
    assert not out.exists()


def test_export_needs_exactly_one_key_source_and_valid_recipient(vault, home, capsys):
    path = _manifest(home, {"acme-prod-db-url": None})
    base = ["share", "export", "--manifest", path, "--format", "age",
            "--out", str(home / "x.age"), "--yes"]
    assert main(base) == 1
    _k, r = agefile.generate_identity()
    assert main(base + ["--recipient", r, "--passphrase-prompt"]) == 1
    assert main(base + ["--recipient", "age1notakey"]) == 1
    assert main(base + ["--recipient", "age1pq1abc"]) == 1
    assert "X25519" in capsys.readouterr().err
    assert not (home / "x.age").exists()


def test_export_refuses_to_overwrite_without_force(vault, home, capsys, monkeypatch):
    _k, r = agefile.generate_identity()
    out = home / "acme.age"
    out.write_text("keep me")
    path = _manifest(home, {"acme-prod-db-url": None})
    fetched = []
    args = ["share", "export", "--manifest", path, "--format", "age", "--out", str(out),
            "--recipient", r, "--yes"]
    import portunus.resolver as resolver_mod
    real = resolver_mod.Resolver._fetch
    monkeypatch.setattr(resolver_mod.Resolver, "_fetch",
                        lambda self, n: (fetched.append(n), real(self, n))[1])
    assert main(args) == 1
    assert "already exists" in capsys.readouterr().err
    assert out.read_text() == "keep me" and fetched == []   # refused before any value read
    assert main(args + ["--force"]) == 0
    assert out.read_bytes().startswith(agefile.INTRO) and _mode(out) == 0o600


def test_export_failure_is_all_or_nothing_and_leaks_nothing(vault, home, capsys):
    Registry().add("acme-stripe-key", "acme-stripe-key", project="acme", env="prod",
                   approval="required")
    _k, r = agefile.generate_identity()
    out = home / "acme.age"
    path = _manifest(home, {"acme-prod-db-url": None, "acme-stripe-key": None})
    rc = main(["share", "export", "--manifest", path, "--format", "age", "--out", str(out),
               "--recipient", r, "--yes"])
    captured = capsys.readouterr()
    assert rc == 1
    assert not out.exists()
    assert "needs approval" in captured.out
    assert "skipped" in captured.out and "nothing was written" in captured.out
    _assert_no_values(captured.out + captured.err + _home_text(home))
    assert not [p for p in home.iterdir() if p.name.startswith(".acme.age")]   # no temp left


def test_export_render_failure_writes_nothing_and_leaks_nothing(vault, home, capsys,
                                                                monkeypatch):
    def broken(*a, **k):
        raise agefile.AgeError("simulated encryption failure")
    monkeypatch.setattr(agefile, "encrypt", broken)
    _k, r = agefile.generate_identity()
    out = home / "acme.age"
    path = _manifest(home, {"acme-prod-db-url": None})
    assert main(["share", "export", "--manifest", path, "--format", "age", "--out", str(out),
                 "--recipient", r, "--yes"]) == 1
    captured = capsys.readouterr()
    assert "nothing written" in captured.err and not out.exists()
    _assert_no_values(captured.out + captured.err + _home_text(home))


def test_export_refuses_blocked_and_shared_slots(vault, home, capsys):
    _k, r = agefile.generate_identity()
    out = home / "acme.age"
    path = _manifest(home, {"acme-analytics-key": None})
    args = ["share", "export", "--manifest", path, "--format", "age", "--out", str(out),
            "--recipient", r, "--yes"]
    assert main(args) == 1
    assert "--allow-shared-slots" in capsys.readouterr().err and not out.exists()
    assert main(args + ["--allow-shared-slots"]) == 0
    path = _manifest(home, {"acme-nope": None})
    assert main(["share", "export", "--manifest", path, "--format", "age", "--out",
                 str(home / "y.age"), "--recipient", r, "--yes"]) == 1
    assert "unknown reference" in capsys.readouterr().err


def test_export_human_gates(vault, home, capsys, monkeypatch):
    _k, r = agefile.generate_identity()
    out = home / "acme.age"
    path = _manifest(home, {"acme-prod-db-url": None})
    base = ["share", "export", "--manifest", path, "--format", "age", "--out", str(out),
            "--recipient", r]
    monkeypatch.setenv("CLAUDECODE", "1")
    assert main(base + ["--yes"]) == 1
    assert "inside an agent" in capsys.readouterr().err and not out.exists()
    monkeypatch.delenv("CLAUDECODE")
    monkeypatch.setattr("sys.stdin", SimpleNamespace(isatty=lambda: False))
    assert main(base) == 1 and not out.exists()
    monkeypatch.setattr("sys.stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr("builtins.input", lambda prompt: "nah")
    assert main(base) == 1 and not out.exists()
    from portunus import approval
    monkeypatch.setattr(approval, "factor_enrolled", lambda: True)
    monkeypatch.setattr(approval, "verify_code", lambda code: code == "123456")
    monkeypatch.setattr("builtins.input", lambda prompt: "export")
    assert main(base + ["--code", "000000"]) == 1 and not out.exists()
    assert main(base + ["--code", "123456"]) == 0 and out.exists()


# --- export: plaintext password-manager files ----------------------------------------

def test_bitwarden_export_needs_plaintext_ok(vault, home, capsys):
    out = home / "acme-bw.json"
    path = _manifest(home, {"acme-prod-db-url": "prod-database-url", "acme-multiline": None})
    base = ["share", "export", "--manifest", path, "--format", "bitwarden-json",
            "--out", str(out), "--yes"]
    assert main(base) == 1
    assert "--plaintext-ok" in capsys.readouterr().err and not out.exists()
    _k, r = agefile.generate_identity()
    assert main(base + ["--plaintext-ok", "--recipient", r]) == 1
    assert main(base + ["--plaintext-ok"]) == 0
    captured = capsys.readouterr()
    assert "WARNING" in captured.err and "PLAINTEXT" in captured.err
    assert "delete it" in captured.out
    _assert_no_values(captured.out + captured.err)
    assert _mode(out) == 0o600
    data = json.loads(out.read_text())
    assert data["encrypted"] is False and data["folders"] == []
    items = {i["name"]: i for i in data["items"]}
    assert items["prod-database-url"]["type"] == 1
    assert items["prod-database-url"]["login"]["password"] == DB
    assert items["acme-multiline"]["login"]["password"] == MULTI
    assert "description: Acme prod Postgres URL" in items["prod-database-url"]["notes"]
    _assert_no_values((home / "audit.log").read_text())


def test_plaintext_ok_rejected_for_encrypted_and_1password_not_offered(vault, home, capsys):
    _k, r = agefile.generate_identity()
    path = _manifest(home, {"acme-prod-db-url": None})
    assert main(["share", "export", "--manifest", path, "--format", "age", "--out",
                 str(home / "a.age"), "--recipient", r, "--plaintext-ok", "--yes"]) == 1
    with pytest.raises(SystemExit):
        main(["share", "export", "--manifest", path, "--format", "1password-csv",
              "--out", str(home / "a.csv"), "--plaintext-ok", "--yes"])
    assert "1password-csv" in share_file.PLAINTEXT_FORMATS_NOT_SHIPPED


# --- open --------------------------------------------------------------------------

@pytest.fixture
def exported(vault, home, capsys):
    keyfile, recipient = _keyfile(home)
    out = home / "acme.age"
    path = _manifest(home, {"acme-prod-db-url": "prod-database-url", "acme-stripe-key": None,
                            "acme-multiline": None})
    assert main(["share", "export", "--manifest", path, "--format", "age", "--out", str(out),
                 "--recipient", recipient, "--yes"]) == 0
    capsys.readouterr()
    return str(out), keyfile


def test_open_reveal_needs_typed_confirmation(exported, home, capsys, tty, monkeypatch):
    out, keyfile = exported
    monkeypatch.setattr("builtins.input", lambda prompt: "wrong")
    assert main(["share", "open", out, "-i", keyfile, "--reveal", "prod-database-url"]) == 1
    captured = capsys.readouterr()
    _assert_no_values(captured.out + captured.err)
    monkeypatch.setattr("builtins.input", lambda prompt: "prod-database-url")
    assert main(["share", "open", out, "-i", keyfile, "--reveal", "prod-database-url"]) == 0
    captured = capsys.readouterr()
    assert captured.out.strip() == DB
    assert STRIPE not in captured.out
    assert main(["share", "open", out, "-i", keyfile, "--reveal", "nope"]) == 1
    audit = (home / "audit.log").read_text()
    assert "share-open" in audit and ":reveal" in audit
    _assert_no_values(audit)


def test_open_reveal_refused_without_tty(exported, capsys, monkeypatch):
    out, keyfile = exported
    monkeypatch.setattr("sys.stdin", SimpleNamespace(isatty=lambda: False))
    assert main(["share", "open", out, "-i", keyfile, "--reveal", "prod-database-url"]) == 1
    _assert_no_values(capsys.readouterr().out)


def test_open_to_dotenv(exported, home, capsys):
    out, keyfile = exported
    env = home / "acme.env"
    assert main(["share", "open", out, "-i", keyfile, "--to-dotenv", str(env)]) == 0
    captured = capsys.readouterr()
    _assert_no_values(captured.out + captured.err)
    assert _mode(env) == 0o600
    text = env.read_text()
    assert f"PROD_DATABASE_URL='{DB}'" in text
    assert f"ACME_STRIPE_KEY='{STRIPE}'" in text
    assert 'ACME_MULTILINE="line1\\nit\'s \\"quoted\\" $HOME \\\\ end"' in text
    env.write_text("keep")
    assert main(["share", "open", out, "-i", keyfile, "--to-dotenv", str(env)]) == 1
    assert env.read_text() == "keep"
    assert main(["share", "open", out, "-i", keyfile, "--to-dotenv", str(env), "--force"]) == 0
    assert _mode(env) == 0o600 and DB in env.read_text()


def test_open_value_actions_refused_under_agent_but_names_allowed(exported, home, capsys,
                                                                  monkeypatch):
    out, keyfile = exported
    monkeypatch.setenv("CLAUDECODE", "1")
    assert main(["share", "open", out, "-i", keyfile, "--reveal", "prod-database-url"]) == 1
    assert main(["share", "open", out, "-i", keyfile, "--to-dotenv",
                 str(home / "x.env")]) == 1
    assert not (home / "x.env").exists()
    assert main(["share", "open", out, "-i", keyfile]) == 0
    captured = capsys.readouterr()
    assert "prod-database-url" in captured.out
    _assert_no_values(captured.out + captured.err)


def test_open_wrong_key_and_garbage_fail_without_leaking(exported, home, capsys):
    out, _keyfile = exported
    other_path = home / "other.txt"
    other_path.write_text(agefile.generate_identity()[0] + "\n")
    assert main(["share", "open", out, "-i", str(other_path)]) == 1
    err = capsys.readouterr().err
    assert "no identity matched" in err
    _assert_no_values(err)
    junk = home / "junk.age"
    junk.write_bytes(b"not an age file")
    assert main(["share", "open", str(junk), "-i", str(other_path)]) == 1
    assert "not an age file" in capsys.readouterr().err


def test_open_non_share_age_file_is_rejected(home, capsys):
    ident, r = agefile.generate_identity()
    key = home / "k.txt"
    key.write_text(ident)
    f = home / "plain.age"
    f.write_bytes(agefile.encrypt(b'{"hello": 1}', [r]))
    assert main(["share", "open", str(f), "-i", str(key)]) == 1
    assert "not a portunus share" in capsys.readouterr().err


# --- keygen + dotenv helpers ---------------------------------------------------------

def test_keygen_writes_private_identity_and_refuses_overwrite(home, capsys):
    key = home / "recipient.txt"
    assert main(["share", "keygen", "--out", str(key)]) == 0
    out = capsys.readouterr().out
    assert _mode(key) == 0o600
    ident = agefile.identities_from_text(key.read_text())[0]
    recipient = agefile.recipient_of(ident)
    assert recipient in out
    assert "AGE-SECRET-KEY" not in out
    assert main(["share", "keygen", "--out", str(key)]) == 1


def test_dotenv_key_mapping_and_collisions():
    assert share_file.env_key("prod-database-url") == "PROD_DATABASE_URL"
    assert share_file.env_key("1password") == "_1PASSWORD"
    payload = {"share_id": "s", "secrets": [{"name": "a-b", "value": "1"},
                                           {"name": "a_b", "value": "2"}]}
    with pytest.raises(share_file.ShareFileError, match="both map to A_B") as exc:
        share_file.dotenv(payload)
    assert "1" not in str(exc.value).replace("A_B", "")


# --- structural ---------------------------------------------------------------------

def test_file_sinks_spawn_nothing_and_no_mcp_tool_or_ui_route_exports():
    import ast
    import inspect
    from pathlib import Path
    for mod in (agefile, share_file):
        tree = ast.parse(inspect.getsource(mod))
        names = {a.name for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom))
                 for a in n.names}
        mods = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        assert "subprocess" not in names | mods
    root = Path(__file__).resolve().parents[1]
    mcp = (root / "src" / "portunus" / "mcp_server.py").read_text()
    for needle in ("share_file", "agefile", "cmd_share_export", "cmd_share_open"):
        assert needle not in mcp
    for route in (root / "ui").rglob("route.ts"):
        text = route.read_text()
        assert "share export" not in text and "share open" not in text
