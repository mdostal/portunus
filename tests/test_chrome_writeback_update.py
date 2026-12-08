"""Story 05 (portunus-chrome-credential-writeback, PANT-1426): digest-only verify,
the chrome.writeback audit entry, and end-to-end `portunus browser update`.

The delivery driver and the ChromeBackend read-back are stubbed (the design's
"verify step with a stubbed ChromeBackend"); row counts come from a real
synthetic `Login Data` file. Driver B itself is covered by
test_chrome_writeback_cdp.py, including its live digest test.

Not covered, by operator decision: `--also-update-chrome` on rotation runs
(the story's AC 4). Q4 in design-discussion §6 chose standalone
`portunus browser update` first, so that sink is not built in this epic.
"""
from __future__ import annotations

import ast
import inspect
import json
import sqlite3
from argparse import Namespace

import pytest

from portunus import chrome_discovery, chrome_writeback, chrome_writeback_cdp, cli
from portunus import chrome_writeback_update as upd
from portunus.audit import AuditChain
from portunus.backend import BackendError, ChromeBackend
from portunus.chrome_writeback_cdp import DeliveryOutcome
from portunus.registry import Registry

SENTINEL = "SENTINEL-pw-05-9e8d7c-must-never-print"
OLD = "OLD-pw-05-still-in-chrome"
ORIGIN = "https://example.com:8443"
USER = "user@example.com"
TARGET = f"chrome:Default:{ORIGIN}:{USER}"


def _write_login_data(path, rows):
    conn = sqlite3.connect(str(path))
    conn.execute("CREATE TABLE logins (origin_url TEXT, username_value TEXT, password_value BLOB, "
                 "signon_realm TEXT, date_created INTEGER)")
    for origin, username in rows:
        conn.execute("INSERT INTO logins VALUES (?, ?, ?, ?, 0)", (origin, username, b"v10opaque", origin))
    conn.commit()
    conn.close()


def _make_profile(root, rows):
    root.mkdir(parents=True, exist_ok=True)
    (root / "Local State").write_text(json.dumps({"profile": {"info_cache": {"Default": {"name": "P1"}}}}))
    (root / "Default").mkdir(exist_ok=True)
    _write_login_data(root / "Default" / "Login Data", rows)
    return root


@pytest.fixture(autouse=True)
def chrome_not_running(monkeypatch):
    monkeypatch.setattr(chrome_discovery, "_process_running", lambda name: False)


@pytest.fixture
def portunus_home(monkeypatch, tmp_path):
    home = tmp_path / "portunus-home"
    home.mkdir()
    monkeypatch.setenv("PORTUNUS_HOME", str(home))
    return home


@pytest.fixture
def user_data_dir(tmp_path):
    return _make_profile(tmp_path / "portunus-test-profile", [(ORIGIN, USER), ("https://other.example", "bob")])


@pytest.fixture
def audit(portunus_home):
    return AuditChain()


class FakeResolver:
    def __init__(self, value=SENTINEL, exc=None):
        self.value = value
        self.exc = exc
        self.calls = []

    def resolve_call(self, template, boundary):
        self.calls.append(template)
        if self.exc:
            raise self.exc
        return boundary(self.value)


class FakeDeliver:
    def __init__(self, outcome="stored", detail=""):
        self.outcome = outcome
        self.detail = detail
        self.calls = []

    def __call__(self, user_data_dir, origin, username, value, **kw):
        self.calls.append((origin, username, value == SENTINEL))
        return DeliveryOutcome(self.outcome, stored_in="DEVICE", detail=self.detail)


class StubBackend:
    def __init__(self, readback=SENTINEL, exc=None):
        self.readback = readback
        self.exc = exc
        self.calls = []

    def access(self, sm_name, project=""):
        self.calls.append(sm_name)
        if self.exc:
            raise self.exc
        return self.readback


def _plan(user_data_dir, target=TARGET):
    return chrome_writeback.plan(target, "new-pw", user_data_dir=user_data_dir)


def _update(user_data_dir, audit, *, resolver=None, deliver=None, backend=None, **kw):
    kw.setdefault("yes", True)
    return upd.update(resolver or FakeResolver(), _plan(user_data_dir), user_data_dir, audit,
                      deliver_value=deliver or FakeDeliver(), backend=backend or StubBackend(), **kw)


def _writeback_entries(audit):
    return [e for e in audit.entries() if e["action"] == upd.AUDIT_ACTION]


# --- AC 1: digests match, success, neither value printed ------------------------

def test_successful_delivery_verifies_by_digest(user_data_dir, audit, capsys):
    backend = StubBackend(readback=SENTINEL)
    deliver = FakeDeliver()
    r = _update(user_data_dir, audit, deliver=deliver, backend=backend)
    assert r.ok and r.result == upd.RESULT_STORED
    assert r.verify.matched and r.verify.rows == 1 and r.verify.store == "profile"
    assert deliver.calls == [(ORIGIN, USER, True)]
    assert backend.calls == [TARGET]
    out, err = capsys.readouterr()
    assert SENTINEL not in out + err + json.dumps(r.as_dict()) + repr(r)


def test_verify_digest_returns_only_a_boolean_shape(user_data_dir):
    v = upd.verify_digest(_plan(user_data_dir), SENTINEL, user_data_dir, backend=StubBackend())
    assert v.matched is True
    blob = json.dumps(v.as_dict()) + repr(v)
    assert SENTINEL not in blob
    # No digest leaves either: the sha256 of the value is not in the result.
    import hashlib
    assert hashlib.sha256(SENTINEL.encode()).hexdigest() not in blob


# --- AC 2: Chrome kept the old value -> verify_failed, naming the store ---------

def test_old_value_kept_is_verify_failed_with_store_checked(user_data_dir, audit):
    r = _update(user_data_dir, audit, backend=StubBackend(readback=OLD))
    assert r.result == upd.RESULT_VERIFY_FAILED and not r.ok
    assert r.verify.store == "profile" and r.verify.store_file == "Login Data"
    assert "Login Data" in r.error
    assert OLD not in json.dumps(r.as_dict()) and SENTINEL not in json.dumps(r.as_dict())
    assert "store=profile" in r.audit_result
    assert r.retry_command() == f"portunus browser update {TARGET} --from new-pw"


def test_duplicate_rows_fail_verify_because_read_back_is_limit_1(tmp_path, audit):
    root = _make_profile(tmp_path / "dup", [(ORIGIN, USER), (ORIGIN, USER)])
    r = upd.update(FakeResolver(), _plan(root), root, audit, yes=True,
                   deliver_value=FakeDeliver(), backend=StubBackend())
    assert r.result == upd.RESULT_VERIFY_FAILED
    assert r.verify.rows == 2
    assert "rows=2" in r.audit_result


def test_row_only_in_account_store_fails_verify_on_the_profile_store(tmp_path, audit):
    root = _make_profile(tmp_path / "acct", [("https://other.example", "bob")])
    _write_login_data(root / "Default" / "Login Data For Account", [(ORIGIN, USER)])
    backend = StubBackend()
    r = upd.update(FakeResolver(), _plan(root), root, audit, yes=True, deliver_value=FakeDeliver(), backend=backend)
    assert r.result == upd.RESULT_VERIFY_FAILED
    assert r.verify.store == "profile" and r.verify.rows == 0
    assert backend.calls == []  # nothing to read back from the store verify can read


def test_read_back_error_is_verify_failed_and_scrubbed(user_data_dir, audit):
    r = _update(user_data_dir, audit, backend=StubBackend(exc=BackendError(f"boom {SENTINEL}")))
    assert r.result == upd.RESULT_VERIFY_FAILED
    assert "read-back failed" in r.error and SENTINEL not in r.error


# --- delivery errors, consent -------------------------------------------------

def test_delivery_error_skips_verify(user_data_dir, audit):
    backend = StubBackend()
    r = _update(user_data_dir, audit, deliver=FakeDeliver("error:change-rejected"), backend=backend)
    assert r.result == upd.RESULT_ERROR
    assert r.audit_result.startswith("error:change-rejected:")
    assert backend.calls == []


def test_declined_confirm_is_dismissed_with_nothing_resolved(user_data_dir, audit):
    resolver, deliver = FakeResolver(), FakeDeliver()
    asked = []
    r = _update(user_data_dir, audit, resolver=resolver, deliver=deliver, yes=False,
                confirm=lambda p: asked.append(p.target_ref) or False)
    assert r.result == upd.RESULT_DISMISSED and r.consent == upd.CONSENT_DECLINED
    assert asked == [TARGET] and resolver.calls == [] and deliver.calls == []


def test_accepted_confirm_records_interactive_consent(user_data_dir, audit):
    r = _update(user_data_dir, audit, yes=False, confirm=lambda p: True)
    assert r.ok and r.consent == upd.CONSENT_INTERACTIVE
    assert _writeback_entries(audit)[0]["result"].endswith("consent=interactive")


def test_no_consent_at_all_delivers_nothing(user_data_dir, audit):
    resolver = FakeResolver()
    r = _update(user_data_dir, audit, resolver=resolver, yes=False)
    assert r.result == upd.RESULT_ERROR and "no-consent" in r.audit_result
    assert resolver.calls == []


def test_yes_flag_consent_is_recorded(user_data_dir, audit):
    _update(user_data_dir, audit)
    assert _writeback_entries(audit)[0]["result"] == "stored:from=new-pw:consent=yes-flag"


def test_default_profile_refusal_is_audited_once(audit, monkeypatch, tmp_path):
    root = _make_profile(tmp_path / "chrome-default", [(ORIGIN, USER)])
    monkeypatch.setattr(chrome_discovery, "_default_user_data_dir", lambda: root)
    plan = chrome_writeback.plan(TARGET, "new-pw", user_data_dir=root)
    assert plan.driver == chrome_writeback.DRIVER_NONE
    resolver = FakeResolver()
    r = upd.update(resolver, plan, root, audit, yes=True, deliver_value=FakeDeliver(), backend=StubBackend())
    assert r.result == upd.RESULT_ERROR and "no-driver" in r.audit_result
    assert resolver.calls == [] and len(_writeback_entries(audit)) == 1


def test_exception_during_resolve_is_audited_once_and_propagates(user_data_dir, audit):
    with pytest.raises(KeyError):
        _update(user_data_dir, audit, resolver=FakeResolver(exc=KeyError(SENTINEL)))
    entries = _writeback_entries(audit)
    assert len(entries) == 1 and entries[0]["result"].startswith("error:KeyError:")
    assert SENTINEL not in entries[0]["result"]


# --- AC 3: any outcome -> exactly one value-free chrome.writeback entry ----------

_OUTCOMES = {
    "stored": dict(),
    "verify_failed": dict(backend=StubBackend(readback=OLD)),
    "read_back_error": dict(backend=StubBackend(exc=BackendError(f"x {SENTINEL} {OLD}"))),
    "delivery_error": dict(deliver=FakeDeliver("error:cdp", detail="[redacted]")),
    "dismissed": dict(yes=False, confirm=lambda p: False),
    "no_consent": dict(yes=False),
}


@pytest.mark.parametrize("case", sorted(_OUTCOMES))
def test_every_outcome_writes_exactly_one_value_free_audit_entry(case, user_data_dir, audit, portunus_home):
    r = _update(user_data_dir, audit, target_name="work-login", **_OUTCOMES[case])
    entries = _writeback_entries(audit)
    assert len(entries) == 1, entries
    e = entries[0]
    assert e["secret"] == "work-login"
    assert e["result"].split(":")[0] == r.result
    assert "from=new-pw" in e["result"] and "consent=" in e["result"]
    assert e["result"].split(":")[0] in {"stored", "dismissed", "verify_failed", "error"}
    # Sentinel over the whole audit log file, not just the parsed entry.
    raw = audit.path.read_bytes()
    assert SENTINEL.encode() not in raw and OLD.encode() not in raw
    assert audit.verify()


# --- CLI end to end -------------------------------------------------------------

def _args(target=TARGET, user_data_dir="", yes=True, as_json=False, dry_run=False):
    return Namespace(target=target, source="new-pw", user_data_dir=str(user_data_dir), dry_run=dry_run,
                     json=as_json, yes=yes, chrome="")


@pytest.fixture
def cli_env(monkeypatch, portunus_home):
    monkeypatch.setenv("PORTUNUS_BACKEND", "mock")
    monkeypatch.setenv("PORTUNUS_MOCK_NEW_PW", SENTINEL)
    Registry().add("new-pw", sm_name="new-pw")
    deliver = FakeDeliver()
    monkeypatch.setattr(chrome_writeback_cdp, "deliver_value", deliver)
    return deliver


def _cli_writeback_entries():
    return _writeback_entries(AuditChain())


def test_cli_update_success_prints_no_value(cli_env, user_data_dir, monkeypatch, capsys):
    monkeypatch.setattr(ChromeBackend, "access", lambda self, sm, project="": SENTINEL)
    rc = cli.cmd_browser_update(_args(user_data_dir=user_data_dir))
    out, err = capsys.readouterr()
    assert rc == 0, err
    assert "verified" in out and "SHA-256" in out
    assert SENTINEL not in out + err
    assert cli_env.calls == [(ORIGIN, USER, True)]
    entries = _cli_writeback_entries()
    assert len(entries) == 1 and entries[0]["result"].startswith("stored:")
    assert SENTINEL.encode() not in AuditChain().path.read_bytes()


def test_cli_update_verify_failed_names_store_and_retry(cli_env, user_data_dir, monkeypatch, capsys):
    monkeypatch.setattr(ChromeBackend, "access", lambda self, sm, project="": OLD)
    rc = cli.cmd_browser_update(_args(user_data_dir=user_data_dir))
    out, err = capsys.readouterr()
    assert rc != 0
    assert "verify_failed" in err and "profile store (Login Data)" in err
    assert f"portunus browser update {TARGET} --from new-pw" in err
    assert SENTINEL not in out + err and OLD not in out + err


def test_cli_update_json_has_no_value(cli_env, user_data_dir, monkeypatch, capsys):
    monkeypatch.setattr(ChromeBackend, "access", lambda self, sm, project="": SENTINEL)
    rc = cli.cmd_browser_update(_args(user_data_dir=user_data_dir, as_json=True))
    out, err = capsys.readouterr()
    assert rc == 0, err
    d = json.loads(out)
    assert d["result"] == "stored" and d["verify"]["matched"] is True
    assert SENTINEL not in out


def test_cli_registered_target_name_is_the_audit_secret(cli_env, user_data_dir, monkeypatch, capsys):
    monkeypatch.setattr(ChromeBackend, "access", lambda self, sm, project="": SENTINEL)
    Registry().add("work-login", sm_name=TARGET, backend="chrome")
    rc = cli.cmd_browser_update(_args(target="work-login", user_data_dir=user_data_dir))
    assert rc == 0, capsys.readouterr().err
    assert _cli_writeback_entries()[0]["secret"] == "work-login"


def test_cli_interactive_decline_writes_nothing(cli_env, user_data_dir, monkeypatch, capsys):
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    rc = cli.cmd_browser_update(_args(user_data_dir=user_data_dir, yes=False))
    _out, err = capsys.readouterr()
    assert rc != 0 and "cancelled" in err
    assert cli_env.calls == []
    assert _cli_writeback_entries()[0]["result"] == "dismissed:from=new-pw:consent=declined"


def test_cli_parser_wires_yes_and_chrome(cli_env, user_data_dir, monkeypatch, capsys):
    monkeypatch.setattr(ChromeBackend, "access", lambda self, sm, project="": SENTINEL)
    rc = cli.main(["browser", "update", TARGET, "--from", "new-pw", "--user-data-dir", str(user_data_dir),
                   "--yes", "--chrome", ""])
    out, err = capsys.readouterr()
    assert rc == 0, err
    assert SENTINEL not in out + err


# --- structural -----------------------------------------------------------------

def _tree():
    return ast.parse(inspect.getsource(upd))


def test_structural_no_print_logging_or_raw_login_data_writes():
    for node in ast.walk(_tree()):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = {a.name for a in node.names} | {getattr(node, "module", "") or ""}
            assert not names & {"logging", "sqlite3", "chrome_crypto"}, names
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in {"print", "open", "exec", "eval"}, node.func.id


def test_structural_only_the_digest_compare_touches_the_read_back():
    src = inspect.getsource(upd.verify_digest)
    assert "compare_digest" in src and "del readback" in src
    # The read-back is used in exactly two places: assigned, and hashed.
    assert src.count("readback") == 3  # assignment, _sha256(readback), del readback
