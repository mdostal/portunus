"""`--also-update-chrome` on `rotation run` / `rotation roll` (PANT-2973, the
deferred Q4 sink of the Chrome write-back epic).

After the rotation stores its new value, the sink reuses
chrome_writeback_update.update() (consent, digest verify, one chrome.writeback
audit entry) to push it into a Portunus-owned Chrome test profile. Bad sink
arguments stop the run before anything rotates; a Chrome failure after the
rotation is reported and never fails or undoes the rotation.

The rotation adapter, the roll and the CDP delivery driver are stubbed; the
saved-login rows come from a real synthetic `Login Data` file.
"""
from __future__ import annotations

import json
import sqlite3

import pytest

from portunus import chrome_discovery, chrome_writeback_cdp, rollout
from portunus import chrome_writeback_update as upd
from portunus import rotation as rot_mod
from portunus.audit import AuditChain
from portunus.backend import ChromeBackend
from portunus.chrome_writeback_cdp import DeliveryOutcome
from portunus.cli import main
from portunus.registry import Registry

NEW = "SENTINEL-rotated-2973-must-never-print"
OLD = "OLD-pw-2973-still-in-chrome"
ORIGIN = "https://example.com:8443"
USER = "user@example.com"
TARGET = f"chrome:Default:{ORIGIN}:{USER}"
REF = "rot-pw"


def _make_profile(root):
    root.mkdir(parents=True)
    (root / "Local State").write_text(json.dumps({"profile": {"info_cache": {"Default": {"name": "P1"}}}}))
    (root / "Default").mkdir()
    conn = sqlite3.connect(str(root / "Default" / "Login Data"))
    conn.execute("CREATE TABLE logins (origin_url TEXT, username_value TEXT, password_value BLOB, "
                 "signon_realm TEXT, date_created INTEGER)")
    conn.execute("INSERT INTO logins VALUES (?, ?, ?, ?, 0)", (ORIGIN, USER, b"v10opaque", ORIGIN))
    conn.commit()
    conn.close()
    return root


class FakeDeliver:
    def __init__(self, outcome="stored"):
        self.outcome = outcome
        self.calls = []

    def __call__(self, user_data_dir, origin, username, value, **kw):
        self.calls.append((origin, username, value == NEW))
        return DeliveryOutcome(self.outcome, stored_in="DEVICE")


class FakeAdapter:
    def __init__(self):
        self.calls = 0

    def capability(self):
        return "auto"

    def rotate(self, ref, resolver=None, retire_old=False):
        self.calls += 1
        return rot_mod.RotationResult(ref_name=ref.name, provider="fake", phase="stored", retired_old=False)


@pytest.fixture(autouse=True)
def env(home, monkeypatch, tmp_path):
    monkeypatch.setattr(chrome_discovery, "_process_running", lambda name: False)
    monkeypatch.setenv("PORTUNUS_BACKEND", "mock")
    monkeypatch.setenv("PORTUNUS_MOCK_ROT_PW", NEW)
    Registry().add(REF, sm_name=REF, provider="fake")


@pytest.fixture
def profile(tmp_path):
    return _make_profile(tmp_path / "portunus-test-profile")


@pytest.fixture
def deliver(monkeypatch):
    d = FakeDeliver()
    monkeypatch.setattr(chrome_writeback_cdp, "deliver_value", d)
    return d


@pytest.fixture
def adapter(monkeypatch):
    a = FakeAdapter()
    monkeypatch.setattr(rot_mod, "rotation_adapter_for", lambda provider: a)
    return a


@pytest.fixture
def readback(monkeypatch):
    def set_to(value):
        monkeypatch.setattr(ChromeBackend, "access", lambda self, sm, project="": value)
    set_to(NEW)
    return set_to


def _writeback_entries():
    return [e for e in AuditChain().entries() if e["action"] == upd.AUDIT_ACTION]


def _run(profile, *extra):
    return main(["rotation", "run", REF, "--also-update-chrome", TARGET,
                 "--user-data-dir", str(profile), "--yes", *extra])


# --- rotation run ---------------------------------------------------------------

def test_run_pushes_new_value_into_chrome_and_verifies(profile, deliver, adapter, readback, capsys):
    rc = _run(profile)
    out, err = capsys.readouterr()
    assert rc == 0, err
    assert adapter.calls == 1
    assert f"rotated {REF}" in out
    assert "also updated Chrome saved login" in err and "verified" in err
    assert deliver.calls == [(ORIGIN, USER, True)]
    entries = _writeback_entries()
    assert len(entries) == 1
    assert entries[0]["secret"] == TARGET
    assert entries[0]["result"] == f"stored:from={REF}:consent=yes-flag"
    assert NEW not in out + err
    assert NEW.encode() not in AuditChain().path.read_bytes()


def test_run_registered_chrome_reference_is_the_audit_secret(profile, deliver, adapter, readback, capsys):
    Registry().add("work-login", sm_name=TARGET, backend="chrome")
    rc = main(["rotation", "run", REF, "--also-update-chrome", "work-login",
               "--user-data-dir", str(profile), "--yes"])
    assert rc == 0, capsys.readouterr().err
    assert _writeback_entries()[0]["secret"] == "work-login"


def test_run_chrome_verify_failure_keeps_the_rotation(profile, deliver, adapter, readback, capsys):
    readback(OLD)
    rc = _run(profile)
    out, err = capsys.readouterr()
    assert rc == 0, "a Chrome failure must not fail the rotation"
    assert adapter.calls == 1 and f"rotated {REF}" in out
    assert "rotation kept; Chrome not updated: verify_failed" in err
    assert f"portunus browser update {TARGET} --from {REF} --user-data-dir {profile}" in err
    assert _writeback_entries()[0]["result"].startswith("verify_failed:")
    assert NEW not in out + err and OLD not in out + err


def test_run_chrome_delivery_error_keeps_the_rotation(profile, deliver, adapter, readback, capsys):
    deliver.outcome = "error:cdp-timeout"
    rc = _run(profile)
    _out, err = capsys.readouterr()
    assert rc == 0
    assert adapter.calls == 1
    assert "rotation kept; Chrome not updated: error:cdp-timeout" in err


def test_run_chrome_exception_keeps_the_rotation(profile, adapter, readback, monkeypatch, capsys):
    def boom(*a, **kw):
        raise RuntimeError(f"driver crashed holding {NEW}")
    monkeypatch.setattr(chrome_writeback_cdp, "deliver_value", boom)
    rc = _run(profile)
    out, err = capsys.readouterr()
    assert rc == 0
    assert adapter.calls == 1
    assert "rotation kept; Chrome not updated: RuntimeError" in err
    assert NEW not in out + err
    assert _writeback_entries()[0]["result"].startswith("error:RuntimeError")


def test_run_interactive_decline_writes_nothing_but_keeps_rotation(profile, deliver, adapter, readback,
                                                                   monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    rc = main(["rotation", "run", REF, "--also-update-chrome", TARGET, "--user-data-dir", str(profile)])
    _out, err = capsys.readouterr()
    assert rc == 0
    assert adapter.calls == 1
    assert deliver.calls == []
    assert _writeback_entries()[0]["result"] == f"dismissed:from={REF}:consent=declined"


@pytest.mark.parametrize("argv, needle", [
    (["--also-update-chrome", TARGET, "--yes"], "needs --user-data-dir"),
    (["--also-update-chrome", "chrome:Default:https://nope.example:bob", "--yes", "--user-data-dir", "{p}"],
     "no such saved login"),
    (["--also-update-chrome", "chrome:Nope:https://x.example:bob", "--yes", "--user-data-dir", "{p}"],
     "no Chrome profile named"),
    (["--also-update-chrome", "not-registered", "--yes", "--user-data-dir", "{p}"], "no such reference"),
    (["--also-update-chrome", TARGET, "--user-data-dir", "{p}"], "pass --yes"),
])
def test_run_bad_sink_stops_before_anything_rotates(argv, needle, profile, deliver, adapter, monkeypatch,
                                                    capsys):
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    rc = main(["rotation", "run", REF, *[a.replace("{p}", str(profile)) for a in argv]])
    err = capsys.readouterr().err
    assert rc == 1
    assert needle in err
    assert adapter.calls == 0
    assert deliver.calls == []
    assert _writeback_entries() == []


def test_run_without_the_flag_never_touches_chrome(adapter, deliver, capsys):
    assert main(["rotation", "run", REF, "--yes"]) == 0
    assert deliver.calls == []
    assert _writeback_entries() == []


def test_run_failed_rotation_never_touches_chrome(profile, deliver, monkeypatch, capsys):
    class Failing(FakeAdapter):
        def rotate(self, ref, resolver=None, retire_old=False):
            raise rot_mod.RotationAdapterError("provider said no")
    monkeypatch.setattr(rot_mod, "rotation_adapter_for", lambda provider: Failing())
    assert _run(profile) == 1
    assert deliver.calls == []
    assert _writeback_entries() == []


# --- rotation roll --------------------------------------------------------------

@pytest.fixture
def roll(monkeypatch):
    calls = []
    monkeypatch.setitem(rollout.ROLLABLE, "fake", lambda local_backend, audit: object())
    monkeypatch.setattr(rollout, "build_plan", lambda ref, registry, resolver, skip=(): rollout.RollPlan())

    def roll_everywhere(ref, adapter, plan, resolver, local_backend, **kw):
        calls.append(ref.name)
        return rollout.RollResult(provider="fake", ref_name=ref.name, key_id="k2", written=[],
                                  verified=[], unverifiable=[], retired_old=True)
    monkeypatch.setattr(rollout, "roll_everywhere", roll_everywhere)
    return calls


def test_roll_pushes_new_value_into_chrome(profile, deliver, readback, roll, capsys):
    rc = main(["rotation", "roll", REF, "--also-update-chrome", TARGET, "--user-data-dir", str(profile), "--yes"])
    out, err = capsys.readouterr()
    assert rc == 0, err
    assert roll == [REF]
    assert f"rolled {REF}" in out
    assert deliver.calls == [(ORIGIN, USER, True)]
    assert _writeback_entries()[0]["result"] == f"stored:from={REF}:consent=yes-flag"
    assert NEW not in out + err


def test_roll_dry_run_names_the_chrome_step_and_writes_nothing(profile, deliver, roll, capsys):
    rc = main(["rotation", "roll", REF, "--also-update-chrome", TARGET, "--user-data-dir", str(profile),
               "--dry-run", "--yes"])
    out = capsys.readouterr().out
    assert rc == 0
    assert f"then Chrome   {TARGET}" in out
    assert roll == [] and deliver.calls == [] and _writeback_entries() == []


def test_roll_dry_run_needs_no_consent_without_a_terminal(profile, deliver, roll, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    rc = main(["rotation", "roll", REF, "--also-update-chrome", TARGET, "--user-data-dir", str(profile),
               "--dry-run"])
    out, err = capsys.readouterr()
    assert rc == 0, err
    assert f"then Chrome   {TARGET}" in out
    assert roll == [] and deliver.calls == [] and _writeback_entries() == []


def test_retry_command_is_shell_quoted_and_keeps_chrome(tmp_path, deliver, adapter, readback, capsys):
    profile = _make_profile(tmp_path / "test profile")
    readback(OLD)
    rc = main(["rotation", "run", REF, "--also-update-chrome", TARGET, "--user-data-dir", str(profile),
               "--yes", "--chrome", "/opt/my chrome"])
    err = capsys.readouterr().err
    assert rc == 0
    assert (f"Retry: portunus browser update {TARGET} --from {REF} --user-data-dir '{profile}' "
            "--chrome '/opt/my chrome'") in err


def test_roll_chrome_failure_keeps_the_roll(profile, deliver, readback, roll, capsys):
    readback(OLD)
    rc = main(["rotation", "roll", REF, "--also-update-chrome", TARGET, "--user-data-dir", str(profile), "--yes"])
    _out, err = capsys.readouterr()
    assert rc == 0
    assert roll == [REF]
    assert "rotation kept; Chrome not updated: verify_failed" in err


def test_roll_bad_sink_stops_before_rolling(deliver, roll, capsys):
    rc = main(["rotation", "roll", REF, "--also-update-chrome", TARGET, "--yes"])
    assert rc == 1
    assert "needs --user-data-dir" in capsys.readouterr().err
    assert roll == []
