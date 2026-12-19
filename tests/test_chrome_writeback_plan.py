"""Story 02 (portunus-chrome-credential-writeback): chrome_writeback.plan() and
`portunus browser update <chrome-ref> --from <ref> --dry-run`.

The plan path is metadata only. It parses the target `chrome:` sm_name with the
parser ChromeBackend.access() also uses, confirms the row exists, reports
whether Chrome is running, flags an account-store match and names the driver.
It never resolves the source reference and never touches chrome_crypto; the
structural tests at the bottom prove that from the source, not from output.
"""
import ast
import inspect
import json
import sqlite3
from argparse import Namespace
from pathlib import Path

import pytest

from portunus import chrome_crypto, chrome_discovery, chrome_writeback, cli
from portunus.backend import BackendError, ChromeBackend
from portunus.registry import Registry

# A sentinel standing in for the delivered value. If it ever shows up in output,
# the plan path resolved --from, which it must never do.
SENTINEL = "SENTINEL-pw-7f3a9c-must-never-print"
ROW_BLOB = b"v10" + SENTINEL.encode()


def _write_local_state(user_data_dir, profiles):
    local_state = {"profile": {"info_cache": {name: {"name": display} for name, display in profiles.items()}}}
    (user_data_dir / "Local State").write_text(json.dumps(local_state))


def _write_login_data(path, rows):
    """rows: list of (origin_url, username_value, password_value_bytes)."""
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
    """A Portunus-owned test profile root (not Chrome's default)."""
    d = tmp_path / "portunus-test-profile"
    d.mkdir()
    _write_local_state(d, {"Default": "Person 1"})
    (d / "Default").mkdir()
    _write_login_data(
        d / "Default" / "Login Data",
        [
            ("https://example.com:8443", "user@example.com", ROW_BLOB),
            ("https://other.example", "bob", ROW_BLOB),
        ],
    )
    return d


@pytest.fixture(autouse=True)
def chrome_not_running(monkeypatch):
    monkeypatch.setattr(chrome_discovery, "_process_running", lambda name: False)


def _never_call(*_args, **_kwargs):
    raise AssertionError("the write-back plan path must never call chrome_crypto")


@pytest.fixture(autouse=True)
def forbid_chrome_crypto(monkeypatch):
    monkeypatch.setattr(chrome_crypto, "macos_key", _never_call)
    monkeypatch.setattr(chrome_crypto, "linux_key", _never_call)
    monkeypatch.setattr(chrome_crypto, "decrypt_blob", _never_call)
    monkeypatch.setattr(chrome_crypto, "read_password_blob", _never_call)


# --- shared parser ---------------------------------------------------------


def test_shared_parser_keeps_the_origin_port():
    ref = chrome_discovery.parse_chrome_ref("chrome:Default:https://example.com:8443:user@example.com")
    assert (ref.profile, ref.origin, ref.username) == ("Default", "https://example.com:8443", "user@example.com")


def test_shared_parser_handles_profile_names_with_spaces_and_no_port():
    ref = chrome_discovery.parse_chrome_ref("chrome:Profile 1:https://example.com:alice")
    assert (ref.profile, ref.origin, ref.username) == ("Profile 1", "https://example.com", "alice")


@pytest.mark.parametrize("bad", [
    "chrome:not-enough-parts",
    "chrome::https://example.com:alice",
    "chrome:Default:https://example.com:",
    "local:Default:https://example.com:alice",
    "",
])
def test_shared_parser_rejects_malformed_refs(bad):
    with pytest.raises(chrome_discovery.MalformedChromeRef):
        chrome_discovery.parse_chrome_ref(bad)


def test_plan_parses_ported_origin_via_the_shared_parser(user_data_dir):
    p = chrome_writeback.plan(
        "chrome:Default:https://example.com:8443:user@example.com", "new-pw", user_data_dir=user_data_dir,
    )
    assert (p.profile, p.origin, p.username) == ("Default", "https://example.com:8443", "user@example.com")


def test_chrome_backend_uses_the_shared_parser(monkeypatch, user_data_dir):
    """ChromeBackend.access() must go through the same helper, not a copy of it."""
    seen = []
    real = chrome_discovery.parse_chrome_ref

    def spy(sm_name):
        seen.append(sm_name)
        return real(sm_name)

    monkeypatch.setattr(chrome_discovery, "parse_chrome_ref", spy)
    backend = ChromeBackend(user_data_dir=user_data_dir)
    with pytest.raises(BackendError, match="no saved login"):
        # read_password_blob is forbidden above, so stub it to "no row".
        monkeypatch.setattr(chrome_crypto, "read_password_blob", lambda *a: None)
        backend.access("chrome:Default:https://example.com:8443:nobody")
    assert seen == ["chrome:Default:https://example.com:8443:nobody"]


def test_chrome_backend_malformed_ref_is_still_a_backend_error(user_data_dir):
    with pytest.raises(BackendError, match="sm_name must be"):
        ChromeBackend(user_data_dir=user_data_dir).access("chrome:not-enough-parts")


# --- plan() ----------------------------------------------------------------


def test_plan_raises_no_such_saved_login_when_row_is_missing(user_data_dir):
    with pytest.raises(chrome_writeback.NoSuchSavedLogin, match="no such saved login"):
        chrome_writeback.plan(
            "chrome:Default:https://example.com:8443:nobody@example.com", "new-pw", user_data_dir=user_data_dir,
        )


def test_plan_port_matters_when_matching_the_row(user_data_dir):
    with pytest.raises(chrome_writeback.NoSuchSavedLogin):
        chrome_writeback.plan(
            "chrome:Default:https://example.com:user@example.com", "new-pw", user_data_dir=user_data_dir,
        )


def test_plan_raises_for_an_unknown_profile(user_data_dir):
    with pytest.raises(chrome_writeback.NoSuchProfile):
        chrome_writeback.plan("chrome:Profile 9:https://other.example:bob", "new-pw", user_data_dir=user_data_dir)


def test_plan_malformed_ref_is_a_writeback_error(user_data_dir):
    with pytest.raises(chrome_writeback.WritebackError):
        chrome_writeback.plan("chrome:nope", "new-pw", user_data_dir=user_data_dir)


def test_plan_reports_profile_store_match_and_names_cdp_driver_for_a_test_profile(user_data_dir):
    p = chrome_writeback.plan("chrome:Default:https://other.example:bob", "new-pw", user_data_dir=user_data_dir)
    assert p.stores == ("profile",)
    assert p.account_store_match is False
    assert p.chrome_running is False
    assert p.driver == "cdp-test-profile"
    assert p.target_ref == "chrome:Default:https://other.example:bob"
    assert p.source_ref == "new-pw"


def test_plan_flags_an_account_store_match(user_data_dir):
    _write_login_data(
        user_data_dir / "Default" / "Login Data For Account", [("https://other.example", "bob", ROW_BLOB)],
    )
    p = chrome_writeback.plan("chrome:Default:https://other.example:bob", "new-pw", user_data_dir=user_data_dir)
    assert p.stores == ("profile", "account")
    assert p.account_store_match is True


def test_plan_finds_a_row_that_exists_only_in_the_account_store(user_data_dir):
    _write_login_data(
        user_data_dir / "Default" / "Login Data For Account", [("https://acct.example", "carol", ROW_BLOB)],
    )
    p = chrome_writeback.plan("chrome:Default:https://acct.example:carol", "new-pw", user_data_dir=user_data_dir)
    assert p.stores == ("account",)
    assert p.account_store_match is True


def test_plan_reports_chrome_running(user_data_dir, monkeypatch):
    monkeypatch.setattr(chrome_discovery, "_process_running", lambda name: name == "chrome")
    p = chrome_writeback.plan("chrome:Default:https://other.example:bob", "new-pw", user_data_dir=user_data_dir)
    assert p.chrome_running is True


def test_plan_names_no_driver_for_chromes_default_profile_root(user_data_dir, monkeypatch):
    """Operator decision Q1 (2026-12-08): real Chrome profiles are out of scope for
    this epic, so the default user-data-dir gets no driver. The plan still runs."""
    monkeypatch.setattr(chrome_discovery, "_default_user_data_dir", lambda: user_data_dir)
    p = chrome_writeback.plan("chrome:Default:https://other.example:bob", "new-pw")
    assert p.driver == "none"
    assert "out of scope" in p.driver_note

    p2 = chrome_writeback.plan("chrome:Default:https://other.example:bob", "new-pw", user_data_dir=user_data_dir)
    assert p2.driver == "none", "an explicit path that IS the default root is still the default root"


def test_plan_never_resolves_the_source_ref(user_data_dir):
    """source_ref is only a name. A name that is not even registered plans fine."""
    p = chrome_writeback.plan(
        "chrome:Default:https://other.example:bob", "does-not-exist-anywhere", user_data_dir=user_data_dir,
    )
    assert p.source_ref == "does-not-exist-anywhere"


def test_plan_as_dict_has_no_password_material(user_data_dir):
    p = chrome_writeback.plan("chrome:Default:https://other.example:bob", "new-pw", user_data_dir=user_data_dir)
    d = p.as_dict()
    assert set(d) == {
        "target_ref", "source_ref", "profile", "origin", "username", "stores",
        "account_store_match", "chrome_running", "driver", "driver_note",
    }
    assert SENTINEL not in json.dumps(d)


# --- CLI: portunus browser update --dry-run --------------------------------


@pytest.fixture
def portunus_home(monkeypatch, tmp_path):
    home = tmp_path / "portunus-home"
    home.mkdir()
    monkeypatch.setenv("PORTUNUS_HOME", str(home))
    return home


def _update_args(target, source, user_data_dir, dry_run=True, as_json=False, yes=False):
    return Namespace(target=target, source=source, user_data_dir=str(user_data_dir) if user_data_dir else "",
                     dry_run=dry_run, json=as_json, yes=yes, chrome="")


def _never_resolve(*_a, **_k):
    raise AssertionError("browser update --dry-run must never resolve a reference")


@pytest.fixture
def forbid_resolution(monkeypatch):
    from portunus import resolver
    monkeypatch.setattr(resolver.Resolver, "resolve", _never_resolve, raising=False)
    monkeypatch.setattr(resolver.Resolver, "resolve_value", _never_resolve, raising=False)
    monkeypatch.setattr(ChromeBackend, "access", _never_resolve)


def test_cli_dry_run_prints_the_plan_and_zero_password_material(
        user_data_dir, portunus_home, forbid_resolution, capsys):
    rc = cli.cmd_browser_update(_update_args("chrome:Default:https://example.com:8443:user@example.com",
                                             "new-pw", user_data_dir))
    out, err = capsys.readouterr()
    assert rc == 0, err
    for needle in ("Default", "https://example.com:8443", "user@example.com", "profile",
                   "chrome running: no", "driver: cdp-test-profile", "new-pw", "dry run"):
        assert needle in out, f"{needle!r} missing from plan output:\n{out}"
    assert SENTINEL not in out + err
    assert "v10" not in out + err


def test_cli_dry_run_json(user_data_dir, portunus_home, forbid_resolution, capsys):
    rc = cli.cmd_browser_update(_update_args("chrome:Default:https://other.example:bob", "new-pw",
                                             user_data_dir, as_json=True))
    out, err = capsys.readouterr()
    assert rc == 0, err
    d = json.loads(out)
    assert d["driver"] == "cdp-test-profile"
    assert d["dry_run"] is True
    assert SENTINEL not in out


def test_cli_accepts_a_registered_chrome_reference_name(
        user_data_dir, portunus_home, forbid_resolution, capsys):
    Registry().add("work-login", sm_name="chrome:Default:https://other.example:bob", backend="chrome")
    rc = cli.cmd_browser_update(_update_args("work-login", "new-pw", user_data_dir))
    out, err = capsys.readouterr()
    assert rc == 0, err
    assert "https://other.example" in out and "bob" in out


def test_cli_rejects_a_registered_reference_that_is_not_chrome(
        user_data_dir, portunus_home, forbid_resolution, capsys):
    Registry().add("api-key", sm_name="api-key")
    rc = cli.cmd_browser_update(_update_args("api-key", "new-pw", user_data_dir))
    _out, err = capsys.readouterr()
    assert rc != 0
    assert "not a chrome reference" in err


def test_cli_missing_row_is_a_clean_error(user_data_dir, portunus_home, forbid_resolution, capsys):
    rc = cli.cmd_browser_update(_update_args("chrome:Default:https://nope.example:x", "new-pw", user_data_dir))
    _out, err = capsys.readouterr()
    assert rc != 0
    assert "no such saved login" in err


def test_cli_without_dry_run_or_consent_refuses_and_writes_nothing(
        user_data_dir, portunus_home, forbid_resolution, capsys):
    # Story 05 made the real update available; with no terminal to confirm in
    # and no --yes there is no consent (operator Q5), so nothing happens.
    before = (user_data_dir / "Default" / "Login Data").read_bytes()
    rc = cli.cmd_browser_update(_update_args("chrome:Default:https://other.example:bob", "new-pw",
                                             user_data_dir, dry_run=False))
    _out, err = capsys.readouterr()
    assert rc != 0
    assert "--yes" in err and "Nothing was changed" in err
    assert (user_data_dir / "Default" / "Login Data").read_bytes() == before


def test_cli_parser_wires_browser_update(user_data_dir, portunus_home, forbid_resolution, capsys):
    rc = cli.main(["browser", "update", "chrome:Default:https://other.example:bob", "--from", "new-pw",
                   "--user-data-dir", str(user_data_dir), "--dry-run"])
    out, err = capsys.readouterr()
    assert rc == 0, err
    assert "driver: cdp-test-profile" in out


# --- structural ------------------------------------------------------------

_FORBIDDEN_MODULES = {"chrome_crypto", "backend", "resolver", "broker", "localvault", "keystore"}


def _module_tree(mod):
    return ast.parse(inspect.getsource(mod))


def test_structural_chrome_writeback_never_imports_crypto_or_resolver():
    for node in ast.walk(_module_tree(chrome_writeback)):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[-1] not in _FORBIDDEN_MODULES, alias.name
        elif isinstance(node, ast.ImportFrom):
            mod = (node.module or "").split(".")[-1]
            assert mod not in _FORBIDDEN_MODULES, node.module
            for alias in node.names:
                assert alias.name not in _FORBIDDEN_MODULES | {"Resolver", "ChromeBackend"}, alias.name


def test_structural_chrome_writeback_never_calls_access_or_resolve():
    for node in ast.walk(_module_tree(chrome_writeback)):
        if isinstance(node, ast.Attribute):
            assert node.attr not in {"access", "resolve", "resolve_value", "decrypt_blob",
                                     "read_password_blob"}, f"chrome_writeback touches .{node.attr}"
        if isinstance(node, ast.Name):
            assert node.id not in {"Resolver", "ChromeBackend", "chrome_crypto"}, node.id


def test_structural_shared_parser_module_never_imports_crypto():
    """The parser lives in chrome_discovery, which must stay crypto-free so
    chrome_writeback can use it without pulling chrome_crypto in."""
    for node in ast.walk(_module_tree(chrome_discovery)):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [a.name for a in node.names] + [getattr(node, "module", "") or ""]
            assert not any("chrome_crypto" in n for n in names)


def test_structural_cli_update_handler_never_resolves():
    # Story 05 put the real update (which does resolve --from) in
    # cli._browser_update_deliver; the handler that serves --dry-run must not.
    tree = ast.parse(inspect.getsource(cli.cmd_browser_update))
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            assert node.attr not in {"access", "resolve", "resolve_value"}, node.attr
        if isinstance(node, ast.Name):
            assert node.id not in {"_build", "Resolver", "chrome_crypto"}, node.id


def test_structural_no_raw_login_data_writes(user_data_dir, monkeypatch, portunus_home, capsys):
    """Every sqlite connection opened during plan() and the dry-run CLI is traced:
    none may target a live `Login Data*` file in write mode, and no statement may
    INSERT/UPDATE/DELETE/REPLACE/ALTER/DROP/CREATE. sqlite3.Cursor.execute is
    immutable on 3.13, so sqlite3.connect is the patch point."""
    statements = []
    opened = []
    real_connect = sqlite3.connect

    def spying_connect(database, *args, **kwargs):
        opened.append(str(database))
        conn = real_connect(database, *args, **kwargs)
        conn.set_trace_callback(statements.append)
        return conn

    monkeypatch.setattr(sqlite3, "connect", spying_connect)
    _write_login_data(
        user_data_dir / "Default" / "Login Data For Account", [("https://other.example", "bob", ROW_BLOB)],
    )
    # _write_login_data used the spy too; reset before the code under test runs.
    statements.clear()
    opened.clear()
    live = {str(user_data_dir / "Default" / "Login Data"), str(user_data_dir / "Default" / "Login Data For Account")}
    before = {p: Path(p).read_bytes() for p in live}

    chrome_writeback.plan("chrome:Default:https://other.example:bob", "new-pw", user_data_dir=user_data_dir)
    assert cli.cmd_browser_update(_update_args("chrome:Default:https://other.example:bob", "new-pw",
                                               user_data_dir)) == 0

    assert statements, "expected the plan path to read Login Data"
    assert opened
    for path in opened:
        assert path not in live, f"opened the live Chrome file {path}, not a copy"
    for sql in statements:
        first = sql.lstrip().split(None, 1)[0].upper()
        assert first not in {"INSERT", "UPDATE", "DELETE", "REPLACE", "ALTER", "DROP", "CREATE"}, sql
    for p, data in before.items():
        assert Path(p).read_bytes() == data


def test_structural_no_write_mode_open_of_login_data_in_source():
    """No `open(... 'w'/'a'/'+' ...)` anywhere in chrome_writeback; Login Data is
    only ever read through chrome_discovery's copy-then-SELECT path."""
    for node in ast.walk(_module_tree(chrome_writeback)):
        if isinstance(node, ast.Call):
            fn = node.func
            name = fn.id if isinstance(fn, ast.Name) else getattr(fn, "attr", "")
            assert name not in {"open", "write_bytes", "write_text", "connect", "unlink", "replace"}, name
