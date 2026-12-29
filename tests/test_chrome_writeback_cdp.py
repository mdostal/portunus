"""Story 04 (portunus-chrome-credential-writeback, PANT-1425): delivery driver B,
CDP into a Portunus-owned test profile.

Unit tests drive `chrome_writeback_cdp` against a fake DevTools connection and
a fake launcher, so nothing here starts a browser except the one live test at
the bottom. That test runs only when a Chrome binary is available (set
PORTUNUS_TEST_CHROME, or have Playwright's Chrome for Testing installed). It
uses a throwaway profile and dummy credentials, and compares SHA-256 digests
only.

Driver A (companion extension) is not built: operator decision Q1 = (b), Q2 =
no (design-discussion §6), so its acceptance criteria do not apply here.
"""
from __future__ import annotations

import ast
import glob
import hashlib
import inspect
import logging
import os
import re
import secrets
import socket
import sqlite3
import time
from pathlib import Path

import pytest

from portunus import chrome_discovery, chrome_writeback, chrome_writeback_cdp as drv
from portunus.cdp import CDPConnection, CDPError
from portunus.chrome_writeback import WritePlan

SENTINEL = "SENTINEL-pw-04-b1c2d3-must-never-print"
ORIGIN = "http://localhost:8765/login"


# --- fakes ------------------------------------------------------------------

def _entry(id_, username="user", url=ORIGIN, realm="http://localhost:8765/", stored_in="DEVICE", passkey=False):
    return {"id": id_, "username": username, "storedIn": stored_in, "isPasskey": passkey,
            "domains": [{"url": url, "signonRealm": realm}]}


class FakeConn:
    """Answers just the CDP calls the driver makes."""

    def __init__(self, entries=None, write_reply="stored", ready=True, list_reply=None,
                 fail_on=None, fail_message="", write_exception=False):
        self.entries = [ _entry(0) ] if entries is None else entries
        self.write_reply = write_reply
        self.ready = ready
        self.list_reply = list_reply
        self.fail_on = fail_on
        self.fail_message = fail_message
        self.write_exception = write_exception
        self.calls = []
        self.write_args = []
        self.closed = False

    def send(self, method, params=None, session_id=""):
        params = params or {}
        self.calls.append(method)
        if method == self.fail_on:
            raise CDPError(f"{method}: {self.fail_message}")
        if method == "Browser.getVersion":
            return {"product": "FakeChrome/1.0"}
        if method == "Target.createTarget":
            assert params["url"] == drv.PASSWORD_MANAGER_URL
            return {"targetId": "T1"}
        if method == "Target.attachToTarget":
            return {"sessionId": "S1"}
        if method == "Runtime.evaluate":
            if params["expression"] == "globalThis":
                return {"result": {"objectId": "G1"}}
            return {"result": {"value": self.ready}}
        if method == "Runtime.callFunctionOn":
            fn = params["functionDeclaration"]
            args = [a["value"] for a in params["arguments"]]
            if fn == drv._LIST_FN:
                return {"result": {"value": self.entries if self.list_reply is None else self.list_reply}}
            if fn == drv._WRITE_FN:
                self.write_args.append(args)
                if self.write_exception:
                    return {"exceptionDetails": {"text": f"Uncaught {args[1]}"}, "result": {}}
                return {"result": {"value": self.write_reply}}
            raise AssertionError("unexpected function")
        if method == "Browser.close":
            return {}
        raise AssertionError(f"unexpected CDP method {method}")

    def close(self):
        self.closed = True

    @property
    def writes(self):
        return len(self.write_args)


class FakeChrome:
    instances = []

    def __init__(self, argv, user_data_dir):
        self.argv = argv
        self.user_data_dir = user_data_dir
        self.ws_url = "ws://127.0.0.1:9/devtools/browser/x"
        self.stopped_with = "never"
        FakeChrome.instances.append(self)

    def stop(self, conn=None, timeout=15.0):
        self.stopped_with = conn


class FakeResolver:
    def __init__(self, value=SENTINEL):
        self.value = value
        self.calls = []

    def resolve_call(self, template, boundary):
        self.calls.append(template)
        return boundary(self.value)


def _never(*_a, **_k):
    raise AssertionError("must not be called")


@pytest.fixture(autouse=True)
def fake_binary(monkeypatch, tmp_path):
    exe = tmp_path / "fake-chrome"
    exe.write_text("#!/bin/sh\nexit 1\n")
    exe.chmod(0o755)
    monkeypatch.setenv(drv.CHROME_BINARY_ENV, str(exe))
    monkeypatch.delenv(drv.CHROME_ARGS_ENV, raising=False)
    FakeChrome.instances = []
    return exe


@pytest.fixture
def home(monkeypatch, tmp_path):
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    return h


@pytest.fixture
def test_profile(tmp_path):
    d = tmp_path / "portunus-test-profile"
    (d / "Default").mkdir(parents=True)
    return d


def _run(test_profile, conn, value=SENTINEL, origin=ORIGIN, username="user"):
    return drv.deliver_value(test_profile, origin, username, value,
                             connect=lambda _ws: conn, launcher=FakeChrome)


def _plan(driver=chrome_writeback.DRIVER_CDP_TEST_PROFILE):
    return WritePlan(target_ref=f"chrome:Default:{ORIGIN}:user", source_ref="new-pw", profile="Default",
                     origin=ORIGIN, username="user", stores=("profile",), account_store_match=False,
                     chrome_running=False, driver=driver, driver_note="note")


# --- AC: driver B refuses Chrome's default user-data-dir -----------------------

def _default_dirs(home):
    return [Path(p) for p in drv.default_user_data_dirs()]


def test_refuses_chromes_default_user_data_dir(home, monkeypatch):
    default = chrome_discovery._default_user_data_dir()
    (default / "Default").mkdir(parents=True)
    with pytest.raises(drv.DefaultProfileRefused, match="default user-data-dir"):
        drv.deliver_value(default, ORIGIN, "user", SENTINEL, connect=_never, launcher=_never)


def test_refuses_every_channel_default_and_paths_inside_them(home):
    for root in _default_dirs(home):
        for p in (root, root / "Default", root / "Profile 1"):
            with pytest.raises(drv.DefaultProfileRefused):
                drv.refuse_default_user_data_dir(p)


def test_refuses_a_symlink_to_the_default_dir(home, tmp_path):
    default = chrome_discovery._default_user_data_dir()
    default.mkdir(parents=True)
    link = tmp_path / "innocent-looking"
    link.symlink_to(default)
    with pytest.raises(drv.DefaultProfileRefused):
        drv.deliver_value(link, ORIGIN, "user", SENTINEL, connect=_never, launcher=_never)


@pytest.mark.parametrize("missing", [None, "", "   "])
def test_refuses_when_no_user_data_dir_is_given(missing):
    with pytest.raises(drv.DefaultProfileRefused, match="without --user-data-dir"):
        drv.deliver_value(missing, ORIGIN, "user", SENTINEL, connect=_never, launcher=_never)


def test_refusal_message_is_clear_and_names_the_fix(home):
    with pytest.raises(drv.DefaultProfileRefused) as exc:
        drv.refuse_default_user_data_dir(chrome_discovery._default_user_data_dir())
    msg = str(exc.value)
    assert "out of scope" in msg and "Portunus-owned test profile" in msg and "--user-data-dir" in msg


def test_deliver_refuses_a_plan_whose_driver_is_none(test_profile):
    resolver = FakeResolver()
    with pytest.raises(drv.DefaultProfileRefused):
        drv.deliver(resolver, _plan(driver=chrome_writeback.DRIVER_NONE), test_profile,
                    connect=_never, launcher=_never)
    assert resolver.calls == []


def test_deliver_refuses_default_dir_before_resolving(home):
    resolver = FakeResolver()
    with pytest.raises(drv.DefaultProfileRefused):
        drv.deliver(resolver, _plan(), chrome_discovery._default_user_data_dir(),
                    connect=_never, launcher=_never)
    assert resolver.calls == []


def test_a_test_profile_outside_the_defaults_is_accepted(home, test_profile):
    assert drv.refuse_default_user_data_dir(test_profile) == os.path.realpath(test_profile)


def test_profile_in_use_is_refused_before_launch_or_resolve(test_profile):
    (test_profile / "SingletonLock").symlink_to("somehost-12345")
    resolver = FakeResolver()
    with pytest.raises(drv.ProfileInUse, match="in use"):
        drv.deliver(resolver, _plan(), test_profile, connect=_never, launcher=_never)
    assert resolver.calls == []


class _Reaped:
    def __init__(self, pid, returncode=-11):
        self.pid = pid
        self.returncode = returncode


def _lock(profile, target):
    (profile / "SingletonLock").symlink_to(target)


def test_own_reaped_chrome_lock_is_cleared(test_profile):
    _lock(test_profile, f"{socket.gethostname()}-4242")
    (test_profile / "Login Data").write_bytes(b"x")
    assert drv._clear_own_stale_lock(str(test_profile), _Reaped(4242)) is True
    assert not os.path.lexists(test_profile / "SingletonLock")
    assert (test_profile / "Login Data").read_bytes() == b"x"


@pytest.mark.parametrize("target,proc", [
    (f"{socket.gethostname()}-4242", _Reaped(4242, returncode=None)),  # still running
    (f"{socket.gethostname()}-4243", _Reaped(4242)),                   # another PID
    ("otherhost-4242", _Reaped(4242)),                                  # another host
])
def test_any_other_lock_is_left_alone(test_profile, target, proc):
    _lock(test_profile, target)
    assert drv._clear_own_stale_lock(str(test_profile), proc) is False
    assert os.path.islink(test_profile / "SingletonLock")


def test_a_plain_file_named_singletonlock_is_left_alone(test_profile):
    (test_profile / "SingletonLock").write_text("not a symlink")
    assert drv._clear_own_stale_lock(str(test_profile), _Reaped(4242)) is False
    assert (test_profile / "SingletonLock").exists()


def test_stop_clears_the_lock_its_chrome_left_after_exiting(test_profile):
    class Proc(_Reaped):
        def poll(self):
            return self.returncode

    chrome = drv.LaunchedChrome.__new__(drv.LaunchedChrome)
    chrome.user_data_dir = str(test_profile)
    chrome.proc = Proc(31337, returncode=-10)  # the Browser.close crash
    _lock(test_profile, f"{socket.gethostname()}-31337")
    chrome.stop()
    assert not os.path.lexists(test_profile / "SingletonLock")


def test_chrome_exiting_during_launch_clears_its_own_lock(test_profile, monkeypatch):
    class Proc(_Reaped):
        def __init__(self, *a, **kw):
            super().__init__(31338, returncode=-11)
            _lock(test_profile, f"{socket.gethostname()}-31338")

        def poll(self):
            return self.returncode

    monkeypatch.setattr(drv.subprocess, "Popen", Proc)
    (test_profile / "Login Data").write_bytes(b"x")
    with pytest.raises(drv.ChromeLaunchError, match="exited with code -11"):
        drv.LaunchedChrome(["chrome"], str(test_profile), startup_timeout=5)
    assert not os.path.lexists(test_profile / "SingletonLock")
    assert (test_profile / "Login Data").read_bytes() == b"x"


@pytest.mark.parametrize("make", [
    lambda d: str(d / "missing-chrome"),                          # does not exist
    lambda d: (d / "chrome").write_text("") or str(d / "chrome"),  # not executable
])
def test_explicit_non_executable_chrome_binary_is_a_launch_error(tmp_path, monkeypatch, make):
    monkeypatch.delenv(drv.CHROME_BINARY_ENV, raising=False)
    path = make(tmp_path)
    with pytest.raises(drv.ChromeLaunchError, match="is not an executable file"):
        drv.find_chrome_binary(path)


def test_stale_lock_from_a_dead_local_pid_says_so(test_profile, monkeypatch):
    monkeypatch.setattr(drv, "_pid_alive", lambda pid: False)
    _lock(test_profile, f"{socket.gethostname()}-4242")
    with pytest.raises(drv.ProfileInUse, match="stale SingletonLock.*4242.*no longer running"):
        drv.deliver_value(test_profile, ORIGIN, "user", SENTINEL, connect=_never, launcher=_never)
    assert os.path.islink(test_profile / "SingletonLock")  # preflight deletes nothing


def test_lock_held_by_a_live_local_chrome_says_running(test_profile):
    _lock(test_profile, f"{socket.gethostname()}-{os.getpid()}")
    with pytest.raises(drv.ProfileInUse, match=f"PID {os.getpid()}, which is running"):
        drv.deliver_value(test_profile, ORIGIN, "user", SENTINEL, connect=_never, launcher=_never)


def test_missing_user_data_dir_is_an_error(tmp_path):
    with pytest.raises(chrome_writeback.WritebackError, match="does not exist"):
        drv.deliver_value(tmp_path / "nope", ORIGIN, "user", SENTINEL, connect=_never, launcher=_never)


# --- delivery: outcome enum, one write, no value anywhere -----------------------

def test_stored_outcome_writes_once_through_change_credential(test_profile):
    conn = FakeConn(entries=[_entry(7, stored_in="DEVICE")])
    out = _run(test_profile, conn)
    assert out.outcome == drv.OUTCOME_STORED and out.ok
    assert out.stored_in == "DEVICE" and out.browser == "FakeChrome/1.0"
    assert conn.write_args == [[7, SENTINEL]]
    # the browser is closed gracefully through our own connection, then the socket
    assert FakeChrome.instances[0].stopped_with is conn and conn.closed


def test_value_never_appears_in_outcome_logs_or_output(test_profile, caplog, capsys):
    caplog.set_level(logging.DEBUG)
    for conn in (FakeConn(), FakeConn(write_reply="change-rejected"), FakeConn(write_exception=True),
                 FakeConn(fail_on="Runtime.callFunctionOn", fail_message=f"boom {SENTINEL}")):
        out = _run(test_profile, conn)
        assert SENTINEL not in repr(out) and SENTINEL not in str(out.as_dict())
    captured = capsys.readouterr()
    assert SENTINEL not in captured.out + captured.err
    assert SENTINEL not in caplog.text


def test_value_is_not_on_chromes_command_line(test_profile):
    _run(test_profile, FakeConn())
    argv = FakeChrome.instances[0].argv
    assert not any(SENTINEL in a for a in argv)
    assert "--remote-debugging-port=0" in argv and f"--user-data-dir={os.path.realpath(test_profile)}" in argv
    assert "--remote-debugging-address=127.0.0.1" in argv


def test_rejected_change_is_an_error_with_no_retry(test_profile):
    conn = FakeConn(write_reply="change-rejected")
    out = _run(test_profile, conn)
    assert out.outcome == drv.ERROR_CHANGE_REJECTED
    assert conn.writes == 1


def test_page_exception_is_unexpected_reply_and_its_text_is_dropped(test_profile):
    conn = FakeConn(write_exception=True)
    out = _run(test_profile, conn)
    assert out.outcome == drv.ERROR_UNEXPECTED_REPLY and out.detail == ""
    assert conn.writes == 1


def test_unknown_page_reply_is_never_passed_through(test_profile):
    conn = FakeConn(write_reply=SENTINEL)
    out = _run(test_profile, conn)
    assert out.outcome == drv.ERROR_UNEXPECTED_REPLY
    assert SENTINEL not in repr(out)


def test_cdp_failure_during_write_is_scrubbed_and_browser_still_stopped(test_profile):
    conn = FakeConn(fail_on="Runtime.callFunctionOn", fail_message=f"echo {SENTINEL}")
    out = _run(test_profile, conn)
    assert out.outcome == drv.ERROR_CDP
    assert SENTINEL not in out.detail and "[redacted]" in out.detail
    assert FakeChrome.instances[0].stopped_with is conn and conn.closed


def test_no_matching_login_writes_nothing(test_profile):
    conn = FakeConn(entries=[_entry(1, username="someone-else")])
    out = _run(test_profile, conn)
    assert out.outcome == drv.ERROR_NO_SUCH_SAVED_LOGIN and conn.writes == 0


def test_ambiguous_login_writes_nothing(test_profile):
    conn = FakeConn(entries=[_entry(1), _entry(2)])
    out = _run(test_profile, conn)
    assert out.outcome == drv.ERROR_AMBIGUOUS_SAVED_LOGIN and conn.writes == 0


def test_missing_passwords_api_writes_nothing(test_profile):
    conn = FakeConn(ready=False)
    out = _run(test_profile, conn)
    assert out.outcome == drv.ERROR_NO_PASSWORDS_API and conn.writes == 0


def test_empty_value_launches_nothing(test_profile):
    out = drv.deliver_value(test_profile, ORIGIN, "user", "", connect=_never, launcher=_never)
    assert out.outcome == drv.ERROR_EMPTY_VALUE


def test_deliver_resolves_only_at_the_boundary(test_profile):
    resolver = FakeResolver()
    conn = FakeConn()
    out = drv.deliver(resolver, _plan(), test_profile, connect=lambda _ws: conn, launcher=FakeChrome)
    assert out.outcome == drv.OUTCOME_STORED
    assert resolver.calls == ["{{secret:new-pw}}"]
    assert conn.write_args == [[0, SENTINEL]]


# --- AC: a dismissal gives 'dismissed' and no retry loop runs ---------------------

def test_declined_consent_is_dismissed_once_with_nothing_resolved_or_launched(test_profile):
    asked = []
    resolver = FakeResolver()

    def decline(plan):
        asked.append(plan.target_ref)
        return False

    out = drv.deliver(resolver, _plan(), test_profile, confirm=decline, connect=_never, launcher=_never)
    assert out.outcome == drv.OUTCOME_DISMISSED
    assert asked == [f"chrome:Default:{ORIGIN}:user"]  # asked exactly once, never re-asked
    assert resolver.calls == []
    assert FakeChrome.instances == []


def test_accepted_consent_delivers(test_profile):
    conn = FakeConn()
    out = drv.deliver(FakeResolver(), _plan(), test_profile, confirm=lambda _p: True,
                      connect=lambda _ws: conn, launcher=FakeChrome)
    assert out.outcome == drv.OUTCOME_STORED and conn.writes == 1


def test_driver_has_no_retry_loop_around_the_write():
    """The write call appears once in deliver_value's source and not inside a loop."""
    tree = ast.parse(inspect.getsource(drv.deliver_value))
    write_calls = [n for n in ast.walk(tree)
                   if isinstance(n, ast.Call) and any(isinstance(a, ast.Name) and a.id == "_WRITE_FN" for a in n.args)]
    assert len(write_calls) == 1
    for loop in (n for n in ast.walk(tree) if isinstance(n, (ast.For, ast.While))):
        assert write_calls[0] not in list(ast.walk(loop))


# --- matching ---------------------------------------------------------------

def test_match_prefers_the_exact_origin_url_including_path():
    entries = [_entry(1, url="http://localhost:8765/"), _entry(2, url=ORIGIN)]
    assert [e["id"] for e in drv.match_entry(entries, ORIGIN, "user")] == [2]


def test_match_falls_back_to_scheme_host_port_of_the_signon_realm():
    entries = [_entry(1, url="http://localhost:8765/other", realm="http://localhost:8765/")]
    assert [e["id"] for e in drv.match_entry(entries, "http://localhost:8765", "user")] == [1]


def test_match_keeps_the_port_and_ignores_passkeys_and_other_users():
    entries = [_entry(1, url="https://ex.test:8443/", realm="https://ex.test:8443/"),
               _entry(2, url="https://ex.test/", realm="https://ex.test/", passkey=True),
               _entry(3, username="bob", url="https://ex.test/", realm="https://ex.test/")]
    assert drv.match_entry(entries, "https://ex.test", "user") == []
    assert [e["id"] for e in drv.match_entry(entries, "https://ex.test:8443", "user")] == [1]


# --- structural ---------------------------------------------------------------

def _tree():
    return ast.parse(inspect.getsource(drv))


def test_a_port_file_left_by_the_previous_chrome_is_not_read_as_the_new_one(tmp_path):
    # #300 / PANT-1427: the seed Chrome's DevToolsActivePort, written well inside
    # the 1 s mtime tolerance, used to be accepted and pointed at a dead port.
    port = tmp_path / "DevToolsActivePort"
    port.write_text("41111\n/devtools/browser/old\n")
    started = time.time() - 1.0
    stale = drv._devtools_port_state(str(tmp_path))

    assert drv._read_devtools_port(str(tmp_path), started, stale) is None

    port.write_text("42222\n/devtools/browser/new\n")
    assert drv._read_devtools_port(str(tmp_path), started, stale) == "ws://127.0.0.1:42222/devtools/browser/new"


def test_a_port_file_older_than_the_launch_is_ignored_and_a_missing_one_is_none(tmp_path):
    assert drv._read_devtools_port(str(tmp_path), time.time() - 1.0) is None
    port = tmp_path / "DevToolsActivePort"
    port.write_text("41111\n/devtools/browser/old\n")
    os.utime(port, (time.time() - 60, time.time() - 60))
    assert drv._read_devtools_port(str(tmp_path), time.time() - 1.0) is None


def test_structural_never_imports_sqlite_crypto_or_backends():
    banned = {"sqlite3", "chrome_crypto", "backend", "resolver", "localvault"}
    for node in ast.walk(_tree()):
        if isinstance(node, ast.Import):
            for a in node.names:
                assert a.name.split(".")[-1] not in banned, a.name
        if isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[-1] not in banned, node.module
            for a in node.names:
                assert a.name not in banned, a.name


def test_structural_every_open_is_read_only_and_nothing_writes_files():
    # The one exception: _clear_own_stale_lock may unlink SingletonLock (#300).
    tree = _tree()
    allowed = {id(n) for f in ast.walk(tree) if isinstance(f, ast.FunctionDef)
               and f.name == "_clear_own_stale_lock" for n in ast.walk(f)}
    unlinks = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn = node.func
            name = fn.id if isinstance(fn, ast.Name) else getattr(fn, "attr", "")
            if name == "unlink" and id(node) in allowed:
                unlinks += 1
                continue
            assert name not in {"write_bytes", "write_text", "unlink", "remove", "rmtree",
                                "rename", "rmdir"}, name
            if name == "open":
                mode = node.args[1].value if len(node.args) > 1 else "r"
                assert mode == "r", mode
    assert unlinks == 1


def test_structural_the_only_unlink_targets_singletonlock_never_login_data():
    fn = next(f for f in ast.walk(_tree())
              if isinstance(f, ast.FunctionDef) and f.name == "_clear_own_stale_lock")
    strings = {n.value for n in ast.walk(ast.Module(body=fn.body[1:], type_ignores=[]))
               if isinstance(n, ast.Constant) and isinstance(n.value, str)}  # body[0] is the docstring
    assert strings == {"SingletonLock"}, strings


def test_structural_page_functions_never_load_plaintext_or_return_the_value():
    for fn in (drv._LIST_FN, drv._WRITE_FN):
        assert "requestCredentialsDetails" not in fn
        assert "console." not in fn
        assert "importPasswords" not in fn and "exportPasswords" not in fn
    returns = re.findall(r"return\s+([^;]+);", drv._WRITE_FN)
    assert returns and all(r.strip().strip("'") in drv._PAGE_REPLIES for r in returns), returns
    # the list projection never reads a password field off an entry
    assert not re.search(r"\bpassword\b", drv._LIST_FN)


def test_structural_no_logging_or_print_in_the_driver():
    for node in ast.walk(_tree()):
        if isinstance(node, ast.Call):
            fn = node.func
            name = fn.id if isinstance(fn, ast.Name) else getattr(fn, "attr", "")
            assert name not in {"print", "debug", "info", "warning", "error", "exception", "log"}, name


# --- live: throwaway profile, dummy credentials, digests only ---------------------

def _live_chrome():
    explicit = os.environ.get("PORTUNUS_TEST_CHROME", "")
    if explicit:
        return explicit
    found = sorted(glob.glob(os.path.expanduser("~/.cache/ms-playwright/chromium-*/chrome-linux64/chrome")))
    return found[-1] if found else ""


def _digest(s):
    return hashlib.sha256(s.encode() if isinstance(s, str) else s).hexdigest()


def _wait_for_saved_login(udd, origin, user, timeout=15.0):
    """Poll Login Data (via list_logins' temp copy) until Chrome has written the row.

    addPassword resolves before the password store's DB thread commits, so a fixed
    sleep before stopping Chrome sometimes lost the row (PANT-3857).
    """
    profile = chrome_discovery.ChromeProfile(dir_name="Default", display_name="Default",
                                             user_data_dir=Path(udd))
    deadline = time.monotonic() + timeout
    while True:
        try:
            if any(login.origin_url == origin and login.username_value == user
                   for login in chrome_discovery.list_logins(profile)):
                return True
        except (sqlite3.DatabaseError, OSError):
            pass  # copied mid-write; try again
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.1)


@pytest.mark.skipif(not _live_chrome(), reason="no Chrome binary (set PORTUNUS_TEST_CHROME)")
def test_live_cdp_driver_updates_a_throwaway_profile_row(tmp_path, monkeypatch):
    from portunus.backend import ChromeBackend

    chrome = _live_chrome()
    monkeypatch.setenv(drv.CHROME_BINARY_ENV, chrome)
    # Containers usually cannot run Chrome's sandbox; this is a throwaway profile.
    monkeypatch.setenv(drv.CHROME_ARGS_ENV, os.environ.get(drv.CHROME_ARGS_ENV, "--no-sandbox"))
    monkeypatch.setattr(chrome_discovery, "_process_running", lambda name: False)
    udd = tmp_path / "portunus-live-profile"
    udd.mkdir()
    old = "dummy-old-" + secrets.token_hex(8)
    new = "dummy-new-" + secrets.token_hex(8)
    origin, user = "http://localhost:8765/login", "portunus-test-user"

    # Seed the row through Chrome's own write path (passwordsPrivate.addPassword), never Login Data.
    argv = drv.chrome_argv(chrome, str(udd), extra_args=os.environ[drv.CHROME_ARGS_ENV].split())
    seed = drv.LaunchedChrome(argv, str(udd))
    conn = CDPConnection(seed.ws_url)
    try:
        page = drv._PasswordManagerPage(conn)
        assert page.ready
        assert page.call("""async function (u, n, p) {
            await chrome.passwordsPrivate.addPassword({url: u, username: n, password: p, note: '', useAccountStore: false});
            return 'ok'; }""", origin, user, old) == "ok"
        # Don't fail here: if the row only lands on close, plan() below reports it.
        _wait_for_saved_login(udd, origin, user)
    finally:
        seed.stop(conn)
        conn.close()

    ref = f"chrome:Default:{origin}:{user}"
    plan = chrome_writeback.plan(ref, "new-pw", user_data_dir=udd)
    assert plan.driver == chrome_writeback.DRIVER_CDP_TEST_PROFILE
    assert _digest(ChromeBackend(user_data_dir=udd).access(ref)) == _digest(old)

    login_data = udd / "Default" / "Login Data"
    out = drv.deliver(FakeResolver(new), plan, udd, confirm=lambda _p: True)
    assert out.outcome == drv.OUTCOME_STORED, out.as_dict()
    assert new not in repr(out) and old not in repr(out)

    assert _digest(ChromeBackend(user_data_dir=udd).access(ref)) == _digest(new)
    copy = tmp_path / "copy.db"
    copy.write_bytes(login_data.read_bytes())
    db = sqlite3.connect(f"file:{copy}?mode=ro", uri=True)
    try:
        assert db.execute("SELECT COUNT(*) FROM logins WHERE username_value = ?", (user,)).fetchone()[0] == 1
    finally:
        db.close()
