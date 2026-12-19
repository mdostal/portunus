"""Chrome saved-login write-back, delivery driver B: CDP into a Portunus-owned
test profile (portunus-chrome-credential-writeback, Story 04).

Scope (design-discussion §6, operator decisions 2026-12-08): only Portunus-owned
test profiles, i.e. a custom ``--user-data-dir``. Driver A (companion extension
+ native-messaging host) is not built. This driver refuses Chrome's default
user-data-dir, and every known channel's default, before it launches anything.

How a value is delivered (spike F6, re-measured on Chrome for Testing 159 / Linux
for this story):

1. Launch Chrome on the test profile with ``--remote-debugging-port=0`` (Chrome
   picks a free port and writes it to ``<user-data-dir>/DevToolsActivePort``).
2. Open ``chrome://password-manager`` and use the WebUI's own
   ``chrome.passwordsPrivate`` binding: ``getSavedPasswordList()`` for metadata
   (id, username, affiliated domains; it carries no password), then ONE
   ``changeCredential({...entry, password})``. That is Chrome's own
   PasswordStore write path, the one its settings page uses. It is not a raw
   ``Login Data`` write, needs no origin page, and shows no bubble.
3. Close the browser gracefully (``Browser.close``) so the store is flushed.

``requestCredentialsDetails`` is deliberately NOT called: ``changeCredential``
accepts the list entry, so the row's current plaintext never enters the page.

A delivered value exists in exactly two places, in memory, for one call: the
resolver boundary and the ``Runtime.callFunctionOn`` argument sent to the
loopback DevTools socket. The page function returns only an outcome code. The
value is never logged, printed, put in an exception or returned. The outcome is
one of ``stored``, ``dismissed`` or ``error:<code>``. There is no retry loop: the
write is attempted at most once per ``deliver`` call.

``dismissed`` on this path: Chrome shows no prompt for an update (spike F1) and
``passwordsPrivate`` shows none at all (F6), so there is no Chrome bubble a human
could dismiss. The human gate is Portunus's own consent step (operator Q5):
``deliver(..., confirm=...)`` asks before the value is resolved, and a declined
confirm gives ``dismissed``, with nothing resolved, launched or written.
Verify-by-read-back, the audit entry and the CLI confirm/--yes are Story 05.
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.parse
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, List, Optional, Sequence, Tuple

from . import chrome_discovery
from .cdp import CDPConnection, CDPError, check_loopback
from .chrome_writeback import DRIVER_CDP_TEST_PROFILE, WritebackError, WritePlan

OUTCOME_STORED = "stored"
OUTCOME_DISMISSED = "dismissed"
ERROR_NO_SUCH_SAVED_LOGIN = "error:no-such-saved-login"
ERROR_AMBIGUOUS_SAVED_LOGIN = "error:ambiguous-saved-login"
ERROR_CHANGE_REJECTED = "error:change-rejected"
ERROR_NO_PASSWORDS_API = "error:no-passwords-api"
ERROR_CDP = "error:cdp"
ERROR_UNEXPECTED_REPLY = "error:unexpected-reply"
ERROR_EMPTY_VALUE = "error:empty-value"

PASSWORD_MANAGER_URL = "chrome://password-manager/passwords"
CHROME_BINARY_ENV = "PORTUNUS_CHROME_BINARY"
CHROME_ARGS_ENV = "PORTUNUS_CHROME_ARGS"

# The only strings the page function may return. Anything else becomes
# ERROR_UNEXPECTED_REPLY, and the reply itself is dropped unread.
_PAGE_REPLIES = {"stored", "change-rejected", "no-passwords-api"}

_LIST_FN = """async function () {
  if (typeof chrome === 'undefined' || !chrome.passwordsPrivate) return null;
  const list = await chrome.passwordsPrivate.getSavedPasswordList();
  return list.map(e => ({
    id: e.id,
    username: e.username,
    storedIn: e.storedIn,
    isPasskey: !!e.isPasskey,
    domains: (e.affiliatedDomains || []).map(d => ({url: d.url || '', signonRealm: d.signonRealm || ''})),
  }));
}"""

# Receives (id, value). Returns only an outcome code. It never returns, logs or
# keeps the value or any credential field, and never calls
# requestCredentialsDetails (which would load the current plaintext).
_WRITE_FN = """async function (id, value) {
  if (typeof chrome === 'undefined' || !chrome.passwordsPrivate) return 'no-passwords-api';
  const entry = (await chrome.passwordsPrivate.getSavedPasswordList()).find(e => e.id === id);
  if (!entry) return 'change-rejected';
  try {
    await chrome.passwordsPrivate.changeCredential(Object.assign({}, entry, {password: value}));
    return 'stored';
  } catch (e) {
    return 'change-rejected';
  } finally {
    value = null;
  }
}"""


class DefaultProfileRefused(WritebackError):
    """Driver B was pointed at a Chrome user-data-dir it must never touch."""


class ProfileInUse(WritebackError):
    """Another Chrome already holds the test profile's SingletonLock."""


class ChromeLaunchError(WritebackError):
    """No Chrome binary, or it did not expose a DevTools endpoint in time."""


@dataclass(frozen=True)
class DeliveryOutcome:
    """What a delivery attempt did. Never carries the value."""

    outcome: str
    driver: str = DRIVER_CDP_TEST_PROFILE
    # Chrome's own "storedIn" for the matched row (DEVICE / ACCOUNT /
    # DEVICE_AND_ACCOUNT), when a row was matched.
    stored_in: str = ""
    browser: str = ""
    # A short diagnostic (a CDP method name, Chrome's own error text) with any
    # occurrence of the value scrubbed. Never the value.
    detail: str = ""

    @property
    def ok(self) -> bool:
        return self.outcome == OUTCOME_STORED

    def as_dict(self) -> dict:
        return asdict(self)


# --- refusing real profiles -------------------------------------------------

def default_user_data_dirs() -> List[Path]:
    """Every Chrome/Chromium channel's default user-data-dir on this platform.
    Driver B refuses all of them (and anything inside them)."""
    home = Path.home()
    roots = [chrome_discovery._default_user_data_dir()]
    if sys.platform == "darwin":
        base = home / "Library" / "Application Support"
        roots += [base / "Google" / n for n in ("Chrome", "Chrome Beta", "Chrome Dev", "Chrome Canary")]
        roots += [base / "Chromium"]
    elif sys.platform.startswith("win"):
        local = Path(os.environ.get("LOCALAPPDATA", str(home / "AppData" / "Local")))
        roots += [local / "Google" / n / "User Data" for n in ("Chrome", "Chrome Beta", "Chrome Dev", "Chrome SxS")]
        roots += [local / "Chromium" / "User Data"]
    else:
        config = Path(os.environ.get("XDG_CONFIG_HOME", str(home / ".config")))
        roots += [config / n for n in ("google-chrome", "google-chrome-beta", "google-chrome-unstable",
                                       "google-chrome-canary", "chromium")]
        roots += [home / ".config" / "google-chrome", home / ".config" / "chromium"]
    return roots


def _real(p) -> str:
    return os.path.realpath(os.path.expanduser(str(p)))


def refuse_default_user_data_dir(user_data_dir) -> str:
    """Return the real path of ``user_data_dir``, or raise DefaultProfileRefused
    when it is missing, is a Chrome channel's default user-data-dir, or lies
    inside one (e.g. its ``Default`` profile directory)."""
    if user_data_dir is None or str(user_data_dir).strip() == "":
        raise DefaultProfileRefused(
            "chrome write-back (cdp-test-profile): refusing to run without --user-data-dir -- "
            "this driver only writes to a Portunus-owned test profile, never Chrome's default profile"
        )
    real = _real(user_data_dir)
    for root in default_user_data_dirs():
        r = _real(root)
        if real == r or real.startswith(r.rstrip(os.sep) + os.sep):
            raise DefaultProfileRefused(
                f"chrome write-back (cdp-test-profile): refusing {str(user_data_dir)!r}: it is Chrome's "
                f"default user-data-dir ({root}) or inside it. Real Chrome profiles are out of scope "
                f"(design-discussion §6 Q1); point --user-data-dir at a Portunus-owned test profile"
            )
    return real


# --- launching Chrome --------------------------------------------------------

def find_chrome_binary(explicit: str = "") -> str:
    candidates = [explicit, os.environ.get(CHROME_BINARY_ENV, "")]
    for c in candidates:
        if c:
            if not os.path.isfile(c) or not os.access(c, os.X_OK):
                raise ChromeLaunchError(f"chrome write-back: Chrome binary {c!r} is not an executable file")
            return c
    names = ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome"]
    for n in names:
        found = shutil.which(n)
        if found:
            return found
    if sys.platform == "darwin":
        mac = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
        if os.path.isfile(mac):
            return mac
    raise ChromeLaunchError(
        f"chrome write-back: no Chrome binary found -- pass --chrome or set {CHROME_BINARY_ENV}"
    )


def chrome_argv(binary: str, user_data_dir: str, headless: bool = True,
                password_store: str = "basic", extra_args: Sequence[str] = ()) -> List[str]:
    argv = [
        binary,
        f"--user-data-dir={user_data_dir}",
        "--remote-debugging-port=0",
        "--remote-debugging-address=127.0.0.1",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-gpu",
        "--disable-extensions",
        "--disable-sync",
    ]
    if headless:
        argv.append("--headless=new")
    if password_store and sys.platform.startswith("linux"):
        argv.append(f"--password-store={password_store}")
    argv += list(extra_args)
    argv += list(filter(None, os.environ.get(CHROME_ARGS_ENV, "").split()))
    argv.append("about:blank")
    return argv


def _profile_locked(user_data_dir: str) -> bool:
    return os.path.lexists(os.path.join(user_data_dir, "SingletonLock"))


def _lock_owner(user_data_dir: str) -> Optional[Tuple[str, int]]:
    """(host, pid) that SingletonLock names, or None. Chrome writes the lock as
    a symlink to ``<hostname>-<pid>``."""
    try:
        target = os.readlink(os.path.join(user_data_dir, "SingletonLock"))
    except OSError:
        return None
    host, sep, pid = target.rpartition("-")
    if not sep or not host or not pid.isdigit():
        return None
    return host, int(pid)


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)  # signal 0: existence check only, sends nothing
    except ProcessLookupError:
        return False
    except OSError:
        return True  # exists, owned by someone else
    return True


def _clear_own_stale_lock(user_data_dir: str, proc: subprocess.Popen) -> bool:
    """Remove SingletonLock only when it is the one left by ``proc``, a Chrome
    this driver launched and has already reaped, on this host (#300).

    Headless Chrome 158 on macOS leaves the lock behind on every exit (the
    crash on ``Browser.close`` and a clean SIGTERM alike), so without this the
    next run on the profile fails with ProfileInUse. A lock naming any other
    process or host is left alone. Nothing else in the profile is touched;
    ``Login Data`` least of all.
    """
    if proc.returncode is None:
        return False
    if _lock_owner(user_data_dir) != (socket.gethostname(), proc.pid):
        return False
    lock = os.path.join(user_data_dir, "SingletonLock")
    if not os.path.islink(lock):
        return False
    try:
        os.unlink(lock)
    except OSError:
        return False
    return True


def _devtools_port_state(user_data_dir: str) -> Optional[Tuple[int, str]]:
    """(mtime_ns, contents) of DevToolsActivePort, or None if there is none."""
    path = os.path.join(user_data_dir, "DevToolsActivePort")
    try:
        mtime = os.stat(path).st_mtime_ns
        with open(path, "r", encoding="utf-8", errors="replace") as fh:  # read-only
            return mtime, fh.read()
    except OSError:
        return None


def _read_devtools_port(user_data_dir: str, not_before: float,
                        stale: Optional[Tuple[int, str]] = None) -> Optional[str]:
    # A Chrome that exited (or crashed) leaves its DevToolsActivePort behind. One
    # written less than the 1 s mtime tolerance before this launch would pass the
    # not_before check and point at a dead port, so a file still exactly as it was
    # before the launch is never accepted (#300; the file is not deleted, this
    # driver deletes nothing).
    state = _devtools_port_state(user_data_dir)
    if state is None or state == stale or state[0] < int(not_before * 1e9):
        return None
    lines = state[1].splitlines()
    if len(lines) < 2 or not lines[0].strip().isdigit():
        return None
    return f"ws://127.0.0.1:{lines[0].strip()}{lines[1].strip()}"


class LaunchedChrome:
    """A Chrome process this driver started (and only that one: it is stopped
    by its own PID, never by name)."""

    def __init__(self, argv: List[str], user_data_dir: str, startup_timeout: float = 30.0):
        self.user_data_dir = user_data_dir
        started = time.time() - 1.0  # mtime granularity
        stale = _devtools_port_state(user_data_dir)
        self.proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL, start_new_session=True)
        deadline = time.monotonic() + startup_timeout
        self.ws_url = ""
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                _clear_own_stale_lock(user_data_dir, self.proc)
                raise ChromeLaunchError(
                    f"chrome write-back: Chrome exited with code {self.proc.returncode} before exposing "
                    f"DevTools (in a container, Chrome's sandbox may need {CHROME_ARGS_ENV}=--no-sandbox)"
                )
            ws = _read_devtools_port(user_data_dir, started, stale)
            if ws:
                check_loopback(ws)
                self.ws_url = ws
                return
            time.sleep(0.1)
        self.stop()
        raise ChromeLaunchError(f"chrome write-back: Chrome exposed no DevTools endpoint within {startup_timeout:.0f}s")

    def stop(self, conn: Optional[CDPConnection] = None, timeout: float = 15.0) -> None:
        try:
            self._shut_down(conn, timeout)
        finally:
            _clear_own_stale_lock(self.user_data_dir, self.proc)

    def _shut_down(self, conn: Optional[CDPConnection], timeout: float) -> None:
        if self.proc.poll() is not None:
            return
        if conn is not None:
            try:
                conn.send("Browser.close")  # graceful: lets the password store flush
            except CDPError:
                pass
        try:
            self.proc.wait(timeout)
            return
        except subprocess.TimeoutExpired:
            pass
        self.proc.terminate()
        try:
            self.proc.wait(5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(5)


# --- matching the saved login -------------------------------------------------

def _origin_of(url: str) -> str:
    p = urllib.parse.urlsplit(url)
    if not p.scheme or not p.hostname:
        return url.rstrip("/")
    default = {"http": 80, "https": 443}.get(p.scheme)
    port = p.port
    host = p.hostname
    netloc = host if port in (None, default) else f"{host}:{port}"
    return f"{p.scheme}://{netloc}"


def match_entry(entries: Sequence[dict], origin: str, username: str) -> List[dict]:
    """Entries of ``getSavedPasswordList()`` that are the saved login for
    (``origin``, ``username``). ``origin`` is the row's ``origin_url`` as Chrome
    stored it (it may carry a path). An exact ``url``/``signonRealm`` match wins;
    otherwise entries whose signon realm has the same scheme://host:port count."""
    mine = [e for e in entries if e.get("username") == username and not e.get("isPasskey")]
    exact = [e for e in mine
             if any(origin in (d.get("url"), d.get("signonRealm")) for d in e.get("domains") or [])]
    if exact:
        return exact
    want = _origin_of(origin)
    return [e for e in mine
            if any(_origin_of(d.get("signonRealm") or d.get("url") or "") == want for d in e.get("domains") or [])]


# --- delivery -----------------------------------------------------------------

def _scrub(text: str, value: str) -> str:
    if value and len(value) >= 3:
        text = text.replace(value, "[redacted]")
    return text


class _PasswordManagerPage:
    def __init__(self, conn: CDPConnection, ready_timeout: float = 15.0):
        self.conn = conn
        target = conn.send("Target.createTarget", {"url": PASSWORD_MANAGER_URL})["targetId"]
        self.session = conn.send("Target.attachToTarget", {"targetId": target, "flatten": True})["sessionId"]
        # Wait for the WebUI to load and bind chrome.passwordsPrivate. This is a
        # page-load wait; it never repeats the write.
        deadline = time.monotonic() + ready_timeout
        self.ready = False
        while time.monotonic() < deadline:
            r = conn.send("Runtime.evaluate", {
                "expression": "typeof chrome !== 'undefined' && !!chrome.passwordsPrivate",
                "returnByValue": True,
            }, self.session)
            if r.get("result", {}).get("value") is True:
                self.ready = True
                break
            time.sleep(0.1)
        if self.ready:
            g = conn.send("Runtime.evaluate", {"expression": "globalThis"}, self.session)
            self.global_id = g.get("result", {}).get("objectId", "")

    def call(self, fn: str, *args) -> object:
        r = self.conn.send("Runtime.callFunctionOn", {
            "functionDeclaration": fn,
            "objectId": self.global_id,
            "arguments": [{"value": a} for a in args],
            "awaitPromise": True,
            "returnByValue": True,
        }, self.session)
        if "exceptionDetails" in r:
            # exceptionDetails may describe the call's arguments; never read it.
            return None
        return r.get("result", {}).get("value")


def _preflight(user_data_dir) -> str:
    """Checks that need no value and launch nothing. Returns the real path."""
    real = refuse_default_user_data_dir(user_data_dir)
    if not os.path.isdir(real):
        raise WritebackError(f"chrome write-back: --user-data-dir {str(user_data_dir)!r} does not exist")
    if _profile_locked(real):
        lock = os.path.join(str(user_data_dir), "SingletonLock")
        owner = _lock_owner(real)
        if owner is None:
            why = "SingletonLock present, owner unreadable"
        elif owner[0] != socket.gethostname():
            why = f"SingletonLock names Chrome PID {owner[1]} on another host, {owner[0]!r}"
        elif _pid_alive(owner[1]):
            why = f"SingletonLock names Chrome PID {owner[1]}, which is running"
        else:
            raise ProfileInUse(
                f"chrome write-back: the test profile {str(user_data_dir)!r} has a stale SingletonLock: "
                f"it names Chrome PID {owner[1]} on this host, which is no longer running. Portunus "
                f"removes only locks left by a Chrome it launched itself; if you are sure no Chrome "
                f"uses this profile, remove {lock}"
            )
        raise ProfileInUse(
            f"chrome write-back: the test profile {str(user_data_dir)!r} is in use ({why}); close that "
            f"Chrome first. If none is running, Chrome crashed and left the lock behind: remove {lock}"
        )
    return real


def deliver_value(
    user_data_dir,
    origin: str,
    username: str,
    value: str,
    *,
    binary: str = "",
    headless: bool = True,
    password_store: str = "basic",
    extra_args: Sequence[str] = (),
    connect: Optional[Callable[[str], CDPConnection]] = None,
    launcher: Optional[Callable[[List[str], str], LaunchedChrome]] = None,
) -> DeliveryOutcome:
    """Set the saved password for (``origin``, ``username``) in the test profile
    at ``user_data_dir`` to ``value`` through Chrome's own password store.

    Raises DefaultProfileRefused / ProfileInUse / ChromeLaunchError before
    anything is launched or sent. Every later failure is an ``error:<code>``
    outcome. ``value`` is never returned, logged or put in an exception.
    ``connect`` and ``launcher`` are test seams.
    """
    real = _preflight(user_data_dir)
    if not value:
        return DeliveryOutcome(ERROR_EMPTY_VALUE, detail="the source reference resolved to an empty value")

    argv = chrome_argv(find_chrome_binary(binary), real, headless=headless,
                       password_store=password_store, extra_args=extra_args)
    chrome = (launcher or LaunchedChrome)(argv, real)
    conn: Optional[CDPConnection] = None
    try:
        try:
            conn = connect(chrome.ws_url) if connect else CDPConnection(chrome.ws_url)
            browser = conn.send("Browser.getVersion").get("product", "")
            page = _PasswordManagerPage(conn)
            if not page.ready:
                return DeliveryOutcome(ERROR_NO_PASSWORDS_API, browser=browser,
                                       detail="chrome.passwordsPrivate is not available on chrome://password-manager")
            entries = page.call(_LIST_FN)
            if not isinstance(entries, list):
                return DeliveryOutcome(ERROR_NO_PASSWORDS_API, browser=browser)
            matches = match_entry(entries, origin, username)
            if not matches:
                return DeliveryOutcome(ERROR_NO_SUCH_SAVED_LOGIN, browser=browser,
                                       detail=f"no saved login for {username!r} at {origin!r} in Chrome's store")
            if len(matches) > 1:
                return DeliveryOutcome(ERROR_AMBIGUOUS_SAVED_LOGIN, browser=browser,
                                       detail=f"{len(matches)} saved logins match {username!r} at {origin!r}")
            entry = matches[0]
            stored_in = str(entry.get("storedIn") or "")
            # The single write. No retry: whatever it returns is the outcome.
            reply = page.call(_WRITE_FN, entry["id"], value)
        except CDPError as exc:
            return DeliveryOutcome(ERROR_CDP, detail=_scrub(str(exc), value))
        if reply == "stored":
            return DeliveryOutcome(OUTCOME_STORED, stored_in=stored_in, browser=browser)
        if reply in _PAGE_REPLIES:
            return DeliveryOutcome(f"error:{reply}", stored_in=stored_in, browser=browser)
        return DeliveryOutcome(ERROR_UNEXPECTED_REPLY, stored_in=stored_in, browser=browser)
    finally:
        chrome.stop(conn)
        if conn is not None:
            conn.close()


def deliver(
    resolver,
    write_plan: WritePlan,
    user_data_dir,
    *,
    confirm: Optional[Callable[[WritePlan], bool]] = None,
    **driver_kwargs,
) -> DeliveryOutcome:
    """Deliver ``write_plan.source_ref``'s value into the test profile.

    ``confirm`` is the Portunus-side consent (operator Q5). It is asked before
    the value is resolved; a decline gives ``dismissed`` and nothing is
    resolved, launched or written, and it is not asked again. The value is
    resolved only at the resolver boundary and goes straight to Chrome.
    """
    if write_plan.driver != DRIVER_CDP_TEST_PROFILE:
        raise DefaultProfileRefused(
            f"chrome write-back: the plan names driver {write_plan.driver!r}, not "
            f"{DRIVER_CDP_TEST_PROFILE!r}: {write_plan.driver_note}"
        )
    _preflight(user_data_dir)
    if confirm is not None and not confirm(write_plan):
        return DeliveryOutcome(OUTCOME_DISMISSED, detail="declined at the Portunus confirm; nothing was written")

    def boundary(raw: str) -> DeliveryOutcome:
        return deliver_value(user_data_dir, write_plan.origin, write_plan.username, raw, **driver_kwargs)

    return resolver.resolve_call(f"{{{{secret:{write_plan.source_ref}}}}}", boundary)

