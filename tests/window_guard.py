"""No test may open a real window (GH #345).

The owner once got an "agent:alice asks to read card for x" window that a test
run had opened. This makes that impossible in three layers:

  1. DISPLAY and WAYLAND_DISPLAY are unset, and surface detection is told the
     host is Linux, so nothing picks a desktop dialog. macOS ignores DISPLAY,
     so without the second half a Mac picked osascript.
  2. In this process, starting a dialog tool, a terminal window or a browser
     raises RealWindowBlocked. The patch goes on when conftest is imported, so
     it also covers fixtures and code that ignores layer 1.
  3. Child processes find stand-ins first on PATH that only print an error.

A test that really wants a window says so with ``@pytest.mark.real_window``,
and is skipped unless PORTUNUS_TEST_REAL_WINDOWS=1 is set as well.
"""
import os
import shlex
import subprocess
import sys
import webbrowser
from pathlib import Path

OPT_IN_ENV = "PORTUNUS_TEST_REAL_WINDOWS"
WINDOW_PROGRAMS = frozenset({
    "kdialog", "zenity", "yad", "osascript", "notify-send", "xdg-open", "open", "gio",
    "konsole", "gnome-terminal", "xterm",
    "pinentry", "pinentry-qt", "pinentry-gnome3", "pinentry-gtk-2", "pinentry-mac",
})


class RealWindowBlocked(AssertionError):
    """A test tried to open a real window."""


allowed = False
_RealPopen = subprocess.Popen


def _program(args, kwargs) -> str:
    argv = args[0] if args else kwargs.get("args", "")
    if isinstance(argv, (str, bytes, os.PathLike)):
        text = os.fsdecode(argv)
        try:
            argv = shlex.split(text) if kwargs.get("shell") else [text]
        except ValueError:
            argv = [text]
    return os.path.basename(os.fsdecode(argv[0])) if argv else ""


class GuardedPopen(_RealPopen):
    def __init__(self, *args, **kwargs):
        program = _program(args, kwargs)
        if program in WINDOW_PROGRAMS and not allowed:
            raise RealWindowBlocked(
                f"a test tried to start {program}, which opens a real window. Pass a fake "
                "runner, or mark the test real_window.")
        super().__init__(*args, **kwargs)


class _HeadlessSys:
    """sys as seen by portunus.prompt: the same, except the platform is Linux."""
    platform = "linux"

    def __getattr__(self, name):
        return getattr(sys, name)


def _blocked_browser(url="", *_args, **_kwargs):
    raise RealWindowBlocked("a test tried to open a browser; monkeypatch webbrowser.open")


def install(stub_dir: Path) -> None:
    for name in ("DISPLAY", "WAYLAND_DISPLAY"):
        os.environ.pop(name, None)
    subprocess.Popen = GuardedPopen
    from portunus import prompt
    prompt.sys = _HeadlessSys()
    for name in ("open", "open_new", "open_new_tab"):
        setattr(webbrowser, name, _blocked_browser)
    stub_dir.mkdir(parents=True, exist_ok=True)
    for program in WINDOW_PROGRAMS:
        stub = stub_dir / program
        stub.write_text(f"#!/bin/sh\necho 'blocked by the test suite: {program}' >&2\nexit 1\n")
        stub.chmod(0o755)
    os.environ["PATH"] = f"{stub_dir}{os.pathsep}{os.environ.get('PATH', '')}"
