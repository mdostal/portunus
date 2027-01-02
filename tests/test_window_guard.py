"""The suite itself cannot open a real window (GH #345)."""
import os
import subprocess
import sys
import webbrowser

import pytest

import window_guard
from portunus import prompt


@pytest.mark.parametrize("program", sorted(window_guard.WINDOW_PROGRAMS))
def test_starting_a_window_program_is_blocked(program):
    for argv in ([program, "--title", "x"], [f"/usr/bin/{program}"]):
        with pytest.raises(window_guard.RealWindowBlocked):
            subprocess.run(argv, capture_output=True)
    with pytest.raises(window_guard.RealWindowBlocked):
        subprocess.Popen(f"{program} --title x", shell=True)


def test_a_dialog_is_blocked_even_with_a_display(monkeypatch):
    monkeypatch.setenv("DISPLAY", ":0")
    with pytest.raises(window_guard.RealWindowBlocked):
        prompt._ask_dialog("zenity", "text", "title", subprocess.run, 5, None)


def test_a_child_process_only_finds_stand_ins():
    code = "import shutil, subprocess; print(subprocess.run(['zenity', '--entry']).returncode)"
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert proc.stdout.strip() == "1"
    assert "blocked by the test suite" in proc.stderr


def test_no_display_and_no_browser():
    assert "DISPLAY" not in os.environ and "WAYLAND_DISPLAY" not in os.environ
    assert prompt.available_surfaces() == []  # on a Mac too, where DISPLAY means nothing
    with pytest.raises(window_guard.RealWindowBlocked):
        webbrowser.open("http://127.0.0.1/")


def test_opting_in_needs_the_mark_and_the_variable(pytester_run):
    test = "import pytest\n@pytest.mark.real_window\ndef test_it():\n    pass\n"
    assert "1 skipped" in pytester_run(test, {})
    assert "1 passed" in pytester_run(test, {window_guard.OPT_IN_ENV: "1"})


@pytest.fixture
def pytester_run():
    """Run one throwaway test file under this suite's own conftest."""
    from pathlib import Path

    def run(text, env):
        path = Path(__file__).with_name(f"test_zz_optin_{os.getpid()}.py")
        path.write_text(text)
        try:
            return subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                                   str(path)], capture_output=True, text=True,
                                  env={**os.environ, **env}).stdout
        finally:
            path.unlink()

    return run
