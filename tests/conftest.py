"""Shared fixtures — every test gets an isolated PORTUNUS_HOME so nothing
touches the real state directory or GCP."""
import atexit
import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

import window_guard

# Before any test module is imported: this suite never opens a real window.
_stub_dir = Path(tempfile.mkdtemp(prefix="portunus-no-windows-"))
atexit.register(shutil.rmtree, _stub_dir, ignore_errors=True)
window_guard.install(_stub_dir)


def pytest_configure(config):
    config.addinivalue_line(
        "markers", "real_window: opens a real window; skipped unless "
                   f"{window_guard.OPT_IN_ENV}=1")


@pytest.fixture(autouse=True)
def _no_real_windows(request, monkeypatch):
    """Off unless the test is marked real_window AND the variable is set."""
    if request.node.get_closest_marker("real_window") is None:
        return
    if os.environ.get(window_guard.OPT_IN_ENV) != "1":
        pytest.skip(f"opens a real window; set {window_guard.OPT_IN_ENV}=1 to run it")
    monkeypatch.setattr(window_guard, "allowed", True)
    from portunus import prompt
    monkeypatch.setattr(prompt, "sys", sys)


@pytest.fixture(autouse=True)
def _isolated_portunus_home(tmp_path_factory, monkeypatch):
    """Autouse: no test can ever read or write the real ~/.portunus, even
    one that forgets to request `home`. Tests that need the path request
    `home`, which overrides this with their own tmp_path."""
    monkeypatch.setenv("PORTUNUS_HOME", str(tmp_path_factory.mktemp("portunus-home")))
    monkeypatch.delenv("DOSTAL_SECRETS_HOME", raising=False)
    # The suite may itself be run by an agent inside a T3 Code thread, where
    # `portunus prompt` picks the T3 Code card instead of a desktop dialog.
    # Tests that want that set these themselves.
    for name in ("T3CODE_THREAD_ID", "PORTUNUS_PROMPT_SURFACE", "PORTUNUS_T3_PARENTS",
                 "PORTUNUS_UI_URL", "PORTUNUS_UI_PORT"):
        monkeypatch.delenv(name, raising=False)
    # ...and its agent markers would make `portunus approve` refuse (GH #251).
    # Tests that exercise the refusal set one themselves.
    for name in ("DOSTAL_AGENT", "PORTUNUS_AGENT", "AI_AGENT", "CLAUDECODE",
                 "CLAUDE_CODE_ENTRYPOINT", "CODEX_THREAD_ID", "CODEX_CI", "MULTICA_AGENT_ID", "MULTICA_AGENT_NAME"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def _no_dashboard(monkeypatch):
    """A dashboard may be running on this machine. Tests never ask it."""
    from portunus import request_view

    monkeypatch.setattr(request_view, "dashboard_answers", lambda base, request_id, secret: False)


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("PORTUNUS_HOME", str(tmp_path))
    monkeypatch.delenv("DOSTAL_SECRETS_HOME", raising=False)
    monkeypatch.setenv("USER", "tester")
    monkeypatch.delenv("DOSTAL_AGENT", raising=False)
    monkeypatch.delenv("DOSTAL_TASK", raising=False)
    # paths.home() reads the env each call, so no module reload needed.
    return tmp_path


@pytest.fixture
def stack(home):
    """A wired registry + audit + broker + resolver over a MockBackend."""
    from portunus import Registry, AuditChain, Broker, Resolver, MockBackend

    registry = Registry()
    audit = AuditChain()
    broker = Broker(registry, audit)
    backend = MockBackend()
    resolver = Resolver(registry, backend, broker)
    return {
        "registry": registry, "audit": audit, "broker": broker,
        "backend": backend, "resolver": resolver,
    }


@pytest.fixture
def gcloud_on_path(monkeypatch):
    """Make the `shutil.which("gcloud")` guards (discover, backend, cli) see a
    gcloud binary, for tests that stub the gcloud subprocess itself. Other
    lookups fall through to the real `which`."""
    real_which = shutil.which

    def which(cmd, *args, **kwargs):
        if cmd == "gcloud":
            return "/bin/gcloud"
        return real_which(cmd, *args, **kwargs)

    monkeypatch.setattr(shutil, "which", which)
    return "/bin/gcloud"

