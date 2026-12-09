"""`portunus requests` -- list state=requested references and fulfill them
through the same out-of-band prompt path as `portunus prompt` (PANT-1431).

The value never enters the agent's context: `requests fill` routes the human
through `prompt`, lands the value in the vault, and promotes the reference to
state=enabled so it can resolve afterwards.
"""
import json
import subprocess

import pytest

from portunus import Registry
from portunus.audit import AuditChain
from portunus.cli import main
from portunus.broker import Broker, NotInjectable
from portunus import prompt as prompt_mod
from portunus.localvault import LocalEncryptedBackend

SECRET = " z3rni0-key-0xCAFE "


@pytest.fixture(autouse=True)
def _local_backend(monkeypatch):
    monkeypatch.delenv("PORTUNUS_BACKEND", raising=False)


def _requested(monkeypatch, asks=0):
    """A `state=requested` reference plus `asks` failed resolve attempts."""
    monkeypatch.delenv("PORTUNUS_BACKEND", raising=False)
    registry = Registry()
    registry.request("zernio-key", provider="zernio", project="social-engine-prod")
    audit = AuditChain()
    broker = Broker(registry, audit)
    for _ in range(asks):
        try:
            broker.check_injectable("zernio-key")
        except NotInjectable:
            pass
    return registry


class FakeRunner:
    def __init__(self, *answers):
        self.answers = list(answers)

    def __call__(self, argv, **kwargs):
        rc, out = self.answers.pop(0)
        return subprocess.CompletedProcess(argv, rc, stdout=out, stderr="")


def _use_surface(monkeypatch, runner=("kdialog",)):
    monkeypatch.setattr(prompt_mod.subprocess, "run", FakeRunner((0, SECRET + "\n")))
    monkeypatch.setattr(prompt_mod, "available_surfaces", lambda **kw: list(runner))


# --- list ---------------------------------------------------------------------

def test_requests_list_shows_requested_ref_and_ask_count(home, monkeypatch, capsys):
    _requested(monkeypatch, asks=2)
    rc = main(["requests", "list"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "zernio-key" in out
    assert "asked 2x" in out
    assert "requests fill zernio-key" in out


def test_requests_list_empty_when_none_requested(home, capsys):
    main(["requests", "list"])
    assert "no requested references" in capsys.readouterr().out


def test_requests_list_json(home, monkeypatch, capsys):
    _requested(monkeypatch, asks=1)
    rc = main(["requests", "list", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert data[0]["name"] == "zernio-key"
    assert data[0]["ask_count"] == 1


# --- fill ---------------------------------------------------------------------

def test_requests_fill_promotes_to_enabled_and_resolves(home, monkeypatch, capsys):
    _requested(monkeypatch)
    _use_surface(monkeypatch)

    rc = main(["requests", "fill", "zernio-key"])
    result = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert result["state"] == "enabled"
    assert result["stored"] is True

    ref = Registry().require("zernio-key")
    assert ref.state == "enabled"
    assert LocalEncryptedBackend().access("zernio-key") == SECRET


def test_requests_fill_keeps_metadata(home, monkeypatch, capsys):
    _requested(monkeypatch)
    _use_surface(monkeypatch)
    main(["requests", "fill", "zernio-key"])
    capsys.readouterr()
    ref = Registry().require("zernio-key")
    assert ref.provider == "zernio"
    assert ref.project == "social-engine-prod"


def test_requests_fill_unknown_ref_is_an_error(home, capsys):
    rc = main(["requests", "fill", "nope"])
    err = capsys.readouterr().err
    assert rc == 1
    assert "unknown reference" in err


def test_requests_fill_non_requested_ref_is_an_error(home, capsys):
    Registry().add("alive", "alive-sm")
    rc = main(["requests", "fill", "alive"])
    err = capsys.readouterr().err
    assert rc == 1
    assert "not requested" in err


# --- MCP ---------------------------------------------------------------------

def test_mcp_requests_lists_and_fills(home, monkeypatch):
    from portunus import mcp_server

    _requested(monkeypatch, asks=1)
    listed = mcp_server.portunus_requests()
    assert listed[0]["name"] == "zernio-key"
    assert listed[0]["ask_count"] == 1

    _use_surface(monkeypatch)
    result = mcp_server.portunus_requests_fill("zernio-key")
    assert result["state"] == "enabled"
    assert Registry().require("zernio-key").state == "enabled"


def test_mcp_requests_tools_are_registered():
    from portunus import mcp_server

    tool_names = {t.name for t in mcp_server.mcp._tool_manager.list_tools()}
    assert "portunus_requests" in tool_names
    assert "portunus_requests_fill" in tool_names