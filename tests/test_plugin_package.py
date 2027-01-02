"""The Claude Code and Codex plug-in under plugins/portunus/ (PANT-5022).

Checks the parts that can drift or break without a host installed: the
skills match the packaged ones, the versions agree, both marketplaces point
at the plug-in, the launcher finds or stands in for the portunus command,
and nothing in the plug-in carries owner names."""
import filecmp
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from portunus import agent_setup

REPO_ROOT = Path(__file__).resolve().parent.parent
PLUGIN = REPO_ROOT / "plugins" / "portunus"
HINT = PLUGIN / "install-hint.txt"

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="launcher is a POSIX shell script")


def _json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _pyproject_version() -> str:
    match = re.search(r'^version = "([^"]+)"', (REPO_ROOT / "pyproject.toml").read_text(), re.MULTILINE)
    assert match
    return match.group(1)


def test_plugin_skills_match_packaged_skills():
    plugin_skills = sorted(p.name for p in (PLUGIN / "skills").iterdir() if (p / "SKILL.md").is_file())
    assert plugin_skills == agent_setup.skill_names()
    for name in plugin_skills:
        assert filecmp.cmp(
            agent_setup.AGENT_SKILLS_DIR / name / "SKILL.md",
            PLUGIN / "skills" / name / "SKILL.md",
            shallow=False,
        ), f"{name} SKILL.md drifted between src/portunus/agent_skills and the plug-in"


def test_both_manifests_share_name_and_track_the_package_version():
    claude = _json(PLUGIN / ".claude-plugin" / "plugin.json")
    portable = _json(PLUGIN / "plugin.json")
    assert claude["name"] == portable["name"] == "portunus"
    # Hosts only update an installed copy when the version changes.
    assert claude["version"] == portable["version"] == _pyproject_version()


def test_marketplaces_list_the_plugin_by_the_same_name():
    claude = _json(REPO_ROOT / ".claude-plugin" / "marketplace.json")
    codex = _json(REPO_ROOT / ".agents" / "plugins" / "marketplace.json")
    assert claude["name"] == codex["name"]
    (c_entry,) = claude["plugins"]
    (x_entry,) = codex["plugins"]
    assert c_entry["name"] == x_entry["name"] == "portunus"
    assert (REPO_ROOT / c_entry["source"]).resolve() == PLUGIN
    assert (REPO_ROOT / x_entry["source"]["path"]).resolve() == PLUGIN
    assert {"installation", "authentication"} <= set(x_entry["policy"])


def test_mcp_configs_start_the_launcher():
    claude = _json(PLUGIN / ".mcp.json")["mcpServers"]["portunus"]
    portable = _json(PLUGIN / "mcp.json")["mcpServers"]["portunus"]
    assert claude["command"] == "${CLAUDE_PLUGIN_ROOT}/bin/portunus-mcp"
    # Agent Plugins spec: a bundled executable must be a ./ path, no placeholders.
    assert portable == {"type": "stdio", "command": "./bin/portunus-mcp", "args": []}
    for script in ("portunus-mcp", "portunus-check"):
        assert os.access(PLUGIN / "bin" / script, os.X_OK), f"bin/{script} must be executable"


def test_no_owner_names_outside_the_install_hint():
    """The repository address lives in install-hint.txt only, so the owner
    can change it in one place once the package scope is chosen."""
    banned = re.compile(r"dostal|@[a-z0-9.-]+\.[a-z]{2,}|\.lan\b|\bhive\b|dragon", re.IGNORECASE)
    for path in PLUGIN.rglob("*"):
        if path.is_dir() or path == HINT or path.parent.parent.name == "skills":
            continue
        assert not banned.search(path.read_text(encoding="utf-8")), f"owner-specific text in {path}"
    for path in (REPO_ROOT / ".claude-plugin" / "marketplace.json", REPO_ROOT / ".agents" / "plugins" / "marketplace.json"):
        assert not banned.search(path.read_text(encoding="utf-8")), f"owner-specific text in {path}"


def _bare_env(tmp_path: Path) -> dict:
    """An environment where portunus can't be found."""
    for fixed in ("/opt/homebrew/bin/portunus", "/usr/local/bin/portunus", "/usr/bin/portunus", "/bin/portunus"):
        if Path(fixed).exists():
            pytest.skip(f"{fixed} exists; the launcher would find it")
    return {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)}


@posix_only
def test_launcher_runs_portunus_mcp_when_found(tmp_path):
    fake = tmp_path / "portunus"
    fake.write_text('#!/bin/sh\necho "fake portunus $*"\n')
    fake.chmod(0o755)
    env = _bare_env(tmp_path) | {"PORTUNUS_BIN": str(fake)}
    out = subprocess.run(check=False, args=[str(PLUGIN / "bin" / "portunus-mcp")], env=env, capture_output=True, text=True, timeout=10)
    assert out.stdout.strip() == "fake portunus mcp"


@posix_only
def test_launcher_stands_in_with_install_help_when_missing(tmp_path):
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "portunus_install_help", "arguments": {}}},
    ]
    stdin = "".join(json.dumps(r) + "\n" for r in requests)
    # The stand-in needs python3 on PATH, but this interpreter's own folder
    # may hold portunus too, so link just the interpreter.
    pybin = tmp_path / "pybin"
    pybin.mkdir()
    (pybin / "python3").symlink_to(sys.executable)
    env = _bare_env(tmp_path)
    env["PATH"] = f"{pybin}:{env['PATH']}"
    out = subprocess.run(check=False, args=[str(PLUGIN / "bin" / "portunus-mcp")], input=stdin, env=env,
                         capture_output=True, text=True, timeout=10)
    replies = [json.loads(line) for line in out.stdout.splitlines()]
    assert [r["id"] for r in replies] == [1, 2, 3]  # the notification gets no reply
    assert replies[0]["result"]["protocolVersion"] == "2025-06-18"
    assert [t["name"] for t in replies[1]["result"]["tools"]] == ["portunus_install_help"]
    assert replies[2]["result"]["content"][0]["text"] == HINT.read_text(encoding="utf-8")


@posix_only
def test_session_hook_is_silent_when_found_and_explains_when_missing(tmp_path):
    fake = tmp_path / "portunus"
    fake.write_text("#!/bin/sh\n")
    fake.chmod(0o755)
    hook = str(PLUGIN / "bin" / "portunus-check")
    found = subprocess.run(check=False, args=[hook], env=_bare_env(tmp_path) | {"PORTUNUS_BIN": str(fake)},
                           capture_output=True, text=True, timeout=10)
    assert found.returncode == 0 and found.stdout == ""
    missing = subprocess.run(check=False, args=[hook], env=_bare_env(tmp_path / "empty"), capture_output=True, text=True, timeout=10)
    assert missing.returncode == 0
    payload = json.loads(missing.stdout)
    hint = HINT.read_text(encoding="utf-8")
    assert payload["systemMessage"] == hint
    assert payload["hookSpecificOutput"] == {"hookEventName": "SessionStart", "additionalContext": hint}
