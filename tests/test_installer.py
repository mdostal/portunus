"""Exercise the installer with an empty PATH and explicit fake system tools."""
from pathlib import Path
import subprocess

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/install.sh"


def executable(path, body):
    path.write_text("#!/bin/bash\n" + body + "\n")
    path.chmod(0o755)


@pytest.fixture
def system(tmp_path):
    commands = tmp_path / "commands"
    commands.mkdir()
    bins = tmp_path / "custom tool bin"
    bins.mkdir()
    env = {"PATH": str(commands), "HOME": str(tmp_path),
           "TOOL_BIN": str(bins), "CALLS": str(tmp_path / "calls")}
    executable(commands / "uname", "echo Linux")
    executable(commands / "id", "echo 0")
    return commands, bins, env


def run(system):
    return subprocess.run(["/bin/bash", str(SCRIPT)], env=system[2],
                          capture_output=True, text=True)


@pytest.mark.parametrize("uid,expected", [
    (0, "apt-get update && apt-get install -y pipx"),
    (1000, "sudo apt-get update && sudo apt-get install -y pipx"),
])
def test_debian_ubuntu_without_python_or_pip(system, uid, expected):
    commands, _, _ = system
    executable(commands / "apt-get", "exit 99")
    executable(commands / "id", f"echo {uid}")
    result = run(system)
    assert result.returncode == 1
    assert expected in result.stderr
    assert "No module named pip" not in result.stderr


@pytest.mark.parametrize("brew", [True, False])
def test_macos_without_tool_manager(system, brew):
    commands, _, _ = system
    executable(commands / "uname", "echo Darwin")
    if brew:
        executable(commands / "brew", "exit 99")
    result = run(system)
    assert result.returncode == 1
    assert ("brew install pipx" if brew else
            "curl -LsSf https://astral.sh/uv/install.sh | sh") in result.stderr


def manager(system, name, failure=False):
    commands, bins, _ = system
    executable(commands / name, '''
if [ "$1" = environment ] || [ "$2" = dir ]; then
    echo "$TOOL_BIN"
else
    printf '%s\\n' "$@" >> "$CALLS"
    exit ''' + ("17" if failure else "0") + "\nfi")
    executable(bins / "portunus", 'printf "%s\\n" "$*" >> "$CALLS"')


@pytest.mark.parametrize("tool", ["uv", "pipx"])
def test_install_local_wheel_custom_bin_and_setup(system, tool):
    commands, _, env = system
    manager(system, tool)
    if tool == "uv":
        executable(commands / "pipx", "exit 99")  # uv takes priority, no Python needed
    else:
        executable(commands / "python3", "exit 0")
    env["PORTUNUS_PACKAGE"] = "/local release/package.whl"
    result = run(system)
    assert result.returncode == 0, result.stderr
    calls = Path(env["CALLS"]).read_text()
    assert "/local release/package.whl\n" in calls
    assert "agent init\n" in calls
    assert "vault status\n" in calls
    assert "--python\n" in calls


def test_old_python_rejected_before_pipx(system):
    commands, _, env = system
    manager(system, "pipx")
    executable(commands / "python3", "exit 1")
    result = run(system)
    assert result.returncode == 1
    assert "Python >=3.10" in result.stderr
    assert "curl -LsSf https://astral.sh/uv/install.sh | sh" in result.stderr
    assert not Path(env["CALLS"]).exists()


def test_install_failure_does_not_run_setup(system):
    manager(system, "uv", failure=True)
    result = run(system)
    assert result.returncode == 17
    assert "agent init" not in Path(system[2]["CALLS"]).read_text()
