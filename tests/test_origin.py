"""What Portunus sees about the caller by itself (GH #345)."""
import os

import pytest

from portunus import origin
from portunus.origin import Process


def _detect(processes, env=None):
    return origin.detect(env or {}, pid=max(processes), read=processes.get)


def test_finds_the_agent_above_the_shell_and_its_folder():
    got = _detect({
        9: Process(8, "zsh", "/usr/bin/zsh", ("zsh", "-c", "portunus ... --token SECRET"), "/tmp"),
        8: Process(7, "claude", "/opt/claude.exe", ("claude", "--key", "SECRET"), "/code/auriga"),
        7: Process(1, "t3code", "/usr/bin/t3code", (), "/"),
    }, {"T3CODE_THREAD_ID": "thread-1"})
    assert got == {"program": "claude", "agent": "", "folder": "/code/auriga", "thread": "thread-1"}


def test_a_helper_and_the_agent_above_it_are_both_named():
    got = _detect({9: Process(8, "helper", "/usr/bin/helper", (), "/x"),
                   8: Process(1, "2.1.3", "/share/claude/versions/2.1.3", (), "/repo")})
    assert got["program"] == "helper"
    got = _detect({9: Process(8, "helper", "/usr/bin/helper", (), "/x"),
                   8: Process(1, "claude", "/share/claude/versions/2.1.3", (), "/repo")})
    assert (got["program"], got["agent"], got["folder"]) == ("helper", "claude", "/repo")


def test_an_interpreter_is_named_by_its_script_and_never_by_its_arguments(tmp_path):
    cli = tmp_path / "@openai" / "codex" / "bin" / "main.js"
    cli.parent.mkdir(parents=True)
    cli.write_text("")
    job = tmp_path / "job.js"
    job.write_text("")

    def name(*argv):
        return origin.program_name(Process(1, "node", "/usr/bin/node", argv, str(tmp_path)))

    assert name("node", "--no-warnings", str(cli), "--token", "SECRET") == "codex"
    assert name("node", "job.js", "SECRET") == "job"
    assert name("node", "-e", "SECRET") == "node"
    assert name("node", "SECRET") == "node"


def test_unknown_is_empty_and_nothing_raises(monkeypatch):
    def broken(pid):
        raise RuntimeError("no /proc here")

    assert origin.detect({}, pid=5, read=broken)["program"] == ""
    assert origin.detect({}, pid=5, read=lambda pid: None)["folder"] == os.getcwd()
    monkeypatch.setattr(os, "getcwd", lambda: (_ for _ in ()).throw(FileNotFoundError()))
    assert origin.detect({}, pid=5, read=lambda pid: None) == \
        {"program": "", "agent": "", "folder": "", "thread": ""}


@pytest.mark.parametrize("thread", ["a b", "x\nApproved", "<b>x</b>"])
def test_a_strange_thread_id_is_dropped(thread):
    assert origin.detect({"T3CODE_THREAD_ID": thread}, pid=0)["thread"] == ""


def test_control_characters_in_a_folder_name_are_removed():
    got = _detect({9: Process(1, "claude", "/bin/claude", (), "/code/‮evil\nWhy: fine")})
    assert got["folder"] == "/code/evil Why: fine"


def test_reads_a_real_process():
    assert origin.read_process(os.getpid()).parent == os.getppid()
