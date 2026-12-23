"""What Portunus can see for itself about who is asking (GH #345).

The requester's name comes from the caller. This module looks instead at the
processes above Portunus and reports the program that called it, the known agent
above that program, and the folder. All of it is a hint: a program can start
others under any name and in any folder. The T3 Code thread is only what the
caller's environment says. Anything it cannot read is "", and it never raises. Command lines may hold secrets, so only the program's name is
ever kept, never its arguments.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from dataclasses import dataclass
from typing import Callable, List, Mapping, Optional

from .plaintext import clean

THREAD_ENV = "T3CODE_THREAD_ID"
MAX_PARENTS = 16
AGENTS = frozenset((
    "claude", "codex", "gemini", "opencode", "cursor-agent", "aider", "copilot", "amp",
    "goose", "qwen", "grok", "crush", "multica",
))
_SHELLS = frozenset(("sh", "bash", "zsh", "fish", "dash", "ksh", "tcsh", "csh", "ash"))
# Programs that only pass a command on, so the one above them is the one that asked.
_WRAPPERS = frozenset(("portunus", "uv", "uvx", "env", "sudo", "timeout", "xargs", "nice", "nohup",
                       "setsid", "time", "npx", "npm", "make", "direnv", "tini"))
_RUNTIMES = re.compile(r"^(node|bun|deno|electron|ruby|perl|python[0-9.]*)$")
_VERSION = re.compile(r"^v?[0-9]+(\.[0-9]+)+")


@dataclass(frozen=True)
class Process:
    parent: int
    comm: str = ""
    exe: str = ""
    argv: tuple = ()
    cwd: str = ""


def _link(path: str) -> str:
    try:
        return os.readlink(path)
    except OSError:
        return ""


def read_process(pid: int) -> Optional[Process]:
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as fh:
            stat = fh.read()
        comm = stat[stat.index("(") + 1:stat.rindex(")")]
        parent = int(stat[stat.rindex(")") + 1:].split()[1])
    except (OSError, ValueError, IndexError):
        return _read_with_ps(pid) if sys.platform == "darwin" else None
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as fh:
            argv = tuple(p.decode("utf-8", "replace") for p in fh.read(65536).split(b"\0") if p)
    except OSError:
        argv = ()
    return Process(parent, comm, _link(f"/proc/{pid}/exe"), argv, _link(f"/proc/{pid}/cwd"))


def _read_with_ps(pid: int) -> Optional[Process]:
    try:
        out = subprocess.run(["/bin/ps", "-o", "ppid=,comm=", "-p", str(pid)], check=False,
                             capture_output=True, text=True, timeout=5).stdout.split(None, 1)
        return Process(int(out[0]), out[1].strip())
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        return None


def _base(path: str) -> str:
    name = path.removesuffix(" (deleted)").rstrip("/").rsplit("/", 1)[-1].lstrip("-")
    return name[:-4] if name.lower().endswith(".exe") else name


def _script_name(process: Process) -> str:
    """The script an interpreter runs, only when it really is a file."""
    for arg in process.argv[1:]:
        if arg.startswith("-"):
            if arg in ("-c", "-m", "-e", "-p", "--eval", "--print"):
                return ""
            continue
        path = os.path.join(process.cwd or "/", arg)
        if not os.path.isfile(path):
            return ""
        parts = [re.sub(r"\.(c|m)?js$|\.py$", "", p) for p in path.lower().split("/")[-4:]]
        known = [p.removesuffix("-code").removesuffix("-cli") for p in parts]
        return next((p for p in known if p in AGENTS), parts[-1])
    return ""


def program_name(process: Process) -> str:
    name = _base(process.exe)
    if not name or _VERSION.match(name):  # some CLIs install as .../versions/1.2.3
        name = _base(process.comm) or name
    if _RUNTIMES.match(name.lower()):
        name = _script_name(process) or name
    return name


def _tidy_folder(path: str) -> str:
    return clean(path, 160)


def detect(env: Optional[Mapping[str, str]] = None, pid: Optional[int] = None,
           read: Callable[[int], Optional[Process]] = read_process) -> dict:
    """{"program", "agent", "folder", "thread"}; each is "" when it is not known.
    `program` called Portunus. `agent` is the known agent above it, when that is
    another program; the folder is then the agent's."""
    env = os.environ if env is None else env
    out = {"program": "", "agent": "", "folder": "", "thread": ""}
    try:
        thread = clean(env.get(THREAD_ENV) or "", 80)
        out["thread"] = thread if re.fullmatch(r"[\w.:-]+", thread, re.ASCII) else ""
        chain: List[tuple] = []
        pid = os.getppid() if pid is None else pid
        for _ in range(MAX_PARENTS):
            process = read(pid) if pid > 1 else None
            if process is None:
                break
            name = program_name(process)
            if name.lower() not in _SHELLS | _WRAPPERS:
                chain.append((name, process))
            pid = process.parent
        if chain:
            out["program"] = clean(chain[0][0], 60)
            agent = next((c for c in chain if c[0].lower() in AGENTS), None)
            if agent and agent is not chain[0]:
                out["agent"] = clean(agent[0], 60)
            out["folder"] = _tidy_folder((agent or chain[0])[1].cwd)
        if not out["folder"]:
            out["folder"] = _tidy_folder(os.getcwd())
    except Exception:  # noqa: BLE001 -- describing a request must never stop it
        pass
    return out
