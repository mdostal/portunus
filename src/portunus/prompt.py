"""Out-of-band human secret entry -- `portunus prompt` / `portunus_prompt`.

An agent can TRIGGER this but never reads what the human types. The value
goes from a human-facing input surface (a desktop password dialog, a fresh
terminal window running a masked prompt, or pinentry) straight into the
local vault inside this process. The only thing handed back to the caller
is metadata: ``{"name", "state", "stored": True}``, ``{"cancelled": True}``
or ``{"error": ...}`` -- never the value, its length, or a hash of it.

That's the difference from `portunus drop --stdin` / `portunus_drop`, where
the value has to pass through the agent's own context first, and from
interactive `portunus drop`, which needs a real TTY that an agent's tool
channel doesn't have.

Surfaces, in auto-selection order:

  * macOS: ``osascript`` hidden-answer dialog, then Terminal.app
  * Linux (only with a DISPLAY / WAYLAND_DISPLAY): ``kdialog --password``,
    ``zenity --entry --hide-text``, a GUI ``pinentry``, then a terminal
    window (konsole / gnome-terminal / xterm)
  * ``ui`` (explicit only): registers a state=requested placeholder and
    opens the dashboard's ``?fulfill=<name>`` deep link. Asynchronous -- the
    human finishes in the browser, so this returns ``pending`` rather than
    ``stored``.
  * ``t3`` (explicit, or chosen by ``auto`` inside a T3 Code thread): the
    secret card T3 Code shows in the thread. Portunus cannot raise that card
    itself -- only the agent can call T3's ``request_secret`` tool -- so
    this surface is a two-step handoff. Step one returns a ``pending``
    handoff naming the card tool and its arguments and stores nothing. The
    card writes what the human typed to a private 0600 file and gives the
    agent the path, not the value. Step two (``value_file=<path>``) reads
    that file here, stores the value and deletes the file.

Inside a T3 Code thread (``T3CODE_THREAD_ID`` is set) ``auto`` picks ``t3``:
those threads are often driven from another machine, where a dialog on the
server's desktop is out of reach. ``PORTUNUS_PROMPT_SURFACE=<surface>``
overrides what ``auto`` picks; an explicit surface wins over both.

MCP form elicitation is deliberately not a surface: most clients route
elicitation responses through the model, which is exactly what this
command exists to avoid.
"""
from __future__ import annotations

import getpass
import html
import json
import os
import select
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field, replace
from typing import Callable, Dict, List, Optional

from . import card as card_mod
from . import totp as totp_mod
from .localvault import written_backend_kind
from .registry import IdentityLocked
from urllib.parse import unquote

DIALOG_SURFACES = ("osascript", "kdialog", "zenity", "pinentry")
TERMINAL_SURFACES = ("terminal-app", "konsole", "gnome-terminal", "xterm")
# Not a local dialog, so it stays out of the two tuples above and out of
# available_surfaces(): the T3 Code secret card, completed in two calls.
T3_SURFACE = "t3"
SURFACES = DIALOG_SURFACES + TERMINAL_SURFACES + ("ui", T3_SURFACE)

# T3 Code exports this to every agent process it starts; the Portunus MCP
# server and CLI inherit it from the agent.
T3_THREAD_ENV = "T3CODE_THREAD_ID"
# Overrides what surface="auto" picks. Any name in SURFACES.
SURFACE_ENV = "PORTUNUS_PROMPT_SURFACE"
T3_CARD_TOOL = "mcp__t3-code__request_secret"
T3_LABEL_MAX = 80
# Upper bound for a card's value file. A secret is a line of text or a key
# file, not a blob.
VALUE_FILE_MAX_BYTES = 64 * 1024
_VALUE_FILE_PLACEHOLDER = "<file path returned by the card>"

# GUI pinentry flavours only: a curses pinentry needs a TTY we don't have.
_PINENTRY_BINARIES = ("pinentry-qt", "pinentry-gnome3", "pinentry-gtk-2", "pinentry-mac")

DEFAULT_TIMEOUT = 300


class PromptError(RuntimeError):
    """The prompt could not be shown or its answer was unusable. The
    message never contains the value."""


class PromptCancelled(Exception):
    """The human dismissed the prompt (or it timed out)."""

    def __init__(self, reason: str = "cancelled"):
        super().__init__(reason)
        self.reason = reason


@dataclass
class PromptRequest:
    name: str
    sm_name: str
    scope: str = ""
    kind: str = "password"
    org: str = ""
    provider: str = ""
    project: str = ""
    env: str = ""
    tags: Dict[str, str] = field(default_factory=dict)
    description: str = ""
    purpose: str = ""
    group: str = ""
    repo: str = ""
    enable: bool = False
    gate: bool = False
    confirm: bool = False
    secret_type: str = ""  # "" | "totp" | "recovery_code" (PANT-1404)

    @property
    def title(self) -> str:
        if self.secret_type == totp_mod.SECRET_TYPE_TOTP:
            return "Portunus: enter a 2FA (TOTP) setup key"
        if self.secret_type == totp_mod.SECRET_TYPE_RECOVERY_CODE:
            return "Portunus: enter a 2FA recovery code"
        return "Portunus: enter a secret"

    @property
    def context_lines(self) -> List[str]:
        """Purpose and group, when set, as the human sees them (GH #251)."""
        lines = []
        if self.purpose:
            lines.append(f"Purpose: {self.purpose}")
        if self.group:
            lines.append(f"Group: {self.group}")
        return lines

    @property
    def text(self) -> str:
        where = "/".join(p for p in (self.org, self.project, self.env) if p)
        detail = f" ({self.provider})" if self.provider else ""
        lines = [f"An agent asked you to store '{self.name}'{detail} in Portunus."]
        if where:
            lines.append(f"Scope: {where}")
        if self.description:
            lines.append(self.description)
        lines.extend(self.context_lines)
        if self.secret_type == totp_mod.SECRET_TYPE_TOTP:
            lines.append("Paste the otpauth:// URI or the base32 setup key. Agents will only "
                         "ever get the current 6-digit code, never this key.")
        lines.append("The agent will only learn whether it was stored, never the value.")
        return "\n".join(lines)

    @property
    def is_card(self) -> bool:
        return self.kind == card_mod.KIND

    @property
    def card_text(self) -> str:
        detail = f" ({self.provider})" if self.provider else ""
        lines = [f"An agent asked you to store the payment card '{self.name}'{detail} in Portunus."]
        if self.description:
            lines.append(self.description)
        lines.extend(self.context_lines)
        lines.append("The agent will only see the card's brand and last four digits.")
        return "\n".join(lines)


# --- surface detection ------------------------------------------------------

def _has_gui(env: Dict[str, str], platform: str) -> bool:
    if platform == "darwin":
        return True
    return bool(env.get("DISPLAY") or env.get("WAYLAND_DISPLAY"))


def _pinentry_binary(which: Callable[[str], Optional[str]]) -> Optional[str]:
    for binary in _PINENTRY_BINARIES:
        if which(binary):
            return binary
    return None


def available_surfaces(
    env: Optional[Dict[str, str]] = None,
    platform: Optional[str] = None,
    which: Optional[Callable[[str], Optional[str]]] = None,
) -> List[str]:
    """Synchronous surfaces usable right now, in preference order. `ui` is
    never listed: it's asynchronous and only used when asked for by name."""
    which = which or shutil.which
    env = dict(os.environ) if env is None else env
    platform = platform or sys.platform
    if not _has_gui(env, platform):
        return []
    found: List[str] = []
    if platform == "darwin":
        if which("osascript"):
            found += ["osascript", "terminal-app"]
        return found
    for binary in ("kdialog", "zenity"):
        if which(binary):
            found.append(binary)
    if _pinentry_binary(which):
        found.append("pinentry")
    for binary in ("konsole", "gnome-terminal", "xterm"):
        if which(binary):
            found.append(binary)
    return found


# --- dialog surfaces --------------------------------------------------------

def _strip_one_newline(raw: str) -> str:
    """Dialog tools terminate their answer with one newline. Remove exactly
    that and nothing else -- a password may legitimately start or end with
    whitespace."""
    if raw.endswith("\r\n"):
        return raw[:-2]
    if raw.endswith("\n"):
        return raw[:-1]
    return raw


def _applescript_quote(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _literal(surface: str, text: str) -> str:
    """`text` written so the tool shows exactly that. The words may come from
    an agent, so nothing in them may turn into markup (GH #345)."""
    if surface == "kdialog":
        # Its password window always reads the text as rich text, and kdialog
        # itself unescapes backslashes.
        lines = html.escape(text, quote=False).replace("\\", "\\\\").split("\n")
        return "<qt>" + "<br>".join(
            "&nbsp;" * (len(line) - len(line.lstrip(" "))) + line.lstrip(" ")
            for line in lines) + "</qt>"
    if surface == "zenity":
        # --entry: backslash escapes, and an underscore marks a shortcut key.
        return text.replace("\\", "\\\\").replace("_", "__")
    if surface == "zenity-forms":
        # --forms: backslash escapes, and the text is Pango markup.
        return html.escape(text, quote=False).replace("\\", "\\\\")
    return text


def _dialog_argv(surface: str, title: str, text: str, hidden: bool = True,
                 ok: str = "", cancel: str = "") -> List[str]:
    """`hidden=False` is only for card fields that are not secret on their
    own (expiry, name, postal code), so the human can see what they type.
    `ok` and `cancel` name the buttons where the tool can: kdialog ignores its
    label options for this kind of window, so they are not passed there."""
    text = _literal(surface, text)
    if surface == "kdialog":
        return ["kdialog", "--title", title, "--password" if hidden else "--inputbox", text]
    if surface == "zenity":
        return ["zenity", "--entry", *(["--hide-text"] if hidden else []),
                "--title", title, "--text", text,
                *(["--ok-label", ok] if ok else []), *(["--cancel-label", cancel] if cancel else [])]
    if surface == "osascript":
        script = (
            f"display dialog {_applescript_quote(text)} default answer \"\" "
            f"{'with hidden answer ' if hidden else ''}with title {_applescript_quote(title)}"
        )
        if ok and cancel:
            script += (f" buttons {{{_applescript_quote(cancel)}, {_applescript_quote(ok)}}}"
                       f" default button 2 cancel button 1")
        return ["osascript", "-e", script, "-e", "text returned of result"]
    raise PromptError(f"not a dialog surface: {surface}")


def _pinentry_escape(text: str) -> str:
    return text.replace("%", "%25").replace("\n", "%0A").replace("\r", "%0D")


def _ask_pinentry(binary: str, title: str, text: str, prompt: str, runner, timeout: int,
                  ok: str = "", cancel: str = "") -> str:
    script = "".join(
        f"{line}\n" for line in (
            f"SETTITLE {_pinentry_escape(title)}",
            f"SETDESC {_pinentry_escape(text)}",
            f"SETPROMPT {_pinentry_escape(prompt)}",
            *([f"SETOK {_pinentry_escape(ok)}"] if ok else []),
            *([f"SETCANCEL {_pinentry_escape(cancel)}"] if cancel else []),
            "GETPIN",
            "BYE",
        )
    )
    try:
        proc = runner([binary], input=script, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise PromptCancelled("timeout")
    except OSError as exc:
        raise PromptError(f"could not start {binary}: {exc.strerror}")
    value = None
    for line in proc.stdout.splitlines():
        if line.startswith("D "):
            value = unquote(line[2:])
        elif line.startswith("ERR"):
            raise PromptCancelled()
    if value is None:
        # GETPIN with an empty entry answers OK with no D line.
        return ""
    return value


def _ask_dialog(surface: str, text: str, title: str, runner, timeout: int, which,
                hidden: bool = True, ok: str = "", cancel: str = "") -> str:
    if surface == "pinentry":
        binary = _pinentry_binary(which)
        if not binary:
            raise PromptError("no GUI pinentry found")
        return _ask_pinentry(binary, title, text, "Code:" if ok else "Secret:", runner, timeout,
                             ok, cancel)
    try:
        proc = runner(
            _dialog_argv(surface, title, text, hidden, ok, cancel),
            capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        raise PromptCancelled("timeout")
    except OSError as exc:
        raise PromptError(f"could not start {surface}: {exc.strerror}")
    if proc.returncode != 0:
        # kdialog/zenity exit 1 on Cancel; osascript exits 1 with error -128.
        raise PromptCancelled()
    return _strip_one_newline(proc.stdout)


def read_from_dialog(surface: str, req: PromptRequest, runner=None,
                     timeout: int = DEFAULT_TIMEOUT, which=None) -> str:
    runner = runner or subprocess.run
    which = which or shutil.which
    value = _ask_dialog(surface, req.text, req.title, runner, timeout, which)
    if req.confirm:
        again = _ask_dialog(surface, "Enter the same value again to confirm.",
                            req.title, runner, timeout, which)
        if again != value:
            raise PromptError("values did not match, nothing stored")
    return value


# --- terminal surfaces ------------------------------------------------------

def _terminal_argv(surface: str, inner: List[str]) -> List[str]:
    # Every variant must BLOCK until the window closes, so the parent knows
    # when to give up waiting on the pipe.
    if surface == "konsole":
        return ["konsole", "--nofork", "-e", *inner]
    if surface == "gnome-terminal":
        return ["gnome-terminal", "--wait", "--", *inner]
    if surface == "xterm":
        return ["xterm", "-e", *inner]
    if surface == "terminal-app":
        command = " ".join(_shell_quote(a) for a in inner) + "; exit"
        script = (
            'tell application "Terminal"\n'
            "  activate\n"
            f"  set t to do script {_applescript_quote(command)}\n"
            "  repeat while busy of t\n    delay 0.5\n  end repeat\n"
            "end tell"
        )
        return ["osascript", "-e", script]
    raise PromptError(f"not a terminal surface: {surface}")


def _shell_quote(arg: str) -> str:
    return "'" + arg.replace("'", "'\"'\"'") + "'"


def _tty_card_fields() -> dict:
    """Card mode of tty_entry: one field at a time, each checked as it is
    entered and asked again (up to three tries) when it fails."""
    fields: Dict[str, str] = {}
    steps = card_mod.fields_in_order()
    for i, fld in enumerate(steps, 1):
        print(card_mod.field_prompt(fld, i, len(steps)))
        for attempt in range(3):
            raw = (getpass.getpass(f"{fld.label}: ") if fld.hidden
                   else input(f"{fld.label}: ")).strip()
            if not raw and not fld.required:
                break
            problem = card_mod.check_field(fld.key, raw, fields)
            if problem is None:
                fields[fld.key] = raw
                break
            print(f"  {problem}")
        else:
            return {"error": f"{fld.label}: {problem}; nothing stored"}
    return {"fields": fields}


def tty_entry(fifo_path: str, banner: str, card: bool = False) -> int:
    """Runs INSIDE the spawned terminal window. Masked prompt, twice (no
    visual feedback otherwise), then one JSON line down the FIFO to the
    waiting parent. Prints nothing about the value. `card` asks for the
    fields of a payment card instead (see portunus/card.py)."""
    print(banner)
    print()
    message: dict
    if card:
        try:
            message = _tty_card_fields()
        except (EOFError, KeyboardInterrupt):
            message = {"cancelled": True}
        with open(fifo_path, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(message) + "\n")
        del message
        return 0
    try:
        value = getpass.getpass("value: ")
        confirm = getpass.getpass("value (confirm): ")
        if value != confirm:
            print("values did not match, nothing stored")
            message = {"error": "values did not match, nothing stored"}
        else:
            message = {"value": value}
    except (EOFError, KeyboardInterrupt):
        message = {"cancelled": True}
    with open(fifo_path, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(message) + "\n")
    del message
    return 0


def read_from_terminal(surface: str, req: PromptRequest, popen=None,
                       timeout: int = DEFAULT_TIMEOUT, card: bool = False):
    """The value travels child -> parent over a FIFO inside a private 0700
    directory: never argv, never env, never a regular file on disk.
    Returns the value, or with `card` the dict of raw card fields."""
    popen = popen or subprocess.Popen
    workdir = tempfile.mkdtemp(prefix="portunus-prompt-")
    fifo = os.path.join(workdir, "answer")
    proc = None
    fd = None
    try:
        os.mkfifo(fifo, 0o600)
        inner = [sys.executable, "-m", "portunus", "_tty-entry", fifo, "--banner",
                 req.card_text if card else req.text]
        if card:
            inner.append("--card")
        try:
            proc = popen(_terminal_argv(surface, inner),
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError as exc:
            raise PromptError(f"could not start {surface}: {exc.strerror}")
        fd = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
        buf = b""
        deadline = time.monotonic() + timeout
        exited_at: Optional[float] = None
        while b"\n" not in buf:
            if time.monotonic() > deadline:
                raise PromptCancelled("timeout")
            ready, _, _ = select.select([fd], [], [], 0.2)
            chunk = os.read(fd, 65536) if ready else b""
            if chunk:
                buf += chunk
                continue
            # No writer yet looks the same as EOF on a FIFO; only treat it
            # as "closed without answering" once the window itself is gone
            # (with a short grace period for the last write to land).
            if proc.poll() is not None:
                exited_at = exited_at or time.monotonic()
                if time.monotonic() - exited_at > 1.0:
                    raise PromptCancelled()
            time.sleep(0.1)
        line = buf.split(b"\n", 1)[0]
        del buf
        try:
            message = json.loads(line.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise PromptError("unreadable answer from the terminal prompt")
        if message.get("cancelled"):
            raise PromptCancelled()
        if "error" in message:
            raise PromptError(str(message["error"]))
        if card:
            fields = message.get("fields")
            if not isinstance(fields, dict):
                raise PromptError("unreadable answer from the terminal prompt")
            return {str(k): str(v) for k, v in fields.items()}
        return str(message.get("value", ""))
    finally:
        if fd is not None:
            os.close(fd)
        if proc is not None and proc.poll() is None:
            proc.terminate()
        try:
            os.unlink(fifo)
        except OSError:
            pass
        try:
            os.rmdir(workdir)
        except OSError:
            pass


# --- orchestration ----------------------------------------------------------

def read_secret(req: PromptRequest, surface: str = "auto", *, runner=None,
                popen=None, which=None, env=None, platform=None,
                timeout: int = DEFAULT_TIMEOUT):
    """Return (surface_used, value). Raises PromptCancelled/PromptError."""
    if surface == "auto":
        options = available_surfaces(env=env, platform=platform, which=which)
        if not options:
            raise PromptError(
                "no human-facing input surface available (no desktop session, or none of "
                "kdialog/zenity/pinentry/osascript/a terminal emulator is installed) -- "
                "ask the human to run `portunus drop <name> <sm_name>` at their own terminal, "
                "or use --surface ui"
            )
        surface = options[0]
    if surface in DIALOG_SURFACES:
        return surface, read_from_dialog(surface, req, runner=runner, timeout=timeout, which=which)
    if surface in TERMINAL_SURFACES:
        return surface, read_from_terminal(surface, req, popen=popen, timeout=timeout)
    raise PromptError(f"unknown surface: {surface}")


def choose_surface(surface: str = "auto", env: Optional[Dict[str, str]] = None) -> str:
    """Settle what ``auto`` means before any surface is opened. An explicit
    surface is returned untouched. Otherwise ``PORTUNUS_PROMPT_SURFACE``
    wins if set, then the T3 Code card inside a T3 Code thread, and failing
    both the answer stays ``auto`` (first available desktop surface)."""
    if surface != "auto":
        return surface
    env = os.environ if env is None else env
    override = (env.get(SURFACE_ENV) or "").strip()
    if override:
        if override not in SURFACES:
            raise PromptError(
                f"{SURFACE_ENV} is set to an unknown surface (want one of: {', '.join(SURFACES)})"
            )
        return override
    if env.get(T3_THREAD_ENV):
        return T3_SURFACE
    return "auto"


# --- t3 surface (T3 Code secret card) ---------------------------------------

def _one_line(text: str, limit: int) -> str:
    flat = " ".join(text.split())
    return flat if len(flat) <= limit else flat[: limit - 3].rstrip() + "..."


def _request_arguments(req: PromptRequest) -> dict:
    """The metadata the caller passed, as `portunus_prompt` arguments, so the
    completing call registers the reference the same way. Defaults are left
    out."""
    args: dict = {"name": req.name, "sm_name": req.sm_name,
                  "value_file": _VALUE_FILE_PLACEHOLDER}
    for key in ("provider", "project", "org", "env", "scope", "description",
                "purpose", "group", "repo"):
        if getattr(req, key):
            args[key] = getattr(req, key)
    if req.kind != "password":
        args["kind"] = req.kind
    if req.secret_type:
        args["secret_type"] = req.secret_type
    if req.tags:
        args["tags"] = dict(req.tags)
    if req.enable:
        args["enable"] = True
    if req.gate:
        args["gate"] = True
    return args


def _request_cli(req: PromptRequest) -> List[str]:
    argv = ["portunus", "prompt", req.name, req.sm_name,
            "--value-file", _VALUE_FILE_PLACEHOLDER]
    for key in ("provider", "project", "org", "env", "scope", "description",
                "purpose", "group", "repo"):
        if getattr(req, key):
            argv += [f"--{key}", getattr(req, key)]
    if req.kind != "password":
        argv += ["--kind", req.kind]
    if req.secret_type:
        argv += ["--type", req.secret_type.replace("_", "-")]
    if req.tags:
        argv += ["--tags", ",".join(f"{k}={v}" for k, v in req.tags.items())]
    if req.enable:
        argv.append("--enable")
    if req.gate:
        argv.append("--gate")
    return argv


def _t3_context(req: PromptRequest) -> str:
    """Purpose and group as sentences that lead a card's reason, so the human
    sees name, description (the label), purpose and group in the card."""
    parts = [f"{line}." if not line.endswith(".") else line for line in req.context_lines]
    return " ".join(_one_line(p, 200) for p in parts) + (" " if parts else "")


def t3_handoff(req: PromptRequest, cli: bool = False) -> dict:
    """Step one of the t3 surface: tell the agent which card to raise and
    how to finish. Pure -- touches neither the registry, the vault nor the
    audit log."""
    reason = _t3_context(req) + (f"The value is stored in your Portunus vault as "
                                 f"'{req.name}' and the agent never sees it.")
    if req.gate:
        reason += " Each use will need your approval."
    then: dict = {"tool": "portunus_prompt", "arguments": _request_arguments(req)}
    if cli:
        then["cli"] = _request_cli(req)
    return {
        "stored": False, "pending": True, "surface": T3_SURFACE, "name": req.name,
        "card": {
            "tool": T3_CARD_TOOL,
            "arguments": {
                "label": _one_line(req.description or req.name, T3_LABEL_MAX) or req.name,
                "reason": reason,
                "delivery": "file",
            },
        },
        "then": then,
        "note": "Call the card tool, then call portunus_prompt again with value_file set "
                "to the path it returned. Do not read, print or copy that file.",
    }


def _value_file_problem(st: os.stat_result) -> str:
    """Why a file with this stat result is not acceptable as a card's value
    file ("" when it is)."""
    if stat.S_ISLNK(st.st_mode):
        return "value_file is a symlink"
    if not stat.S_ISREG(st.st_mode):
        return "value_file is not a regular file"
    if st.st_uid != os.getuid():
        return "value_file is not owned by the current user"
    if st.st_mode & 0o077:
        return "value_file is readable by group or others (want mode 0600)"
    if st.st_size == 0:
        return "value_file is empty; nothing stored"
    if st.st_size > VALUE_FILE_MAX_BYTES:
        return f"value_file is larger than {VALUE_FILE_MAX_BYTES // 1024} KiB"
    return ""


def read_value_file(path: str) -> str:
    """Read the value a T3 Code card saved. Raises PromptError (never with
    the value in it) unless `path` is an absolute path to a private regular
    file of ours: not a symlink, owned by this uid, no group/other bits,
    between 1 byte and 64 KiB. Never deletes or modifies the file."""
    if not path or not os.path.isabs(path):
        raise PromptError("value_file must be an absolute path")
    try:
        before = os.lstat(path)
    except FileNotFoundError:
        raise PromptError("value_file does not exist")
    except OSError as exc:
        raise PromptError(f"cannot inspect value_file: {exc.strerror}")
    problem = _value_file_problem(before)
    if problem:
        raise PromptError(problem)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as exc:
        raise PromptError(f"cannot open value_file: {exc.strerror}")
    try:
        # Re-check what was actually opened: the path could have been
        # swapped between lstat() and open().
        opened = os.fstat(fd)
        problem = _value_file_problem(opened)
        if not problem and (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            problem = "value_file changed while it was being opened"
        if problem:
            raise PromptError(problem)
        raw = b""
        while len(raw) <= VALUE_FILE_MAX_BYTES:
            chunk = os.read(fd, VALUE_FILE_MAX_BYTES + 1 - len(raw))
            if not chunk:
                break
            raw += chunk
    finally:
        os.close(fd)
    if len(raw) > VALUE_FILE_MAX_BYTES:
        raise PromptError(f"value_file is larger than {VALUE_FILE_MAX_BYTES // 1024} KiB")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise PromptError("value_file is not UTF-8 text")
    finally:
        del raw


def complete_from_file(req: PromptRequest, registry, broker, backend, value_file: str) -> dict:
    """Step two of the t3 surface: store what the card saved, then delete
    the card's file.

    The file is deleted only once the value is in the vault. Every earlier
    failure (an unsafe file, an empty value, a store that raises) leaves it
    where it is and says so, so the human does not have to type the value
    again."""
    try:
        value = _strip_one_newline(read_value_file(value_file))
    except PromptError as exc:
        return {"error": str(exc)}
    if not value:
        return {"error": "empty secret value; nothing stored"}

    existed = req.name in registry
    progress: List[str] = []
    try:
        result = _store_value(req, registry, broker, backend, value, T3_SURFACE,
                              progress=progress)
    except Exception as exc:  # noqa: BLE001 -- must decide the file's fate on any failure
        if not progress:
            # Nothing reached the vault. Undo a registry entry this call
            # created, and leave the file for a retry.
            if not existed and req.name in registry:
                try:
                    registry.remove(req.name)
                except Exception:  # noqa: BLE001
                    pass
            return {"error": f"could not store the value ({type(exc).__name__}); nothing stored. "
                             "The card's file was left in place: fix the problem and call "
                             "again with the same value_file, or delete the file"}
        # The value is in the vault but a later step (audit, gate, enable)
        # failed. The file has done its job, so it still goes.
        result = {"name": req.name, "stored": True, "surface": T3_SURFACE,
                  "warning": f"the value was stored but finishing up failed ({type(exc).__name__}); "
                             f"check `portunus status {shlex.quote(req.name)}`"}
    finally:
        del value
    if result.get("error"):
        # Rejected before anything was stored (e.g. not a valid TOTP key):
        # same rule as any failure, the file stays for a retry.
        return result

    try:
        os.unlink(value_file)
        result["file_removed"] = True
    except OSError:
        result["file_removed"] = False
        note = f"could not delete the card's file; delete it yourself without reading it: {value_file}"
        result["warning"] = f"{result['warning']}; {note}" if "warning" in result else note
    return result


def _store_value(req: PromptRequest, registry, broker, backend, value: str, used: str,
                 progress: Optional[List[str]] = None) -> dict:
    """Register the reference and store `value`: the one place a prompted
    value enters the vault, whichever surface it came from. Appends
    "stored" to `progress` the moment the vault has the value. Returns
    metadata only.

    Re-prompting an existing gated reference keeps its gate: a new value
    is not a reason to drop the approval requirement (GH #251). Only
    `portunus gate --off` removes a gate."""
    try:
        value, extra = prepare_typed_value(req.secret_type, value)
    except totp_mod.TotpError as exc:
        broker.audit.append("prompt", req.sm_name, "rejected:invalid-totp")
        return {"error": f"{exc}; nothing stored"}
    prior = registry.get(req.name)
    keep_gate = prior is not None and prior.approval == "required"
    ref = registry.add(
        req.name, req.sm_name, scope=req.scope, kind=req.kind, state="dropped",
        approval="required" if keep_gate else "",
        org=req.org, provider=req.provider, project=req.project, env=req.env,
        tags=req.tags, description=req.description, purpose=req.purpose,
        group=req.group, repo=req.repo,
        backend=written_backend_kind(backend), secret_type=req.secret_type,
    )
    backend.store(ref.sm_name, value)
    del value
    if progress is not None:
        progress.append("stored")
    broker.audit.append("drop", ref.sm_name, f"stored:prompt:{used}")
    if (req.gate or req.secret_type == totp_mod.SECRET_TYPE_RECOVERY_CODE) and not keep_gate:
        broker.gate(ref.name, on=True)
    if req.enable:
        ref = registry.set_state(ref.name, "enabled")
    ref = registry.require(ref.name)
    out = {"name": ref.name, "state": ref.state, "stored": True,
           "gated": ref.approval == "required", "surface": used,
           "backend": ref.backend}
    if req.secret_type:
        out["secret_type"] = req.secret_type
        out.update(extra)
    _note_undescribed(out, ref)
    return out


def _note_undescribed(out: dict, ref) -> None:
    """PANT-3856: an entry stored without a description or purpose is one
    the next agent won't find by search, so it asks the owner again. Say
    so, with the fix. Metadata only."""
    from . import describe

    if not describe.needs_attention(ref):
        return
    info = describe.report(ref)
    out["describe"] = {
        "missing": info["missing"], "suggested_tags": info["suggested_tags"],
        "fix": info["fix"],
        "note": "Agents find stored secrets by searching name, description, purpose and "
                "tags. Ask the human for what is missing (never for the value) and run "
                "the fix, or suggest it with portunus_suggest_metadata.",
    }


# --- card kind (GH #251) ----------------------------------------------------
#
# A card is asked for as fields. zenity can show them all in one form; every
# other desktop surface asks one field at a time, checking each as it is
# entered and asking again (up to CARD_ATTEMPTS times) when it fails. The
# finished card is checked as a whole (Luhn, expiry not in the past, CVC
# length) before anything is stored.

CARD_ATTEMPTS = 3
_FORM_SEPARATOR = "\x1e"  # ASCII record separator: nobody types it into a card


def _card_form_argv(title: str, text: str) -> List[str]:
    argv = ["zenity", "--forms", "--title", title, "--text", _literal("zenity-forms", text),
            "--separator", _FORM_SEPARATOR]
    for fld in card_mod.FIELDS:
        label = fld.label if fld.required else f"{fld.label} (optional)"
        argv += ["--add-password" if fld.hidden else "--add-entry", label]
    return argv


def _read_card_form(req: PromptRequest, runner, timeout: int, today=None) -> "card_mod.Card":
    """zenity: every field in one window. A card that fails a check reopens
    the form with the reason, up to CARD_ATTEMPTS times."""
    text = req.card_text
    for _ in range(CARD_ATTEMPTS):
        try:
            proc = runner(_card_form_argv(req.title, text), capture_output=True,
                          text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise PromptCancelled("timeout")
        except OSError as exc:
            raise PromptError(f"could not start zenity: {exc.strerror}")
        if proc.returncode != 0:
            raise PromptCancelled()
        parts = _strip_one_newline(proc.stdout).split(_FORM_SEPARATOR)
        fields = {fld.key: (parts[i] if i < len(parts) else "")
                  for i, fld in enumerate(card_mod.FIELDS)}
        del parts
        try:
            return card_mod.from_fields(fields, today)
        except card_mod.CardError as exc:
            problem = str(exc)
            text = f"{req.card_text}\n\nNot saved: {problem}. Please check and try again."
        finally:
            del fields
    raise PromptError(f"{problem}; nothing stored")


def _read_card_guided(surface: str, req: PromptRequest, runner, timeout: int, which,
                      today=None) -> "card_mod.Card":
    """One dialog per field. Number and CVC are masked; expiry, name and
    postal code are shown so the human can see what they typed."""
    fields: Dict[str, str] = {}
    steps = card_mod.fields_in_order()
    try:
        for i, fld in enumerate(steps, 1):
            text = f"{req.card_text}\n\n{card_mod.field_prompt(fld, i, len(steps))}"
            for _ in range(CARD_ATTEMPTS):
                raw = _ask_dialog(surface, text, req.title, runner, timeout, which,
                                  hidden=fld.hidden).strip()
                if not raw and not fld.required:
                    break
                problem = card_mod.check_field(fld.key, raw, fields, today)
                if problem is None:
                    fields[fld.key] = raw
                    break
                text = (f"{req.card_text}\n\n{card_mod.field_prompt(fld, i, len(steps))}"
                        f"\n\nNot accepted: {problem}.")
            else:
                raise PromptError(f"{fld.label}: {problem}; nothing stored")
        try:
            return card_mod.from_fields(fields, today)
        except card_mod.CardError as exc:
            raise PromptError(f"{exc}; nothing stored")
    finally:
        fields.clear()


def read_card(req: PromptRequest, surface: str = "auto", *, runner=None, popen=None,
              which=None, env=None, platform=None, timeout: int = DEFAULT_TIMEOUT,
              today=None):
    """Return (surface_used, Card). Raises PromptCancelled/PromptError."""
    runner = runner or subprocess.run
    which = which or shutil.which
    if surface == "auto":
        options = available_surfaces(env=env, platform=platform, which=which)
        if not options:
            raise PromptError(
                "no human-facing input surface available for a card -- use --surface t3 "
                "inside T3 Code, or ask the human to run `portunus prompt <name> <sm_name> "
                "--kind card` at their own desktop"
            )
        surface = options[0]
    if surface == "zenity":
        return surface, _read_card_form(req, runner, timeout, today)
    if surface in DIALOG_SURFACES:
        return surface, _read_card_guided(surface, req, runner, timeout, which, today)
    if surface in TERMINAL_SURFACES:
        fields = read_from_terminal(surface, req, popen=popen, timeout=timeout, card=True)
        try:
            return surface, card_mod.from_fields(fields, today)
        except card_mod.CardError as exc:
            raise PromptError(f"{exc}; nothing stored")
        finally:
            fields.clear()
    raise PromptError(f"unknown surface: {surface}")


def _store_card(req: PromptRequest, registry, broker, backend, card, used: str,
                progress: Optional[List[str]] = None) -> dict:
    """Store a checked card as ONE reference; keep only brand + last four
    outside the vault."""
    result = _store_value(req, registry, broker, backend, card.to_value(), used,
                          progress=progress)
    meta = card.meta()
    registry.set_card(req.name, meta)
    result["kind"] = card_mod.KIND
    result["card"] = card_mod.display(meta)
    return result


def t3_card_handoff(req: PromptRequest, cli: bool = False) -> dict:
    """Step one of a t3 card: one T3 Code secret card per field (a T3 card
    holds one value), then one completing call with every file."""
    base = _one_line(req.description or req.name, T3_LABEL_MAX - 30) or req.name
    reason = _t3_context(req) + (f"Stored in your Portunus vault as the card '{req.name}'. "
              "The agent only ever sees its brand and last four digits.")
    if req.gate:
        reason += " Each use will need your approval."
    cards = []
    for fld in card_mod.FIELDS:
        label = f"{base}: {fld.label}" + ("" if fld.required else " (optional)")
        cards.append({
            "field": fld.key, "required": fld.required,
            "tool": T3_CARD_TOOL,
            "arguments": {"label": _one_line(label, T3_LABEL_MAX),
                          "reason": f"{reason} {fld.hint[0].upper()}{fld.hint[1:]}.",
                          "delivery": "file"},
        })
    arguments = _request_arguments(req)
    arguments.pop("value_file", None)
    arguments["kind"] = card_mod.KIND
    arguments["value_files"] = {fld.key: _VALUE_FILE_PLACEHOLDER for fld in card_mod.FIELDS}
    then: dict = {"tool": "portunus_prompt", "arguments": arguments}
    if cli:
        argv = _request_cli(req)
        at = argv.index("--value-file")
        del argv[at:at + 2]
        for fld in card_mod.FIELDS:
            argv += ["--value-file", f"{fld.key}={_VALUE_FILE_PLACEHOLDER}"]
        then["cli"] = argv
    return {
        "stored": False, "pending": True, "surface": T3_SURFACE, "name": req.name,
        "kind": card_mod.KIND, "cards": cards, "then": then,
        "note": "Call the card tool once per field, in order. The optional fields may be "
                "skipped (leave them out of value_files). Then call portunus_prompt once "
                "with value_files mapping each field to the path its card returned. Do not "
                "read, print or copy those files.",
    }


def _remove_files(paths: List[str]) -> List[str]:
    """Delete card files; return the ones that could not be deleted."""
    left = []
    for path in paths:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        except OSError:
            left.append(path)
    return left


def complete_card_from_files(req: PromptRequest, registry, broker, backend,
                             value_files: Dict[str, str], today=None) -> dict:
    """Step two of a t3 card. `value_files` maps a field (number, expiry,
    cvc, name, postal) to the file its card saved, or has the single key
    "card" for one file holding every field (JSON or `field: value` lines).

    A card that fails a check is NOT stored and its files are deleted: the
    human has to type it again anyway, and a rejected card number should not
    sit on disk. A file that cannot be read safely is left alone."""
    if not value_files:
        return {"error": "value_files is empty"}
    unknown = sorted(set(value_files) - set(card_mod.FIELD_KEYS) - {"card"})
    if unknown:
        return {"error": f"unknown card field(s) in value_files: {', '.join(unknown)} "
                         f"(want {', '.join(card_mod.FIELD_KEYS)}, or card for one file)"}
    if "card" in value_files and len(value_files) > 1:
        return {"error": "value_files has `card` (one file for every field) and separate "
                         "fields; pass one or the other"}
    paths = [p for p in value_files.values() if p]
    fields: Dict[str, str] = {}
    try:
        for key, path in value_files.items():
            if not path:
                continue
            try:
                text = _strip_one_newline(read_value_file(path)).strip()
            except PromptError as exc:
                return {"error": f"{key}: {exc}"}
            if key == "card":
                try:
                    fields.update(card_mod.parse_single(text))
                except card_mod.CardError as exc:
                    left = _remove_files(paths)
                    return {"error": f"{exc}; nothing stored", "files_removed": not left}
            else:
                fields[key] = text
            del text
        try:
            card = card_mod.from_fields(fields, today)
        except card_mod.CardError as exc:
            left = _remove_files(paths)
            out = {"error": f"{exc}; nothing stored. The card's files were deleted: ask the "
                            "human to enter the card again", "files_removed": not left}
            if left:
                out["warning"] = ("could not delete these files; delete them without reading "
                                  "them: " + ", ".join(left))
            return out
    finally:
        fields.clear()

    existed = req.name in registry
    progress: List[str] = []
    try:
        result = _store_card(req, registry, broker, backend, card, T3_SURFACE,
                             progress=progress)
    except Exception as exc:  # noqa: BLE001
        if not progress:
            if not existed and req.name in registry:
                try:
                    registry.remove(req.name)
                except Exception:  # noqa: BLE001
                    pass
            return {"error": f"could not store the card ({type(exc).__name__}); nothing "
                             "stored. The card's files were left in place: fix the problem "
                             "and call again with the same value_files, or delete the files"}
        result = {"name": req.name, "stored": True, "surface": T3_SURFACE,
                  "kind": card_mod.KIND,
                  "warning": f"the card was stored but finishing up failed "
                             f"({type(exc).__name__}); check `portunus status {shlex.quote(req.name)}`"}
    finally:
        del card
    left = _remove_files(paths)
    result["file_removed"] = not left
    if left:
        note = ("could not delete these files; delete them without reading them: "
                + ", ".join(left))
        result["warning"] = f"{result['warning']}; {note}" if "warning" in result else note
    return result


def _run_card_prompt(req, registry, broker, backend, surface, value_file, value_files,
                     cli, env, kwargs) -> dict:
    if value_file and not value_files:
        value_files = {"card": value_file}
    if value_files:
        if surface not in ("auto", T3_SURFACE):
            return {"error": f"value_files completes a t3 prompt and cannot be combined "
                             f"with surface={surface}"}
        return complete_card_from_files(req, registry, broker, backend, value_files,
                                        today=kwargs.get("today"))
    try:
        surface = choose_surface(surface, env)
    except PromptError as exc:
        return {"error": str(exc)}
    if surface == T3_SURFACE:
        return t3_card_handoff(req, cli=cli)
    if surface == "ui":
        return {"error": "the ui surface cannot take a card yet -- use --surface t3, a "
                         "desktop dialog or a terminal window"}
    try:
        used, card = read_card(req, surface, env=env, **kwargs)
    except PromptCancelled as exc:
        broker.audit.append("prompt", req.sm_name, f"cancelled:{exc.reason}")
        out = {"cancelled": True}
        if exc.reason != "cancelled":
            out["reason"] = exc.reason
        return out
    except PromptError as exc:
        return {"error": str(exc)}
    try:
        return _store_card(req, registry, broker, backend, card, used)
    finally:
        del card



def run_prompt(req: PromptRequest, registry, broker, backend, surface: str = "auto",
               open_ui: Optional[Callable[[str], dict]] = None, value_file: str = "",
               cli: bool = False, env=None, value_files: Optional[Dict[str, str]] = None,
               **kwargs) -> dict:
    """Prompt the human, store the answer, return metadata only.

    Every return path is a plain dict with no value in it:
    ``{"name", "state", "stored": True, "surface"}``, ``{"cancelled": True}``,
    ``{"name", "state": "requested", "stored": False, "pending": True, ...}``
    (ui surface), ``{"stored": False, "pending": True, "surface": "t3",
    "card", "then", ...}`` (t3 surface, first call) or ``{"error": ...}``.

    `value_file` completes a t3 prompt: the path a T3 Code card returned.
    `cli` adds the equivalent `portunus prompt` argv to a t3 handoff.
    `value_files` completes a t3 card (``--kind card``): field -> path.
    """
    if not hasattr(backend, "store"):
        return {
            "error": "prompt requires the local-encrypted backend "
            "(unset PORTUNUS_BACKEND or set it to unset/local)"
        }
    # An agent may ask for a new value of a gated reference, but not change what
    # the owner is shown about it. Say so before a person types (GH #345).
    prior = registry.get(req.name)
    if registry.held_for_owner(req.name):
        if req.kind == "password":      # the default, so not a statement about the kind
            req = replace(req, kind=prior.kind)
    try:
        registry.check_agent_change(
            req.name, sm_name=req.sm_name, kind=req.kind, org=req.org, provider=req.provider,
            project=req.project, env=req.env, tags=req.tags, description=req.description,
            purpose=req.purpose, secret_type=req.secret_type, account=req.tags.get("account"),
            backend=written_backend_kind(backend))
    except IdentityLocked as exc:
        return {"error": f"{exc} Nothing was asked."}
    # Refuse a tag collision BEFORE asking the human for anything (#246).
    clash = registry.identical_tags(
        req.name, org=req.org, provider=req.provider, project=req.project,
        env=req.env, repo=req.repo, tags=req.tags,
    )
    if clash:
        return {"error": f"{req.name!r} would have exactly the same tags as "
                         f"{', '.join(clash)} -- add a distinguishing tag; nothing was asked"}
    if req.secret_type not in totp_mod.SECRET_TYPES:
        return {"error": f"unknown secret_type {req.secret_type!r} "
                         f"(want one of {', '.join(t for t in totp_mod.SECRET_TYPES if t)})"}
    if req.secret_type and req.is_card:
        return {"error": "--kind card cannot be combined with --type "
                         f"{req.secret_type.replace('_', '-')}; a card is its own kind"}
    if surface == "ui" and req.secret_type:
        return {"error": f"the ui surface cannot store a {req.secret_type} secret yet -- "
                         "use a desktop dialog or terminal surface"}
    if req.is_card:
        return _run_card_prompt(req, registry, broker, backend, surface, value_file,
                                value_files, cli, env, kwargs)
    if value_files:
        return {"error": "value_files is only for --kind card; use value_file"}
    if value_file:
        if surface not in ("auto", T3_SURFACE):
            return {"error": f"value_file completes a t3 prompt and cannot be combined "
                             f"with surface={surface}"}
        return complete_from_file(req, registry, broker, backend, value_file)
    try:
        surface = choose_surface(surface, env)
    except PromptError as exc:
        return {"error": str(exc)}
    if surface == T3_SURFACE:
        return t3_handoff(req, cli=cli)
    if surface == "ui":
        if open_ui is None:
            return {"error": "the ui surface is not available from here"}
        try:
            ref = registry.request(
                req.name, req.sm_name, org=req.org, provider=req.provider,
                project=req.project, env=req.env, tags=req.tags,
            )
        except IdentityLocked as exc:
            return {"error": str(exc)}
        broker.audit.append("prompt", ref.sm_name or ref.name, "requested:ui")
        opened = open_ui(ref.name)
        if "error" in opened:
            return opened
        return {"name": ref.name, "state": ref.state, "stored": False, "pending": True,
                "surface": "ui", **opened}

    try:
        used, value = read_secret(req, surface, env=env, **kwargs)
    except PromptCancelled as exc:
        broker.audit.append("prompt", req.sm_name, f"cancelled:{exc.reason}")
        out = {"cancelled": True}
        if exc.reason != "cancelled":
            out["reason"] = exc.reason
        return out
    except PromptError as exc:
        return {"error": str(exc)}
    if not value:
        return {"error": "empty secret value; nothing stored"}
    return _store_value(req, registry, broker, backend, value, used)


def prepare_typed_value(secret_type: str, value: str):
    """Validate/canonicalize a value for its secret_type before it is stored.
    Returns (value_to_store, non_secret_metadata). A totp value becomes the
    canonical otpauth URI; the metadata is issuer/account/algorithm/digits/
    period only -- never the seed. Raises totp.TotpError (seed-free message)."""
    if secret_type == totp_mod.SECRET_TYPE_TOTP:
        uri = totp_mod.normalize(value)
        return uri, totp_mod.describe(uri)
    if secret_type == totp_mod.SECRET_TYPE_RECOVERY_CODE:
        return value.strip(), {}
    return value, {}
