"""Portunus as a git credential helper -- for plain git, Gas Town and Gas City.

git asks a credential helper for a username and password whenever an https
remote wants one. This module answers from the Portunus vault, so a token
for a private repository never has to sit in a file, an environment
variable, ``~/.git-credentials`` or a URL.

Three ways in, one code path:

  * Plain git (and Gas Town, which runs plain git with the user's own git
    config)::

        git config --global credential.https://github.com.helper '!portunus git-credential'
        git config --global credential.https://github.com.useHttpPath true

  * Gas City, for every host at once -- its last-resort command layer::

        export GC_GIT_CREDENTIAL_COMMAND='portunus git-credential get'

  * Gas City, one rule at a time (``credentials.toml`` ``helper`` pointer,
    whose stdout is taken as the token)::

        gc import credential add github.com/acme --helper 'portunus git-credential token github.com/acme'

Nothing is served until a human binds a remote to a reference::

    portunus git-credential bind github.com/acme gh-acme-token

``bind`` refuses to run inside an agent (the approval module's agent
markers): a binding decides which host receives the token.

This is the second code path in Portunus that writes a value to stdout
(the first is ``t3 op``). It is fenced in the same way:

  1. Off by default. Only remotes listed in ``git-credentials.json`` (0600,
     in the Portunus home, written by ``bind``) are answered; anything else
     gets git's "no answer" -- empty stdout, exit 0 -- so git moves on.
  2. https only. A bound remote asked for over plain http is refused, so
     the token never crosses the network in clear.
  3. Never to a terminal. If stdout is a TTY the helper refuses.
  4. Only for git. Past any shells in between, the nearest ancestor process
     must be git itself (``git``, ``git-remote-https``), Gas City (``gc``)
     or Gas Town (``gt``), or a name in ``PORTUNUS_GIT_PARENTS``, and never
     an agent CLI or an interpreter. An agent that types
     ``portunus git-credential get`` in its own shell is refused.
  5. Every read goes through ``Resolver`` and so through
     ``Broker.check_injectable``: lifecycle state, the approval gate and role
     policy apply exactly as for ``portunus resolve``. Nothing is cached.
  6. A value that would break the git-credential wire (a newline or NUL
     inside it) is refused rather than written.
  7. Every refusal exits 1 with a one-line reason on stderr, nothing on
     stdout, and a ``git_credential_read`` audit entry (``denied:<reason>``).
     Every value written is audited as ``git_credential_read`` / ``ok``.
     Neither the request nor the value is ever logged.

``store`` and ``erase`` read the request and do nothing: Portunus is where
the token already lives, so git has nothing to save and nothing to forget.

Guard rail 4 raises the bar; it is not a security boundary. Any process
that can run git as this user can ask git for the credential
(``git credential fill``). The control that holds against that is the
approval gate: a gated reference (``portunus gate <name>``) is unreadable
here, as everywhere, until a human runs ``portunus approve``.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from .atomicio import atomic_write
from .audit import AuditChain
from .backend import BackendError
from .broker import ApprovalRequired, NotAuthorized, NotInjectable
from .paths import home, home_path
from .request_view import command
from .resolver import UnknownReference
from .t3 import _basename, inspect_parent

BINDINGS_FILE = "git-credentials.json"
DEFAULT_USERNAME = "x-access-token"
PARENTS_ENV = "PORTUNUS_GIT_PARENTS"
AUDIT_ACTION = "git_credential_read"
CONFIG_ACTION = "git_credential_config_changed"

# Management verbs. Every other first argument is a git-credential operation
# (git calls "<helper> get|store|erase" and may add more one day).
MANAGE_VERBS = ("bind", "unbind", "list", "status")
TOKEN_VERB = "token"

MAX_REQUEST_BYTES = 64 * 1024
MAX_ANCESTORS = 8

DEFAULT_PARENTS = ("git", "git-remote-https", "git-remote-http", "gc", "gt")
SHELLS = ("sh", "bash", "zsh", "fish", "dash", "ksh")
AGENT_CLIS = ("claude", "codex", "node", "electron", "bun", "deno")

_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$|^\[[0-9a-f:.]+\]$")
_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._~-]+$")
_USERNAME_RE = re.compile(r"^[A-Za-z0-9._@+-]{1,128}$")


class BadMatch(ValueError):
    """Not a usable remote pattern. The message never repeats the input: a
    mistyped call could have put a token there."""


class BadRequest(ValueError):
    """The bytes on stdin are not a git-credential request."""


# --- remote patterns --------------------------------------------------------

def _strip_port(host: str) -> str:
    if host.startswith("["):
        end = host.find("]")
        return host[: end + 1] if end != -1 else host
    if host.count(":") == 1:
        return host.split(":", 1)[0]
    return host


def _normalize_path(path: str) -> str:
    segments = [s for s in (path or "").strip("/").split("/") if s]
    if segments and segments[-1] == "*":
        segments.pop()
    if segments and segments[-1].lower().endswith(".git"):
        segments[-1] = segments[-1][:-4]
    return "/".join(s.lower() for s in segments if s)


def normalize_match(raw: str) -> str:
    """`host` or `host/path-prefix`, lowercased, without scheme, port, a
    trailing slash, `/*` or `.git`. Accepts an https URL for convenience.
    Raises BadMatch for plain http, embedded credentials, or anything that is
    not a host name."""
    text = (raw or "").strip()
    lowered = text.lower()
    if lowered.startswith("http://"):
        raise BadMatch("plain http is not served; a token must not cross the network in clear")
    if lowered.startswith("https://"):
        text = text[len("https://"):]
    elif "://" in text:
        raise BadMatch("only https remotes can be bound")
    host, _, path = text.partition("/")
    if "@" in host:
        raise BadMatch("a remote pattern must not carry a user or token; give host/path only")
    host = _strip_port(host.lower())
    if not host or not _HOST_RE.match(host):
        raise BadMatch("not a host name (want host or host/path-prefix, e.g. github.com/acme)")
    path = _normalize_path(path)
    if path and not all(_SEGMENT_RE.match(s) for s in path.split("/")):
        raise BadMatch("the path part may hold letters, digits, '.', '_', '~' and '-'")
    return f"{host}/{path}" if path else host


def _split(match: str) -> Tuple[str, str]:
    host, _, path = match.partition("/")
    return host, path


def _path_covers(prefix: str, path: str) -> bool:
    return not prefix or path == prefix or path.startswith(prefix + "/")


# --- bindings ---------------------------------------------------------------

@dataclass
class Binding:
    match: str
    reference: str
    username: str = DEFAULT_USERNAME

    def to_dict(self) -> dict:
        return {"match": self.match, "reference": self.reference, "username": self.username}


def bindings_path() -> Path:
    return home_path() / BINDINGS_FILE


def load_bindings() -> List[Binding]:
    """Read-only: never creates the Portunus home. A missing or unreadable
    file means nothing is bound."""
    try:
        raw = json.loads(bindings_path().read_text() or "{}")
    except (OSError, ValueError):
        return []
    out: List[Binding] = []
    for item in raw.get("bindings", []) if isinstance(raw, dict) else []:
        if not isinstance(item, dict):
            continue
        try:
            match = normalize_match(str(item.get("match", "")))
        except BadMatch:
            continue
        reference = item.get("reference")
        username = item.get("username") or DEFAULT_USERNAME
        if isinstance(reference, str) and reference and isinstance(username, str):
            out.append(Binding(match, reference, username))
    return out


def _save(bindings: Iterable[Binding]) -> None:
    payload = {"bindings": [b.to_dict() for b in sorted(bindings, key=lambda b: b.match)]}
    atomic_write(home() / BINDINGS_FILE, json.dumps(payload, indent=2) + "\n", mode=0o600)


def bind(match: str, reference: str, username: str = "") -> Binding:
    """Answer git for `match` with the value of `reference`. Replaces an
    earlier binding for the same pattern."""
    normalized = normalize_match(match)
    username = (username or DEFAULT_USERNAME).strip()
    if not _USERNAME_RE.match(username):
        raise BadMatch("the username may hold letters, digits, '.', '_', '@', '+' and '-'")
    binding = Binding(normalized, reference, username)
    rest = [b for b in load_bindings() if b.match != normalized]
    _save(rest + [binding])
    return binding


def unbind(match: str) -> bool:
    normalized = normalize_match(match)
    current = load_bindings()
    rest = [b for b in current if b.match != normalized]
    if len(rest) == len(current):
        return False
    _save(rest)
    return True


def find_binding(bindings: Sequence[Binding], host: str, path: str = "") -> Optional[Binding]:
    """The binding for a request: same host (port ignored, case-insensitive)
    and the longest path prefix that covers the request path on "/"
    boundaries. None when nothing covers it."""
    host = _strip_port((host or "").lower())
    path = _normalize_path(path)
    best: Optional[Binding] = None
    best_len = -1
    for binding in bindings:
        b_host, b_path = _split(binding.match)
        if b_host != host or not _path_covers(b_path, path):
            continue
        if len(b_path) > best_len:
            best, best_len = binding, len(b_path)
    return best


# --- the git-credential wire ------------------------------------------------

@dataclass
class Request:
    protocol: str = ""
    host: str = ""
    path: str = ""
    username: str = ""


def read_request(stream) -> Request:
    """Parse key=value lines up to a blank line or EOF. Unknown keys are
    ignored, as the protocol requires. Reads the whole request even when it
    will be ignored, so git never writes into a closed pipe."""
    raw = stream.read(MAX_REQUEST_BYTES + 1)
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", "replace")
    if len(raw) > MAX_REQUEST_BYTES:
        raise BadRequest("the request is larger than 64 KiB")
    req = Request()
    for line in raw.split("\n"):
        line = line.rstrip("\r")
        if not line:
            break
        key, sep, value = line.partition("=")
        if not sep:
            raise BadRequest("a request line has no '='")
        if key in ("protocol", "host", "path", "username"):
            setattr(req, key, value)
    return req


def _drain(stream) -> None:
    try:
        stream.read()
    except Exception:  # noqa: BLE001 -- best effort
        pass


# --- guard rail 4: who is asking --------------------------------------------

_PS = "/bin/ps"


def _parent_pid(pid: int) -> Optional[int]:
    try:
        with open(f"/proc/{pid}/stat", "rb") as fh:
            stat_line = fh.read().decode("utf-8", "replace")
        return int(stat_line.rsplit(")", 1)[1].split()[1])
    except (OSError, ValueError, IndexError):
        pass
    try:
        out = subprocess.run([_PS, "-o", "ppid=", "-p", str(pid)],
                             capture_output=True, text=True, timeout=5)
        return int(out.stdout.strip()) if out.returncode == 0 else None
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None


def inspect_ancestors(limit: int = MAX_ANCESTORS) -> List[Tuple[str, List[str]]]:
    """(executable basename, argv) for the parent, grandparent, ... up to
    `limit` levels, stopping at the first one that cannot be read."""
    chain: List[Tuple[str, List[str]]] = []
    pid: Optional[int] = os.getppid()
    while pid and pid > 1 and len(chain) < limit:
        exe, argv = inspect_parent(pid)
        if not exe:
            break
        chain.append((exe, argv))
        pid = _parent_pid(pid)
    return chain


def allowed_parents(env: Optional[Dict[str, str]] = None) -> set:
    env = os.environ if env is None else env
    extra = [_basename(part) for part in (env.get(PARENTS_ENV) or "").split(",")]
    return set(DEFAULT_PARENTS) | {name for name in extra if name}


def _refused_name(base: str) -> bool:
    return base in AGENT_CLIS or base.startswith("python")


def caller_allowed(chain: Sequence[Tuple[str, List[str]]],
                   extra: Iterable[str] = ()) -> Tuple[bool, str]:
    """Is the nearest non-shell ancestor git, Gas City or Gas Town? Pure.
    Returns (allowed, what was seen) -- the second item is a short label for
    the refusal message and the audit entry. `extra` cannot allow an agent
    CLI or an interpreter."""
    allowed = set(DEFAULT_PARENTS) | {_basename(n) for n in extra if n and n.strip()}
    for exe, argv in chain:
        base = _basename(exe)
        arg0 = _basename(argv[0]) if argv else ""
        if base in SHELLS:
            continue
        if not base:
            return False, "unknown"
        if _refused_name(base) or (arg0 and _refused_name(arg0)):
            return False, base if _refused_name(base) else arg0
        # git fetches over https in a `git-remote-https` child; some builds
        # name it after the transport alias instead (`git-remote-ftps`, ...).
        if base in allowed or base.startswith("git-remote-"):
            return True, base
        return False, base
    return False, "unknown"


# --- serving ----------------------------------------------------------------

class _Refused(Exception):
    def __init__(self, reason: str, message: str, secret: str = "-"):
        super().__init__(message)
        self.reason = reason
        self.message = message
        self.secret = secret


def _audit_refusal(secret: str, reason: str) -> None:
    """Best effort, and never the reason a refusal turns into a crash. A
    Portunus home that does not exist yet is not created just to record
    that something was refused."""
    try:
        if home_path().is_dir():
            AuditChain().append(AUDIT_ACTION, secret, f"denied:{reason}")
    except Exception:  # noqa: BLE001
        pass


def _fetch(build: Callable[[], tuple], binding: Binding) -> Tuple[str, object, str]:
    """(value, broker, audit name) for the bound reference, through the
    resolver's boundary sink."""
    registry, _audit, broker, resolver = build()
    ref = registry.get(binding.reference)
    if ref is None:
        raise _Refused("unknown-reference", "the bound reference is not in the Portunus registry",
                       binding.reference)
    secret = ref.sm_name or binding.reference
    box: Dict[str, str] = {}

    def sink(resolved: str) -> None:
        box["v"] = resolved

    try:
        resolver.resolve_call(f"{{{{secret:{binding.reference}}}}}", sink)
    except UnknownReference:
        raise _Refused("unknown-reference", "the bound reference is not in the Portunus registry",
                       binding.reference)
    except ApprovalRequired:
        raise _Refused("approval-required",
                       f"the reference is gated; a human must run: "
                       f"{command('approve', binding.reference)}", secret)
    except NotInjectable:
        raise _Refused("not-injectable",
                       f"the reference is not enabled; see: {command('status', binding.reference)}",
                       secret)
    except NotAuthorized:
        raise _Refused("not-authorized", "role policy does not allow this read", secret)
    except BackendError:
        raise _Refused("backend-error", "the vault backend could not return the value", secret)
    except Exception as exc:  # noqa: BLE001 -- fail closed, and keep stdout empty
        raise _Refused("error", f"the read failed ({type(exc).__name__})", secret)
    value = box.pop("v", "").strip()
    if not value:
        raise _Refused("empty", "the bound reference holds an empty value", secret)
    if "\n" in value or "\r" in value or "\0" in value:
        raise _Refused("value-shape", "the bound value has a line break or NUL, which the "
                                      "git-credential format cannot carry", secret)
    return value, broker, secret


def _guards(out, env, inspect) -> None:
    try:
        tty = bool(out.isatty())
    except Exception:  # noqa: BLE001
        tty = True
    if tty:
        raise _Refused("tty", "refusing to write a secret to a terminal")
    allowed, seen = caller_allowed(inspect(), allowed_parents(env))
    if not allowed:
        label = re.sub(r"[^A-Za-z0-9._-]", "", seen)[:32] or "unknown"
        raise _Refused(f"parent:{label}",
                       f"only git, Gas City or Gas Town may ask (the calling process is {label})")


def _write(out, payload: str) -> None:
    sink = getattr(out, "buffer", out)
    data = payload.encode("utf-8")
    try:
        sink.write(data)
    except TypeError:
        sink.write(payload)
    sink.flush()


def helper_main(op: str, build: Callable[[], tuple], *, stdin=None, stdout=None, stderr=None,
                inspect: Optional[Callable[[], Sequence[Tuple[str, List[str]]]]] = None,
                env: Optional[Dict[str, str]] = None) -> int:
    """`portunus git-credential <op>`, as git, Gas City or Gas Town calls it.
    Returns the exit code. Stdout carries ``username=``/``password=`` on
    success and nothing on every other path.

    An unbound remote is git's "no answer" (exit 0, empty stdout) so git can
    try another helper; every refusal of a bound remote exits 1."""
    inp = sys.stdin if stdin is None else stdin
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    env = os.environ if env is None else env
    inspect = inspect or inspect_ancestors

    def fail(code: int, message: str) -> int:
        print(f"portunus git-credential: {message}", file=err)
        return code

    try:
        req = read_request(getattr(inp, "buffer", inp))
    except BadRequest as exc:
        _drain(getattr(inp, "buffer", inp))
        return fail(1, str(exc))
    except Exception as exc:  # noqa: BLE001
        return fail(1, f"reading the request failed ({type(exc).__name__})")
    if op != "get":
        return 0  # store / erase / anything newer: the protocol's no-op

    try:
        binding = find_binding(load_bindings(), req.host, req.path)
        if binding is None:
            return 0  # not ours: let git try the next helper
        if req.protocol.lower() != "https":
            raise _Refused("not-https", "a bound remote is only answered over https",
                           binding.reference)
        if req.username and req.username != binding.username:
            return 0  # the URL names another user; not the credential we hold
        _guards(out, env, inspect)
        value, broker, secret = _fetch(build, binding)
        broker.audit.append(AUDIT_ACTION, secret, "ok")
        _write(out, f"username={binding.username}\npassword={value}\n")
        del value
        return 0
    except _Refused as refusal:
        _audit_refusal(refusal.secret, refusal.reason)
        return fail(1, refusal.message)
    except Exception as exc:  # noqa: BLE001 -- never a traceback, never a partial value
        _audit_refusal("-", "error")
        return fail(1, f"the read failed ({type(exc).__name__})")


def token_main(argv: Sequence[str], build: Callable[[], tuple], *, stdout=None, stderr=None,
               inspect: Optional[Callable[[], Sequence[Tuple[str, List[str]]]]] = None,
               env: Optional[Dict[str, str]] = None) -> int:
    """`portunus git-credential token <host[/path]>` -- the bare token, for a
    Gas City ``credentials.toml`` ``helper`` pointer (gc takes the helper's
    trimmed stdout as the password). The same guard rails as `get`; an
    unbound remote is a refusal here, since gc has no next helper to try."""
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    env = os.environ if env is None else env
    inspect = inspect or inspect_ancestors

    def fail(code: int, message: str) -> int:
        print(f"portunus git-credential token: {message}", file=err)
        return code

    if len(argv) != 1:
        _audit_refusal("-", "usage")
        return fail(2, "usage: portunus git-credential token <host[/path-prefix]>")
    try:
        try:
            match = normalize_match(argv[0])
        except BadMatch as exc:
            raise _Refused("match", str(exc))
        host, path = _split(match)
        binding = find_binding(load_bindings(), host, path)
        if binding is None:
            raise _Refused("unbound", "no remote binding covers this pattern; a human can add "
                                      "one with: portunus git-credential bind <pattern> <reference>")
        _guards(out, env, inspect)
        value, broker, secret = _fetch(build, binding)
        broker.audit.append(AUDIT_ACTION, secret, "ok")
        _write(out, value + "\n")
        del value
        return 0
    except _Refused as refusal:
        _audit_refusal(refusal.secret, refusal.reason)
        return fail(1, refusal.message)
    except Exception as exc:  # noqa: BLE001
        _audit_refusal("-", "error")
        return fail(1, f"the read failed ({type(exc).__name__})")


def status(env: Optional[Dict[str, str]] = None) -> dict:
    """Read-only report for `portunus git-credential status`. Never a value."""
    return {
        "bindings": [b.to_dict() for b in load_bindings()],
        "bindings_file": str(bindings_path()),
        "allowed_parents": sorted(allowed_parents(env)),
        "git_config": "git config --global credential.https://<host>.helper "
                      "'!portunus git-credential'",
        "gascity_command_layer": "GC_GIT_CREDENTIAL_COMMAND='portunus git-credential get'",
        "gascity_rule": "gc import credential add <host/path> --helper "
                        "'portunus git-credential token <host/path>'",
    }


def config_changed(detail: str) -> None:
    AuditChain().append(CONFIG_ACTION, "-", detail)
