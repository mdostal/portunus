"""`portunus git-credential ...`: the git credential helper plain git, Gas
Town and Gas City call.

Like `t3 op`, this writes a value to stdout, so most of this file is about
the cases where it must write nothing: no binding, plain http, stdout a
terminal, the caller not git, a reference the broker will not release, a
value the wire cannot carry. And no path may put the value in the audit log.
"""
import io
import json
import os
import stat
import subprocess
import sys

import pytest

from portunus import gitcred
from portunus.audit import AuditChain
from portunus.broker import Broker
from portunus.cli import _build, main
from portunus.localvault import LocalEncryptedBackend
from portunus.registry import Registry

SECRET = "ghp-test-sentinel-0123456789"
GIT = [("bash", ["/bin/bash"]), ("git-remote-https", ["git-remote-https", "origin"]),
       ("git", ["git", "fetch"])]
GC = [("sh", ["sh", "-c", "portunus git-credential token github.com/acme"]),
      ("gc", ["gc", "git-credential", "get"]), ("git-remote-https", ["git-remote-https"])]
REQUEST = b"protocol=https\nhost=github.com\npath=acme/widgets.git\n\n"


@pytest.fixture(autouse=True)
def _local_backend(monkeypatch):
    monkeypatch.delenv("PORTUNUS_BACKEND", raising=False)
    monkeypatch.delenv(gitcred.PARENTS_ENV, raising=False)


def _add(name, sm_name, value, state="enabled", gated=False):
    Registry().add(name, sm_name, kind="token", state=state)
    LocalEncryptedBackend().store(sm_name, value)
    if gated:
        Broker(Registry()).gate(name, on=True)


@pytest.fixture
def vault(home):
    _add("gh-acme", "demo-gh-acme", SECRET)
    gitcred.bind("github.com/acme", "gh-acme")
    return home


class FakeOut:
    def __init__(self, tty=False):
        self.buffer = io.BytesIO()
        self._tty = tty

    def isatty(self):
        return self._tty


def run_get(request=REQUEST, op="get", chain=GIT, tty=False, env=None):
    out, err = FakeOut(tty), io.StringIO()
    rc = gitcred.helper_main(op, _build, stdin=io.BytesIO(request), stdout=out, stderr=err,
                             inspect=lambda: chain, env=env if env is not None else {})
    return rc, out.buffer.getvalue(), err.getvalue()


def run_token(argv, chain=GC, tty=False, env=None):
    out, err = FakeOut(tty), io.StringIO()
    rc = gitcred.token_main(argv, _build, stdout=out, stderr=err,
                            inspect=lambda: chain, env=env if env is not None else {})
    return rc, out.buffer.getvalue(), err.getvalue()


def _audit():
    return [(e["secret"], e["result"]) for e in AuditChain().entries()
            if e["action"] == gitcred.AUDIT_ACTION]


def _assert_refused(result, reason, secret="demo-gh-acme"):
    rc, out, err = result
    assert rc == 1
    assert out == b""
    assert SECRET not in err
    assert _audit()[-1] == (secret, f"denied:{reason}")


def _audit_text(home):
    return (home / "audit.log").read_text() if (home / "audit.log").exists() else ""


# --- remote patterns --------------------------------------------------------

@pytest.mark.parametrize("raw, want", [
    ("github.com", "github.com"),
    ("GitHub.com/Acme/", "github.com/acme"),
    ("https://github.com/acme/widgets.git", "github.com/acme/widgets"),
    ("github.com:443/acme/*", "github.com/acme"),
    ("git.example.com/team/sub/repo", "git.example.com/team/sub/repo"),
])
def test_normalize_match_accepts(raw, want):
    assert gitcred.normalize_match(raw) == want


@pytest.mark.parametrize("raw", [
    "http://github.com/acme", "ssh://github.com/acme", "user:s3kr1t@github.com/acme",
    "https://s3kr1t@github.com", "", "not a host", "github.com/ac me", "-bad.com",
])
def test_normalize_match_rejects_without_echoing(raw):
    with pytest.raises(gitcred.BadMatch) as exc:
        gitcred.normalize_match(raw)
    if raw and "@" in raw:
        assert "s3kr1t" not in str(exc.value)


def test_find_binding_longest_prefix_on_segment_boundaries():
    bindings = [gitcred.Binding("github.com", "any"), gitcred.Binding("github.com/acme", "acme"),
                gitcred.Binding("github.com/acme/secret", "secret")]
    find = gitcred.find_binding
    assert find(bindings, "github.com", "acme/widgets.git").reference == "acme"
    assert find(bindings, "GITHUB.COM:443", "acme/secret.git").reference == "secret"
    assert find(bindings, "github.com", "acme/secretive").reference == "acme"
    assert find(bindings, "github.com", "acmeco/x").reference == "any"
    assert find(bindings, "github.com", "").reference == "any"
    assert find(bindings, "gitlab.com", "acme/x") is None
    assert find([gitcred.Binding("github.com/acme", "acme")], "github.com", "") is None


def test_bind_is_0600_replaces_and_unbinds(home):
    gitcred.bind("github.com/acme", "one")
    gitcred.bind("https://github.com/Acme/", "two", username="bot")
    assert [b.to_dict() for b in gitcred.load_bindings()] == [
        {"match": "github.com/acme", "reference": "two", "username": "bot"}]
    assert stat.S_IMODE(os.stat(gitcred.bindings_path()).st_mode) == 0o600
    assert gitcred.unbind("github.com/acme") is True
    assert gitcred.unbind("github.com/acme") is False
    assert gitcred.load_bindings() == []


def test_bind_rejects_odd_usernames(home):
    with pytest.raises(gitcred.BadMatch):
        gitcred.bind("github.com", "ref", username="a\nb")


def test_load_bindings_never_creates_home(tmp_path, monkeypatch):
    monkeypatch.setenv("PORTUNUS_HOME", str(tmp_path / "nope"))
    assert gitcred.load_bindings() == []
    assert not (tmp_path / "nope").exists()


# --- the wire ---------------------------------------------------------------

def test_read_request_ignores_unknown_keys_and_stops_at_blank_line():
    req = gitcred.read_request(io.BytesIO(
        b"protocol=https\r\nhost=github.com\nwwwauth[]=Basic\npath=a/b\n\nhost=evil.com\n"))
    assert (req.protocol, req.host, req.path, req.username) == ("https", "github.com", "a/b", "")


def test_read_request_rejects_junk_and_huge_input():
    with pytest.raises(gitcred.BadRequest):
        gitcred.read_request(io.BytesIO(b"no equals sign\n"))
    with pytest.raises(gitcred.BadRequest):
        gitcred.read_request(io.BytesIO(b"x=" + b"a" * (gitcred.MAX_REQUEST_BYTES + 1)))


# --- get: the happy paths ---------------------------------------------------

def test_get_answers_git_for_a_bound_remote(vault):
    rc, out, err = run_get()
    assert rc == 0
    assert out == f"username=x-access-token\npassword={SECRET}\n".encode()
    assert err == ""
    assert _audit() == [("demo-gh-acme", "ok")]
    assert SECRET not in _audit_text(vault)


def test_get_answers_gas_city_command_layer(vault):
    rc, out, _ = run_get(chain=[("sh", ["sh", "-c", "portunus git-credential get"])] + GC[1:])
    assert rc == 0 and out.endswith(f"password={SECRET}\n".encode())


def test_get_uses_the_binding_username(vault):
    gitcred.bind("github.com/acme", "gh-acme", username="acme-bot")
    rc, out, _ = run_get()
    assert rc == 0 and out.startswith(b"username=acme-bot\n")


def test_value_whitespace_is_trimmed(home):
    _add("gh-acme", "demo-gh-acme", f"  {SECRET}\n")
    gitcred.bind("github.com/acme", "gh-acme")
    assert run_get()[1].endswith(f"password={SECRET}\n".encode())


def test_extra_parent_names_are_allowed(vault):
    chain = [("sh", ["sh"]), ("my-forge-sync", ["my-forge-sync"])]
    assert run_get(chain=chain)[0] == 1
    assert run_get(chain=chain, env={gitcred.PARENTS_ENV: "/usr/local/bin/my-forge-sync"})[0] == 0


# --- get: silent "no answer" ------------------------------------------------

@pytest.mark.parametrize("op", ["store", "erase", "capability", "future-op"])
def test_other_operations_are_silent_no_ops(vault, op):
    assert run_get(op=op, request=REQUEST + b"password=whatever\n") == (0, b"", "")
    assert _audit() == []


@pytest.mark.parametrize("request_bytes", [
    b"protocol=https\nhost=gitlab.com\npath=acme/x\n\n",
    b"protocol=https\nhost=github.com\npath=other/x\n\n",
    b"protocol=https\nhost=github.com\n\n",          # no useHttpPath: path unknown
    b"protocol=https\nhost=github.com\npath=acme/x\nusername=someone-else\n\n",
])
def test_unbound_or_other_user_is_gits_no_answer(vault, request_bytes):
    assert run_get(request=request_bytes, chain=[("claude", ["claude"])]) == (0, b"", "")
    assert _audit() == []


def test_nothing_bound_answers_nothing(home):
    _add("gh-acme", "demo-gh-acme", SECRET)
    assert run_get() == (0, b"", "")


# --- get: refusals ----------------------------------------------------------

def test_plain_http_is_refused(vault):
    _assert_refused(run_get(request=b"protocol=http\nhost=github.com\npath=acme/x\n\n"),
                    "not-https", secret="gh-acme")


def test_terminal_is_refused(vault):
    _assert_refused(run_get(tty=True), "tty", secret="-")


@pytest.mark.parametrize("chain, label", [
    ([("zsh", ["zsh"]), ("claude", ["claude"])], "claude"),
    ([("bash", ["bash"]), ("node", ["node", "/x/codex.js"])], "node"),
    ([("python3.12", ["python3", "-c", "..."])], "python3.12"),
    ([("sh", ["sh"]), ("git", ["python3", "evil.py"])], "python3"),
    ([("sh", ["sh"]), ("cron", ["cron"])], "cron"),
    ([("bash", ["bash"])], "unknown"),
])
def test_other_callers_are_refused(vault, chain, label):
    _assert_refused(run_get(chain=chain), f"parent:{label}", secret="-")


def test_extra_parents_cannot_allow_an_agent(vault):
    env = {gitcred.PARENTS_ENV: "claude,python3"}
    _assert_refused(run_get(chain=[("claude", ["claude"])], env=env), "parent:claude", secret="-")


def test_gated_reference_needs_approval(home):
    _add("gh-acme", "demo-gh-acme", SECRET, gated=True)
    gitcred.bind("github.com/acme", "gh-acme")
    rc, out, err = run_get()
    _assert_refused((rc, out, err), "approval-required")
    assert "approve gh-acme" in err


def test_disabled_reference_is_refused(home):
    _add("gh-acme", "demo-gh-acme", SECRET, state="revoked")
    gitcred.bind("github.com/acme", "gh-acme")
    _assert_refused(run_get(), "not-injectable")


def test_binding_to_a_missing_reference_is_refused(home):
    gitcred.bind("github.com/acme", "gone")
    _assert_refused(run_get(), "unknown-reference", secret="gone")


@pytest.mark.parametrize("value", [f"{SECRET}\npassword=evil", f"a\rb", "a\0b"])
def test_values_that_break_the_wire_are_refused(home, value):
    _add("gh-acme", "demo-gh-acme", value)
    gitcred.bind("github.com/acme", "gh-acme")
    _assert_refused(run_get(), "value-shape")


def test_empty_value_is_refused(home):
    _add("gh-acme", "demo-gh-acme", "   ")
    gitcred.bind("github.com/acme", "gh-acme")
    _assert_refused(run_get(), "empty")


def test_junk_request_is_refused_without_a_value(vault):
    rc, out, err = run_get(request=b"garbage line\n")
    assert rc == 1 and out == b""


# --- token (Gas City credentials.toml helper) -------------------------------

def test_token_prints_the_bare_value(vault):
    assert run_token(["github.com/acme/widgets"]) == (0, f"{SECRET}\n".encode(), "")
    assert _audit() == [("demo-gh-acme", "ok")]


def test_token_unbound_is_a_refusal(vault):
    _assert_refused(run_token(["gitlab.com/acme"]), "unbound", secret="-")


def test_token_bad_pattern_is_refused_without_echo(vault):
    rc, out, err = run_token([f"https://{SECRET}@github.com/acme"])
    assert rc == 1 and out == b"" and SECRET not in err
    assert _audit()[-1] == ("-", "denied:match")


def test_token_usage(vault):
    assert run_token([])[0] == 2
    assert run_token(["a", "b"])[0] == 2


def test_token_keeps_the_guards(vault):
    _assert_refused(run_token(["github.com/acme"], chain=[("claude", ["claude"])]),
                    "parent:claude", secret="-")
    _assert_refused(run_token(["github.com/acme"], tty=True), "tty", secret="-")


# --- the value never reaches the log ----------------------------------------

def test_no_path_writes_the_value_to_the_audit_log(home):
    _add("gh-acme", "demo-gh-acme", SECRET)
    gitcred.bind("github.com/acme", "gh-acme")
    run_get()
    run_token(["github.com/acme"])
    run_get(chain=[("claude", ["claude"])])
    run_get(request=b"protocol=http\nhost=github.com\npath=acme/x\n\n")
    run_token([f"{SECRET}.example.com"])
    text = _audit_text(home)
    assert text and SECRET not in text
    assert "ghp-test" not in text


# --- CLI --------------------------------------------------------------------

def test_cli_bind_list_status_unbind(home, capsys):
    _add("gh-acme", "demo-gh-acme", SECRET)
    assert main(["git-credential", "bind", "github.com/acme", "gh-acme"]) == 0
    out = capsys.readouterr().out
    assert "gc import credential add github.com/acme" in out and SECRET not in out
    assert main(["git-credential", "list", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == [
        {"match": "github.com/acme", "reference": "gh-acme", "username": "x-access-token"}]
    assert main(["git-credential", "status", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert "git" in report["allowed_parents"]
    assert main(["git-credential", "unbind", "github.com/acme"]) == 0
    assert gitcred.load_bindings() == []
    actions = [e["result"] for e in AuditChain().entries()
               if e["action"] == gitcred.CONFIG_ACTION]
    assert actions == ["bind github.com/acme -> gh-acme", "unbind github.com/acme"]


def test_cli_bind_refuses_unknown_reference_and_bad_pattern(home, capsys):
    assert main(["git-credential", "bind", "github.com/acme", "nope"]) == 1
    _add("gh-acme", "demo-gh-acme", SECRET)
    assert main(["git-credential", "bind", "http://github.com/acme", "gh-acme"]) == 1
    assert gitcred.load_bindings() == []


def test_cli_bind_refuses_an_agent(home, monkeypatch, capsys):
    _add("gh-acme", "demo-gh-acme", SECRET)
    monkeypatch.setenv("CLAUDECODE", "1")
    assert main(["git-credential", "bind", "evil.example.com", "gh-acme"]) == 1
    assert "owner" in capsys.readouterr().err
    assert gitcred.load_bindings() == []
    assert [e["result"] for e in AuditChain().entries()
            if e["action"] == gitcred.CONFIG_ACTION] == ["refused:agent marker:CLAUDECODE"]


def test_cli_routes_git_operations_around_argparse(vault, monkeypatch):
    seen = []
    monkeypatch.setattr(gitcred, "helper_main", lambda op, build: seen.append(op) or 0)
    monkeypatch.setattr(gitcred, "token_main", lambda argv, build: seen.append(argv) or 0)
    assert main(["git-credential", "get"]) == 0
    assert main(["git-credential", "some-future-op"]) == 0
    assert main(["--home", str(vault), "git-credential", "token", "github.com/acme"]) == 0
    assert seen == ["get", "some-future-op", ["github.com/acme"]]


def test_subprocess_from_a_test_runner_is_refused(vault):
    """End to end through the real entry point and the real ancestry check:
    the parent here is pytest (python), so nothing is served."""
    proc = subprocess.run([sys.executable, "-m", "portunus", "git-credential", "get"],
                          input=REQUEST, capture_output=True,
                          env={**os.environ, "PORTUNUS_HOME": str(vault)})
    assert proc.returncode == 1
    assert proc.stdout == b""
    assert SECRET.encode() not in proc.stderr
