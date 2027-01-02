"""portunus resolve --redact --exec (PANT-5001): the path the Paperclip
plug-in uses. The command runs with the value injected; what comes back is
one JSON object whose stdout and stderr never hold the value or its common
encodings."""
import base64
import json
import sys
from urllib.parse import quote

import pytest

from portunus.cli import main
from portunus.redact import redact

SECRET = "s3kr3t/do+not=leak&0xCAFE"


@pytest.fixture(autouse=True)
def _mock_backend(monkeypatch):
    monkeypatch.setenv("PORTUNUS_BACKEND", "mock")
    monkeypatch.setenv("PORTUNUS_MOCK_SM_WEATHER", SECRET)


def _register(state="enabled"):
    from portunus import Registry
    reg = Registry()
    reg.add("weather-key", "sm-weather", provider="weather")
    if state:
        reg.set_state("weather-key", state)
    return reg


def _run(capsys, *argv):
    rc = main(["resolve", *argv])
    captured = capsys.readouterr()
    assert SECRET not in captured.out
    assert SECRET not in captured.err
    return rc, json.loads(captured.out)


def _py(code):
    return [sys.executable, "-c", code]


def test_value_reaches_the_command_but_not_the_output(home, capsys):
    _register()
    code = ("import sys; v=sys.argv[1]; "
            "print('ok' if v == %r else 'wrong'); print(v); print(v, file=sys.stderr)" % SECRET)
    rc, out = _run(capsys, "--redact", "--exec", *_py(code), "{{secret:weather-key}}")
    assert rc == 0
    assert out["returncode"] == 0
    assert out["stdout"].splitlines() == ["ok", "[redacted:weather-key]"]
    assert out["stderr"].strip() == "[redacted:weather-key]"
    assert out["redacted"] == 2


@pytest.mark.parametrize("encode", [
    lambda v: base64.b64encode(v.encode()).decode(),
    lambda v: base64.b64encode(v.encode()).decode().rstrip("="),
    lambda v: base64.urlsafe_b64encode(v.encode()).decode(),
    lambda v: quote(v, safe=""),
    lambda v: v.encode().hex(),
    lambda v: v.encode().hex().upper(),
    lambda v: json.dumps(v)[1:-1],
])
def test_common_encodings_are_redacted(encode):
    text, n = redact(f"before {encode(SECRET)} after", {"weather-key": SECRET})
    assert text == "before [redacted:weather-key] after"
    assert n == 1


def test_transformed_value_is_not_caught_and_the_docs_say_so():
    # The documented limit: a reversed value passes through.
    text, n = redact(SECRET[::-1], {"weather-key": SECRET})
    assert n == 0
    import portunus.redact as mod
    assert "does not catch" in mod.__doc__


def test_nonzero_exit_is_returned_not_raised(home, capsys):
    _register()
    rc, out = _run(capsys, "--redact", "--exec", *_py("import sys; sys.exit(3)"), "{{secret:weather-key}}")
    assert rc == 0
    assert out["returncode"] == 3


def test_dropped_key_fails_closed_as_json(home, capsys):
    _register(state="dropped")
    rc, out = _run(capsys, "--redact", "--exec", "echo", "{{secret:weather-key}}")
    assert rc == 1
    assert set(out) == {"error"}


def test_unknown_reference(home, capsys):
    rc, out = _run(capsys, "--redact", "--exec", "echo", "{{secret:nope}}")
    assert rc == 1
    assert out == {"error": "unknown reference {{secret:nope}}"}


def test_missing_program_does_not_echo_the_command_line(home, capsys):
    _register()
    rc, out = _run(capsys, "--redact", "--exec", "/nonexistent/prog", "{{secret:weather-key}}")
    assert rc == 1
    assert out == {"error": "command failed to start"}


def test_timeout_does_not_echo_the_command_line(home, capsys):
    _register()
    rc, out = _run(capsys, "--redact", "--timeout", "0.5", "--exec",
                   *_py("import time; time.sleep(5)"), "{{secret:weather-key}}")
    assert rc == 1
    assert out == {"error": "command timed out after 0.5s"}


def test_redact_without_exec(home, capsys):
    rc, out = _run(capsys, "--redact")
    assert rc == 1
    assert "--exec" in out["error"]


def test_each_reference_is_fetched_and_audited_once(home, capsys):
    from portunus.audit import AuditChain
    _register()
    rc, out = _run(capsys, "--redact", "--exec", *_py("pass"),
                   "{{secret:weather-key}}", "x={{secret:weather-key}}")
    assert rc == 0
    fetched = [e for e in AuditChain().entries()
               if e["action"] == "resolve" and e.get("result") == "ok"]
    assert len(fetched) == 1
    assert SECRET not in json.dumps(list(AuditChain().entries()))
