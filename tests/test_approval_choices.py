"""PANT-3856: the approval prompt offers once, this session, or a number of
days and shows the exact command; a lasting approval can be limited to an
exact command; the first prompt explains the authenticator setup."""
import json
import subprocess
import time

import pytest

from portunus import approval as approval_mod
from portunus import command_consent as cc
from portunus.broker import ApprovalRequired
from portunus.cli import main

SECRET = "FAKE-CARD-JSON-do-not-leak"
NAME = "visa-work"
RENEW = "Renew the Pro plan before it lapses tonight"
DEPLOY = "Deploy the release build to staging"


class Factor:
    """An enrolled TOTP factor plus fresh codes (as in test_approval)."""

    def __init__(self):
        self.secret = approval_mod.new_secret()
        self.step = int(time.time()) // approval_mod.TOTP_STEP - 1
        approval_mod.enroll(self.secret, approval_mod.totp(self.secret, self.step))

    def code(self) -> str:
        self.step += 1
        return approval_mod.totp(self.secret, self.step)


class FakeRunner:
    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls = []

    def __call__(self, argv, **kwargs):
        self.calls.append(argv)
        rc, out = self.answers.pop(0)
        return subprocess.CompletedProcess(argv, rc, stdout=out, stderr="")


def _resolve(stack):
    seen = {}
    stack["resolver"].resolve_call(f"{{{{secret:{NAME}}}}}", lambda s: seen.setdefault("v", s))
    return seen["v"]


@pytest.fixture(autouse=True)
def _local_backend(monkeypatch):
    monkeypatch.delenv("PORTUNUS_BACKEND", raising=False)


@pytest.fixture
def gated(stack):
    stack["registry"].add(NAME, "demo-visa-work", scope="shared", kind="card")
    stack["backend"].set("demo-visa-work", SECRET)
    stack["broker"].gate(NAME, on=True)
    return stack


@pytest.fixture
def factor(home):
    return Factor()


@pytest.fixture
def exe(home):
    path = home / "tool.sh"
    path.write_text("#!/bin/sh\nexit 0\n")
    path.chmod(0o755)
    return str(path)


def _agent(monkeypatch):
    monkeypatch.setenv("DOSTAL_AGENT", "bot")


def _human(monkeypatch):
    monkeypatch.delenv("DOSTAL_AGENT", raising=False)


def _argv(exe):
    return [exe, "--token", "{{secret:" + NAME + "}}"]


def _deliver(stack, argv):
    seen = {}
    cc.consent_exec(stack["resolver"], stack["broker"], argv,
                    runner=lambda a: seen.setdefault("argv", list(a)))
    return seen.get("argv")


# --- choices -----------------------------------------------------------------

@pytest.mark.parametrize("raw,label,seconds", [
    ("", "once", None), ("once", "once", None), ("session", "session", 12 * 3600),
    ("s", "session", 12 * 3600), ("7d", "7d", 7 * 86400), ("30 days", "30d", 30 * 86400),
])
def test_parse_choice(raw, label, seconds):
    assert approval_mod.parse_choice(raw) == (label, seconds)


@pytest.mark.parametrize("raw", ["forever", "0d", "91d", "2h"])
def test_parse_choice_refuses(raw):
    with pytest.raises(approval_mod.RequestError):
        approval_mod.parse_choice(raw)


def test_split_code_reply():
    assert approval_mod.split_code_reply("123456\n") == ("123456", "once")
    assert approval_mod.split_code_reply("123456 s") == ("123456", "s")
    assert approval_mod.split_code_reply(" 123456  7d ") == ("123456", "7d")


def test_pending_request_lists_every_choice_with_its_command(gated, monkeypatch):
    _agent(monkeypatch)
    out = approval_mod.run_request(gated["registry"], gated["broker"], NAME,
                                   purpose=RENEW, surface="cli")
    base = out["ask_human_to_run"]
    assert base.endswith(f"approve {NAME} --request {out['request_id']}")
    commands = {c["choice"]: c["command"] for c in out["options"]["choices"]}
    assert commands == {
        "once": base, "session": f"{base} --for session", "days": f"{base} --for 7d",
    }
    assert "exact commands" in out["options"]["limited_to"]


def test_first_prompt_explains_the_authenticator_setup(gated, monkeypatch):
    _agent(monkeypatch)
    out = approval_mod.run_request(gated["registry"], gated["broker"], NAME,
                                   purpose=RENEW, surface="cli")
    assert "portunus approval enroll" in out["setup_authenticator"]
    assert "authenticator app" in out["setup_authenticator"]


def test_no_setup_text_once_enrolled(gated, factor, monkeypatch):
    _agent(monkeypatch)
    out = approval_mod.run_request(gated["registry"], gated["broker"], NAME,
                                   purpose=RENEW, surface="cli")
    assert "setup_authenticator" not in out


def test_approve_without_a_factor_explains_the_setup(gated, monkeypatch, capsys):
    _agent(monkeypatch)
    rid = approval_mod.run_request(gated["registry"], gated["broker"], NAME,
                                   purpose=RENEW, surface="cli")["request_id"]
    _human(monkeypatch)
    assert main(["approve", NAME, "--request", rid]) == 0
    assert "portunus approval enroll" in capsys.readouterr().err


def test_approve_for_a_session_lets_repeated_resolves_through(gated, factor, monkeypatch,
                                                              capsys):
    _agent(monkeypatch)
    rid = approval_mod.run_request(gated["registry"], gated["broker"], NAME,
                                   purpose=RENEW, surface="cli")["request_id"]
    _human(monkeypatch)
    assert main(["approve", NAME, "--request", rid, "--for", "session",
                 "--code", factor.code()]) == 0
    assert "this session (12 hours)" in capsys.readouterr().out
    _agent(monkeypatch)
    assert _resolve(gated) == SECRET
    assert _resolve(gated) == SECRET
    # Still bound to the requester.
    monkeypatch.setenv("DOSTAL_AGENT", "someone-else")
    with pytest.raises(ApprovalRequired):
        _resolve(gated)


def test_approve_for_days(gated, factor, monkeypatch, capsys):
    _agent(monkeypatch)
    rid = approval_mod.run_request(gated["registry"], gated["broker"], NAME,
                                   purpose=RENEW, surface="cli")["request_id"]
    _human(monkeypatch)
    assert main(["approve", NAME, "--request", rid, "--for", "7d",
                 "--code", factor.code()]) == 0
    token = (gated["broker"].approvals_dir / NAME).read_text()
    exp = int(token.split("exp_at=")[1].split()[0])
    assert 7 * 86400 - 60 < exp - time.time() <= 7 * 86400
    assert "uses=1" not in token


def test_for_needs_a_request_and_a_valid_length(gated, monkeypatch, capsys):
    assert main(["approve", NAME, "--for", "7d"]) == 1
    assert "--request" in capsys.readouterr().err
    _agent(monkeypatch)
    rid = approval_mod.run_request(gated["registry"], gated["broker"], NAME,
                                   purpose=RENEW, surface="cli")["request_id"]
    _human(monkeypatch)
    assert main(["approve", NAME, "--request", rid, "--for", "forever"]) == 1
    assert approval_mod.load_request(rid).status == "pending"


def test_t3_card_offers_the_choices_and_reads_a_length(gated, factor, monkeypatch, tmp_path):
    _agent(monkeypatch)
    first = approval_mod.run_request(gated["registry"], gated["broker"], NAME,
                                     purpose=RENEW, surface="t3")
    reason = first["card"]["arguments"]["reason"]
    assert "ONCE" in reason and "this session" in reason and "7d" in reason
    assert first["options"]["choices"][1]["choice"] == "session"
    f = tmp_path / "code"
    f.write_text(f"{factor.code()} 3d\n")
    f.chmod(0o600)
    second = approval_mod.run_request(gated["registry"], gated["broker"], NAME,
                                      request_id=first["request_id"], code_file=str(f))
    assert second["approved"] is True and second["choice"] == "3d"
    assert _resolve(gated) == SECRET and _resolve(gated) == SECRET


def test_dialog_reads_a_session_choice(gated, factor, monkeypatch):
    _agent(monkeypatch)
    runner = FakeRunner((0, f"{factor.code()} s\n"))
    out = approval_mod.run_request(gated["registry"], gated["broker"], NAME,
                                   purpose=RENEW, surface="zenity", runner=runner,
                                   which=lambda b: "/bin/" + b)
    assert out["approved"] is True and out["choice"] == "session"
    assert any("this session" in arg for arg in runner.calls[0])


# --- exact commands ----------------------------------------------------------

def test_request_for_an_exact_command_shows_it(gated, exe, monkeypatch):
    _agent(monkeypatch)
    out = approval_mod.run_request(gated["registry"], gated["broker"], NAME,
                                   purpose=DEPLOY, surface="cli", command=_argv(exe))
    assert out["command"] == f"{exe} --token '{{{{secret:{NAME}}}}}'"
    assert out["command"] in out["summary"]
    assert "only this exact command" in out["options"]["limited_to"]
    assert SECRET not in json.dumps(out)


def test_command_must_use_the_named_reference(gated, exe, monkeypatch):
    _agent(monkeypatch)
    out = approval_mod.run_request(gated["registry"], gated["broker"], NAME,
                                   purpose=DEPLOY, surface="cli",
                                   command=[exe, "--token", "{{secret:other}}"])
    assert "error" in out


def test_lasting_approval_of_a_command_opens_only_that_command(gated, exe, factor,
                                                               monkeypatch, capsys):
    _agent(monkeypatch)
    rid = approval_mod.run_request(gated["registry"], gated["broker"], NAME,
                                   purpose=DEPLOY, surface="cli",
                                   command=_argv(exe))["request_id"]
    _human(monkeypatch)
    assert main(["approve", NAME, "--request", rid, "--for", "7d",
                 "--code", factor.code()]) == 0
    captured = capsys.readouterr()
    assert "exact command" in captured.err
    assert "nothing else is approved" in captured.out
    _agent(monkeypatch)
    # The exact command runs, again and again...
    assert _deliver(gated, _argv(exe))[-1] == SECRET
    assert _deliver(gated, _argv(exe))[-1] == SECRET
    # ...but the name itself is not opened, nor a different command.
    with pytest.raises(ApprovalRequired):
        _resolve(gated)
    with pytest.raises(cc.ConsentRequired):
        _deliver(gated, _argv(exe) + ["--extra"])
    grant = cc.list_grants(status="active")[0]
    assert grant.scope == "persistent" and grant.ttl_seconds == 7 * 86400


def test_cli_request_approval_with_exec(gated, exe, monkeypatch, capsys):
    _agent(monkeypatch)
    rc = main(["request-approval", NAME, "--purpose", DEPLOY, "--surface", "cli",
               "--exec", *_argv(exe)])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["pending"] is True
    assert out["command"].startswith(exe)


def test_consent_approve_for_a_session(gated, exe, monkeypatch, capsys):
    grant = cc.create_request(cc.build_binding(_argv(exe)), scope="once")
    assert main(["consent", "approve", grant.id, "--for", "session"]) == 0
    captured = capsys.readouterr()
    assert exe in captured.err  # the exact command is shown before approving
    decided = cc.load_grant(grant.id)
    assert decided.scope == "persistent" and decided.ttl_seconds == 12 * 3600


def test_consent_decide_task_scope_needs_a_task(gated, exe):
    grant = cc.create_request(cc.build_binding(_argv(exe)), scope="once")
    with pytest.raises(cc.ConsentError):
        cc.decide(grant.id, "active", approver="t", channel="cli", scope="task")
    assert cc.load_grant(grant.id).status == "pending"
