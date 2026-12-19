"""Exact-command secret consent (PANT-1792): a grant is bound to the caller,
the resolved executable identity, the exact argv, the canonical directory,
the runtime and the exact secret references. Once/task/persistent scopes,
expiry, revocation, concurrent single-use, policy recheck and value-free
history -- the acceptance list from the Infinitary-patterns design."""
import ast
import inspect
import json
import os
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from portunus import command_consent as cc
from portunus.broker import ApprovalRequired, Identity, NotAuthorized, NotInjectable
from portunus.cli import main
from portunus.resolver import UnknownReference

SECRET = "FAKE-CONSENT-VALUE-do-not-leak"
SECRET2 = "FAKE-CONSENT-VALUE-2-do-not-leak"
NAME = "deploy-token"
SM = "dostal-deploy-token"


@pytest.fixture(autouse=True)
def _local_backend(monkeypatch):
    monkeypatch.delenv("PORTUNUS_BACKEND", raising=False)


@pytest.fixture
def exe(home):
    """A real, runnable file to bind -- the binding hashes actual bytes."""
    path = home / "tool.sh"
    path.write_text("#!/bin/sh\nexit 0\n")
    path.chmod(0o755)
    return str(path)


@pytest.fixture
def gated(stack):
    stack["registry"].add(NAME, SM, project="demo")
    stack["backend"].set(SM, SECRET)
    stack["broker"].gate(NAME, on=True)
    return stack


def _argv(exe, *extra):
    return [exe, "--token", "{{secret:" + NAME + "}}", *extra]


def _grant(stack, exe, scope="once", task="", ttl=None, argv=None, now=None):
    binding = cc.build_binding(_argv(exe) if argv is None else argv)
    g = cc.create_request(binding, scope=scope, task=task, ttl_seconds=ttl, now=now)
    return cc.decide(g.id, "active", approver="tester", channel="cli", now=now)


def _deliver(stack, argv, **kw):
    seen = {}
    cc.consent_exec(stack["resolver"], stack["broker"], argv,
                    runner=lambda a: seen.setdefault("argv", list(a)), **kw)
    return seen.get("argv")


def _audit_results(stack, action):
    return [e["result"] for e in stack["audit"].entries() if e["action"] == action]


# --- the binding --------------------------------------------------------------


def test_binding_captures_every_identity_field(gated, exe, home, monkeypatch):
    import hashlib

    monkeypatch.setenv("DOSTAL_AGENT", "bot")
    binding = cc.build_binding(_argv(exe))
    assert binding.caller == "bot"
    assert binding.exe_path == os.path.realpath(exe)
    assert binding.exe_sha256 == hashlib.sha256(open(exe, "rb").read()).hexdigest()
    assert binding.argv == tuple(_argv(exe))
    assert binding.cwd == os.path.realpath(os.getcwd())
    assert binding.refs == (NAME,)
    host, uid, interp = binding.runtime.split(":", 2)
    assert host and uid.isdigit() and os.path.isabs(interp)


def test_wildcard_arguments_are_refused(gated, exe):
    for bad in ("*.txt", "file?.log", "[ab].sh"):
        with pytest.raises(cc.ConsentError, match="wildcard"):
            cc.build_binding(_argv(exe, bad))


def test_opaque_shell_evaluation_is_refused(home):
    shell = home / "bash"
    shell.write_text("#!/bin/sh\nexit 0\n")
    shell.chmod(0o755)
    for flag in ("-c", "-lc", "-xc"):
        with pytest.raises(cc.ConsentError, match="shell"):
            cc.build_binding([str(shell), flag, "echo {{secret:" + NAME + "}}"])


def test_a_dash_c_argument_on_a_non_shell_is_fine(gated, exe):
    binding = cc.build_binding(_argv(exe, "-c"))
    assert binding.argv[-1] == "-c"


def test_missing_or_non_runnable_executable_is_refused(home, exe):
    with pytest.raises(cc.ConsentError, match="not found"):
        cc.build_binding([str(home / "nope"), "{{secret:" + NAME + "}}"])
    os.chmod(exe, 0o644)
    with pytest.raises(cc.ConsentError, match="not runnable"):
        cc.build_binding(_argv(exe))


def test_symlink_binds_the_resolved_target(home, exe):
    link = home / "link.sh"
    link.symlink_to(exe)
    binding = cc.build_binding([str(link), "{{secret:" + NAME + "}}"])
    assert binding.exe_path == os.path.realpath(exe)
    other = home / "other.sh"
    other.write_text("#!/bin/sh\nexit 1\n")
    other.chmod(0o755)
    link.unlink()
    link.symlink_to(other)
    retargeted = cc.build_binding([str(link), "{{secret:" + NAME + "}}"])
    assert retargeted.exe_path != binding.exe_path
    assert retargeted.exe_sha256 != binding.exe_sha256


def test_refs_are_collected_per_argument_not_across_a_join(gated, exe):
    split = [exe, "{{secret:dep", "loy-token}}"]
    assert cc.build_binding(split).refs == ()
    doubled = [exe, "{{secret:" + NAME + "}}", "{{secret:" + NAME + "}}"]
    assert cc.build_binding(doubled).refs == (NAME,)


def test_a_command_without_placeholders_is_refused(gated, exe):
    with pytest.raises(cc.ConsentError, match="nothing to consent"):
        cc.create_request(cc.build_binding([exe, "--plain"]))
    with pytest.raises(cc.ConsentError, match="nothing to consent"):
        cc.consent_exec(gated["resolver"], gated["broker"], [exe, "--plain"],
                        runner=lambda a: pytest.fail("boundary ran"))


# --- request / approve / deny --------------------------------------------------


def test_request_is_pending_and_value_free(gated, exe, home):
    binding = cc.build_binding(_argv(exe))
    grant = cc.create_request(binding, scope="once", purpose="deploy the thing")
    assert grant.status == "pending"
    p = cc.preview(binding, grant.scope, purpose=grant.purpose)
    text = cc.format_preview(p)
    assert "{{secret:" + NAME + "}}" in text
    assert SECRET not in text
    assert SECRET not in json.dumps(p)
    assert SECRET not in (home / "command-grants" / f"{grant.id}.json").read_text()


def test_request_audits_who_asked(gated, exe, monkeypatch, capsys):
    monkeypatch.setenv("DOSTAL_AGENT", "bot")
    assert main(["consent", "request", "--exec", *_argv(exe)]) == 0
    capsys.readouterr()
    grant = cc.list_grants()[0]
    entries = [e for e in gated["audit"].entries() if e["action"] == "consent_request"]
    assert entries and entries[-1]["actor"] == "bot"
    assert f"requested:{grant.id}" in entries[-1]["result"]


def test_approve_keeps_the_requesters_binding_not_the_approvers(gated, exe, home, monkeypatch):
    monkeypatch.setenv("DOSTAL_AGENT", "bot")
    grant = cc.create_request(cc.build_binding(_argv(exe)))
    monkeypatch.delenv("DOSTAL_AGENT")
    monkeypatch.chdir(home)  # the human's terminal is somewhere else entirely
    approved = cc.decide(grant.id, "active", approver="tester", channel="cli")
    assert approved.binding.caller == "bot"
    assert approved.binding.cwd != os.path.realpath(os.getcwd())
    assert approved.status == "active"


def test_deny_and_double_decide_are_refused(gated, exe):
    grant = cc.create_request(cc.build_binding(_argv(exe)))
    assert cc.decide(grant.id, "denied", approver="tester", channel="cli").status == "denied"
    with pytest.raises(cc.ConsentError, match="not pending"):
        cc.decide(grant.id, "active", approver="tester", channel="cli")


def test_pending_request_expires(gated, exe):
    t0 = time.time()
    grant = cc.create_request(cc.build_binding(_argv(exe)), now=t0)
    assert cc.load_grant(grant.id, now=t0 + cc.REQUEST_TTL - 1).status == "pending"
    assert cc.load_grant(grant.id, now=t0 + cc.REQUEST_TTL + 1).status == "expired"
    with pytest.raises(cc.ConsentError, match="not pending"):
        cc.decide(grant.id, "active", approver="tester", channel="cli",
                  now=t0 + cc.REQUEST_TTL + 1)


def test_task_scope_needs_a_task_id(gated, exe):
    with pytest.raises(cc.ConsentError, match="task id"):
        cc.create_request(cc.build_binding(_argv(exe)), scope="task")


def test_unknown_scope_and_bad_ttl_are_refused(gated, exe):
    binding = cc.build_binding(_argv(exe))
    with pytest.raises(cc.ConsentError, match="scope"):
        cc.create_request(binding, scope="forever")
    with pytest.raises(cc.ConsentError, match="positive"):
        cc.create_request(binding, ttl_seconds=0)
    with pytest.raises(cc.ConsentError, match="duration"):
        cc.parse_duration("soon")


# --- scopes: once, task, persistent --------------------------------------------


def test_once_delivers_exactly_once_then_is_consumed(gated, exe):
    grant = _grant(gated, exe, scope="once")
    delivered = _deliver(gated, _argv(exe))
    assert delivered == [os.path.realpath(exe), "--token", SECRET]
    with pytest.raises(cc.ConsentRequired, match="consumed"):
        _deliver(gated, _argv(exe))
    spent = cc.load_grant(grant.id)
    assert spent.status == "consumed" and spent.uses == 1
    assert any("denied:consumed" in r for r in _audit_results(gated, "consent_exec"))


def test_task_scope_repeats_until_the_task_ends(gated, exe, monkeypatch):
    monkeypatch.setenv("DOSTAL_TASK", "T-1")
    grant = _grant(gated, exe, scope="task", task="T-1")
    assert _deliver(gated, _argv(exe))[-1] == SECRET
    assert _deliver(gated, _argv(exe))[-1] == SECRET
    assert cc.load_grant(grant.id).uses == 2
    monkeypatch.setenv("DOSTAL_TASK", "T-2")
    with pytest.raises(cc.ConsentRequired):
        _deliver(gated, _argv(exe))
    monkeypatch.setenv("DOSTAL_TASK", "T-1")
    revoked = cc.end_task("T-1")
    assert [g.id for g in revoked] == [grant.id]
    with pytest.raises(cc.ConsentRequired, match="revoked"):
        _deliver(gated, _argv(exe))


def test_task_grant_does_not_match_without_the_task_env(gated, exe, monkeypatch):
    monkeypatch.setenv("DOSTAL_TASK", "T-1")
    _grant(gated, exe, scope="task", task="T-1")
    monkeypatch.delenv("DOSTAL_TASK")
    with pytest.raises(cc.ConsentRequired):
        _deliver(gated, _argv(exe))


def test_persistent_repeats_until_revoked(gated, exe):
    grant = _grant(gated, exe, scope="persistent")
    assert _deliver(gated, _argv(exe))[-1] == SECRET
    assert _deliver(gated, _argv(exe))[-1] == SECRET
    cc.revoke(grant.id)
    with pytest.raises(cc.ConsentRequired, match="revoked"):
        _deliver(gated, _argv(exe))
    assert cc.load_grant(grant.id).uses == 2


def test_once_is_preferred_over_a_matching_persistent_grant(gated, exe):
    persistent = _grant(gated, exe, scope="persistent")
    once = _grant(gated, exe, scope="once")
    _deliver(gated, _argv(exe))
    assert cc.load_grant(once.id).status == "consumed"
    assert cc.load_grant(persistent.id).status == "active"
    assert cc.load_grant(persistent.id).uses == 0


def test_active_use_window_expires(gated, exe):
    t0 = time.time()
    grant = _grant(gated, exe, scope="once", ttl=60, now=t0)
    assert _deliver(gated, _argv(exe), now=t0 + 30)[-1] == SECRET
    # A second, strictly newer grant: the no-match error names the newest
    # spent grant for this exact binding, so creation times must differ.
    grant2 = _grant(gated, exe, scope="once", ttl=60, now=t0 + 1)
    with pytest.raises(cc.ConsentRequired, match="expired"):
        _deliver(gated, _argv(exe), now=t0 + 120)
    assert cc.load_grant(grant2.id, now=t0 + 120).status == "expired"


def test_task_and_persistent_default_to_no_expiry(gated, exe, monkeypatch):
    monkeypatch.setenv("DOSTAL_TASK", "T-1")
    task = _grant(gated, exe, scope="task", task="T-1")
    persistent = _grant(gated, exe, scope="persistent")
    assert task.expires_at == 0 and persistent.expires_at == 0


# --- mismatches require fresh consent -------------------------------------------


def test_changed_argv_requires_fresh_consent(gated, exe):
    _grant(gated, exe, scope="persistent")
    for changed in (_argv(exe, "--extra"),
                    [exe, "--token", "{{secret:" + NAME + "}}", "--dry-run"],
                    [exe, "{{secret:" + NAME + "}}", "--token"]):
        with pytest.raises(cc.ConsentRequired):
            _deliver(gated, changed)


def test_changed_executable_requires_fresh_consent(gated, exe, home):
    _grant(gated, exe, scope="persistent")
    other = home / "other.sh"
    other.write_text("#!/bin/sh\nexit 0\n")
    other.chmod(0o755)
    with pytest.raises(cc.ConsentRequired):
        _deliver(gated, _argv(str(other)))


def test_changed_executable_bytes_invalidates_a_persistent_grant(gated, exe):
    grant = _grant(gated, exe, scope="persistent")
    original = open(exe, "rb").read()
    with open(exe, "wb") as fh:
        fh.write(b"#!/bin/sh\nexit 1\n")
    with pytest.raises(cc.ConsentRequired):
        _deliver(gated, _argv(exe))
    assert cc.load_grant(grant.id).status == "invalidated"
    assert any("identity-change" in r for r in _audit_results(gated, "consent_invalidated"))
    with open(exe, "wb") as fh:  # restoring the bytes does NOT resurrect it
        fh.write(original)
    with pytest.raises(cc.ConsentRequired):
        _deliver(gated, _argv(exe))


def test_changed_directory_requires_fresh_consent(gated, exe, tmp_path, monkeypatch):
    _grant(gated, exe, scope="persistent")
    monkeypatch.chdir(tmp_path)
    with pytest.raises(cc.ConsentRequired):
        _deliver(gated, _argv(exe))


def test_changed_runtime_requires_fresh_consent_and_invalidates(gated, exe):
    grant = _grant(gated, exe, scope="persistent")
    with pytest.raises(cc.ConsentRequired):
        _deliver(gated, _argv(exe), runtime="other-host:0:/other/python")
    assert cc.load_grant(grant.id).status == "invalidated"


def test_changed_caller_requires_fresh_consent(gated, exe, monkeypatch):
    monkeypatch.setenv("DOSTAL_AGENT", "bot")
    _grant(gated, exe, scope="persistent")
    monkeypatch.setenv("DOSTAL_AGENT", "intruder")
    with pytest.raises(cc.ConsentRequired):
        _deliver(gated, _argv(exe))


def test_changed_secret_references_require_fresh_consent(gated, exe):
    gated["registry"].add("other-token", "sm-other-token")
    gated["backend"].set("sm-other-token", SECRET2)
    _grant(gated, exe, scope="persistent")
    with pytest.raises(cc.ConsentRequired):
        _deliver(gated, [exe, "--token", "{{secret:other-token}}"])
    with pytest.raises(cc.ConsentRequired):
        _deliver(gated, _argv(exe, "{{secret:other-token}}"))


def test_multi_reference_grant_delivers_all_and_only_those(gated, exe):
    gated["registry"].add("other-token", "sm-other-token")
    gated["backend"].set("sm-other-token", SECRET2)
    argv = [exe, "--a", "{{secret:" + NAME + "}}", "--b", "{{secret:other-token}}"]
    _grant(gated, exe, scope="once", argv=argv)
    delivered = _deliver(gated, argv)
    assert delivered[2] == SECRET and delivered[4] == SECRET2
    label = [e["secret"] for e in gated["audit"].entries() if e["action"] == "consent_exec"]
    assert label and set(label[0].split(",")) == {SM, "sm-other-token"}


def test_unknown_reference_at_exec_is_refused(gated, exe):
    argv = [exe, "{{secret:ghost}}"]
    _grant(gated, exe, scope="once", argv=argv)
    with pytest.raises(UnknownReference):
        _deliver(gated, argv)


def test_a_pending_exact_grant_is_named_in_the_refusal(gated, exe):
    grant = cc.create_request(cc.build_binding(_argv(exe)))
    with pytest.raises(cc.ConsentRequired, match="pending human approval"):
        _deliver(gated, _argv(exe))
    assert cc.load_grant(grant.id).status == "pending"


def test_delivery_error_is_audited_and_a_once_grant_stays_consumed(stack, exe):
    from portunus.backend import BackendError

    stack["registry"].add(NAME, SM)  # registered but never filled
    stack["broker"].gate(NAME, on=True)
    grant = _grant(stack, exe, scope="once")
    with pytest.raises(BackendError):
        _deliver(stack, _argv(exe))
    results = _audit_results(stack, "consent_exec")
    assert any(r.startswith("ok grant:") for r in results)
    assert any(r == f"delivery-error:BackendError grant:{grant.id}" for r in results)
    assert cc.load_grant(grant.id).status == "consumed"  # fail closed


# --- vault policy is rechecked before delivery -----------------------------------


def test_gated_ref_without_consent_still_needs_classic_approval(gated, exe):
    _grant(gated, exe, scope="persistent")
    with pytest.raises(ApprovalRequired):
        gated["resolver"].resolve_call("{{secret:" + NAME + "}}", lambda s: None)
    gated["broker"].approve(NAME, ttl_seconds=600)
    seen = {}
    gated["resolver"].resolve_call("{{secret:" + NAME + "}}",
                                   lambda s: seen.setdefault("v", s))
    assert seen["v"] == SECRET


def test_consent_does_not_consume_a_classic_single_use_approval(gated, exe, monkeypatch):
    monkeypatch.setenv("DOSTAL_AGENT", "bot")
    gated["broker"].approve(NAME, ttl_seconds=600, once=True, requester="bot")
    _grant(gated, exe, scope="once")
    assert _deliver(gated, _argv(exe))[-1] == SECRET
    token = gated["broker"].approvals_dir / NAME
    assert token.exists()  # the classic window was neither consulted nor used up
    seen = {}
    gated["resolver"].resolve_call("{{secret:" + NAME + "}}",
                                   lambda s: seen.setdefault("v", s))
    assert seen["v"] == SECRET
    assert not token.exists()


def test_dropped_ref_denied_even_with_a_grant_and_grant_not_consumed(gated, exe):
    grant = _grant(gated, exe, scope="once")
    gated["registry"].set_state(NAME, "dropped")
    with pytest.raises(NotInjectable):
        _deliver(gated, _argv(exe))
    assert cc.load_grant(grant.id).status == "active"
    assert cc.load_grant(grant.id).uses == 0
    assert any("denied:policy" in r for r in _audit_results(gated, "consent_exec"))


def test_roles_enforcement_denies_even_with_a_grant(gated, exe, monkeypatch):
    from portunus.roles import set_enforcement, set_policy

    monkeypatch.setenv("DOSTAL_AGENT", "bot")
    grant = _grant(gated, exe, scope="once")
    set_policy("project", "demo", "dev", ["read"], principal="someone-else")
    set_enforcement(True)
    with pytest.raises(NotAuthorized):
        _deliver(gated, _argv(exe))
    assert cc.load_grant(grant.id).status == "active"


def test_proof_must_cover_the_reference_and_be_unexpired(gated):
    ref = gated["registry"].get(NAME)
    proof = cc.ConsentProof(grant_id="a" * 16, scope="once", refs=("other",),
                            expires_at=0)
    with pytest.raises(ApprovalRequired, match="not covered"):
        gated["broker"].check_injectable(NAME, requester=Identity.from_env(),
                                         command_grant=proof)
    expired = cc.ConsentProof(grant_id="b" * 16, scope="once", refs=(NAME,),
                              expires_at=int(time.time()) - 1)
    with pytest.raises(ApprovalRequired, match="expired"):
        gated["broker"].check_injectable(NAME, requester=Identity.from_env(),
                                         command_grant=expired)
    assert ref.name == NAME


# --- concurrent single-use -------------------------------------------------------


def test_concurrent_once_attempts_deliver_exactly_one(gated, exe):
    grant = _grant(gated, exe, scope="once")

    def attempt(_):
        try:
            _deliver(gated, _argv(exe))
            return "ok"
        except cc.ConsentRequired:
            return "refused"

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(attempt, range(8)))
    assert results.count("ok") == 1
    assert results.count("refused") == 7
    spent = cc.load_grant(grant.id)
    assert spent.status == "consumed" and spent.uses == 1
    oks = [r for r in _audit_results(gated, "consent_exec") if r.startswith("ok")]
    assert len(oks) == 1


# --- value-free history ------------------------------------------------------------


def test_history_is_value_free_end_to_end(gated, exe, home, monkeypatch):
    monkeypatch.setenv("DOSTAL_AGENT", "bot")
    monkeypatch.setenv("DOSTAL_TASK", "T-9")
    grant = _grant(gated, exe, scope="once")
    _deliver(gated, _argv(exe))
    log_text = (home / "audit.log").read_text()
    assert SECRET not in log_text
    assert SM in log_text  # the SM name is safe metadata
    for path in (home / "command-grants").glob("*.json"):
        assert SECRET not in path.read_text()
    entries = [e for e in gated["audit"].entries() if e["action"] == "consent_exec"]
    ok = [e for e in entries if e["result"].startswith("ok")]
    assert ok and ok[0]["actor"] == "bot" and ok[0]["task"] == "T-9"
    assert f"grant:{grant.id}" in ok[0]["result"]
    assert gated["audit"].verify()


def test_module_structurally_never_fetches_a_value():
    """The consent module binds, matches, consumes and audits -- the ONLY
    value path is handing argv to Resolver.resolve_exec. AST-level proof,
    the same discipline leakscan/agent_setup/update use."""
    tree = ast.parse(inspect.getsource(cc))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            attr = node.func.attr
            if attr == "access":
                # os.access() is the executability check; a VAULT .access()
                # (any other receiver) is what must never happen here.
                receiver = node.func.value
                assert isinstance(receiver, ast.Name) and receiver.id == "os", \
                    "command_consent must never call a vault .access()"
            else:
                assert attr not in (
                    "_substitute", "_fetch", "resolve_call",
                    "resolve_to_tempfile", "otp",
                ), f"command_consent must never call .{attr}()"
        if isinstance(node, ast.ImportFrom):
            assert node.module not in ("backend", "localvault", "portunus.backend")
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert "backend" not in alias.name and "localvault" not in alias.name
    exec_calls = [n for n in ast.walk(tree)
                  if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                  and n.func.attr == "resolve_exec"]
    assert len(exec_calls) == 1  # the one boundary handoff


# --- CLI surface ---------------------------------------------------------------------


def test_cli_request_approve_exec_flow(gated, exe, monkeypatch, capsys):
    # main() builds its own stack: route it to the in-memory mock backend.
    monkeypatch.setenv("PORTUNUS_BACKEND", "mock")
    monkeypatch.setenv("PORTUNUS_MOCK_DOSTAL_DEPLOY_TOKEN", SECRET)
    monkeypatch.setenv("DOSTAL_AGENT", "bot")
    assert main(["consent", "request", "--scope", "once", "--purpose", "deploy",
                 "--exec", *_argv(exe)]) == 0
    out = capsys.readouterr().out
    assert SECRET not in out
    assert "{{secret:" + NAME + "}}" in out
    assert "portunus consent approve" in out
    grant = cc.list_grants()[0]
    monkeypatch.delenv("DOSTAL_AGENT")
    assert main(["consent", "approve", grant.id]) == 0
    capsys.readouterr()
    monkeypatch.setenv("DOSTAL_AGENT", "bot")
    captured = {}
    monkeypatch.setattr(os, "execvp",
                        lambda file, argv: captured.setdefault("argv", list(argv)))
    assert main(["consent", "exec", "--exec", *_argv(exe)]) == 0
    assert captured["argv"] == [os.path.realpath(exe), "--token", SECRET]
    assert main(["consent", "exec", "--exec", *_argv(exe)]) == 1
    assert "consumed" in capsys.readouterr().err


def test_cli_exec_without_a_grant_prints_the_value_free_preview(gated, exe, capsys):
    assert main(["consent", "exec", "--exec", *_argv(exe)]) == 1
    err = capsys.readouterr().err
    assert "consent request" in err
    assert "{{secret:" + NAME + "}}" in err
    assert SECRET not in err


@pytest.mark.parametrize("marker", ["DOSTAL_AGENT", "CLAUDECODE", "T3CODE_THREAD_ID",
                                    "MULTICA_AGENT_ID"])
def test_cli_agent_cannot_approve_or_deny(gated, exe, monkeypatch, capsys, marker):
    grant = cc.create_request(cc.build_binding(_argv(exe)))
    monkeypatch.setenv(marker, "1")
    assert main(["consent", "approve", grant.id]) == 1
    assert main(["consent", "deny", grant.id]) == 1
    err = capsys.readouterr().err
    assert "cannot approve its own access" in err
    assert "consent request" in err
    assert cc.load_grant(grant.id).status == "pending"


def test_cli_approve_needs_the_factor_when_enrolled(gated, exe, home, monkeypatch, capsys):
    from portunus import approval as approval_mod

    secret = approval_mod.new_secret()
    step = int(time.time()) // approval_mod.TOTP_STEP - 1
    approval_mod.enroll(secret, approval_mod.totp(secret, step))
    grant = cc.create_request(cc.build_binding(_argv(exe)))
    assert main(["consent", "approve", grant.id]) == 1  # no tty, no code
    now_step = int(time.time()) // approval_mod.TOTP_STEP
    live = {approval_mod.totp(secret, st) for st in range(now_step - 2, now_step + 3)}
    wrong = next(c for c in (f"{i:06d}" for i in range(10)) if c not in live)
    assert main(["consent", "approve", grant.id, "--code", wrong]) == 1
    assert cc.load_grant(grant.id).status == "pending"
    step += 1
    assert main(["consent", "approve", grant.id,
                 "--code", approval_mod.totp(secret, step)]) == 0
    assert cc.load_grant(grant.id).status == "active"
    assert cc.load_grant(grant.id).factor == "totp"
    capsys.readouterr()


def test_cli_request_refuses_wildcards_and_unknown_refs(gated, exe, capsys):
    assert main(["consent", "request", "--exec", *_argv(exe, "*.txt")]) == 1
    assert "wildcard" in capsys.readouterr().err
    assert main(["consent", "request", "--exec", exe, "{{secret:ghost}}"]) == 1
    assert "unknown reference" in capsys.readouterr().err
    assert cc.list_grants() == []


def test_cli_list_show_revoke_end_task_are_value_free(gated, exe, monkeypatch, capsys):
    monkeypatch.setenv("DOSTAL_TASK", "T-1")
    grant = _grant(gated, exe, scope="task", task="T-1")
    assert main(["consent", "list", "--json"]) == 0
    out = capsys.readouterr().out
    assert SECRET not in out and grant.id in out
    assert main(["consent", "show", grant.id, "--json"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["grant_id"] == grant.id and shown["status"] == "active"
    assert SECRET not in json.dumps(shown)
    assert main(["consent", "end-task", "T-1"]) == 0
    assert "revoked 1" in capsys.readouterr().out
    assert cc.load_grant(grant.id).status == "revoked"
    assert main(["consent", "revoke", grant.id]) == 1  # already revoked
    capsys.readouterr()


def test_cli_revoke_a_pending_grant(gated, exe, capsys):
    grant = cc.create_request(cc.build_binding(_argv(exe)))
    assert main(["consent", "revoke", grant.id]) == 0
    assert cc.load_grant(grant.id).status == "revoked"
    assert any(r.startswith(f"revoked:{grant.id}")
               for r in _audit_results(gated, "consent_revoke"))
    capsys.readouterr()
