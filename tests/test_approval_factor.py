"""The authenticator factor fails closed (vdg-5): damaged files never read as
"not enrolled", guessing codes gets slow, and one code works once even when
two processes try it together."""
import json
import subprocess
import sys
import threading
import time

import pytest

from portunus import access, approval, prompt
from portunus import command_consent as cc
from portunus.cli import main

NAME = "visa-work"
STATE, VAULT = "approval-factor.json", "approval-factor.enc.json"
STEP = approval.TOTP_STEP


class Tty:
    def isatty(self):
        return True


class Factor:
    def __init__(self):
        self.secret = approval.new_secret()
        now = time.time()
        approval.enroll(self.secret, self.at(now - STEP), now=now - STEP)

    def at(self, now):
        return approval.totp(self.secret, int(now) // STEP)

    def wrong(self, now=None):
        step = int(time.time() if now is None else now) // STEP
        live = {approval.totp(self.secret, s) for s in range(step - 3, step + 4)}
        return next(c for c in (f"{i:06d}" for i in range(10)) if c not in live)


@pytest.fixture
def factor(home, monkeypatch):
    monkeypatch.delenv("PORTUNUS_BACKEND", raising=False)
    monkeypatch.setattr(sys, "stdin", Tty())
    return Factor()


@pytest.fixture
def gated(factor, stack):
    stack["registry"].add(NAME, "demo-visa-work", scope="shared", kind="card")
    stack["backend"].set("demo-visa-work", "FAKE")
    stack["broker"].gate(NAME, on=True)
    return stack


def _truncate_state(home):
    path = home / STATE
    path.write_text(path.read_text()[:12])


def _lose_state(home):
    (home / STATE).unlink()


def _damage_secret(home):
    (home / VAULT).write_text('{"approval-to')


def _swap_master_key(home):
    from cryptography.fernet import Fernet
    (home / "master.key").write_bytes(Fernet.generate_key())


STATE_DAMAGE = [_truncate_state, _lose_state]
ALL_DAMAGE = STATE_DAMAGE + [_damage_secret, _swap_master_key]


# --- damaged files ------------------------------------------------------------

def test_no_files_means_not_enrolled(home):
    assert approval.factor_enrolled() is False


@pytest.mark.parametrize("text", [
    "", "{", "[]", "null", "{}", '{"enrolled": false}', '{"enrolled": "yes", "last_step": 1}',
    '{"enrolled": true}', '{"enrolled": true, "last_step": "9"}', "\x00" * 40,
    '{"enrolled": true, "last_step": 1, "failures": -1}',
    '{"enrolled": true, "last_step": 1, "failures": 3, "failed_at": "x"}', "[" * 100_000])
def test_a_damaged_state_file_is_an_error_not_an_empty_start(factor, home, text):
    (home / STATE).write_text(text)
    for call in (approval.factor_enrolled, lambda: approval.verify_code("123456")):
        with pytest.raises(approval.FactorError) as exc:
            call()
        assert exc.value.reason == "factor-damaged"
        assert STATE in str(exc.value) and "approval enroll" in str(exc.value)
    assert (home / STATE).read_text() == text


def test_an_unreadable_state_file_is_an_error(factor, home):
    (home / STATE).unlink()
    (home / STATE).mkdir()
    with pytest.raises(approval.FactorError):
        approval.factor_enrolled()


def test_a_state_file_from_before_the_failure_counter_still_works(factor, home):
    state = json.loads((home / STATE).read_text())
    (home / STATE).write_text(json.dumps(
        {k: state[k] for k in ("enrolled", "enrolled_at", "last_step")}))
    assert approval.verify_code(factor.at(time.time())) is True


@pytest.mark.parametrize("damage", ALL_DAMAGE)
@pytest.mark.parametrize("argv", [
    ["approve", NAME], ["approval", "remove"], ["approval", "enroll"],
    ["approval", "enroll", "--replace"], ["consent", "approve", "0" * 32]])
def test_commands_refuse_when_the_factor_is_damaged(gated, factor, home, monkeypatch, capsys,
                                                    damage, argv):
    if argv == ["approval", "enroll"] and damage not in STATE_DAMAGE:
        pytest.skip("already refused: a factor is enrolled")
    monkeypatch.setattr("getpass.getpass", lambda *_: factor.at(time.time()))
    damage(home)
    before = {n: (home / n).read_bytes() for n in (STATE, VAULT) if (home / n).exists()}
    assert main(argv) == 1
    err = capsys.readouterr().err
    assert "damaged" in err and STATE in err and VAULT in err
    assert not (gated["broker"].approvals_dir / NAME).exists()
    assert {n: (home / n).read_bytes() for n in (STATE, VAULT) if (home / n).exists()} == before
    assert any("refused:factor-damaged" in e["result"] for e in gated["audit"].entries())


@pytest.mark.parametrize("damage", ALL_DAMAGE)
def test_access_decide_refuses_when_the_factor_is_damaged(gated, factor, home, monkeypatch,
                                                          capsys, damage):
    monkeypatch.setenv("DOSTAL_AGENT", "bot")
    monkeypatch.setattr(prompt, "available_surfaces", lambda **_: [])
    rid = access.submit(gated["broker"], NAME, "domain renewal")["request_id"]
    monkeypatch.delenv("DOSTAL_AGENT")
    damage(home)
    monkeypatch.setattr("getpass.getpass", lambda *_: factor.at(time.time()))
    assert main(["access", "decide", rid, "grant"]) == 1
    assert "damaged" in capsys.readouterr().err
    assert access.load(rid).status == "escalated"


@pytest.mark.parametrize("damage", STATE_DAMAGE)
def test_asking_while_the_factor_is_damaged_never_crashes(gated, factor, home, monkeypatch,
                                                          damage, tmp_path):
    monkeypatch.setenv("DOSTAL_AGENT", "bot")
    damage(home)
    out = approval.run_request(gated["registry"], gated["broker"], NAME, purpose="domain renewal",
                               surface="t3")
    assert out["approved"] is False and "damaged" in out["error"]
    out = access.submit(gated["broker"], NAME, "domain renewal")
    assert out["status"] == "escalated" and "damaged" in out["warning"]
    code = tmp_path / "code"
    code.write_text(factor.at(time.time()))
    code.chmod(0o600)
    done = access.complete_card(gated["broker"], NAME, out["request_id"], str(code))
    assert "damaged" in done["error"]


def test_status_commands_show_the_damage(gated, home, capsys):
    _truncate_state(home)
    assert main(["approval", "status", "--json"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["factor_enrolled"] is None and "damaged" in out["factor_error"]
    assert main(["approval", "status"]) == 1
    assert "damaged" in capsys.readouterr().out
    assert main(["approvals", "--json"]) == 0
    cap = capsys.readouterr()
    assert json.loads(cap.out)[0]["factor_required"] is True
    assert "damaged" in cap.err


def test_the_owner_recovers_by_deleting_both_files(factor, home, monkeypatch):
    _truncate_state(home)
    (home / STATE).unlink()
    (home / VAULT).unlink()
    seen = {}
    monkeypatch.setattr(approval, "new_secret", lambda: seen.setdefault("s", factor.secret))
    monkeypatch.setattr("getpass.getpass", lambda *_: factor.at(time.time()))
    monkeypatch.setattr("portunus.cli._private_screen", lambda: True)
    assert main(["approval", "enroll"]) == 0
    assert approval.factor_enrolled() is True


def test_removing_the_factor_leaves_a_clean_start(factor, home):
    assert main(["approval", "remove", "--code", factor.at(time.time())]) == 0
    assert approval.factor_enrolled() is False
    assert not (home / STATE).exists() and not (home / VAULT).exists()


def test_the_empty_vault_an_older_remove_left_is_not_a_factor(home):
    (home / VAULT).write_text("{}")
    assert approval.factor_enrolled() is False


# --- guessing -----------------------------------------------------------------

def _fail(factor, now, times):
    for _ in range(times):
        assert approval.verify_code(factor.wrong(now), now=now) is False


def test_wrong_codes_get_slower_and_the_wait_is_capped(factor):
    now, waits = time.time(), []
    _fail(factor, now, approval.FREE_TRIES - 1)
    for _ in range(10):
        _fail(factor, now, 1)
        with pytest.raises(approval.FactorError) as exc:
            approval.verify_code(factor.at(now), now=now)      # even the right code waits
        assert exc.value.reason == "too-many-codes"
        assert "try again in" in str(exc.value)
        step = next(s for s in range(1, 10_000) if approval._wait(
            approval._load_state(), now + s) == 0)
        waits.append(step)
        now += step
    assert waits == [30, 60, 120, 240, 480, 900, 900, 900, 900, 900]
    assert approval.MAX_WAIT == 900
    assert approval.verify_code(factor.at(now), now=now) is True    # the cap holds
    assert approval._load_state()["failures"] == 0
    _fail(factor, now, approval.FREE_TRIES)


def test_tries_during_the_wait_do_not_extend_it(factor):
    now = time.time()
    _fail(factor, now, approval.FREE_TRIES)
    for i in range(20):
        with pytest.raises(approval.FactorError):
            approval.verify_code(factor.wrong(now), now=now + i)
    assert approval.verify_code(factor.at(now + 30), now=now + 30) is True


def test_a_clock_set_back_does_not_lock_the_owner_out(factor):
    now = time.time()
    _fail(factor, now + 86_400, approval.FREE_TRIES)
    assert approval.verify_code(factor.at(now), now=now) is True


def test_text_that_cannot_be_a_code_is_not_a_guess(factor):
    for text in ("", "12345", "abcdef", "1234567", "１２３４５６") * 5:
        assert approval.verify_code(text) is False
    assert approval.verify_code(factor.at(time.time())) is True


def test_all_owner_commands_share_one_count_and_no_code_is_stored(gated, factor, home, monkeypatch,
                                                           capsys, tmp_path):
    pytest.importorskip("fido2")
    (home / "passkey-config.json").write_text(json.dumps(
        {"rp_id": "localhost", "origins": ["http://localhost"]}))
    wrong = factor.wrong()
    assert main(["approve", NAME, "--code", wrong]) == 1
    assert main(["passkey", "enroll-code", "--person", "alice", "--code", wrong]) == 1
    assert main(["approval", "remove", "--code", wrong]) == 1
    capsys.readouterr()
    good = factor.at(time.time())
    assert main(["approve", NAME, "--code", good]) == 1
    assert "too many wrong" in capsys.readouterr().err
    assert main(["passkey", "enroll-code", "--person", "alice", "--code", good]) == 1
    assert json.loads(capsys.readouterr().out)["error"] == "too_many_codes"
    # The agent's channel waits after its own wrong codes, and its request stays open.
    monkeypatch.setenv("DOSTAL_AGENT", "bot")
    for _ in range(approval.FREE_TRIES):
        assert approval.verify_code(wrong, source=approval.CODE_FILE) is False
    rid = approval.run_request(gated["registry"], gated["broker"], NAME, purpose="domain renewal",
                               surface="t3")["request_id"]
    code = tmp_path / "code"
    code.write_text(good)
    code.chmod(0o600)
    out = approval.run_request(gated["registry"], gated["broker"], NAME, request_id=rid,
                               code_file=str(code))
    assert out["approved"] is False and "too many wrong" in out["error"]
    assert approval.load_request(rid).status == "pending"
    assert any("refused:too-many-codes" in e["result"] for e in gated["audit"].entries())
    for name in (STATE, VAULT, "audit.log"):
        text = (home / name).read_text()
        assert f'"{wrong}"' not in text and f'"{good}"' not in text


def test_a_dialog_that_hits_the_wait_is_an_answer_not_a_crash(gated, factor, monkeypatch):
    _fail(factor, time.time(), approval.FREE_TRIES)
    monkeypatch.setattr(prompt, "_ask_dialog", lambda *a, **k: factor.at(time.time()))
    out = approval.run_request(gated["registry"], gated["broker"], NAME, purpose="domain renewal",
                               surface="zenity", which=lambda b: "/bin/" + b)
    assert out["approved"] is False and "too many wrong" in out["error"]
    assert approval.load_request(out["request_id"]).status == "pending"


# --- a code file from an agent has its own count ---------------------------------

def _code_file(tmp_path, code):
    path = tmp_path / "code"
    path.write_text(code)
    path.chmod(0o600)
    return path


def _ask_t3(gated):
    return approval.run_request(gated["registry"], gated["broker"], NAME,
                                purpose="domain renewal", surface="t3")["request_id"]


def _finish(gated, rid, path):
    return approval.run_request(gated["registry"], gated["broker"], NAME, request_id=rid,
                                code_file=str(path))


def test_wrong_code_files_never_make_the_owner_wait(gated, factor, monkeypatch, tmp_path):
    clock = [time.time()]
    monkeypatch.setattr(approval.time, "time", lambda: clock[0])
    monkeypatch.setenv("DOSTAL_AGENT", "bot")
    for _ in range(12):      # one wrong code each time the agent's wait is over
        out = _finish(gated, _ask_t3(gated), _code_file(tmp_path, factor.wrong(clock[0])))
        assert "did not match" in out["error"]
        clock[0] += approval._wait(approval._load_state(), clock[0], approval.CODE_FILE)
    out = _finish(gated, _ask_t3(gated), _code_file(tmp_path, factor.wrong(clock[0])))
    assert out["approved"] is False
    # The agent's path now waits, even with the right code ...
    good = factor.at(clock[0])
    out = _finish(gated, _ask_t3(gated), _code_file(tmp_path, good))
    assert "too many wrong" in out["error"] and "own terminal" in out["error"]
    # ... and the owner's does not.
    monkeypatch.delenv("DOSTAL_AGENT")
    assert main(["approve", NAME, "--code", good]) == 0
    # The owner's good code gives the agent no fresh tries.
    assert approval._wait(approval._load_state(), clock[0], approval.CODE_FILE) > 0


def test_wrong_access_cards_never_make_the_owner_wait(gated, factor, monkeypatch, tmp_path):
    monkeypatch.setenv("DOSTAL_AGENT", "bot")
    monkeypatch.setattr(prompt, "available_surfaces", lambda **_: [])
    for _ in range(approval.FREE_TRIES):
        rid = access.submit(gated["broker"], NAME, "domain renewal")["request_id"]
        path = _code_file(tmp_path, factor.wrong())
        assert access.complete_card(gated["broker"], NAME, rid, str(path))["status"] == "denied"
        assert not path.exists()
    assert sum("refused:bad-code" in e["result"] and "channel:t3" in e["result"]
               for e in gated["audit"].entries()) == approval.FREE_TRIES
    state = approval._load_state()
    assert state.get("failures", 0) == 0 and state["file_failures"] == approval.FREE_TRIES
    # Refused without being checked: audited, the file is gone, the request still waits.
    rid = access.submit(gated["broker"], NAME, "domain renewal")["request_id"]
    path = _code_file(tmp_path, factor.at(time.time()))
    out = access.complete_card(gated["broker"], NAME, rid, str(path))
    assert "too many wrong" in out["error"] and not path.exists()
    assert access.load(rid).status == "escalated"
    assert any("refused:too-many-codes" in e["result"] and rid in e["result"]
               for e in gated["audit"].entries())
    assert approval.verify_code(factor.at(time.time())) is True


def test_wrong_owner_codes_do_not_slow_the_card(factor):
    now = time.time()
    _fail(factor, now, approval.FREE_TRIES)
    with pytest.raises(approval.FactorError):
        approval.verify_code(factor.at(now), now=now)
    assert approval.verify_code(factor.at(now), now=now, source=approval.CODE_FILE) is True
    # One code still works once, whichever way it came in.
    later = now + 60
    code = factor.at(later)
    assert approval.verify_code(code, now=later, source=approval.CODE_FILE) is True
    assert approval.verify_code(code, now=later) is False


def test_the_guessing_odds_in_the_comment_are_right(factor):
    """Count the guesses each path allows in a day."""
    start, tries = time.time(), {}
    for source in (approval.OWNER, approval.CODE_FILE):
        now, tries[source] = start, 0
        while now < start + 86_400:
            assert approval.verify_code(factor.wrong(now), now=now, source=source) is False
            tries[source] += 1
            now += approval._wait(approval._load_state(), now, source)
    assert tries == {approval.OWNER: 102, approval.CODE_FILE: 20}

    def chance(guesses):
        live = 2 * approval.TOTP_WINDOW + 1
        return 1 - (1 - live / 10 ** approval.TOTP_DIGITS) ** guesses

    assert 1 / 16_750 < chance(20) < 1 / 16_600 and 0.021 < chance(20 * 365) < 0.022
    assert 1 / 2750 < chance(122) < 1 / 2700 and 0.12 < chance(122 * 365) < 0.13


def test_the_agents_path_stops_after_twenty_wrong_codes_a_day(factor):
    start = now = time.time()
    for i in range(approval.FILE_DAILY):
        assert approval.verify_code(factor.wrong(now), now=now, source=approval.CODE_FILE) is False
        if i == 9:      # a good code ends the waits, not the day
            now += approval._wait(approval._load_state(), now, approval.CODE_FILE)
            assert approval.verify_code(factor.at(now), now=now, source=approval.CODE_FILE)
        if i < approval.FILE_DAILY - 1:
            now += approval._wait(approval._load_state(), now, approval.CODE_FILE)
    now += approval.MAX_WAIT + 1
    with pytest.raises(approval.FactorError) as exc:
        approval.verify_code(factor.at(now), now=now, source=approval.CODE_FILE)
    assert exc.value.reason == "too-many-codes" and "own terminal" in str(exc.value)
    assert approval._wait(approval._load_state(), now, approval.CODE_FILE) == \
        int(start) + 86_400 - int(now)
    assert approval.verify_code(factor.at(now), now=now) is True       # the owner's own path
    tomorrow = start + 86_401
    assert approval.verify_code(factor.at(tomorrow), now=tomorrow, source=approval.CODE_FILE)


@pytest.mark.parametrize("answer, reason, status", [
    ("wrong", "bad-code", "denied"), ("waiting", "too-many-codes", "escalated")])
def test_a_refused_access_dialog_code_is_audited(gated, factor, monkeypatch, answer, reason,
                                                 status):
    monkeypatch.setenv("DOSTAL_AGENT", "bot")
    monkeypatch.setattr(prompt, "choose_surface", lambda *_: "zenity")
    if answer == "waiting":
        _fail(factor, time.time(), approval.FREE_TRIES)
    monkeypatch.setattr(prompt, "_ask_dialog", lambda *a, **k: factor.wrong())
    out = access.submit(gated["broker"], NAME, "domain renewal")
    assert access.load(out["request_id"]).status == status
    assert any(f"refused:{reason} channel:dialog:zenity" in e["result"]
               for e in gated["audit"].entries())


# --- a damaged master.key is not a damaged factor --------------------------------

def test_a_corrupt_master_key_is_named_with_the_right_advice(gated, factor, home, monkeypatch,
                                                             capsys):
    key = (home / "master.key").read_bytes()
    (home / "master.key").write_bytes(key[:20])
    good = factor.at(time.time())
    with pytest.raises(approval.FactorError) as exc:
        approval.verify_code(good)
    assert exc.value.reason == "master-key-damaged"
    for text in ("master.key", "backup"):
        assert text in str(exc.value)
    assert "the approval factor is damaged" not in str(exc.value)
    for argv in (["approve", NAME, "--code", good], ["approval", "remove", "--code", good]):
        assert main(argv) == 1
        assert "master.key" in capsys.readouterr().err
    # Following the old advice ended in a ValueError.
    (home / STATE).unlink()
    (home / VAULT).unlink()
    monkeypatch.setattr("getpass.getpass", lambda *_: "000000")
    assert main(["approval", "enroll"]) == 1
    assert "master.key" in capsys.readouterr().err
    with pytest.raises(approval.FactorError) as exc:
        approval.enroll(factor.secret, good)
    assert exc.value.reason == "master-key-damaged"
    assert not (home / STATE).exists()


def test_restoring_the_master_key_brings_the_factor_back(factor, home):
    key = (home / "master.key").read_bytes()
    (home / "master.key").write_bytes(b"not a key")
    with pytest.raises(approval.FactorError):
        approval.verify_code(factor.at(time.time()))
    (home / "master.key").write_bytes(key)
    assert approval.verify_code(factor.at(time.time())) is True


# --- one code, once -------------------------------------------------------------

def test_a_code_works_once_across_threads(factor, monkeypatch):
    now, results, gate = time.time(), [], threading.Barrier(8)
    code, real = factor.at(now), approval._matching_step

    def slow(*args, **kwargs):
        step = real(*args, **kwargs)
        time.sleep(0.05)
        return step

    monkeypatch.setattr(approval, "_matching_step", slow)

    def attempt():
        gate.wait()
        try:
            results.append(approval.verify_code(code, now=now))
        except approval.FactorError:
            results.append(False)

    threads = [threading.Thread(target=attempt) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sorted(results) == [False] * 7 + [True]


def test_wrong_codes_from_many_processes_are_all_counted(factor):
    script = ("import sys\nfrom portunus import approval\n"
              "try: approval.verify_code(sys.argv[1])\nexcept approval.FactorError: pass\n")
    procs = [subprocess.Popen([sys.executable, "-c", script, factor.wrong()]) for _ in range(2)]
    assert [p.wait() for p in procs] == [0, 0]
    assert approval._load_state()["failures"] == 2


def test_a_busy_lock_is_a_refusal(factor, monkeypatch):
    from portunus.filelock import LockTimeout

    monkeypatch.setattr(approval, "flock_path",
                        lambda *_a, **_k: (_ for _ in ()).throw(LockTimeout("x")))
    with pytest.raises(approval.FactorError) as exc:
        approval.verify_code(factor.at(time.time()))
    assert exc.value.reason == "factor-busy"


# --- passkey commands keep printing one JSON object -----------------------------

@pytest.mark.parametrize("damage", ALL_DAMAGE)
@pytest.mark.parametrize("argv", [["enroll-code", "--person", "alice"],
                                  ["remove", "--person", "alice", "--credential-id=AAAA"]])
def test_passkey_commands_print_json_when_the_factor_is_damaged(factor, home, capsys, damage,
                                                                argv):
    code = factor.at(time.time())
    damage(home)
    assert main(["passkey", *argv, "--code", code]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["error"] == "factor_damaged" and STATE in out["message"]
    assert not (home / "passkeys.json").exists()


@pytest.mark.parametrize("argv, key", [
    ([], "error"), (["nope"], "error"), (["enroll-code"], "error"),
    (["list", "--bogus-123456"], "error"), (["remove", "--person", "a"], "error"),
    (["verify", "--bogus-123456"], "reason")])
@pytest.mark.parametrize("lead", [[], ["--home", "HOME"], ["--home=HOME"]])
def test_passkey_usage_errors_print_json(home, capsys, lead, argv, key):
    lead = [a.replace("HOME", str(home)) for a in lead]
    assert main([*lead, "passkey", *argv]) == 1
    cap = capsys.readouterr()
    out = json.loads(cap.out)
    assert out[key] == "bad_usage" and out.get("verified", False) is False
    assert "123456" not in cap.out and "usage:" in cap.err


def test_passkey_help_and_other_commands_keep_their_exit_codes(home, capsys):
    for argv, code in ((["passkey", "--help"], 0), (["approve"], 2)):
        with pytest.raises(SystemExit) as exc:
            main(argv)
        assert exc.value.code == code


def test_passkey_commands_print_json_on_any_error(home, monkeypatch, capsys):
    from portunus.backend import BackendError

    monkeypatch.setattr("portunus.cli.AuditChain",
                        lambda: (_ for _ in ()).throw(BackendError("detail")))
    assert main(["passkey", "list"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["error"] == "internal_error" and "detail" not in out["message"]
