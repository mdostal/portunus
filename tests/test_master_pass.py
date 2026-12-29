"""Master pass in three parts (PANT-3806): approvals by phone.

Builds on the proof tests (PANT-3805): an isolated PORTUNUS_HOME, a pinned
clock, people with a totp app. scrypt runs with a small cost here so the
suite stays fast; one test checks the real cost is what gets stored."""
import base64
import io
import json
import logging
import sys

import pytest

from portunus import master_pass as mp
from portunus import proof
from portunus.audit import AuditChain
from portunus.cli import main
from test_proof import (ALICE, BOB, Tty, clock, do_issue, do_verify, enrol, entries,  # noqa: F401
                        issue_req, on, payload, phash, refused, refused_issue)

PASS = {"image": "a purple giraffe reading the newspaper",
        "number": "7923",
        "phrase": "giraffes never buy umbrellas"}
SPOKEN = {"image": "Um, a purple giraffe... reading the newspaper.",
          "number": "seven nine two three",
          "phrase": "Giraffes never buy umbrellas!"}
OTHER = {"image": "an orange whale painting fences",
         "number": "580416",
         "phrase": "whales prefer jazz on sundays"}
# Every word that is part of a pass here: none may show up anywhere.
SECRET_WORDS = ["purple", "giraffe", "newspaper", "7923", "umbrellas", "orange", "whale",
                "fences", "580416", "jazz", "sundays", "wrongword"]


@pytest.fixture(autouse=True)
def cheap_scrypt(monkeypatch):
    monkeypatch.setattr(mp, "SCRYPT_N", 2 ** 10)


@pytest.fixture
def notified(on, monkeypatch, tmp_path):
    """The owner's alert command: a script that appends what it gets."""
    log = tmp_path / "alerts.jsonl"
    script = tmp_path / "alert.py"
    script.write_text("import sys\nopen(sys.argv[1], 'a').write(sys.stdin.read() + '\\n')\n")
    proof.configure(AuditChain(), [], [], None, [], [],
                    notify_command=[sys.executable, str(script), str(log)])
    return lambda: [json.loads(line) for line in log.read_text().splitlines()] \
        if log.exists() else []


@pytest.fixture
def pass_on(on, clock):
    proof.configure(AuditChain(), ["master-pass"], [], None, [], [], before_review=True)
    return on


@pytest.fixture
def alice(pass_on, clock):
    p = enrol(ALICE, clock)
    proof.enroll_master_pass(AuditChain(), ALICE, PASS)
    return p


def pass_answer(parts, entry="voice"):
    return {"method": "master-pass", "entry": entry, "parts": parts}


def pair(parts, names):
    return {k: parts[k] for k in names}


def everything_on_disk():
    return "".join(p.read_text(errors="ignore") for p in proof.home().rglob("*") if p.is_file())


# --- speech is not exact, but a different word matters ---------------------------

@pytest.mark.parametrize("said, number, want", [
    ("Seven nine", True, "79"), ("79", True, "79"), ("seventy-nine.", True, "79"),
    ("7 9", True, "79"), ("Um, nineteen eighty four", True, "1984"),
    ("twenty twenty four", True, "2024"), ("one hundred and five", True, "105"),
    ("oh oh seven", True, "007"), ("two thousand five", True, "2005"),
    ("Snow White & the 7 Dwarfs!", False, "snow white and the 7 dwarfs"),
    ("snow white and the seven dwarfs", False, "snow white and the 7 dwarfs"),
    ("Don\u2019t STOP, caf\u00e9", False, "dont stop cafe"),
    ("rock and roll", False, "rock and roll")])
def test_spoken_and_written_forms_agree(said, number, want):
    assert mp.normalize(said, number) == want


def test_a_different_word_still_matters():
    n = mp.normalize
    assert n("a purple giraffe reading") != n("a purple giraffe eating")
    assert n("a purple giraffe") != n("the purple giraffe")
    assert n("7923", True) != n("7932", True)
    assert n("oh", False) == "oh"      # only the number part reads "oh" as zero


def test_spoken_pass_matches_the_written_one(alice):
    body = payload(channel="phone")
    out = do_issue(body, [pass_answer(SPOKEN)])
    assert (out["method"], out["factors"], out["strength"]) == ("master-pass", ["master-pass"], 1)
    assert do_verify(out)["verified"] is True


# --- setup: owner's terminal, weak parts refused, no example ---------------------

@pytest.mark.parametrize("part, value, rule", [
    ("image", "a cat", "at least 3 words"),
    ("image", "red red red red", "repeated"),
    ("image", "the eiffel tower", "too common"),
    ("phrase", "I love you so much", "too common"),
    ("phrase", "open sesame", "at least 3 words"),
    ("phrase", "Correct horse, battery staple!", "too common"),
    ("number", "123", "at least 4 digits"),
    ("number", "1111", "repeated"),
    ("number", "one two three four five", "counting"),
    ("number", "9876", "counting"),
    ("number", "nineteen eighty four", "too common"),
    ("number", "2580", "too common"),
    ("number", "4545", "twice"),
    ("number", "seven apples", "digits only")])
def test_weak_parts_are_refused_without_repeating_them(pass_on, part, value, rule):
    parts = {**PASS, part: value}
    with pytest.raises(proof.ProofError) as info:
        proof.enroll_master_pass(AuditChain(), ALICE, parts)
    assert info.value.reason == "weak_pass"
    assert rule in str(info.value) and part in str(info.value)
    for word in mp.normalize(value, part == "number").split():
        if len(word) > 3:
            assert word not in str(info.value).lower()
    assert "master-pass" not in proof._load()["enrolled"].get(ALICE, {})


def test_parts_must_differ_and_not_hide_the_number(pass_on):
    for parts in ({**PASS, "phrase": PASS["image"]},
                  {**PASS, "phrase": "my lucky number is 7923"}):
        with pytest.raises(proof.ProofError) as info:
            proof.enroll_master_pass(AuditChain(), ALICE, parts)
        assert info.value.reason == "weak_pass"


def test_setup_at_the_terminal_asks_twice_and_shows_no_example(pass_on, monkeypatch, capsys):
    import portunus.cli as cli
    prompts = []
    typed = iter([PASS["image"], PASS["image"], PASS["number"], "seven nine two three",
                  PASS["phrase"], PASS["phrase"]])

    def fake_getpass(prompt=""):
        prompts.append(prompt)
        return next(typed)
    monkeypatch.setattr(cli.getpass, "getpass", fake_getpass)
    monkeypatch.setattr(sys, "stdin", Tty())
    assert main(["proof", "enroll", "--person", ALICE, "--method", "master-pass"]) == 0
    cap = capsys.readouterr()
    assert json.loads(cap.out) == {"enrolled": True, "person": ALICE, "method": "master-pass",
                                   "ask": 3}
    shown = (cap.err + " ".join(prompts)).lower()
    for hint in ("e.g", "example", "such as", "like:", "for instance"):
        assert hint not in shown
    assert len(prompts) == 6


def test_setup_mismatch_saves_nothing(pass_on, monkeypatch, capsys):
    import portunus.cli as cli
    typed = iter([PASS["image"], OTHER["image"]])
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": next(typed))
    monkeypatch.setattr(sys, "stdin", Tty())
    assert main(["proof", "enroll", "--person", ALICE, "--method", "master-pass"]) == 1
    assert json.loads(capsys.readouterr().out)["error"] == "pass_mismatch"
    assert ALICE not in proof._load()["enrolled"]


@pytest.mark.parametrize("argv, env, stdin, error", [
    (["--passkey"], {}, "{}", "needs_terminal"),           # never from afar, not even a passkey
    ([], {"CLAUDECODE": "1"}, Tty(), "refused_agent"),     # never by an agent
    ([], {}, io.StringIO(""), "needs_terminal")])          # never from a channel's pipe
def test_setup_and_change_only_at_the_owners_terminal(alice, monkeypatch, capsys, argv, env,
                                                       stdin, error):
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(sys, "stdin", stdin if not isinstance(stdin, str) else io.StringIO(stdin))
    assert main(["proof", "enroll", "--person", ALICE, "--method", "master-pass", *argv]) == 1
    assert json.loads(capsys.readouterr().out)["error"] == error
    body = payload(channel="phone")
    assert do_issue(body, [pass_answer(PASS)])          # the old pass still stands


def test_changing_the_pass_retires_the_old_one(alice):
    proof.enroll_master_pass(AuditChain(), ALICE, OTHER, by="terminal")
    body = payload(channel="phone")
    refused_issue(body, [pass_answer(PASS)], "bad_pass")
    body = payload(channel="phone", nonce="m" * 22)
    assert do_issue(body, [pass_answer(OTHER)])
    assert entries("proof_enroll")[-1]["result"].endswith("method:master-pass ask:3 changed:yes "
                                                          "by:terminal")


# --- only slow, salted hashes, never one part alone ------------------------------

def test_only_joint_salted_scrypt_hashes_are_kept(pass_on, monkeypatch):
    monkeypatch.setattr(mp, "SCRYPT_N", 2 ** 15)
    proof.enroll_master_pass(AuditChain(), ALICE, PASS)
    proof.enroll_master_pass(AuditChain(), BOB, PASS)
    a, b = proof._pass_record(ALICE), proof._pass_record(BOB)
    assert (a["kdf"], a["n"], a["r"], a["p"]) == ("scrypt", 2 ** 15, 8, 1)
    assert list(a["hashes"]) == ["image+number+phrase"]        # one hash, all parts together
    assert a["salt"] != b["salt"] and a["hashes"] != b["hashes"]  # salted per person
    assert len(base64.b64decode(a["salt"])) == 16
    raw = (proof.home() / proof.VAULT_NAME).read_text()
    assert "scrypt" not in raw and "giraffe" not in raw        # and the record is encrypted


def test_two_part_asking_stores_pairs_but_never_a_single_part(pass_on):
    proof.enroll_master_pass(AuditChain(), ALICE, PASS, ask=2)
    record = proof._pass_record(ALICE)
    assert sorted(record["hashes"]) == ["image+number", "image+number+phrase", "image+phrase",
                                        "number+phrase"]
    norm = mp.normalize_parts(PASS)
    salt = base64.b64decode(record["salt"])
    for name in mp.PARTS:     # a thief who guesses one part right still has nothing to match
        alone = base64.b64encode(mp._kdf(mp._message(norm, [name]), salt, record["n"],
                                         record["r"], record["p"])).decode()
        assert alone not in record["hashes"].values()
    assert not mp.matches(record, {"number": PASS["number"]})


# --- a wrong try says nothing about which part, three end the attempt -------------

def test_a_wrong_try_never_says_which_part(alice):
    messages = set()
    for i, part in enumerate(mp.PARTS):
        body = payload(channel="phone", nonce=f"p{i}" * 11)
        err = refused_issue(body, [pass_answer({**PASS, part: OTHER[part]})], "bad_pass")
        messages.add(str(err))
        alice_state = proof._load()
        proof._save({**alice_state, "failures": {}})    # keep the wait out of this test
    assert messages == {"the master pass is wrong"}


def test_three_wrong_tries_end_the_attempt_and_the_owner_is_told(alice, notified, clock):
    body = payload(channel="phone")
    wrong = pass_answer({**PASS, "phrase": "giraffes never buy wrongword"})
    refused_issue(body, [wrong], "bad_pass")
    refused_issue(body, [wrong], "bad_pass")
    err = refused_issue(body, [wrong], "attempt_ended")
    assert "new one" in str(err)
    clock["t"] += 31                                    # the wait is over, the challenge is not back
    refused_issue(body, [pass_answer(PASS)], "attempt_ended")
    body = payload(channel="phone", nonce="z" * 22)     # a new challenge, after the wait
    assert do_issue(body, [pass_answer(PASS)])
    alerts = notified()
    assert alerts and alerts[-1]["event"] == "attempt_ended"
    assert alerts[-1] == {"format": proof.ALERT_FORMAT, "at": alerts[-1]["at"],
                          "event": "attempt_ended", "person": ALICE, "channel": "phone",
                          "method": "master-pass", "failures": 3, "waitSeconds": 30,
                          "reason": "bad_pass"}
    assert entries("proof_notify")[-1]["result"].startswith("ok event:attempt_ended")


def test_waiting_times_grow(alice, clock):
    for i in range(3):
        body = payload(channel="phone", nonce=f"g{i}" * 11)
        refused_issue(body, [pass_answer({**PASS, "number": "1357"})], "bad_pass")
    assert proof._load()["failures"][ALICE]["until"] - clock["t"] == 30
    clock["t"] += 31
    body = payload(channel="phone", nonce="h" * 22)
    refused_issue(body, [pass_answer({**PASS, "number": "1357"})], "bad_pass")
    assert proof._load()["failures"][ALICE]["until"] - clock["t"] == 60


def test_a_failing_alert_command_changes_nothing(alice, monkeypatch, clock):
    proof.configure(AuditChain(), [], [], None, [], [], notify_command=["/nonexistent/alert"])
    body = payload(channel="phone")
    for _ in range(2):
        refused_issue(body, [pass_answer(OTHER)], "bad_pass")
    refused_issue(body, [pass_answer(OTHER)], "attempt_ended")
    assert entries("proof_notify")[-1]["result"].startswith("refused:reason:notify_failed")


# --- overheard: rolling code too, or two parts at a time --------------------------

def test_a_caller_can_require_the_pass_plus_a_rolling_code(alice, clock):
    proof.configure(AuditChain(), [], [], None, [], [], pass_with_code=True)
    body = payload(channel="phone")
    refused_issue(body, [pass_answer(PASS)], "needs_code")
    out = do_issue(body, [pass_answer(PASS), alice.answer("totp", phash(body))])
    assert (out["method"], out["factors"], out["strength"]) == (
        "master-pass-and-totp", ["master-pass", "totp"], 2)
    verdict = do_verify(out)
    assert verdict["verified"] is True and set(verdict["factors"]) == {"master-pass", "totp"}
    assert proof.methods()["passWithCode"] is True


def test_a_recorded_pass_alone_fails_when_a_code_is_required(alice, clock):
    proof.configure(AuditChain(), [], [], 2, [], [])        # Human Review's together: 2
    body = payload(channel="phone")
    out = do_issue(body, [pass_answer(PASS), alice.answer("totp", phash(body))])
    assert out["strength"] == 2
    clock["t"] += 30
    replay = payload(channel="phone", nonce="r" * 22)       # same words, played back
    refused_issue(replay, [pass_answer(PASS)], "not_enough_methods")
    refused_issue(replay, [pass_answer(PASS), {"method": "totp", "code": "000000"}], "bad_code")


def test_two_parts_per_call_and_never_the_same_pair_twice_in_a_row(pass_on, clock):
    proof.enroll_master_pass(AuditChain(), ALICE, PASS, ask=2)
    first = proof.ask(AuditChain(), ALICE)["parts"]
    assert len(first) == 2 and proof.ask(AuditChain(), ALICE)["parts"] == first    # sticky
    body = payload(channel="phone")
    refused_issue(body, [pass_answer(PASS)], "wrong_parts")    # all three is not what was asked
    assert do_issue(body, [pass_answer(pair(SPOKEN, first))])
    second = proof.ask(AuditChain(), ALICE)["parts"]
    assert second != first and len(second) == 2
    # Someone who recorded the first call has one of the two parts asked now, not both.
    replay = payload(channel="phone", nonce="e" * 22)
    heard = pair(PASS, first)
    refused_issue(replay, [pass_answer(heard)], "wrong_parts")
    missing = (set(second) - set(first)).pop()
    guess = {**pair(PASS, set(second) & set(first)), missing: OTHER[missing]}
    refused_issue(replay, [pass_answer(guess)], "bad_pass")
    assert proof.ask(AuditChain(), ALICE)["parts"] == second   # a wrong answer draws no new pair


def test_dropping_the_call_does_not_draw_a_new_pair(pass_on):
    proof.enroll_master_pass(AuditChain(), ALICE, PASS, ask=2)
    asked = {tuple(proof.ask(AuditChain(), ALICE)["parts"]) for _ in range(20)}
    assert len(asked) == 1


def test_ask_needs_the_method_on_and_set_up(on):
    with pytest.raises(proof.ProofError) as info:
        proof.ask(AuditChain(), ALICE)
    assert info.value.reason == "method_off"


# --- a chat keeps what is typed --------------------------------------------------

@pytest.mark.parametrize("entry", ["chat", "typed", None, ""])
def test_a_pass_typed_into_a_chat_is_refused(alice, entry):
    body = payload(channel="telegram")
    answer = pass_answer(PASS, entry=entry)
    refused_issue(body, [answer], "needs_private_entry")
    assert do_issue(body, [pass_answer(PASS, entry="private-field")])


# --- the switch after a suspected leak -------------------------------------------

def test_one_command_switches_it_off_everywhere(alice, notified, monkeypatch, capsys, clock):
    proof.enroll_master_pass(AuditChain(), BOB, OTHER)
    body = payload(channel="phone")
    open_proof = do_issue(body, [pass_answer(PASS)])
    monkeypatch.setenv("CLAUDECODE", "1")      # an agent may pull it for the owner on a call
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    assert main(["proof", "off", "--method", "master-pass", "--reason", "overheard"]) == 0
    assert json.loads(capsys.readouterr().out) == {"off": True, "method": "master-pass",
                                                   "forgotten": 2, "proofsDropped": 1}
    refused(do_verify(open_proof), "unknown_proof")
    body = payload(channel="phone", nonce="o" * 22)
    refused_issue(body, [pass_answer(PASS)], "method_off")
    assert not proof._vault().has(proof._seed_key(ALICE, "master-pass"))
    assert not proof._vault().has(proof._seed_key(BOB, "master-pass"))
    assert proof._vault().has(proof._seed_key(ALICE, "totp"))    # other methods stay
    assert entries("proof_off")[-1]["result"] == ("ok method:master-pass forgotten:2 proofs:1 "
                                                  "why:overheard")
    assert notified()[-1]["event"] == "method_off"
    # Turning it back on is the owner's, at the terminal.
    assert main(["proof", "config", "--enable", "master-pass", "--before-review"]) == 1
    assert json.loads(capsys.readouterr().out)["error"] == "refused_agent"


# --- review gate -----------------------------------------------------------------

def test_master_pass_stays_off_until_its_security_review(on, monkeypatch, capsys):
    with pytest.raises(proof.ProofError) as info:
        proof.configure(AuditChain(), ["master-pass"], [], None, [], [])
    assert info.value.reason == "needs_review"
    assert "master-pass" not in proof.load_config()["methods"]
    rows = {r["method"]: r for r in proof.methods()["methods"]}
    assert rows["master-pass"]["reviewed"] is False and rows["master-pass"]["state"] == \
        "needs-review"
    proof.configure(AuditChain(), ["master-pass"], [], None, [], [], before_review=True)
    assert entries("proof_config")[-1]["result"].endswith("review:skipped")


# --- no part ever leaks ----------------------------------------------------------

def test_no_part_reaches_output_errors_logs_audit_state_or_alerts(alice, notified, monkeypatch,
                                                                    capsys, caplog):
    caplog.set_level(logging.DEBUG)
    wrong = {**SPOKEN, "phrase": "giraffes never buy wrongword"}
    errors = []
    for i, parts in enumerate([wrong, wrong, wrong, SPOKEN]):
        body = payload(channel="phone", nonce=f"k{i}" * 11)
        monkeypatch.setattr(sys, "stdin", io.StringIO(issue_req(body, [pass_answer(parts)])))
        main(["proof", "issue"])
        try:
            do_issue(payload(channel="phone", nonce=f"q{i}" * 11), [pass_answer(parts)])
        except proof.ProofError as exc:
            errors.append(f"{exc.reason} {exc}")
    proof.ask(AuditChain(), ALICE)
    cap = capsys.readouterr()
    assert "bad_pass" in cap.out and "too_many_failures" in cap.out
    seen = " ".join([cap.out, cap.err, caplog.text,
                     everything_on_disk(), json.dumps(notified()), " ".join(errors),
                     json.dumps(AuditChain().entries())]).lower()
    assert errors and notified()
    for word in SECRET_WORDS:
        assert word not in seen, word
