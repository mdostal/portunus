"""Approval proofs (PANT-3805): prove who answered in a chat or on a call.

One proof, several methods: totp, hardware-code and key-pair. Every test
uses an isolated PORTUNUS_HOME (conftest) and a pinned clock."""
import base64
import hashlib
import io
import json
import sys

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

from portunus import passkey, proof
from portunus.audit import AuditChain
from portunus.cli import main
from portunus.totp import hotp

ALICE, BOB = "alice@example.com", "bob@example.com"
REQ = hashlib.sha256(b"request one").hexdigest()
T0 = 1_800_000_000.0
SEEDS = {ALICE: b"alice-seed-0123456789", BOB: b"bob-seed-0123456789xx"}
HW_SEEDS = {ALICE: b"alice-token-987654321", BOB: b"bob-token-98765432100"}


def b32(raw):
    return base64.b32encode(raw).decode().rstrip("=")


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


@pytest.fixture
def clock(monkeypatch):
    now = {"t": T0}
    monkeypatch.setattr(proof, "_now", lambda: now["t"])
    return now


@pytest.fixture
def on(home, clock):
    proof.configure(AuditChain(), ["totp", "hardware-code", "key-pair"], [], None, [], [])
    return home


class Person:
    """One person's authenticator app, hardware token and key."""

    def __init__(self, name, clock, key="ed25519"):
        self.name, self.clock, self.counter = name, clock, 0
        self.key = {"ed25519": lambda: ed25519.Ed25519PrivateKey.generate(),
                    "p256": lambda: ec.generate_private_key(ec.SECP256R1()),
                    "p384": lambda: ec.generate_private_key(ec.SECP384R1()),
                    "rsa": lambda: rsa.generate_private_key(65537, 2048)}[key]()
        self.pem = self.key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        self.key_id = proof.key_id_of(self.pem)

    def totp(self, offset=0):
        return hotp(SEEDS[self.name], int(self.clock["t"]) // 30 + offset)

    def press(self):
        self.counter += 1
        return hotp(HW_SEEDS[self.name], self.counter)

    def sign(self, payload_hash, pss=False):
        msg = proof.KEY_PAIR_CONTEXT + payload_hash.encode()
        if isinstance(self.key, ed25519.Ed25519PrivateKey):
            return self.key.sign(msg)
        if isinstance(self.key, ec.EllipticCurvePrivateKey):
            alg = hashes.SHA384() if self.key.curve.key_size >= 384 else hashes.SHA256()
            return self.key.sign(msg, ec.ECDSA(alg))
        pad = (padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32) if pss
               else padding.PKCS1v15())
        return self.key.sign(msg, pad, hashes.SHA256())

    def answer(self, method, payload_hash):
        if method == "totp":
            return {"method": "totp", "code": self.totp()}
        if method == "hardware-code":
            return {"method": "hardware-code", "code": self.press()}
        return {"method": "key-pair", "keyId": self.key_id,
                "signature": b64(self.sign(payload_hash))}


def enrol(name, clock, key="ed25519"):
    p = Person(name, clock, key)
    audit = AuditChain()
    proof.enroll_code_method(audit, name, "totp", b32(SEEDS[name]), p.totp())
    clock["t"] += 30    # the confirming code is used up; move on a step
    proof.enroll_code_method(audit, name, "hardware-code", b32(HW_SEEDS[name]), p.press(),
                             kind="counter")
    proof.enroll_key_pair(audit, name, p.pem)
    return p


@pytest.fixture
def alice(on, clock):
    return enrol(ALICE, clock)


@pytest.fixture
def bob(on, clock):
    return enrol(BOB, clock)


def payload(person=ALICE, channel="telegram", choice="approve", ttl=120, nonce="n" * 22,
            **over):
    body = {"purpose": "human-review.channel-answer/1", "requestHash": REQ, "choice": choice,
            "person": person, "channel": channel, "nonce": nonce,
            "expiresAt": int((proof._now() + ttl) * 1000), "acknowledged": True}
    body.update(over)
    return body


def phash(body):
    return hashlib.sha256(passkey.canonical_json(body)).hexdigest()


def issue_req(body, answers):
    return json.dumps({"format": proof.ISSUE_FORMAT, "payload": body, "answers": answers})


def do_issue(body, answers):
    return proof.issue(AuditChain(), issue_req(body, answers))


def refused_issue(body, answers, reason):
    with pytest.raises(proof.ProofError) as info:
        do_issue(body, answers)
    assert info.value.reason == reason, str(info.value)
    return info.value


def verify_req(issued, payload_hash=None, person=None, channel=None, proof_obj=None):
    return json.dumps({"format": proof.VERIFY_FORMAT,
                       "payloadHash": payload_hash or issued["payloadHash"],
                       "person": person or issued["person"],
                       "channel": channel or issued["channel"],
                       "proof": proof_obj or issued["proof"]})


def do_verify(issued, **over):
    return proof.verify(AuditChain(), verify_req(issued, **over))


def refused(result, reason):
    assert result == {"verified": False, "reason": reason, "message": result["message"]}
    assert result["message"]


def entries(action):
    return [e for e in AuditChain().entries() if e["action"] == action]


METHODS = ["totp", "hardware-code", "key-pair"]


# --- the answer: done-when 1 -----------------------------------------------------

def test_round_trip_names_person_method_channel_request_choice_time_expiry(alice, clock):
    body = payload(choice="reject")
    issued = do_issue(body, [alice.answer("totp", phash(body))])
    assert issued["payloadHash"] == phash(body)
    assert issued["proof"]["type"] == "portunus-proof"
    out = do_verify(issued)
    assert out == {
        "verified": True, "payloadHash": phash(body), "person": ALICE, "channel": "telegram",
        "method": "totp", "checkedBy": "portunus", "requestHash": REQ, "choice": "reject",
        "factors": ["totp"], "strength": 1, "checkedAt": int(clock["t"] * 1000),
        "expiresAt": body["expiresAt"]}


def test_answer_matches_human_review_contract_patterns(alice):
    import re
    body = payload()
    out = do_verify(do_issue(body, [alice.answer("key-pair", phash(body)),
                                    alice.answer("totp", phash(body))]))
    assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", out["method"]) and len(out["method"]) <= 40
    assert re.fullmatch(r"[\w.-]{1,60}", out["checkedBy"])
    assert out["method"] == "key-pair-and-totp" and out["strength"] == 4


def test_proof_expiry_is_never_later_than_five_minutes_or_the_payload(alice, clock):
    body = payload(ttl=590)
    issued = do_issue(body, [alice.answer("totp", phash(body))])
    assert issued["expiresAt"] == int((clock["t"] + proof.PROOF_TTL) * 1000)


# --- one refusal test per method: replayed, late, changed, foreign (done-when 2) --

@pytest.mark.parametrize("method", METHODS)
def test_replayed_proof_works_once(alice, method):
    body = payload()
    issued = do_issue(body, [alice.answer(method, phash(body))])
    assert do_verify(issued)["verified"] is True
    refused(do_verify(issued), "unknown_proof")


@pytest.mark.parametrize("method", METHODS)
def test_replayed_answer_is_refused(alice, clock, method):
    body = payload()
    answer = alice.answer(method, phash(body))
    do_issue(body, [answer])
    # The same answer for the same challenge again.
    refused_issue(body, [answer], "replayed")
    # The same code (or signature) for another challenge.
    other = payload(nonce="m" * 22)
    refused_issue(other, [answer], "bad_signature" if method == "key-pair" else "bad_code")


@pytest.mark.parametrize("method", METHODS)
def test_late_answer_and_late_proof_are_refused(alice, clock, method):
    body = payload(ttl=60)
    answer = alice.answer(method, phash(body))
    clock["t"] += 61
    refused_issue(body, [answer], "too_late")
    body = payload(ttl=60)
    issued = do_issue(body, [alice.answer(method, phash(body))])
    clock["t"] += 61
    refused(do_verify(issued), "proof_expired")


@pytest.mark.parametrize("method", METHODS)
def test_changed_answer_is_refused(alice, clock, method):
    body = payload(choice="approve")
    answer = alice.answer(method, phash(body))
    changed = dict(body, choice="overrule")
    if method == "key-pair":
        # The signature names the payload, so the changed choice fails to verify.
        refused_issue(changed, [answer], "bad_signature")
    issued = do_issue(body, [alice.answer(method, phash(body))])
    refused(do_verify(issued, payload_hash=phash(changed)), "payload_mismatch")
    clock["t"] += 30    # a totp code works once, so the next answer is a step later
    issued = do_issue(payload(nonce="z" * 22), [alice.answer(method, phash(payload(
        nonce="z" * 22)))])
    refused(do_verify(issued, channel="sms"), "channel_mismatch")


@pytest.mark.parametrize("method", METHODS)
def test_foreign_answer_is_refused(alice, bob, method):
    body = payload(person=ALICE)
    expect = {"key-pair": "unknown_key"}.get(method, "bad_code")
    # Bob's code or key does not stand for Alice.
    refused_issue(body, [bob.answer(method, phash(body))], expect)
    issued = do_issue(body, [alice.answer(method, phash(body))])
    refused(do_verify(issued, person=BOB), "person_mismatch")


def test_key_pair_accepts_rsa_pss_and_pkcs1_and_ecdsa(on, clock):
    for key in ("rsa", "p256", "p384"):
        person = enrol(ALICE, clock, key)
        body = payload(nonce=key * 8)
        assert do_verify(do_issue(body, [person.answer("key-pair", phash(body))]))["verified"]
    body = payload(nonce="pss" * 8)
    rsa_person = enrol(ALICE, clock, "rsa")
    answer = {"method": "key-pair", "keyId": rsa_person.key_id,
              "signature": b64(rsa_person.sign(phash(body), pss=True))}
    assert do_verify(do_issue(body, [answer]))["verified"]


def test_weak_keys_are_refused_at_enrolment(on):
    small = rsa.generate_private_key(65537, 1024).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    with pytest.raises(proof.ProofError) as info:
        proof.enroll_key_pair(AuditChain(), ALICE, small)
    assert info.value.reason == "bad_key"


def test_totp_window_and_hardware_lookahead(alice, clock):
    clock["t"] += 60    # past the step used to confirm enrolment
    body = payload()
    assert do_issue(body, [{"method": "totp", "code": alice.totp(-1)}])
    body = payload(nonce="q" * 22)
    refused_issue(body, [{"method": "totp", "code": alice.totp(-2)}], "bad_code")
    # Presses that never reached Portunus are skipped, up to the look-ahead.
    for _ in range(5):
        alice.press()
    body = payload(nonce="r" * 22)
    assert do_issue(body, [alice.answer("hardware-code", phash(body))])
    for _ in range(proof.HOTP_LOOKAHEAD):
        alice.press()
    body = payload(nonce="s" * 22)
    refused_issue(body, [alice.answer("hardware-code", phash(body))], "bad_code")


def test_payload_hash_must_match_and_payload_must_be_whole(alice):
    body = payload()
    req = json.loads(issue_req(body, [alice.answer("totp", phash(body))]))
    req["payloadHash"] = "0" * 64
    with pytest.raises(proof.ProofError) as info:
        proof.issue(AuditChain(), json.dumps(req))
    assert info.value.reason == "hash_mismatch"
    for broken in (dict(body, requestHash="xyz"), dict(body, choice="maybe"),
                   dict(body, expiresAt="soon"), {k: v for k, v in body.items() if k != "nonce"}):
        refused_issue(broken, [alice.answer("key-pair", phash(body))], "malformed_request")
    refused_issue(payload(ttl=3600), [alice.answer("key-pair", phash(body))], "expiry_too_far")


# --- the owner chooses methods ---------------------------------------------------

def test_methods_are_off_until_the_owner_turns_them_on(home, clock):
    p = enrol(ALICE, clock)
    body = payload()
    refused_issue(body, [p.answer("totp", phash(body))], "method_off")
    proof.configure(AuditChain(), ["totp"], [], None, [], [])
    refused_issue(body, [p.answer("key-pair", phash(body))], "method_off")
    assert do_issue(body, [p.answer("totp", phash(body))])


def test_owner_may_ask_for_two_methods_together(alice):
    proof.configure(AuditChain(), [], [], 2, [], [])
    body = payload()
    refused_issue(body, [alice.answer("totp", phash(body))], "not_enough_methods")
    out = do_verify(do_issue(body, [alice.answer("hardware-code", phash(body)),
                                    alice.answer("totp", phash(body))]))
    assert out["method"] == "hardware-code-and-totp"
    assert out["factors"] == ["hardware-code", "totp"] and out["strength"] == 3
    body = payload(nonce="d" * 22)
    refused_issue(body, [alice.answer("totp", phash(body))] * 2, "malformed_request")


def test_one_wrong_factor_fails_the_whole_answer(alice):
    proof.configure(AuditChain(), [], [], 2, [], [])
    body = payload()
    refused_issue(body, [alice.answer("key-pair", phash(body)),
                         {"method": "totp", "code": "000000"}], "bad_code")


# --- wrong answers count per person, with a growing wait (done-when 4) ----------

def test_wrong_answers_count_across_methods_and_channels_with_growing_wait(alice, clock):
    wrong = [("totp", "telegram"), ("hardware-code", "sms"), ("totp", "call")]
    for i, (method, channel) in enumerate(wrong):
        body = payload(channel=channel, nonce=f"w{i}" * 11)
        refused_issue(body, [{"method": method, "code": "000000"}], "bad_code")
    # Three wrong answers: now a wait of 30 s, for every method and channel.
    body = payload(channel="slack", nonce="g" * 22)
    refused_issue(body, [alice.answer("key-pair", phash(body))], "too_many_failures")
    state = json.loads((proof.home() / "proofs.json").read_text())
    assert state["failures"][ALICE]["count"] == 3     # a refused wait is not counted
    clock["t"] += 31
    body = payload(nonce="h" * 22)
    bad_sig = {"method": "key-pair", "keyId": alice.key_id, "signature": b64(b"\0" * 64)}
    refused_issue(body, [bad_sig], "bad_signature")
    state = json.loads((proof.home() / "proofs.json").read_text())
    assert state["failures"][ALICE]["until"] - clock["t"] == 60     # doubled
    clock["t"] += 61
    body = payload(nonce="i" * 22)
    assert do_issue(body, [alice.answer("totp", phash(body))])
    state = json.loads((proof.home() / "proofs.json").read_text())
    assert ALICE not in state["failures"]   # a good answer resets the count


def test_one_persons_failures_do_not_lock_another(alice, bob):
    for i in range(5):
        body = payload(nonce=f"x{i}" * 11)
        with pytest.raises(proof.ProofError):
            do_issue(body, [{"method": "totp", "code": "000000"}])
    body = payload(person=BOB)
    assert do_issue(body, [bob.answer("totp", phash(body))])


def test_wait_is_capped():
    assert proof._wait_for(2) == 0 and proof._wait_for(3) == 30 and proof._wait_for(4) == 60
    assert proof._wait_for(50) == proof.MAX_WAIT


def test_channel_lockout_never_blocks_the_passkey(alice, clock, monkeypatch):
    pytest.importorskip("fido2")
    import test_passkey as tp
    (proof.home() / "passkey-config.json").write_text(
        json.dumps({"rp_id": tp.RP_ID, "origins": [tp.ORIGIN]}))
    monkeypatch.setattr(passkey, "_now", lambda: clock["t"])
    for i in range(8):
        body = payload(nonce=f"l{i}" * 11)
        with pytest.raises(proof.ProofError):
            do_issue(body, [{"method": "totp", "code": "000000"}])
    body = payload(nonce="ok" * 11)
    refused_issue(body, [alice.answer("totp", phash(body))], "too_many_failures")
    auth = tp.enrol(ALICE)
    proof_ = auth.get(tp.ask(ALICE, tp.HASH))
    assert tp.verify(proof_, ALICE, tp.HASH)["verified"] is True


# --- codes never leak (done-when 3) ----------------------------------------------

def test_codes_never_reach_output_errors_audit_or_state(alice, monkeypatch, capsys):
    body = payload()
    good = alice.totp()
    bad = "987123"
    monkeypatch.setattr(sys, "stdin", io.StringIO(issue_req(body, [{"method": "totp",
                                                                      "code": bad}])))
    assert main(["proof", "issue"]) == 1
    monkeypatch.setattr(sys, "stdin", io.StringIO(issue_req(body, [{"method": "totp",
                                                                      "code": good}])))
    assert main(["proof", "issue"]) == 0
    cap = capsys.readouterr()
    on_disk = "".join(p.read_text(errors="ignore") for p in proof.home().rglob("*")
                      if p.is_file())
    for secret in (good, bad, b32(SEEDS[ALICE]), b32(HW_SEEDS[ALICE])):
        assert secret not in cap.out + cap.err
        assert secret not in on_disk


def test_issue_takes_no_code_argument(on, capsys):
    with pytest.raises(SystemExit):
        main(["proof", "issue", "--code", "123456"])
    with pytest.raises(SystemExit):
        main(["proof", "verify", "--code", "123456"])


def test_wrong_code_error_does_not_echo_the_code(alice):
    body = payload()
    err = refused_issue(body, [{"method": "totp", "code": "424242"}], "bad_code")
    assert "424242" not in str(err)


# --- strength (done-when 5) ------------------------------------------------------

def test_a_caller_can_ask_how_strong_a_method_is(on, monkeypatch, capsys):
    assert main(["proof", "methods", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    rows = {r["method"]: r for r in out["methods"]}
    assert [rows[m]["strength"] for m in ("totp", "hardware-code", "key-pair", "passkey")] == \
        [1, 2, 3, 3]
    assert rows["master-pass"]["state"] == "needs-review" and not rows["master-pass"]["enabled"]
    assert rows["totp"]["enabled"] and rows["key-pair"]["phishingResistant"]
    assert main(["proof", "methods", "--method", "hardware-code-and-key-pair"]) == 0
    assert json.loads(capsys.readouterr().out)["strength"] == 4
    assert main(["proof", "methods", "--method", "smoke-signals"]) == 1
    assert json.loads(capsys.readouterr().out)["error"] == "unknown_method"


def test_methods_for_a_person_say_what_is_set_up(alice):
    rows = {r["method"]: r for r in proof.methods(ALICE)["methods"]}
    assert rows["totp"]["enrolled"] and "enrolled" not in rows["passkey"]
    assert not {r["method"]: r for r in proof.methods(BOB)["methods"]}["totp"]["enrolled"]


# --- audit (done-when 6) ---------------------------------------------------------

def test_every_check_is_audited_with_who_method_channel_request_result(alice):
    body = payload(channel="whatsapp")
    issued = do_issue(body, [alice.answer("key-pair", phash(body))])
    do_verify(issued)
    do_verify(issued)
    refused_issue(payload(nonce="b" * 22), [{"method": "totp", "code": "000000"}], "bad_code")
    ok_issue, bad_issue = entries("proof_issue")[-2:]
    assert ok_issue["secret"] == f"proof:{ALICE}"
    for part in ("ok ", "method:key-pair", "channel:whatsapp", f"payload:{phash(body)}",
                 f"request:{REQ}", "choice:approve", issued["proof"]["proofId"]):
        assert part in ok_issue["result"]
    assert bad_issue["result"].startswith("refused:reason:bad_code")
    assert "method:totp" in bad_issue["result"] and "failures:1" in bad_issue["result"]
    ok_verify, bad_verify = entries("proof_verify")[-2:]
    assert ok_verify["result"].startswith("ok ") and "channel:whatsapp" in ok_verify["result"]
    assert bad_verify["result"].startswith("refused:reason:unknown_proof")


# --- setup only by the owner (done-when 7) ---------------------------------------

class Tty(io.StringIO):
    def isatty(self):
        return True


@pytest.mark.parametrize("argv", [
    ["enroll", "--person", ALICE, "--method", "totp"],
    ["remove", "--person", ALICE, "--method", "totp"],
    ["config", "--enable", "totp"]])
def test_setup_is_refused_inside_an_agent(on, monkeypatch, capsys, argv):
    monkeypatch.setenv("CLAUDECODE", "1")
    monkeypatch.setattr(sys, "stdin", Tty())
    assert main(["proof", *argv]) == 1
    assert json.loads(capsys.readouterr().out)["error"] == "refused_agent"
    assert AuditChain().entries()[-1]["result"].startswith("refused:refused_agent")


@pytest.mark.parametrize("argv", [
    ["enroll", "--person", ALICE, "--method", "totp"],
    ["remove", "--person", ALICE, "--method", "totp"],
    ["config", "--enable", "totp"]])
def test_setup_needs_a_terminal(on, monkeypatch, capsys, argv):
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    assert main(["proof", *argv]) == 1
    assert json.loads(capsys.readouterr().out)["error"] == "needs_terminal"


def test_enroll_and_remove_at_the_terminal(on, clock, monkeypatch, capsys):
    import portunus.cli as cli
    p = Person(ALICE, clock)
    answers = iter([b32(SEEDS[ALICE]), p.totp()])
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": next(answers))
    monkeypatch.setattr(sys, "stdin", Tty())
    assert main(["proof", "enroll", "--person", ALICE, "--method", "totp"]) == 0
    assert json.loads(capsys.readouterr().out)["enrolled"] is True
    assert proof.methods(ALICE)["methods"][0]["enrolled"]
    assert main(["proof", "remove", "--person", ALICE, "--method", "totp"]) == 0
    assert json.loads(capsys.readouterr().out)["removed"] is True
    assert not proof._vault().has(proof._seed_key(ALICE, "totp"))
    assert [e["action"] for e in AuditChain().entries()][-2:] == ["proof_enroll", "proof_remove"]


def test_enrolment_needs_a_matching_code(on, clock):
    with pytest.raises(proof.ProofError) as info:
        proof.enroll_code_method(AuditChain(), ALICE, "totp", b32(SEEDS[ALICE]), "000000")
    assert info.value.reason == "bad_code"
    assert not proof.methods(ALICE)["methods"][0]["enrolled"]


def test_passkey_of_an_owner_can_set_up_a_key_pair_but_not_a_seed(on, clock, monkeypatch,
                                                                    capsys, tmp_path):
    pytest.importorskip("fido2")
    import test_passkey as tp
    (proof.home() / "passkey-config.json").write_text(
        json.dumps({"rp_id": tp.RP_ID, "origins": [tp.ORIGIN]}))
    monkeypatch.setattr(passkey, "_now", lambda: clock["t"])
    owner, stranger = "olive@example.com", "mallory@example.com"
    proof.configure(AuditChain(), [], [], None, [owner], [])
    keys = {owner: tp.enrol(owner), stranger: tp.enrol(stranger)}
    p = Person(ALICE, clock)
    pem = tmp_path / "alice.pem"
    pem.write_text(p.pem)
    monkeypatch.setenv("CLAUDECODE", "1")     # an agent relays it: fine with a passkey

    def passkey_request(who, payload_hash):
        made = passkey.create_challenge(AuditChain(), payload_hash, who)
        return json.dumps(tp.request(keys[who].get(made), who, payload_hash))

    def run(argv, stdin):
        monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
        rc = main(["proof", *argv])
        return rc, json.loads(capsys.readouterr().out)

    enroll = ["enroll", "--person", ALICE, "--method", "key-pair", "--public-key", str(pem),
              "--passkey"]
    assert main(["proof", "setup-hash", "--action", "enroll", "--person", ALICE, "--method",
                 "key-pair", "--public-key", str(pem)]) == 0
    good_hash = json.loads(capsys.readouterr().out)["payloadHash"]
    rc, out = run(enroll, passkey_request(stranger, good_hash))
    assert (rc, out["error"]) == (1, "needs_owner")
    wrong = proof.setup_hash("remove", ALICE, "key-pair")
    rc, out = run(enroll, passkey_request(owner, wrong))
    assert (rc, out["error"]) == (1, "needs_owner")
    rc, out = run(enroll, passkey_request(owner, good_hash))
    assert (rc, out["enrolled"], out["keyId"]) == (0, True, p.key_id)
    rc, out = run(["enroll", "--person", ALICE, "--method", "totp", "--passkey"],
                  passkey_request(owner, proof.setup_hash("enroll", ALICE, "totp")))
    assert (rc, out["error"]) == (1, "needs_terminal")
    rc, out = run(["remove", "--person", ALICE, "--method", "key-pair", "--passkey"],
                  passkey_request(owner, proof.setup_hash("remove", ALICE, "key-pair")))
    assert (rc, out["removed"]) == (0, True)


def test_config_cannot_be_changed_with_a_passkey_or_from_a_channel(on, monkeypatch, capsys):
    with pytest.raises(SystemExit):
        main(["proof", "config", "--enable", "totp", "--passkey"])


# --- the CLI the way Human Review calls it ---------------------------------------

def test_cli_round_trip_the_way_human_review_calls_it(alice, monkeypatch, capsys):
    body = payload(channel="signal")
    monkeypatch.setattr(sys, "stdin", io.StringIO(issue_req(
        body, [alice.answer("hardware-code", phash(body))])))
    assert main(["proof", "issue"]) == 0
    issued = json.loads(capsys.readouterr().out)
    monkeypatch.setattr(sys, "stdin", io.StringIO(verify_req(issued)))
    assert main(["proof", "verify", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert (out["verified"], out["method"], out["checkedBy"]) == (True, "hardware-code",
                                                                  "portunus")
    monkeypatch.setattr(sys, "stdin", io.StringIO(verify_req(issued)))
    assert main(["proof", "verify", "--json"]) == 1
    refused(json.loads(capsys.readouterr().out), "unknown_proof")


@pytest.mark.parametrize("stdin", ["", "not json", "[]", json.dumps({"format": "x"})])
def test_verify_refuses_junk_without_a_traceback(on, monkeypatch, capsys, stdin):
    monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
    assert main(["proof", "verify", "--json"]) == 1
    cap = capsys.readouterr()
    assert json.loads(cap.out)["verified"] is False and "Traceback" not in cap.err


def test_damaged_state_refuses_rather_than_forgets(alice):
    (proof.home() / "proofs.json").write_text("{")
    body = payload()
    refused_issue(body, [alice.answer("key-pair", phash(body))], "state_unreadable")


def test_a_new_seed_is_shown_as_a_qr_code_on_the_other_screen(on, clock, monkeypatch, capsys):
    """GH #362: a QR code and the key in groups, never the raw link, and gone
    from the screen when the step ends."""
    import portunus.cli as cli
    from portunus import qr
    from portunus.totp import hotp
    seed = b32(SEEDS[ALICE])
    monkeypatch.setattr(proof, "new_seed", lambda: seed)
    monkeypatch.setattr(qr, "can_draw", lambda *a, **k: "")
    monkeypatch.setattr(sys, "stdin", Tty())
    monkeypatch.setattr(sys.stderr, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(cli.getpass, "getpass",
                        lambda prompt="": hotp(SEEDS[ALICE], int(clock["t"]) // 30, 6, "SHA1"))
    assert main(["proof", "enroll", "--person", ALICE, "--method", "totp", "--new-seed"]) == 0
    cap = capsys.readouterr()
    grouped = " ".join(seed[i:i + 4] for i in range(0, len(seed), 4))
    on_, off = cap.err.index(cli._ALT_ON), cap.err.index(cli._ALT_OFF)
    assert on_ < cap.err.index(grouped) < off and on_ < cap.err.index("\x1b[30;107m") < off
    assert "otpauth://" not in cap.err and seed not in cap.out
    assert json.loads(cap.out)["enrolled"] is True
