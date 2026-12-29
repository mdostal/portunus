"""Passkeys (vdg-5): prove that a specific person approved an exact payload.

A software authenticator built here makes real ES256 assertions, so the
`fido2` library checks real signatures. No network, no browser."""
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
from pathlib import Path

import pytest

pytest.importorskip("fido2")

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from fido2 import cbor  # noqa: E402

from portunus import approval, passkey  # noqa: E402
from portunus.audit import AuditChain  # noqa: E402
from portunus.cli import main  # noqa: E402

RP_ID = "review.example.com"
ORIGIN = "https://review.example.com"
ALICE, BOB = "alice@example.com", "bob@example.com"
HASH = hashlib.sha256(b"payload one").hexdigest()
OTHER_HASH = hashlib.sha256(b"payload two").hexdigest()
UP, UV, AT = 0x01, 0x04, 0x40


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class Authenticator:
    """One passkey. `counter=None` behaves like a synced passkey (always 0)."""

    def __init__(self, counter=None):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = os.urandom(32)
        self.counter = counter
        self.user_handle = None

    def _count(self):
        if self.counter is None:
            return 0
        self.counter += 1
        return self.counter

    def _auth_data(self, rp_id, flags):
        return (hashlib.sha256(rp_id.encode()).digest() + bytes([flags])
                + self._count().to_bytes(4, "big"))

    @staticmethod
    def _client_data(kind, challenge, origin, **extra):
        return json.dumps({"type": kind, "challenge": challenge, "origin": origin,
                           "crossOrigin": False, **extra}).encode()

    def create(self, options, origin=ORIGIN, rp_id=RP_ID, flags=UP | UV, alg=-7,
               kind="webauthn.create", **client):
        self.user_handle = options["user"]["id"]
        nums = self.key.public_key().public_numbers()
        cose = {1: 2, 3: alg, -1: 1, -2: nums.x.to_bytes(32, "big"),
                -3: nums.y.to_bytes(32, "big")}
        auth = (self._auth_data(rp_id, flags | AT) + b"\0" * 16
                + len(self.credential_id).to_bytes(2, "big") + self.credential_id
                + cbor.encode(cose))
        cid = b64(self.credential_id)
        return {"id": cid, "rawId": cid, "type": "public-key",
                "authenticatorAttachment": "platform", "clientExtensionResults": {},
                "response": {
                    "clientDataJSON": b64(self._client_data(
                        kind, options["challenge"], origin, **client)),
                    "attestationObject": b64(cbor.encode(
                        {"fmt": "none", "attStmt": {}, "authData": auth})),
                    "transports": ["internal", "hybrid"]}}

    def get(self, challenge, origin=ORIGIN, rp_id=RP_ID, flags=UP | UV, kind="webauthn.get",
            **client):
        auth = self._auth_data(rp_id, flags)
        cdata = self._client_data(kind, challenge["publicKey"]["challenge"], origin, **client)
        sig = self.key.sign(auth + hashlib.sha256(cdata).digest(), ec.ECDSA(hashes.SHA256()))
        return {"type": "portunus-passkey", "challengeId": challenge["challengeId"],
                "credentialId": b64(self.credential_id), "clientDataJSON": b64(cdata),
                "authenticatorData": b64(auth), "signature": b64(sig),
                "userHandle": self.user_handle}


@pytest.fixture
def clock(monkeypatch):
    now = {"t": 1_800_000_000}
    monkeypatch.setattr(passkey, "_now", lambda: now["t"])
    return now


@pytest.fixture
def pk(home, clock):
    (home / "passkey-config.json").write_text(
        json.dumps({"rp_id": RP_ID, "origins": [ORIGIN]}))
    return home


def enrol(person=ALICE, counter=None, label=""):
    code = passkey.mint_code(AuditChain(), person, by="totp")["code"]
    begun = passkey.register_begin(AuditChain(), {"person": person, "code": code})
    auth = Authenticator(counter)
    passkey.register_finish(AuditChain(), {
        "person": person, "code": code, "registrationId": begun["registrationId"],
        "credential": auth.create(begun["publicKey"]), "label": label})
    return auth


def ask(person=ALICE, payload=HASH):
    return passkey.create_challenge(AuditChain(), payload, person)


def request(proof, person=ALICE, payload=HASH, **over):
    return {"format": "votum.verify/1", "payloadHash": payload, "person": person,
            "proof": proof, **over}


def verify(proof, person=ALICE, payload=HASH, **over):
    return passkey.verify(AuditChain(), json.dumps(request(proof, person, payload, **over)))


def refused(result, reason):
    assert result["verified"] is False
    assert result["reason"] == reason, result
    assert result["message"]
    assert set(result) == {"verified", "reason", "message"}


def last_audit(action):
    return [e for e in AuditChain().entries() if e["action"] == action][-1]


def run_cli(capsys, monkeypatch, argv, stdin=None):
    import io
    if stdin is not None:
        monkeypatch.setattr(sys, "stdin", io.StringIO(
            stdin if isinstance(stdin, str) else json.dumps(stdin)))
    code = main(["passkey", *argv])
    cap = capsys.readouterr()
    return code, json.loads(cap.out), cap.err


class Tty:
    def isatty(self):
        return True


# --- canonical JSON and payloadHash (section 6) -------------------------------

CANONICAL_VECTORS = [
    ({}, "{}"),
    ({"b": 1, "a": {"d": None, "c": [True, False]}}, '{"a":{"c":[true,false],"d":null},"b":1}'),
    # Code unit order: U+1F600 (D83D DE00) sorts before U+FB33, unlike code points.
    ({"דּ": 1, "\U0001f600": 2, "é": 3, "Z": 4}, '{"Z":4,"é":3,"\U0001f600":2,"דּ":1}'),
    ({"t": "q\" b\\ s/ \b\f\n\r\t \x01\x1f\x7f  "},
     '{"t":"q\\" b\\\\ s/ \\b\\f\\n\\r\\t \\u0001\\u001f\x7f  "}'),
    ([9007199254740991, -9007199254740991, 0], "[9007199254740991,-9007199254740991,0]"),
]

ZERO, REQ = "0" * 64, hashlib.sha256(b"request").hexdigest()
PAYLOAD_VECTORS = [
    # (requestHash, choice, reason, person) -> payloadHash. Also checked with Node:
    # JSON.stringify over the sorted keys, then sha256.
    ((ZERO, "approve", "", "alice"),
     "5c709c3da6f4185b9b085fe8a7cccae05322041d74c8d6a35d1f3631436fc846"),
    ((ZERO, "reject", "", "alice"),
     "ac5974ec67ed9511a60ce7d5f7b11ab170f964827ea244a15d1ebcc5402854f3"),
    ((REQ, "reject", "Needs \"tests\"\nand docs — café \U0001f600", "alice@example.com"),
     "5d9a6b173d7bb96709c2a0ad95426e990e3fa8e0b830be3acc11844b1f7d08ba"),
    ((REQ, "abstain", None, "bob"),
     "850961b1574cded9f8f4dd3939774df465b4bdba9116960ad7b8901843155cf6"),
]


@pytest.mark.parametrize("value,text", CANONICAL_VECTORS)
def test_canonical_json_vectors(value, text):
    assert passkey.canonical_json(value) == text.encode("utf-8")


@pytest.mark.parametrize("bad", [1.5, 1.0, float("nan"), 2 ** 53, -(2 ** 53), {1: "x"},
                                 {"a": object()}, "\ud800", {"\udc00": 1}, b"x"])
def test_canonical_json_refuses_what_the_format_does_not_allow(bad):
    with pytest.raises(ValueError):
        passkey.canonical_json(bad)


@pytest.mark.parametrize("args,expected", PAYLOAD_VECTORS)
def test_payload_hash_vectors(args, expected):
    assert passkey.payload_hash(*args) == expected


@pytest.mark.parametrize("args", [("0" * 63, "approve", "", "a"), ("A" * 64, "approve", "", "a"),
                                  (ZERO, "maybe", "", "a"), (ZERO, "approve", 1, "a"),
                                  (ZERO, "approve", "", "")])
def test_payload_hash_refuses_bad_input(args):
    with pytest.raises(ValueError):
        passkey.payload_hash(*args)


# Votum's own vectors, copied; the file names its source.
VOTUM = json.loads((Path(__file__).parent / "fixtures" / "votum-human-decision.vectors.json")
                   .read_text(encoding="utf-8"))


def test_votum_vectors_canonical_json():
    assert len(VOTUM["canonicalJson"]) >= 5 and len(VOTUM["refusedJson"]) >= 8
    for case in VOTUM["canonicalJson"]:
        assert passkey.canonical_json(case["value"]) == case["text"].encode("utf-8")
    for text in VOTUM["refusedJson"]:
        with pytest.raises(ValueError):
            passkey.canonical_json(json.loads(text))


def test_votum_vectors_hashes():
    assert {c["payload"]["choice"] for c in VOTUM["payloads"]} == {
        "approve", "reject", "abstain", "overrule"}
    for case in VOTUM["payloads"]:
        p = case["payload"]
        assert passkey.payload_hash(p["requestHash"], p["choice"], p.get("reason"),
                                    p["person"]) == case["payloadHash"]
    whole = VOTUM["request"]
    assert hashlib.sha256(passkey.canonical_json(whole["request"])).hexdigest() == \
        whole["requestHash"]


# --- the happy path -----------------------------------------------------------

def test_verify_accepts_a_real_assertion(pk):
    auth = enrol()
    assert verify(auth.get(ask())) == {
        "verified": True, "payloadHash": HASH, "person": ALICE, "userVerified": True,
        "method": "passkey", "credentialId": b64(auth.credential_id)}


def test_challenge_is_sha256_of_nonce_then_payload_hash(pk):
    enrol()
    made = ask()
    expected = hashlib.sha256(unb64(made["nonce"]) + bytes.fromhex(HASH)).digest()
    assert unb64(made["publicKey"]["challenge"]) == expected
    assert len(unb64(made["nonce"])) == 32
    assert made["expiresAt"] == 1_800_000_000 + 300
    assert made["publicKey"]["userVerification"] == "required"
    assert made["publicKey"]["rpId"] == RP_ID
    assert ask()["publicKey"]["challenge"] != made["publicKey"]["challenge"]


def test_challenge_offers_only_that_persons_passkeys(pk):
    alice, bob = enrol(ALICE), enrol(BOB)
    ids = [c["id"] for c in ask(BOB)["publicKey"]["allowCredentials"]]
    assert ids == [b64(bob.credential_id)] != [b64(alice.credential_id)]


def test_cli_end_to_end(pk, monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", Tty())
    assert main(["passkey", "enroll-code", "--person", ALICE]) == 0
    code = json.loads(capsys.readouterr().out)["code"]
    rc, begun, _ = run_cli(capsys, monkeypatch, ["register-begin"],
                           {"person": ALICE, "code": code})
    assert rc == 0
    auth = Authenticator()
    rc, done, _ = run_cli(capsys, monkeypatch, ["register-finish"], {
        "person": ALICE, "code": code, "registrationId": begun["registrationId"],
        "credential": auth.create(begun["publicKey"]), "label": "laptop"})
    assert (rc, done["registered"], done["credentialId"]) == (0, True, b64(auth.credential_id))
    rc, made, _ = run_cli(capsys, monkeypatch,
                          ["challenge", "--payload-hash", HASH, "--person", ALICE])
    assert rc == 0
    body = request(auth.get(made))
    rc, out, err = run_cli(capsys, monkeypatch, ["verify", "--json"], body)
    assert (rc, out["verified"], err) == (0, True, "")
    rc, out, _ = run_cli(capsys, monkeypatch, ["verify", "--json"], body)
    assert rc == 1
    refused(out, "unknown_challenge")
    rc, out, _ = run_cli(capsys, monkeypatch, ["list"])
    assert rc == 0
    assert out["passkeys"][0]["label"] == "laptop"


# --- enrolment ----------------------------------------------------------------

@pytest.mark.parametrize("argv", [["enroll-code", "--person", ALICE],
                                  ["remove", "--person", ALICE, "--credential-id", "AAAA"]])
@pytest.mark.parametrize("marker", ["CLAUDECODE", "DOSTAL_AGENT", "T3CODE_THREAD_ID"])
def test_human_commands_are_refused_inside_an_agent(pk, monkeypatch, capsys, argv, marker):
    monkeypatch.setenv(marker, "1")
    monkeypatch.setattr(sys, "stdin", Tty())
    assert main(["passkey", *argv]) == 1
    assert json.loads(capsys.readouterr().out)["error"] == "refused_agent"
    entry = AuditChain().entries()[-1]
    assert entry["result"].startswith("refused:refused_agent")
    assert not (pk / "passkeys.json").exists()


def test_enroll_code_needs_a_terminal(pk, monkeypatch, capsys):
    rc, out, _ = run_cli(capsys, monkeypatch, ["enroll-code", "--person", ALICE], "")
    assert (rc, out["error"]) == (1, "needs_terminal")


def test_enroll_code_and_remove_need_the_authenticator_code(pk, monkeypatch, capsys):
    enrolled = enrol()
    secret = approval.new_secret()
    import time
    now = time.time()
    approval.enroll(secret, approval.totp(secret, int(now) // 30 - 1), now=now - 30)
    monkeypatch.setattr(sys, "stdin", Tty())
    remove = ["remove", "--person", ALICE, 
              "--credential-id=" + b64(enrolled.credential_id)]
    for argv in (["enroll-code", "--person", ALICE], remove):
        assert main(["passkey", *argv, "--code", "000000x"]) == 1
        assert json.loads(capsys.readouterr().out)["error"] == "bad_authenticator_code"
    good = approval.totp(secret, int(time.time()) // 30)
    assert main(["passkey", *remove, "--code", good]) == 0
    assert json.loads(capsys.readouterr().out)["removed"] is True
    # The same authenticator code never works twice.
    assert main(["passkey", "enroll-code", "--person", ALICE, "--code", good]) == 1


def test_code_is_stored_hashed_and_never_audited(pk):
    code = passkey.mint_code(AuditChain(), ALICE)["code"]
    bare = code.replace("-", "")
    for name in ("passkeys.json", "audit.log"):
        text = (pk / name).read_text()
        assert code not in text and bare not in text
    assert (pk / "passkeys.json").stat().st_mode & 0o777 == 0o600


def _begin_error(person, code):
    with pytest.raises(passkey.PasskeyError) as exc:
        passkey.register_begin(AuditChain(), {"person": person, "code": code})
    return exc.value.reason


def test_code_expires_and_is_for_one_person(pk, clock):
    code = passkey.mint_code(AuditChain(), ALICE)["code"]
    assert _begin_error(BOB, code) == "bad_enrolment_code"
    assert _begin_error(ALICE, "AAAA-AAAA-AAAA-AAAA") == "bad_enrolment_code"
    clock["t"] += passkey.CODE_TTL
    assert _begin_error(ALICE, code) == "bad_enrolment_code"


def test_a_new_code_replaces_the_old_one(pk):
    old = passkey.mint_code(AuditChain(), ALICE)["code"]
    new = passkey.mint_code(AuditChain(), ALICE)["code"]
    assert _begin_error(ALICE, old) == "bad_enrolment_code"
    assert passkey.register_begin(AuditChain(), {"person": ALICE, "code": new.lower()})


def test_code_registers_one_passkey_only(pk):
    code = passkey.mint_code(AuditChain(), ALICE)["code"]
    first, second = (passkey.register_begin(AuditChain(), {"person": ALICE, "code": code})
                     for _ in range(2))

    def finish(begun):
        return passkey.register_finish(AuditChain(), {
            "person": ALICE, "code": code, "registrationId": begun["registrationId"],
            "credential": Authenticator().create(begun["publicKey"])})

    assert finish(first)["registered"] is True
    with pytest.raises(passkey.PasskeyError) as exc:
        finish(second)
    assert exc.value.reason == "bad_enrolment_code"
    assert _begin_error(ALICE, code) == "bad_enrolment_code"
    assert len(passkey.list_passkeys(AuditChain())["passkeys"]) == 1


@pytest.mark.parametrize("kwargs,reason", [
    ({"origin": "https://evil.example.com"}, "wrong_origin"),
    ({"rp_id": "evil.example.com"}, "wrong_relying_party"),
    ({"flags": UP}, "user_not_verified"),
    ({"flags": UV}, "user_not_present"),
    ({"kind": "webauthn.get"}, "wrong_type"),
    ({"crossOrigin": True}, "cross_origin"),
    ({"alg": -36}, "bad_registration"),
])
def test_register_finish_refusals(pk, kwargs, reason):
    code = passkey.mint_code(AuditChain(), ALICE)["code"]
    begun = passkey.register_begin(AuditChain(), {"person": ALICE, "code": code})
    with pytest.raises(passkey.PasskeyError) as exc:
        passkey.register_finish(AuditChain(), {
            "person": ALICE, "code": code, "registrationId": begun["registrationId"],
            "credential": Authenticator().create(begun["publicKey"], **kwargs)})
    assert exc.value.reason == reason
    assert last_audit("passkey_register_finish")["result"] == f"refused:{reason}"
    assert passkey.list_passkeys(AuditChain())["passkeys"] == []
    assert _begin_error(ALICE, code) == "bad_enrolment_code"  # the attempt used it up


def test_register_finish_refuses_another_challenge_and_a_known_passkey(pk):
    auth = enrol()
    code = passkey.mint_code(AuditChain(), BOB, by="totp")["code"]
    begun = passkey.register_begin(AuditChain(), {"person": BOB, "code": code})
    body = {"person": BOB, "code": code, "registrationId": begun["registrationId"]}
    wrong = {**begun["publicKey"], "challenge": b64(os.urandom(32))}
    with pytest.raises(passkey.PasskeyError) as exc:
        passkey.register_finish(AuditChain(), {**body, "credential": Authenticator().create(wrong)})
    assert exc.value.reason == "wrong_challenge"
    code = passkey.mint_code(AuditChain(), BOB, by="totp")["code"]
    begun = passkey.register_begin(AuditChain(), {"person": BOB, "code": code})
    with pytest.raises(passkey.PasskeyError) as exc:
        passkey.register_finish(AuditChain(), {
            "person": BOB, "code": code, "registrationId": begun["registrationId"],
            "credential": auth.create(begun["publicKey"])})
    assert exc.value.reason == "already_registered"


def test_second_passkey_reuses_the_user_and_excludes_the_first(pk):
    first = enrol()
    code = passkey.mint_code(AuditChain(), ALICE, by="totp")["code"]
    options = passkey.register_begin(AuditChain(), {"person": ALICE, "code": code})["publicKey"]
    assert options["user"]["id"] == first.user_handle
    assert [c["id"] for c in options["excludeCredentials"]] == [b64(first.credential_id)]
    assert ALICE.encode() not in unb64(options["user"]["id"])


# --- verify: every refusal ----------------------------------------------------

def test_replay_is_refused(pk):
    proof = enrol().get(ask())
    assert verify(proof)["verified"] is True
    refused(verify(proof), "unknown_challenge")


def test_expired_challenge_is_refused(pk, clock):
    auth = enrol()
    made = ask()
    clock["t"] += 299
    assert verify(auth.get(made))["verified"] is True
    made = ask()
    clock["t"] += 300
    refused(verify(auth.get(made)), "challenge_expired")


def test_wrong_payload_hash_is_refused_and_uses_up_the_challenge(pk):
    proof = enrol().get(ask())
    refused(verify(proof, payload=OTHER_HASH), "payload_mismatch")
    refused(verify(proof), "unknown_challenge")


def test_wrong_person_is_refused(pk):
    alice = enrol(ALICE)
    enrol(BOB)
    refused(verify(alice.get(ask(ALICE)), person=BOB), "person_mismatch")
    # Bob's challenge, signed with Alice's passkey.
    refused(verify(alice.get(ask(BOB)), person=BOB), "unknown_credential")


@pytest.mark.parametrize("kwargs,reason", [
    ({"origin": "https://evil.example.com"}, "wrong_origin"),
    ({"origin": ORIGIN + ":8443"}, "wrong_origin"),
    ({"origin": "https://sub.review.example.com"}, "wrong_origin"),
    ({"origin": "http://review.example.com"}, "wrong_origin"),
    ({"origin": None}, "wrong_origin"),
    ({"rp_id": "example.com"}, "wrong_relying_party"),
    ({"flags": UP}, "user_not_verified"),
    ({"flags": UV}, "user_not_present"),
    ({"kind": "webauthn.create"}, "wrong_type"),
    ({"crossOrigin": True}, "cross_origin"),
    ({"topOrigin": "https://evil.example.com"}, "cross_origin"),
])
def test_verify_refusals(pk, kwargs, reason):
    auth = enrol()
    made = ask()
    refused(verify(auth.get(made, **kwargs)), reason)
    refused(verify(auth.get(made)), "unknown_challenge")
    assert f"refused:{reason}" in [e["result"].split(" ")[0] for e in AuditChain().entries()]


def test_unknown_and_removed_credentials_are_refused(pk):
    auth = enrol()
    refused(verify(Authenticator().get(ask())), "unknown_credential")
    made = ask()
    passkey.remove(AuditChain(), ALICE, b64(auth.credential_id))
    refused(verify(auth.get(made)), "unknown_credential")
    with pytest.raises(passkey.PasskeyError) as exc:
        ask()
    assert exc.value.reason == "no_passkey"


def _flip(text):
    raw = bytearray(unb64(text))
    raw[-1] ^= 1
    return b64(bytes(raw))


def test_tampering_is_refused(pk):
    auth, evil = enrol(), Authenticator()
    proof = auth.get(ask())
    refused(verify({**proof, "signature": _flip(proof["signature"])}), "bad_signature")
    proof = auth.get(ask())
    refused(verify({**proof, "authenticatorData": _flip(proof["authenticatorData"])}),
            "bad_signature")
    # Client data re-written after signing: everything reads right but the signature.
    proof = auth.get(ask(), origin="https://evil.example.com")
    fixed = unb64(proof["clientDataJSON"]).replace(b"evil", b"review")
    refused(verify({**proof, "clientDataJSON": b64(fixed)}), "bad_signature")
    # Signed by another key that claims Alice's credential id.
    evil.credential_id, evil.user_handle = auth.credential_id, auth.user_handle
    refused(verify(evil.get(ask())), "bad_signature")
    # A signature over one challenge offered with another challenge's id.
    one, two = ask(), ask(payload=OTHER_HASH)
    refused(verify({**auth.get(one), "challengeId": two["challengeId"]}, payload=OTHER_HASH),
            "wrong_challenge")
    proof = auth.get(ask())
    refused(verify({**proof, "userHandle": b64(b"someone else")}), "wrong_user_handle")


@pytest.mark.parametrize("change", [
    {"type": "other"}, {"signature": None}, {"signature": "a+b/"}, {"signature": "AAAA="},
    {"clientDataJSON": b64(b"not json")}, {"clientDataJSON": b64(b"[]")},
    {"authenticatorData": b64(b"short")}, {"credentialId": 7}, {"extra": 1},
])
def test_malformed_proof_is_refused_and_uses_up_the_challenge(pk, change):
    auth = enrol()
    proof = auth.get(ask())
    refused(verify({**proof, **change}), "malformed_proof")
    refused(verify(proof), "unknown_challenge")


@pytest.mark.parametrize("over", [{"format": "votum.verify/2"}, {"payloadHash": HASH.upper()},
                                  {"person": ""}, {"person": 3}, {"more": True}])
def test_malformed_request_is_refused_and_uses_up_the_challenge(pk, over):
    proof = enrol().get(ask())
    refused(verify(proof, **over), "malformed_request")
    refused(verify(proof), "unknown_challenge")


@pytest.mark.parametrize("text", ["", "{", "[]", "null", "{}", '{"proof":{"challengeId":[]}}',
                                  "[" * 100_000, "x" * (passkey.MAX_INPUT + 1)])
def test_garbage_on_stdin_is_refused_as_json(pk, monkeypatch, capsys, text):
    rc, out, _ = run_cli(capsys, monkeypatch, ["verify", "--json"], text)
    assert rc == 1
    refused(out, "malformed_request")


# --- sign counters ------------------------------------------------------------

def test_counter_must_go_up_when_the_passkey_has_one(pk):
    auth = enrol(counter=10)
    assert verify(auth.get(ask()))["verified"] is True   # 12
    auth.counter = 11
    refused(verify(auth.get(ask())), "counter_regression")  # 12 again: a copy
    auth.counter = None
    refused(verify(auth.get(ask())), "counter_regression")  # back to 0
    auth.counter = 12
    assert verify(auth.get(ask()))["verified"] is True


def test_synced_passkeys_report_zero_every_time(pk):
    auth = enrol(counter=None)
    assert all(verify(auth.get(ask()))["verified"] for _ in range(3))


# --- concurrency --------------------------------------------------------------

def test_concurrent_verifies_in_one_process_accept_once(pk):
    proof = enrol().get(ask())
    results, gate = [], threading.Barrier(8)

    def attempt():
        gate.wait()
        results.append(verify(proof))

    threads = [threading.Thread(target=attempt) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sorted(r["verified"] for r in results) == [False] * 7 + [True]
    assert AuditChain().verify()


def test_concurrent_verify_processes_accept_once(pk, monkeypatch):
    import time
    monkeypatch.setattr(passkey, "_now", time.time)
    body = json.dumps(request(enrol().get(ask()))).encode()
    procs = [subprocess.Popen([sys.executable, "-m", "portunus", "passkey", "verify", "--json"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE) for _ in range(4)]
    for p in procs:
        p.stdin.write(body)
    for p in procs:
        p.stdin.close()
    outs = [(json.loads(p.stdout.read()), p.wait()) for p in procs]
    [p.stdout.close() for p in procs]
    assert sorted(rc for _, rc in outs) == [0, 1, 1, 1]
    assert all(out["verified"] is (rc == 0) for out, rc in outs)


def test_challenge_is_used_up_before_the_signature_is_checked(pk, monkeypatch):
    proof = enrol().get(ask())

    def crash(*_a, **_k):
        raise KeyboardInterrupt

    with monkeypatch.context() as m:
        m.setattr(passkey, "_check_assertion", crash)
        with pytest.raises(KeyboardInterrupt):
            verify(proof)
    refused(verify(proof), "unknown_challenge")


# --- configuration, library, state --------------------------------------------

@pytest.mark.parametrize("config", [
    None, "{", "[]", {}, {"rp_id": RP_ID}, {"rp_id": RP_ID, "origins": []},
    {"rp_id": RP_ID, "origins": ORIGIN}, {"rp_id": "https://x.com", "origins": [ORIGIN]},
    {"rp_id": RP_ID, "origins": ["https://evil.com"]},
    {"rp_id": RP_ID, "origins": ["https://evilreview.example.com"]},
    {"rp_id": RP_ID, "origins": [ORIGIN + "/"]}, {"rp_id": RP_ID, "origins": [ORIGIN + "/x"]},
    {"rp_id": RP_ID, "origins": ["http://review.example.com"]},
    {"rp_id": RP_ID, "origins": [ORIGIN + ":443"]}, {"rp_id": RP_ID, "origins": ["*"]},
    {"rp_id": RP_ID, "origins": [ORIGIN], "origin": "typo"},
    {"rp_id": "com", "origins": ["https://com"]},
    {"rp_id": "127.0.0.1", "origins": ["http://127.0.0.1"]},
])
def test_missing_or_bad_config_is_a_clear_error(home, monkeypatch, capsys, config):
    if config is not None:
        (home / "passkey-config.json").write_text(
            config if isinstance(config, str) else json.dumps(config))
    rc, out, _ = run_cli(capsys, monkeypatch,
                         ["challenge", "--payload-hash", HASH, "--person", ALICE])
    assert (rc, out["error"]) == (1, "bad_config")
    assert "passkey-config.json" in out["message"]


@pytest.mark.parametrize("config", [
    {"rp_id": "localhost", "origins": ["http://localhost:3000"]},
    {"rp_id": "example.com", "origins": ["https://a.example.com", "https://example.com:8443"]},
])
def test_good_config(home, config):
    (home / "passkey-config.json").write_text(json.dumps(config))
    assert passkey.load_config().origins == tuple(config["origins"])


def test_without_fido2_the_commands_say_how_to_install(pk, monkeypatch, capsys):
    auth = enrol()
    proof = auth.get(ask())
    monkeypatch.setitem(sys.modules, "fido2", None)
    monkeypatch.setitem(sys.modules, "fido2.server", None)
    rc, out, _ = run_cli(capsys, monkeypatch, ["verify", "--json"], request(proof))
    assert rc == 1
    refused(out, "fido2_missing")
    assert "pantheon-portunus[passkey]" in out["message"]
    rc, out, _ = run_cli(capsys, monkeypatch,
                         ["challenge", "--payload-hash", HASH, "--person", ALICE])
    assert (rc, out["error"]) == (1, "fido2_missing")
    # A lost passkey can still be found and removed.
    assert passkey.list_passkeys(AuditChain())["passkeys"]
    assert passkey.remove(AuditChain(), ALICE, b64(auth.credential_id))["removed"] is True


def test_damaged_state_fails_closed(pk):
    proof = enrol().get(ask())
    (pk / "passkeys.json").write_text("{")
    refused(verify(proof), "state_unreadable")
    assert (pk / "passkeys.json").read_text() == "{"


def test_an_unexpected_error_is_a_refusal_without_details(pk, monkeypatch):
    proof = enrol().get(ask())

    def boom(*_a, **_k):
        raise RuntimeError("secret detail")

    monkeypatch.setattr(passkey, "_check_assertion", boom)
    result = verify(proof)
    refused(result, "internal_error")
    assert "secret detail" not in json.dumps(result) + (pk / "audit.log").read_text()


def test_nothing_is_verified_that_was_not_audited(pk, monkeypatch):
    proof = enrol().get(ask())
    monkeypatch.setattr(AuditChain, "append", lambda *a, **k: (_ for _ in ()).throw(OSError()))
    assert passkey.verify(AuditChain(), json.dumps(request(proof)))["verified"] is False


def test_an_unusable_home_is_still_a_json_refusal(pk, monkeypatch, capsys):
    monkeypatch.setattr("portunus.cli.AuditChain", lambda: (_ for _ in ()).throw(OSError()))
    rc, out, _ = run_cli(capsys, monkeypatch, ["verify", "--json"], "{}")
    assert rc == 1
    refused(out, "home_unusable")
    rc, out, _ = run_cli(capsys, monkeypatch, ["list"])
    assert (rc, out["error"]) == (1, "home_unusable")


@pytest.mark.parametrize("action", ["register-begin", "register-finish"])
def test_garbage_registration_input_is_refused_and_audited(pk, monkeypatch, capsys, action):
    rc, out, _ = run_cli(capsys, monkeypatch, [action], "[]")
    assert (rc, out["error"]) == (1, "malformed_request")
    entry = last_audit("passkey_" + action.replace("-", "_"))
    assert entry["result"] == "refused:malformed_request"


# --- list, remove, audit --------------------------------------------------------

def test_list_and_remove(pk):
    alice, bob = enrol(ALICE, label="phone"), enrol(BOB)
    rows = passkey.list_passkeys(AuditChain(), ALICE)["passkeys"]
    assert [r["credentialId"] for r in rows] == [b64(alice.credential_id)]
    assert set(rows[0]) == {"person", "credentialId", "label", "transports", "createdAt",
                            "lastUsedAt", "nonAsciiName"}
    with pytest.raises(passkey.PasskeyError) as exc:
        passkey.remove(AuditChain(), ALICE, b64(bob.credential_id))
    assert exc.value.reason == "unknown_credential"
    passkey.remove(AuditChain(), ALICE, b64(alice.credential_id))
    assert [r["person"] for r in passkey.list_passkeys(AuditChain())["passkeys"]] == [BOB]


def test_every_step_is_audited_in_an_intact_chain(pk):
    auth = enrol()
    made = ask()
    proof = auth.get(made)
    verify(proof)
    verify(proof)
    passkey.list_passkeys(AuditChain())
    passkey.remove(AuditChain(), ALICE, b64(auth.credential_id))
    entries = AuditChain().entries()
    assert [e["action"] for e in entries] == [
        "passkey_enroll_code", "passkey_register_begin", "passkey_register_finish",
        "passkey_challenge", "passkey_verify", "passkey_verify", "passkey_list",
        "passkey_remove"]
    ok, replay = entries[4], entries[5]
    assert ok["secret"] == f"passkey:{ALICE}"
    assert ok["result"].startswith("ok ") and f"payload:{HASH}" in ok["result"]
    assert b64(auth.credential_id) in ok["result"]
    assert replay["result"].startswith("refused:unknown_challenge")
    assert AuditChain().verify()
    log = (pk / "audit.log").read_text()
    for secret in (proof["signature"], proof["clientDataJSON"], made["nonce"],
                   made["publicKey"]["challenge"]):
        assert secret not in log


def test_untrusted_text_never_reaches_the_audit_log(pk):
    proof = enrol().get(ask())
    verify({**proof, "challengeId": "x\ninjected"}, person="eve\ninjected")
    assert "injected" not in (pk / "audit.log").read_text()


@pytest.mark.parametrize("person", ["", " a", "a\n", "a" * 201, "\u202ealice",
                                    "Jose\u0301", "\u212bsa", "al\u200bice", "al\u00adice",
                                    "a\u2028b", "a\u2029b", "a\u00a0b", "\u3164", "a\u3164",
                                    "\u115f", "a\u1160", "a\uffa0", "a\u2800", "a\u034f",
                                    "a\ufe0f", "a\U000e0100", "a\U0001d159b", "Ann  Lee"])
def test_bad_person_names_are_refused(pk, person):
    with pytest.raises(passkey.PasskeyError) as exc:
        passkey.mint_code(AuditChain(), person)
    assert exc.value.reason == "bad_person"


def test_a_name_with_single_spaces_is_fine(pk):
    assert passkey.mint_code(AuditChain(), "Ann Mary Lee")["person"] == "Ann Mary Lee"


def test_challenge_refuses_a_bad_payload_hash(pk):
    enrol()
    for bad in ("", HASH[:-1], HASH.upper(), HASH + "\n"):
        with pytest.raises(passkey.PasskeyError) as exc:
            ask(payload=bad)
        assert exc.value.reason == "bad_payload_hash"


def test_state_holds_public_data_only(pk):
    enrol()
    state = json.loads((pk / "passkeys.json").read_text())
    (cred,) = state["credentials"].values()
    assert set(cred) == {"person", "data", "sign_count", "user_handle", "label", "transports",
                         "created_at", "last_used_at"}
    assert not re.search("private", json.dumps(state))


def test_list_flags_names_that_are_not_ascii(pk):
    enrol("Jos\u00e9")
    enrol("\u0430lice@example.com")      # a Cyrillic a, which looks like alice
    enrol(ALICE)
    rows = {r["person"]: r["nonAsciiName"]
            for r in passkey.list_passkeys(AuditChain())["passkeys"]}
    assert rows == {"Jos\u00e9": True, "\u0430lice@example.com": True, ALICE: False}


# --- audit order ----------------------------------------------------------------

def _break_audit(monkeypatch):
    monkeypatch.setattr(AuditChain, "append", lambda *a, **k: (_ for _ in ()).throw(OSError()))


def _authenticator_ok(m):
    """As if a right authenticator code was typed (a passkey exists, so a bare
    terminal is not enough to remove one)."""
    import portunus.cli as cli
    m.setattr(cli, "_check_factor", lambda args, *a: "totp")


def _state(pk):
    return json.loads((pk / "passkeys.json").read_text())


def _finish_body(person=ALICE):
    code = passkey.mint_code(AuditChain(), person, by="totp")["code"]
    begun = passkey.register_begin(AuditChain(), {"person": person, "code": code})
    return {"person": person, "code": code, "registrationId": begun["registrationId"],
            "credential": Authenticator().create(begun["publicKey"])}


def test_a_passkey_that_cannot_be_audited_is_never_stored(pk, monkeypatch, capsys):
    body = _finish_body()
    with monkeypatch.context() as m:
        _break_audit(m)
        rc, out, _ = run_cli(capsys, m, ["register-finish"], body)
    assert (rc, out["error"]) == (1, "home_unusable")
    assert _state(pk)["credentials"] == {}


def test_a_passkey_is_audited_before_it_is_usable(pk, monkeypatch):
    body, real, stored = _finish_body(), AuditChain.append, []

    def append(self, action, *args, **kwargs):
        stored.append(dict(_state(pk)["credentials"]))
        return real(self, action, *args, **kwargs)

    monkeypatch.setattr(AuditChain, "append", append)
    passkey.register_finish(AuditChain(), body)
    assert stored == [{}]       # one entry, written while nothing was stored yet
    assert len(_state(pk)["credentials"]) == 1


def test_a_passkey_that_cannot_be_stored_is_not_left_looking_enrolled(pk, monkeypatch):
    body, real, calls = _finish_body(), passkey.atomic_write, []

    def second_write_fails(*args, **kwargs):
        calls.append(1)
        if len(calls) == 2:
            raise OSError()
        return real(*args, **kwargs)

    monkeypatch.setattr(passkey, "atomic_write", second_write_fails)
    with pytest.raises(passkey.PasskeyError):
        passkey.register_finish(AuditChain(), body)
    assert _state(pk)["credentials"] == {}
    assert last_audit("passkey_register_finish")["result"] == "refused:home_unusable"


def test_removing_works_when_the_audit_log_does_not_and_says_so(pk, monkeypatch, capsys):
    auth = enrol()
    made = ask()
    with monkeypatch.context() as m:
        _break_audit(m)
        m.setattr(sys, "stdin", Tty())
        _authenticator_ok(m)
        assert main(["passkey", "remove", "--person", ALICE,
                     "--credential-id=" + b64(auth.credential_id)]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["error"] == "removed_not_audited" and "was removed" in out["message"]
    refused(verify(auth.get(made)), "unknown_credential")


def test_a_remove_that_fails_says_the_passkey_still_works(pk, monkeypatch, capsys):
    auth = enrol()
    with monkeypatch.context() as m:
        _break_audit(m)     # a full disk breaks both files
        m.setattr(passkey, "atomic_write", lambda *a, **k: (_ for _ in ()).throw(OSError()))
        m.setattr(sys, "stdin", Tty())
        _authenticator_ok(m)
        assert main(["passkey", "remove", "--person", ALICE,
                     "--credential-id=" + b64(auth.credential_id)]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["error"] == "not_removed" and "still works" in out["message"]
    assert verify(auth.get(ask()))["verified"] is True


def test_remove_drops_that_persons_codes_and_open_registrations(pk):
    auth = enrol()
    pending, bobs = _finish_body(ALICE), _finish_body(BOB)
    passkey.remove(AuditChain(), ALICE, b64(auth.credential_id))
    state = _state(pk)
    assert {c["person"] for c in state["codes"].values()} == {BOB}
    assert {r["person"] for r in state["registrations"].values()} == {BOB}
    with pytest.raises(passkey.PasskeyError) as exc:
        passkey.register_finish(AuditChain(), pending)
    assert exc.value.reason == "bad_enrolment_code"
    assert passkey.register_finish(AuditChain(), bobs)["registered"] is True


# --- once a passkey exists, adding another needs it (GH #362) -------------------

def _setup_proof(auth, step, person=ALICE, signer=ALICE, credential_id=""):
    payload = passkey.owner_step_hash(step, person, credential_id)
    return request(auth.get(ask(signer, payload)), signer, payload)


def test_the_first_passkey_needs_only_a_terminal(pk, monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", Tty())
    assert main(["passkey", "enroll-code", "--person", ALICE]) == 0
    cap = capsys.readouterr()
    assert json.loads(cap.out)["code"]
    assert "first passkey" in cap.err
    assert last_audit("passkey_enroll_code")["result"] == "ok by:terminal"


def test_a_program_at_a_terminal_cannot_add_a_second_passkey(pk, monkeypatch, capsys):
    """No agent marker, its own terminal, no authenticator, no passkey: refused."""
    enrol()
    monkeypatch.setattr(sys, "stdin", Tty())
    for person in (ALICE, BOB):     # not for the same person, and not for someone new
        assert main(["passkey", "enroll-code", "--person", person]) == 1
        out = json.loads(capsys.readouterr().out)
        assert out["error"] == "needs_passkey" and "setup-hash" in out["message"]
    assert _state(pk)["codes"] == {}
    assert last_audit("passkey_enroll_code")["result"] == "refused:needs_passkey"


def test_an_agent_cannot_add_a_second_passkey_even_with_a_proof(pk, monkeypatch, capsys):
    auth = enrol()
    monkeypatch.setenv("CLAUDECODE", "1")
    rc, out, _ = run_cli(capsys, monkeypatch, ["enroll-code", "--person", ALICE, "--passkey"],
                         _setup_proof(auth, "enroll-code"))
    assert (rc, out["error"]) == (1, "refused_agent")
    assert _state(pk)["codes"] == {}


def test_a_terminal_mint_is_refused_by_the_library_too(pk):
    enrol()
    with pytest.raises(passkey.PasskeyError) as exc:
        passkey.mint_code(AuditChain(), BOB)
    assert exc.value.reason == "needs_passkey"
    with pytest.raises(passkey.PasskeyError):
        passkey.mint_code(AuditChain(), BOB, by="anything")


def test_a_passkey_proof_adds_the_next_passkey(pk, monkeypatch, capsys):
    auth = enrol()
    rc, out, _ = run_cli(capsys, monkeypatch, ["enroll-code", "--person", ALICE, "--passkey"],
                         _setup_proof(auth, "enroll-code"))
    assert rc == 0 and out["code"]
    assert last_audit("passkey_enroll_code")["result"] == "ok by:passkey"
    begun = passkey.register_begin(AuditChain(), {"person": ALICE, "code": out["code"]})
    second = Authenticator()
    passkey.register_finish(AuditChain(), {
        "person": ALICE, "code": out["code"], "registrationId": begun["registrationId"],
        "credential": second.create(begun["publicKey"])})
    assert verify(second.get(ask()))["verified"] is True


def test_another_persons_passkey_cannot_change_yours(pk, monkeypatch, capsys):
    enrol(ALICE)
    bob = enrol(BOB)
    rc, out, _ = run_cli(capsys, monkeypatch, ["enroll-code", "--person", ALICE, "--passkey"],
                         _setup_proof(bob, "enroll-code", ALICE, BOB))
    assert (rc, out["error"]) == (1, "needs_passkey")


@pytest.mark.parametrize("step,person", [("remove", ALICE), ("enroll-code", BOB),
                                         ("approval-enroll", "")])
def test_a_proof_for_another_step_is_refused(pk, monkeypatch, capsys, step, person):
    auth = enrol()
    rc, out, _ = run_cli(capsys, monkeypatch, ["enroll-code", "--person", ALICE, "--passkey"],
                         _setup_proof(auth, step, person))
    assert (rc, out["error"]) == (1, "needs_passkey")
    assert _state(pk)["codes"] == {}


def test_a_proof_works_once(pk, monkeypatch, capsys):
    auth = enrol()
    proof = _setup_proof(auth, "enroll-code")
    assert run_cli(capsys, monkeypatch, ["enroll-code", "--person", ALICE, "--passkey"],
                   proof)[0] == 0
    rc, out, _ = run_cli(capsys, monkeypatch, ["enroll-code", "--person", ALICE, "--passkey"],
                         proof)
    assert (rc, out["error"]) == (1, "needs_passkey")


def test_garbage_instead_of_a_proof_is_refused(pk, monkeypatch, capsys):
    enrol()
    rc, out, _ = run_cli(capsys, monkeypatch, ["enroll-code", "--person", ALICE, "--passkey"],
                         "not json")
    assert (rc, out["error"]) == (1, "needs_passkey")


def test_remove_needs_the_passkey_and_a_proof_for_that_one(pk, monkeypatch, capsys):
    first, second = enrol(), enrol()
    first_id, second_id = b64(first.credential_id), b64(second.credential_id)
    monkeypatch.setattr(sys, "stdin", Tty())
    assert main(["passkey", "remove", "--person", ALICE, "--credential-id=" + first_id]) == 1
    assert json.loads(capsys.readouterr().out)["error"] == "needs_passkey"
    # A proof to remove the second passkey cannot remove the first.
    rc, out, _ = run_cli(capsys, monkeypatch,
                         ["remove", "--person", ALICE, "--credential-id=" + first_id,
                          "--passkey"], _setup_proof(second, "remove", credential_id=second_id))
    assert (rc, out["error"]) == (1, "needs_passkey")
    rc, out, _ = run_cli(capsys, monkeypatch,
                         ["remove", "--person", ALICE, "--credential-id=" + first_id,
                          "--passkey"], _setup_proof(second, "remove", credential_id=first_id))
    assert rc == 0 and out["removed"] is True
    assert verify(second.get(ask()))["verified"] is True


def test_the_authenticator_code_still_adds_a_passkey(pk, monkeypatch, capsys):
    import time
    enrol()
    secret = approval.new_secret()
    now = time.time()
    approval.enroll(secret, approval.totp(secret, int(now) // 30 - 1), now=now - 30)
    monkeypatch.setattr(sys, "stdin", Tty())
    good = approval.totp(secret, int(time.time()) // 30)
    assert main(["passkey", "enroll-code", "--person", BOB, "--code", good]) == 0
    assert json.loads(capsys.readouterr().out)["code"]
    assert last_audit("passkey_enroll_code")["result"] == "ok by:totp"


def test_open_terminal_codes_die_when_the_first_passkey_lands(pk):
    """Two codes minted while there was no passkey: once one registers, the
    other cannot bring in a second."""
    bob_code = passkey.mint_code(AuditChain(), BOB)["code"]
    bob_begun = passkey.register_begin(AuditChain(), {"person": BOB, "code": bob_code})
    enrol_code = passkey.mint_code(AuditChain(), ALICE)["code"]
    begun = passkey.register_begin(AuditChain(), {"person": ALICE, "code": enrol_code})
    passkey.register_finish(AuditChain(), {
        "person": ALICE, "code": enrol_code, "registrationId": begun["registrationId"],
        "credential": Authenticator().create(begun["publicKey"])})
    assert _state(pk)["codes"] == {} and _state(pk)["registrations"] == {}
    with pytest.raises(passkey.PasskeyError) as exc:
        passkey.register_finish(AuditChain(), {
            "person": BOB, "code": bob_code, "registrationId": bob_begun["registrationId"],
            "credential": Authenticator().create(bob_begun["publicKey"])})
    assert exc.value.reason == "bad_enrolment_code"


def test_setup_hash(pk, monkeypatch, capsys):
    rc, out, _ = run_cli(capsys, monkeypatch, ["setup-hash", "--step", "enroll-code",
                                               "--person", ALICE])
    assert rc == 0 and out["payloadHash"] == passkey.owner_step_hash("enroll-code", ALICE)
    for argv in (["--step", "approval-enroll", "--person", ALICE],
                 ["--step", "enroll-code"],
                 ["--step", "enroll-code", "--person", ALICE, "--credential-id", "AAAA"],
                 ["--step", "remove", "--person", ALICE]):
        rc, out, _ = run_cli(capsys, monkeypatch, ["setup-hash", *argv])
        assert (rc, out["error"]) == (1, "bad_parameters"), argv
    hashes = {passkey.owner_step_hash("enroll-code", ALICE),
              passkey.owner_step_hash("remove", ALICE),
              passkey.owner_step_hash("remove", ALICE, "AAAA"),
              passkey.owner_step_hash("enroll-code", BOB),
              passkey.owner_step_hash("approval-enroll", "")}
    assert len(hashes) == 5


def test_setting_up_an_authenticator_needs_the_passkey_once_there_is_one(pk, monkeypatch,
                                                                         capsys):
    """Otherwise a program with a terminal enrolls its own authenticator and
    then uses that code to add passkeys."""
    import io
    import time
    import portunus.cli as cli
    auth = enrol()
    secret = approval.new_secret()
    monkeypatch.setattr(approval, "new_secret", lambda: secret)
    monkeypatch.setattr(cli, "_private_screen", lambda: True)
    monkeypatch.setattr("getpass.getpass", lambda *_: approval.totp(secret, int(time.time()) // 30))
    monkeypatch.setattr(sys, "stdin", Tty())
    assert main(["approval", "enroll"]) == 1
    assert "needs it" in capsys.readouterr().err
    assert approval.factor_enrolled() is False
    # A proof for another step does not do.
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(_setup_proof(auth, "enroll-code"))))
    assert main(["approval", "enroll", "--passkey"]) == 1
    assert approval.factor_enrolled() is False
    payload = passkey.owner_step_hash("approval-enroll", "")
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(
        request(auth.get(ask(ALICE, payload)), ALICE, payload))))
    assert main(["approval", "enroll", "--passkey"]) == 0
    assert approval.factor_enrolled() is True
    monkeypatch.setenv("CLAUDECODE", "1")
    assert main(["approval", "enroll", "--replace", "--passkey"]) == 1


def test_a_passkey_set_up_while_enroll_waits_stops_the_authenticator(pk, monkeypatch, capsys):
    """Security review SR-1: no passkey at the start, one registered while
    `approval enroll` waits at its code prompt. The code typed after that
    must not switch an authenticator on."""
    import time
    import portunus.cli as cli
    secret = approval.new_secret()
    monkeypatch.setattr(approval, "new_secret", lambda: secret)
    monkeypatch.setattr(cli, "_private_screen", lambda: True)
    monkeypatch.setattr(sys, "stdin", Tty())
    assert passkey.any_passkey() is False
    answers = iter(["", "code"])

    def prompt(*_):
        answer = next(answers)
        if answer == "code":
            enrol()          # the owner registers their first passkey meanwhile
            return approval.totp(secret, int(time.time()) // 30)
        return answer

    monkeypatch.setattr("getpass.getpass", prompt)
    assert main(["approval", "enroll"]) == 1
    err = capsys.readouterr().err
    assert "a passkey was set up while this waited" in err
    assert "nothing was switched on" in err
    assert approval.factor_enrolled() is False


def test_a_passkey_minted_code_is_checked_again_under_the_lock(pk):
    """Security review SR-3: Alice's proof to add Bob's first passkey passed
    while Bob had none; Bob registered one before the code was minted. Only
    Bob's own passkey may add another now."""
    enrol(ALICE)
    enrol(BOB)
    with pytest.raises(passkey.PasskeyError) as exc:
        passkey.mint_code(AuditChain(), BOB, by="passkey", signer=ALICE)
    assert exc.value.reason == "needs_passkey"
    assert passkey.mint_code(AuditChain(), BOB, by="passkey", signer=BOB)["code"]
