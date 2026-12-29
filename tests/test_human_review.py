"""Approve Portunus requests in Human Review, with a passkey (PANT-4150, GH #360).

Human Review is played here by the calls it makes: `review list`, `review
get`, `passkey challenge` and `review decide`. The passkey is a real ES256
software authenticator (see test_passkey), so every signature is checked for
real. Portunus checks the signature itself; Human Review saying "approved"
never approves anything."""
import io
import json
import sys
import time

import pytest

pytest.importorskip("fido2")

from portunus import access as access_mod  # noqa: E402
from portunus import approval as approval_mod  # noqa: E402
from portunus import human_review as hr  # noqa: E402
from portunus import passkey  # noqa: E402
from portunus.audit import AuditChain  # noqa: E402
from portunus.broker import ApprovalRequired  # noqa: E402
from portunus.cli import main  # noqa: E402

from test_passkey import ALICE, BOB, ORIGIN, Authenticator, Tty, enrol  # noqa: E402

SECRET = "FAKE-CARD-JSON-do-not-leak"
NAME = "visa-work"
AGENT = "bot"


@pytest.fixture(autouse=True)
def _local_backend(monkeypatch):
    monkeypatch.delenv("PORTUNUS_BACKEND", raising=False)


@pytest.fixture
def pk(home):
    (home / "passkey-config.json").write_text(
        json.dumps({"rp_id": "review.example.com", "origins": [ORIGIN]}))
    return home


@pytest.fixture
def on(pk, stack, monkeypatch):
    """Human Review switched on for Alice, one gated card, the agent asking."""
    stack["registry"].add(NAME, "demo-visa-work", scope="shared", kind="card")
    stack["backend"].set("demo-visa-work", SECRET)
    stack["broker"].gate(NAME, on=True)
    stack["alice"] = enrol(ALICE)
    config = hr.config_change(hr.load_config(), enable=True, url=ORIGIN,
                              add_approvers=[ALICE])
    hr.save_config(AuditChain(), config, "terminal")
    monkeypatch.setenv("DOSTAL_AGENT", AGENT)
    return stack


def _ask(stack, name=NAME, purpose="renew the domain before it lapses"):
    return approval_mod.run_request(stack["registry"], stack["broker"], name, purpose=purpose,
                                    if_refused="the domain lapses tonight", surface="cli")


def _resolve(stack, name=NAME):
    seen = {}
    stack["resolver"].resolve_call(f"{{{{secret:{name}}}}}", lambda s: seen.setdefault("v", s))
    return seen["v"]


def _sign(auth, request_hash, choice="approve", person=ALICE, reason=None, signer=None):
    """What Human Review's page does: a challenge for exactly this answer,
    then the passkey's assertion over it."""
    payload = passkey.payload_hash(request_hash, choice, reason, person)
    challenge = passkey.create_challenge(AuditChain(), payload, person)
    return (signer or auth).get(challenge)


def _decision(request_hash, proof, choice="approve", person=ALICE, **extra):
    return {"format": hr.DECISION_FORMAT, "requestHash": request_hash, "choice": choice,
            "person": person, "proof": proof, **extra}


def _decide(stack, body):
    return hr.decide(stack["broker"], json.dumps(body))


def _approve_in_review(stack, out, choice="approve"):
    rh = out["human_review"]["request_hash"]
    return _decide(stack, _decision(rh, _sign(stack["alice"], rh, choice), choice))


def _results(action):
    return [e["result"] for e in AuditChain().entries() if e["action"] == action]


def _refused(result, reason):
    assert result["accepted"] is False, result
    assert result["reason"] == reason, result
    assert result["message"]


def _still_waiting(stack, rid):
    assert approval_mod.load_request(rid).status == "pending"
    with pytest.raises(ApprovalRequired):
        _resolve(stack)


# --- off by default -----------------------------------------------------------

def test_off_by_default_nothing_is_offered(pk, stack, monkeypatch):
    stack["registry"].add(NAME, "demo-visa-work", scope="shared", kind="card")
    stack["broker"].gate(NAME, on=True)
    monkeypatch.setenv("DOSTAL_AGENT", AGENT)
    assert hr.load_config()["enabled"] is False
    out = _ask(stack)
    assert out["pending"] is True and "human_review" not in out
    assert hr.listing() == {"requests": [], "enabled": False}


# --- the whole path -----------------------------------------------------------

def test_approve_in_human_review_with_a_passkey_allows_one_use(on, monkeypatch):
    out = _ask(on)
    assert out["pending"] is True
    assert out["waiting_for"] == "the owner"
    review = out["human_review"]
    assert review["offered"] is True
    assert review["url"] == f"{ORIGIN}/portunus/{review['request_hash']}"
    assert "Waiting for the owner" in out["message"]
    # The terminal path is still offered alongside.
    assert out["ask_human_to_run"]

    listed = hr.listing()["requests"]
    assert [r["requestHash"] for r in listed] == [review["request_hash"]]
    got = hr.get(on["broker"], review["request_hash"])
    assert hr.request_hash(got["request"]) == review["request_hash"]

    with pytest.raises(ApprovalRequired):
        _resolve(on)
    result = _approve_in_review(on, out)
    assert result["accepted"] is True, result
    assert result["status"] == "approved" and result["channel"] == "human-review"
    assert approval_mod.load_request(out["request_id"]).status == "approved"
    assert _resolve(on) == SECRET
    with pytest.raises(ApprovalRequired):
        _resolve(on)
    assert hr.listing()["requests"] == []


def test_the_page_shows_what_the_owner_needs_and_never_a_value(on):
    on["registry"].add("other", "demo-other", scope="shared", kind="card")
    out = approval_mod.run_request(on["registry"], on["broker"], NAME,
                                   purpose="renew the domain before it lapses",
                                   if_refused="the domain lapses tonight",
                                   links=["https://github.com/example/repo/issues/1"],
                                   surface="cli")
    doc = hr.get(on["broker"], out["human_review"]["request_hash"])["request"]
    assert doc["requestId"] == out["request_id"]
    assert doc["item"]["reference"] == NAME and "account" in doc["item"]
    assert doc["reason"] == "renew the domain before it lapses"
    assert doc["ifRefused"] == "the domain lapses tonight"
    assert doc["requester"]["name"] == AGENT and doc["requester"]["verified"] is False
    assert doc["scope"]["once"] is True
    assert doc["scope"]["seconds"] == approval_mod.WINDOW_SECONDS
    assert doc["scope"]["startsWhen"] == "approved"
    assert doc["links"] and "github.com/example/repo/issues/1" in json.dumps(doc["links"])
    assert doc["expiresAt"] == out["human_review"]["answer_by"]
    text = json.dumps(doc) + json.dumps(hr.listing()) + json.dumps(out)
    text += (on["broker"].audit.path.read_text())
    assert SECRET not in text


# --- the five refusals --------------------------------------------------------

def test_a_forged_approved_is_refused(on):
    """Human Review (or anything posing as it) says "approve" over a proof
    the owner made for "reject": the signature does not cover that answer."""
    out = _ask(on)
    rh = out["human_review"]["request_hash"]
    proof = _sign(on["alice"], rh, "reject")
    _refused(_decide(on, _decision(rh, proof, "approve")), "payload_mismatch")
    # Nor does a made-up proof, or one with the signature swapped.
    forged = dict(_sign(on["alice"], rh), signature="AAAA")
    assert _decide(on, _decision(rh, forged))["accepted"] is False
    _refused(_decide(on, _decision(rh, {"approved": True})), "malformed_proof")
    _still_waiting(on, out["request_id"])


def test_an_answer_to_another_request_is_refused(on):
    first, second = _ask(on), _ask(on, purpose="pay the hosting invoice due today")
    rh1 = first["human_review"]["request_hash"]
    rh2 = second["human_review"]["request_hash"]
    assert rh1 != rh2
    proof = _sign(on["alice"], rh1)
    _refused(_decide(on, _decision(rh2, proof)), "payload_mismatch")
    _still_waiting(on, first["request_id"])
    assert approval_mod.load_request(second["request_id"]).status == "pending"


def test_a_replay_is_refused(on):
    out = _ask(on)
    rh = out["human_review"]["request_hash"]
    body = _decision(rh, _sign(on["alice"], rh))
    assert _decide(on, body)["accepted"] is True
    _resolve(on)
    _refused(_decide(on, body), "unknown_request")
    # The same assertion against a new request: the challenge is used up.
    again = _ask(on)
    rh2 = again["human_review"]["request_hash"]
    _refused(_decide(on, dict(body, requestHash=rh2)), "unknown_challenge")
    _still_waiting(on, again["request_id"])


def test_a_late_answer_is_refused(on, monkeypatch):
    out = _ask(on)
    rh = out["human_review"]["request_hash"]
    body = _decision(rh, _sign(on["alice"], rh))
    later = out["human_review"]["answer_by"] + 1
    monkeypatch.setattr(hr, "_now", lambda: later)
    _refused(_decide(on, body), "late")
    assert approval_mod.load_request(out["request_id"]).status == "pending"
    assert hr.listing()["requests"] == []


def test_an_unknown_passkey_is_refused(on):
    out = _ask(on)
    rh = out["human_review"]["request_hash"]
    stranger = Authenticator()
    stranger.user_handle = on["alice"].user_handle
    proof = _sign(on["alice"], rh, signer=stranger)
    _refused(_decide(on, _decision(rh, proof)), "unknown_credential")
    _still_waiting(on, out["request_id"])


def test_a_person_who_is_not_an_approver_is_refused(on):
    bob = enrol(BOB)
    out = _ask(on)
    rh = out["human_review"]["request_hash"]
    _refused(_decide(on, _decision(rh, _sign(bob, rh, person=BOB), person=BOB)),
             "unknown_approver")
    _still_waiting(on, out["request_id"])


# --- any change refuses the answer --------------------------------------------

def test_a_change_to_the_request_refuses_the_answer(on):
    out = _ask(on)
    rh = out["human_review"]["request_hash"]
    proof = _sign(on["alice"], rh)
    path = approval_mod._requests_dir() / f"{out['request_id']}.json"
    raw = json.loads(path.read_text())
    raw["requester"] = "someone-else"
    path.write_text(json.dumps(raw))
    _refused(_decide(on, _decision(rh, proof)), "request_changed")
    with pytest.raises(hr.ReviewError) as err:
        hr.get(on["broker"], rh)
    assert err.value.reason == "request_changed"
    assert approval_mod.load_request(out["request_id"]).status == "pending"


def test_a_change_to_the_item_refuses_the_answer(on, monkeypatch):
    out = _ask(on)
    rh = out["human_review"]["request_hash"]
    proof = _sign(on["alice"], rh)
    monkeypatch.delenv("DOSTAL_AGENT")      # the owner edits the record
    on["registry"].remove(NAME)
    on["registry"].add(NAME, "demo-visa-work", scope="shared", kind="card",
                       provider="another-bank")
    on["broker"].gate(NAME, on=True)
    monkeypatch.setenv("DOSTAL_AGENT", AGENT)
    _refused(_decide(on, _decision(rh, proof)), "request_changed")


def test_the_signature_covers_id_item_requester_scope_and_expiry(on):
    out = _ask(on)
    entry = hr._load_state()["offers"][out["request_id"]]
    req = approval_mod.load_request(out["request_id"])
    ref = on["registry"].get(NAME)
    base = hr.request_hash(hr.document(req, ref, entry))
    assert base == out["human_review"]["request_hash"]
    for change in (lambda d: d.update(requestId="00000000"),
                   lambda d: d["item"].update(reference="other"),
                   lambda d: d["requester"].update(name="other"),
                   lambda d: d["scope"].update(seconds=99999),
                   lambda d: d.update(expiresAt=d["expiresAt"] + 1)):
        doc = hr.document(req, ref, entry)
        change(doc)
        assert hr.request_hash(doc) != base


# --- one answer closes it everywhere ------------------------------------------

def test_a_refusal_in_human_review_ends_the_request(on):
    out = _ask(on)
    result = _approve_in_review(on, out, "reject")
    assert result["accepted"] is True and result["status"] == "denied"
    assert approval_mod.load_request(out["request_id"]).status == "denied"
    with pytest.raises(ApprovalRequired):
        _resolve(on)
    assert hr.listing()["requests"] == []
    assert any("denied:refused-in-human-review" in r for r in _results("approve"))


def test_an_answer_at_the_terminal_closes_it_in_human_review(on, monkeypatch, capsys):
    out = _ask(on)
    rh = out["human_review"]["request_hash"]
    proof = _sign(on["alice"], rh)
    monkeypatch.delenv("DOSTAL_AGENT")
    monkeypatch.setattr(sys, "stdin", Tty())
    assert main(["requests", "refuse", out["request_id"]]) == 0
    capsys.readouterr()
    assert hr.listing()["requests"] == []
    with pytest.raises(hr.ReviewError) as err:
        hr.get(on["broker"], rh)
    assert err.value.reason == "not_waiting"
    assert _decide(on, _decision(rh, proof))["accepted"] is False


def test_without_human_review_nothing_is_approved_and_the_terminal_works(on, monkeypatch,
                                                                         capsys):
    out = _ask(on)
    _still_waiting(on, out["request_id"])
    monkeypatch.delenv("DOSTAL_AGENT")
    monkeypatch.setattr(sys, "stdin", Tty())
    assert main(["approve", NAME, "--request", out["request_id"]]) == 0
    capsys.readouterr()
    monkeypatch.setenv("DOSTAL_AGENT", AGENT)
    assert _resolve(on) == SECRET


def test_a_broken_setting_still_leaves_the_terminal(on, home):
    (home / hr.CONFIG_NAME).write_text("{not json")
    out = _ask(on)
    assert out["pending"] is True and out["ask_human_to_run"]
    assert out["human_review"]["offered"] is False
    assert "terminal still works" in out["human_review"]["why"]


# --- time -------------------------------------------------------------------

def test_the_phone_gets_time_and_the_window_starts_at_approval(on):
    before = int(time.time())
    out = _ask(on)
    req = approval_mod.load_request(out["request_id"])
    assert req.expires_at >= before + hr.DEFAULT_ANSWER_MINUTES * 60
    assert req.expires_at > before + approval_mod.REQUEST_TTL
    approved_at = int(time.time())
    assert _approve_in_review(on, out)["accepted"] is True
    token = (on["broker"].approvals_dir / NAME).read_text()
    exp = int(token.split("exp_at=")[1].split()[0])
    assert approved_at + approval_mod.WINDOW_SECONDS <= exp <= int(time.time()) + \
        approval_mod.WINDOW_SECONDS


# --- the audit log ------------------------------------------------------------

def test_the_audit_says_who_with_which_passkey_and_channel(on):
    out = _ask(on)
    result = _approve_in_review(on, out)
    cred = result["credentialId"]
    decided = [r for r in _results("review_decide") if r.startswith("ok")]
    assert decided == [f"ok choice:approve by:{ALICE} passkey:{cred} channel:human-review "
                       f"request:{out['request_id']}"]
    approved = [r for r in _results("approve") if r.startswith("approved:")]
    assert len(approved) == 1
    for part in (f"approved:{ALICE}", f"requester:{AGENT}", "channel:human-review",
                 f"factor:passkey:{cred}", f"request:{out['request_id']}"):
        assert part in approved[0], approved[0]
    assert [r for r in _results("review_offer") if r.startswith("offered request:")]


def test_refusals_are_audited(on):
    out = _ask(on)
    rh = out["human_review"]["request_hash"]
    _decide(on, _decision(rh, _sign(on["alice"], rh, "reject")))
    assert any(r.startswith("refused:payload_mismatch channel:human-review "
                            f"request:{out['request_id']}") for r in _results("review_decide"))


# --- terminal-only items ------------------------------------------------------

def test_items_can_be_kept_terminal_only(on):
    hr.save_config(AuditChain(), hr.config_change(hr.load_config(), terminal_only=[NAME]),
                   "terminal")
    out = _ask(on)
    assert out["human_review"] == {"offered": False,
                                   "why": "the owner keeps this item terminal-only"}
    assert hr.listing()["requests"] == []


def test_the_most_powerful_items_are_terminal_only_by_default(on):
    on["registry"].add("mac-login", "demo-mac", scope="shared", kind="system_password")
    on["broker"].gate("mac-login", on=True)
    out = _ask(on, name="mac-login")
    assert out["human_review"]["offered"] is False
    assert "most powerful" in out["human_review"]["why"]
    # The owner can lift it for that one item.
    hr.save_config(AuditChain(),
                   hr.config_change(hr.load_config(), allow_powerful=["mac-login"]), "terminal")
    assert _ask(on, name="mac-login")["human_review"]["offered"] is True


def test_an_item_made_terminal_only_after_the_offer_cannot_be_answered(on):
    out = _ask(on)
    hr.save_config(AuditChain(), hr.config_change(hr.load_config(), terminal_only=[NAME]),
                   "terminal")
    _refused(_approve_in_review(on, out), "terminal_only")
    _still_waiting(on, out["request_id"])


@pytest.mark.parametrize("kind", ["system_password", "sudo password", "root", "master-password",
                                  "recovery-codes", "keychain"])
def test_powerful_kinds(kind):
    class Ref:
        name, tags, secret_type = "x", {}, ""
    ref = Ref()
    ref.kind = kind
    assert hr.powerful(ref)


@pytest.mark.parametrize("kind", ["card", "password", "api_key", "token"])
def test_ordinary_kinds_are_not_powerful(kind):
    class Ref:
        name, tags, secret_type = "x", {}, ""
    ref = Ref()
    ref.kind = kind
    assert not hr.powerful(ref)


# --- an agent cannot change the setting ---------------------------------------

def _review(capsys, monkeypatch, argv, stdin=None, tty=False):
    if stdin is not None:
        monkeypatch.setattr(sys, "stdin", io.StringIO(
            stdin if isinstance(stdin, str) else json.dumps(stdin)))
    elif tty:
        monkeypatch.setattr(sys, "stdin", Tty())
    code = main(["review", *argv])
    cap = capsys.readouterr()
    return code, json.loads(cap.out)


@pytest.mark.parametrize("argv", [
    ["config", "--disable"], ["config", "--url", "https://evil.example.com"],
    ["config", "--approver", "mallory@example.com"], ["config", "--allow-powerful", NAME],
    ["config", "--answer-minutes", "1440"]])
def test_an_agent_cannot_change_the_setting(on, monkeypatch, capsys, argv):
    saved = hr.load_config()
    code, out = _review(capsys, monkeypatch, argv, tty=True)
    assert code == 1
    assert out["error"] in ("refused_agent", "origin_mismatch", "bad_url"), out
    assert hr.load_config() == saved


def test_a_person_at_the_terminal_can_switch_it_on(pk, monkeypatch, capsys):
    code, out = _review(capsys, monkeypatch, ["config", "--enable", "--url", ORIGIN,
                                              "--approver", ALICE], tty=True)
    assert code == 0 and out["changed"] is True and out["by"] == "terminal"
    assert hr.load_config()["enabled"] is True
    assert any(r.startswith("changed by:terminal enabled:true")
               for r in _results("review_config"))


def test_without_a_terminal_the_setting_is_refused(pk, monkeypatch, capsys):
    code, out = _review(capsys, monkeypatch, ["config", "--enable", "--url", ORIGIN,
                                              "--approver", ALICE], stdin="")
    assert code == 1 and out["error"] == "needs_terminal"
    assert hr.load_config()["enabled"] is False


def test_another_address_must_be_a_passkey_origin(on, monkeypatch, capsys):
    monkeypatch.delenv("DOSTAL_AGENT")
    code, out = _review(capsys, monkeypatch, ["config", "--url", "https://other.example.com"],
                        tty=True)
    assert code == 1 and out["error"] == "origin_mismatch"
    assert hr.load_config()["url"] == ORIGIN


def test_an_approver_can_change_it_with_a_passkey(on, monkeypatch, capsys):
    argv = ["config", "--answer-minutes", "30"]
    _, hashed = _review(capsys, monkeypatch, [*argv, "--hash"])
    payload = hashed["payloadHash"]
    proof = on["alice"].get(passkey.create_challenge(AuditChain(), payload, ALICE))
    body = {"format": "votum.verify/1", "payloadHash": payload, "person": ALICE, "proof": proof}
    code, out = _review(capsys, monkeypatch, [*argv, "--passkey"], stdin=body)
    assert code == 0 and out["by"] == f"passkey:{ALICE}", out
    assert hr.load_config()["answer_minutes"] == 30


def test_a_passkey_for_other_settings_or_of_a_non_approver_is_refused(on, monkeypatch, capsys):
    _, hashed = _review(capsys, monkeypatch, ["config", "--answer-minutes", "30", "--hash"])
    proof = on["alice"].get(passkey.create_challenge(AuditChain(), hashed["payloadHash"], ALICE))
    body = {"format": "votum.verify/1", "payloadHash": hashed["payloadHash"], "person": ALICE,
            "proof": proof}
    code, out = _review(capsys, monkeypatch, ["config", "--disable", "--passkey"], stdin=body)
    assert code == 1 and out["error"] == "needs_person"
    bob = enrol(BOB)
    proof = bob.get(passkey.create_challenge(AuditChain(), hashed["payloadHash"], BOB))
    code, out = _review(capsys, monkeypatch, ["config", "--answer-minutes", "30", "--passkey"],
                        stdin=dict(body, person=BOB, proof=proof))
    assert code == 1 and out["error"] == "needs_person"
    assert hr.load_config()["answer_minutes"] == hr.DEFAULT_ANSWER_MINUTES


def test_this_path_has_no_way_to_add_a_passkey(capsys):
    with pytest.raises(SystemExit):
        main(["review", "enroll"])
    capsys.readouterr()
    assert not any("enrol" in name or "register" in name
                   for name in dir(hr) if not name.startswith("_"))


# --- the CLI that Human Review calls ------------------------------------------

def test_cli_list_get_decide(on, monkeypatch, capsys):
    out = _ask(on)
    rh = out["human_review"]["request_hash"]
    code, listed = _review(capsys, monkeypatch, ["list", "--json"])
    assert code == 0 and listed["requests"][0]["requestHash"] == rh
    code, got = _review(capsys, monkeypatch, ["get", rh])
    assert code == 0 and got["request"]["requestId"] == out["request_id"]
    code, bad = _review(capsys, monkeypatch, ["decide"], stdin="{}")
    assert code == 1 and bad == {"accepted": False, "reason": "malformed_decision",
                                 "message": bad["message"]}
    code, done = _review(capsys, monkeypatch, ["decide"],
                         stdin=_decision(rh, _sign(on["alice"], rh)))
    assert code == 0 and done["accepted"] is True


# --- access requests escalated to the owner -----------------------------------

def test_an_escalated_access_request_is_answered_in_human_review(on):
    on["registry"].add("bw-github", "bitwarden:1111aaaa-2222:password", scope="shared",
                       kind="password", provider="github")
    on["backend"].set("bitwarden:1111aaaa-2222:password", "FAKE-BW-PASSWORD-do-not-leak")
    on["broker"].gate("bw-github", on=True)
    out = access_mod.submit(on["broker"], "bw-github", "deploy the site to production today")
    assert out["status"] == "escalated"
    review = out["human_review"]
    assert review["offered"] is True
    doc = hr.get(on["broker"], review["request_hash"])["request"]
    assert doc["kind"] == "access" and doc["scope"]["once"] is False
    assert "FAKE-BW-PASSWORD" not in json.dumps(doc)
    result = _decide(on, _decision(review["request_hash"],
                                   _sign(on["alice"], review["request_hash"])))
    assert result["accepted"] is True, result
    req = access_mod.load(out["request_id"])
    assert req.status == "granted" and req.decided_by == ALICE
    granted = [r for r in _results("access_decision") if r.startswith("granted")]
    assert granted and f"passkey:{result['credentialId']}" in granted[-1]
    assert "human-review" in granted[-1]
