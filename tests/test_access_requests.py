"""Access requests for password-manager items (GH #291, PANT-2977): an agent
asks, a pluggable approver (Votum, or the owner) decides, grants are scoped
to one item and one requester and expire, and every step is audited. No
secret value appears anywhere along the way."""
import json
import subprocess

import pytest

from portunus import access as access_mod
from portunus import bitwarden
from portunus.broker import ApprovalRequired
from portunus.cli import main

SECRET = "FAKE-BW-PASSWORD-do-not-leak"
NAME = "bw-github"
SM = "bitwarden:1111aaaa-2222:password"
AGENT = "auriga-build"


@pytest.fixture(autouse=True)
def _local_backend(monkeypatch):
    monkeypatch.delenv("PORTUNUS_BACKEND", raising=False)


@pytest.fixture
def item(stack, monkeypatch):
    monkeypatch.setenv("DOSTAL_AGENT", AGENT)
    stack["registry"].add(NAME, SM, scope="shared", kind="password", provider="github")
    stack["backend"].set(SM, SECRET)
    stack["broker"].gate(NAME, on=True)
    return stack


class Fixed:
    """An approver that always says the same thing."""

    def __init__(self, outcome, ttl=None, name="votum"):
        self.outcome, self.ttl, self.name = outcome, ttl, name
        self.seen = []

    def decide(self, request, context):
        self.seen.append((request, context))
        return access_mod.Decision(self.outcome, f"rule says {self.outcome}", self.ttl,
                                   decided_by=self.name)


class Down:
    name = "votum"

    def decide(self, request, context):
        raise access_mod.ApproverUnavailable("votum: connection refused")


def _resolve(stack):
    seen = {}
    stack["resolver"].resolve_call(f"{{{{secret:{NAME}}}}}", lambda s: seen.setdefault("v", s))
    return seen["v"]


def _denied(stack):
    with pytest.raises(ApprovalRequired):
        _resolve(stack)


def _warm_up(stack, approver):
    """A first request from the requester, so later ones are not first-time."""
    access_mod.submit(stack["broker"], NAME, "warm up", approver=approver)


def _no_leak(stack, *blobs):
    text = "".join(json.dumps(b) if not isinstance(b, str) else b for b in blobs)
    text += stack["audit"].path.read_text()
    for path in (access_mod._dir()).glob("*.json"):
        text += path.read_text()
    assert SECRET not in text


# --- the request record -------------------------------------------------------

def test_request_records_who_what_why_how_long_and_never_the_value(item):
    out = access_mod.submit(item["broker"], NAME, "renew deploy key", duration="30m",
                            approver=Fixed("escalated"))
    req = access_mod.load(out["request_id"])
    assert (req.requester, req.name, req.purpose, req.duration_seconds) == \
        (AGENT, NAME, "renew deploy key", 1800)
    assert req.marker == "DOSTAL_AGENT"
    _no_leak(item, out)


def test_purpose_is_required(item):
    out = access_mod.submit(item["broker"], NAME, "  ", approver=Fixed("granted"))
    assert "error" in out


def test_duration_is_capped(item):
    out = access_mod.submit(item["broker"], NAME, "read the backlog", duration="3d", approver=Fixed("granted"))
    assert "capped" in out["error"]


def test_ungated_item_needs_no_request(stack):
    stack["registry"].add("open-item", "open-sm", scope="shared")
    out = access_mod.submit(stack["broker"], "open-item", "read the backlog", approver=Fixed("denied"))
    assert out["needed"] is False


# --- no approver: everything goes to the owner ---------------------------------

def test_no_approver_configured_escalates_to_owner(item):
    out = access_mod.submit(item["broker"], NAME, "deploy the site")
    assert out["status"] == "escalated"
    assert out["approver"] == "owner"
    assert "portunus access decide" in out["ask_human_to_run"]
    _denied(item)


def test_no_request_resolves_nothing(item):
    _denied(item)


# --- auto-grant ---------------------------------------------------------------

def test_auto_grant_lets_this_requester_resolve_this_item(item):
    approver = Fixed("granted", ttl=600)
    _warm_up(item, approver)
    out = access_mod.submit(item["broker"], NAME, "deploy the site", approver=approver)
    assert out["status"] == "granted"
    assert out["scope"] == f"read:{NAME}:{AGENT}"
    assert out["expires_at"] - out["decided_at"] == 600
    assert _resolve(item) == SECRET
    _no_leak(item, out)


def test_grant_is_for_one_requester_only(item, monkeypatch):
    approver = Fixed("granted")
    _warm_up(item, approver)
    access_mod.submit(item["broker"], NAME, "deploy the site", approver=approver)
    monkeypatch.setenv("DOSTAL_AGENT", "someone-else")
    _denied(item)


def test_grant_is_for_one_item_only(item):
    item["registry"].add("bw-other", "bitwarden:other", scope="shared")
    item["backend"].set("bitwarden:other", "other")
    item["broker"].gate("bw-other", on=True)
    approver = Fixed("granted")
    _warm_up(item, approver)
    access_mod.submit(item["broker"], NAME, "deploy the site", approver=approver)
    with pytest.raises(ApprovalRequired):
        item["resolver"].resolve_call("{{secret:bw-other}}", lambda s: None)


def test_grant_never_outlives_the_requested_duration(item):
    approver = Fixed("granted", ttl=10_000)
    _warm_up(item, approver)
    out = access_mod.submit(item["broker"], NAME, "read the backlog", duration="5m", approver=approver)
    assert out["expires_at"] - out["decided_at"] == 300


def test_expired_grant_fails_closed(item, monkeypatch):
    approver = Fixed("granted", ttl=60)
    _warm_up(item, approver)
    out = access_mod.submit(item["broker"], NAME, "deploy the site", approver=approver)
    later = out["expires_at"] + 1
    monkeypatch.setattr("portunus.broker.time.time", lambda: later)
    _denied(item)
    assert access_mod.load(out["request_id"], now=later).status == "expired"


# --- the floor ----------------------------------------------------------------

def test_first_time_requester_is_escalated_even_if_approver_grants(item):
    out = access_mod.submit(item["broker"], NAME, "deploy the site", approver=Fixed("granted"))
    assert out["status"] == "escalated"
    assert "first request" in out["reason"]
    _denied(item)


def test_financial_item_is_escalated(item):
    item["registry"].add("bw-visa", "bitwarden:visa", scope="shared", kind="card")
    item["broker"].gate("bw-visa", on=True)
    approver = Fixed("granted")
    _warm_up(item, approver)
    out = access_mod.submit(item["broker"], "bw-visa", "pay the hosting bill", approver=approver)
    assert out["status"] == "escalated"
    assert "financial" in out["reason"]


def test_rotation_is_escalated(item):
    approver = Fixed("granted")
    _warm_up(item, approver)
    out = access_mod.submit(item["broker"], NAME, "weak password", action="rotate",
                            approver=approver)
    assert out["status"] == "escalated"


def test_approver_sees_metadata_only(item):
    approver = Fixed("denied")
    access_mod.submit(item["broker"], NAME, "deploy the site", approver=approver)
    _req, context = approver.seen[0]
    assert context["item"]["name"] == NAME
    assert SECRET not in json.dumps(context)


# --- deny ---------------------------------------------------------------------

def test_deny(item):
    out = access_mod.submit(item["broker"], NAME, "deploy the site", approver=Fixed("denied"))
    assert out["status"] == "denied"
    _denied(item)


# --- escalate, then the owner decides -----------------------------------------

def test_escalate_then_owner_grants(item, monkeypatch):
    out = access_mod.submit(item["broker"], NAME, "deploy the site", approver=Fixed("escalated"))
    _denied(item)
    req = access_mod.owner_decide(item["broker"], out["request_id"], "grant", owner="tester")
    assert req.status == "granted"
    assert req.escalated is True
    assert req.decided_by == "tester"
    assert _resolve(item) == SECRET


def test_escalate_then_owner_denies(item):
    out = access_mod.submit(item["broker"], NAME, "deploy the site", approver=Fixed("escalated"))
    req = access_mod.owner_decide(item["broker"], out["request_id"], "deny", owner="tester")
    assert req.status == "denied"
    _denied(item)
    with pytest.raises(access_mod.AccessError):
        access_mod.owner_decide(item["broker"], out["request_id"], "grant")


def test_unanswered_escalation_expires(item):
    out = access_mod.submit(item["broker"], NAME, "deploy the site", approver=Fixed("escalated"))
    later = out["expires_at"] + 1
    assert access_mod.load(out["request_id"], now=later).status == "expired"
    with pytest.raises(access_mod.AccessError):
        access_mod.owner_decide(item["broker"], out["request_id"], "grant", now=later)


# --- an unreachable approver fails closed --------------------------------------

def test_unreachable_approver_fails_closed(item):
    out = access_mod.submit(item["broker"], NAME, "deploy the site", approver=Down())
    assert out["status"] == "escalated"
    assert out["reason"] == "approver unreachable"
    _denied(item)
    assert "approver-unreachable" in item["audit"].path.read_text()


@pytest.mark.parametrize("behaviour", ["missing", "timeout", "exit", "garbage", "unknown"])
def test_votum_command_failures_fail_closed(item, behaviour):
    def runner(cmd, **kw):
        if behaviour == "missing":
            raise FileNotFoundError(cmd[0])
        if behaviour == "timeout":
            raise subprocess.TimeoutExpired(cmd, 1)
        if behaviour == "exit":
            return subprocess.CompletedProcess(cmd, 2, stdout="", stderr="boom")
        out = "not json" if behaviour == "garbage" else json.dumps({"verdict": "maybe"})
        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

    approver = access_mod.CommandApprover(["votum", "decide"], runner=runner)
    _warm_up(item, approver)
    out = access_mod.submit(item["broker"], NAME, "deploy the site", approver=approver)
    assert out["status"] == "escalated"
    _denied(item)


def test_votum_command_verdicts_map_and_get_request_on_stdin(item):
    calls = []

    def runner(cmd, **kw):
        calls.append(json.loads(kw["input"]))
        return subprocess.CompletedProcess(
            cmd, 0, stdout=json.dumps({"verdict": "approved", "ttl_seconds": 120,
                                       "rationale": "low-risk read"}), stderr="")

    approver = access_mod.load_approver({"type": "votum", "command": ["votum", "decide"]},
                                        runner=runner)
    _warm_up(item, approver)
    out = access_mod.submit(item["broker"], NAME, "deploy the site", approver=approver)
    assert out["status"] == "granted"
    assert out["reason"] == "low-risk read"
    assert calls[-1]["kind"] == "portunus.access_request"
    assert calls[-1]["request"]["purpose"] == "deploy the site"
    assert SECRET not in json.dumps(calls)


def test_approver_config_file(item, home):
    assert isinstance(access_mod.load_approver(), access_mod.OwnerApprover)
    (home / "approver.json").write_text(json.dumps({"type": "votum", "command": ["votum"]}))
    assert isinstance(access_mod.load_approver(), access_mod.CommandApprover)
    (home / "approver.json").write_text(json.dumps({"type": "nope"}))
    out = access_mod.submit(item["broker"], NAME, "deploy the site")
    assert "unknown approver" in out["error"]
    _denied(item)


# --- audit + listing ------------------------------------------------------------

def test_every_step_is_in_the_audit_chain(item):
    out = access_mod.submit(item["broker"], NAME, "deploy the site", approver=Fixed("escalated"))
    access_mod.owner_decide(item["broker"], out["request_id"], "grant", owner="tester")
    actions = [e["action"] for e in item["audit"].entries()
               if out["request_id"] in e.get("result", "")]
    access = [a for a in actions if a.startswith("access_")]
    assert access == ["access_request", "access_escalate", "access_decision"]
    assert item["audit"].verify()


def test_cli_requests_list_access_json(item, capsys):
    access_mod.submit(item["broker"], NAME, "deploy the site", approver=Fixed("denied"))
    capsys.readouterr()
    assert main(["requests", "list", "--access", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert rows[0]["status"] == "denied" and rows[0]["purpose"] == "deploy the site"


def test_cli_requests_list_shows_open_access_requests(item, capsys):
    access_mod.submit(item["broker"], NAME, "deploy the site", approver=Fixed("escalated"))
    capsys.readouterr()
    main(["requests", "list"])
    out = capsys.readouterr().out
    assert "Use your GitHub password?" in out and "deploy the site" in out
    assert "portunus access decide" in out and "portunus requests refuse" in out


def test_mcp_tools(item):
    from portunus import mcp_server

    out = mcp_server.portunus_access_request(NAME, "deploy the site", if_refused="the site stays old", duration="10m")
    assert out["status"] == "escalated"
    listed = mcp_server.portunus_access_requests(open_only=True)
    assert listed["requests"][0]["id"] == out["request_id"]
    _no_leak(item, out, listed)


# --- the owner's CLI -------------------------------------------------------------

def test_cli_request_then_owner_decides(item, monkeypatch, capsys):
    assert main(["access", "request", NAME, "--purpose", "deploy the site", "--duration", "15m"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "escalated"
    # Still inside the agent: refused.
    assert main(["access", "decide", out["request_id"], "grant"]) == 1
    monkeypatch.delenv("DOSTAL_AGENT")
    assert main(["access", "decide", out["request_id"], "grant"]) == 0
    monkeypatch.setenv("DOSTAL_AGENT", AGENT)
    assert _resolve(item) == SECRET


# --- rotation -------------------------------------------------------------------

def _granted_rotation(item):
    out = access_mod.submit(item["broker"], NAME, "weak password", action="rotate",
                            approver=Fixed("escalated"))
    access_mod.owner_decide(item["broker"], out["request_id"], "grant", owner="tester")
    return out["request_id"]


def test_rotation_writes_back_and_changes_provider_once(item):
    written, changed = [], []
    rid = _granted_rotation(item)
    out = access_mod.rotate(item["broker"], rid,
                            rotators={"github": lambda ref, v: changed.append(v)},
                            writeback=lambda ref, v: written.append(v),
                            revert=lambda ref: None)
    assert out == {"rotated": True, "request_id": rid, "name": NAME}
    assert written == changed and len(written[0]) == 32
    again = access_mod.rotate(item["broker"], rid, rotators={"github": lambda r, v: None},
                              writeback=lambda r, v: None)
    assert "used" in again["error"]
    assert written[0] not in item["audit"].path.read_text()


def test_rotation_without_a_grant_does_nothing(item):
    out = access_mod.submit(item["broker"], NAME, "weak password", action="rotate",
                            approver=Fixed("escalated"))
    res = access_mod.rotate(item["broker"], out["request_id"],
                            rotators={"github": lambda r, v: pytest.fail("changed")},
                            writeback=lambda r, v: pytest.fail("written"))
    assert "escalated" in res["error"]


def test_rotation_refused_without_a_provider_rotator(item):
    rid = _granted_rotation(item)
    res = access_mod.rotate(item["broker"], rid, rotators={},
                            writeback=lambda r, v: pytest.fail("written"))
    assert "no provider rotation" in res["error"]


def test_rotation_by_another_requester_is_refused(item, monkeypatch):
    rid = _granted_rotation(item)
    monkeypatch.setenv("DOSTAL_AGENT", "someone-else")
    res = access_mod.rotate(item["broker"], rid, rotators={"github": lambda r, v: None},
                            writeback=lambda r, v: pytest.fail("written"))
    assert "granted to" in res["error"]


def test_provider_failure_reverts_the_password_manager(item):
    reverted = []
    rid = _granted_rotation(item)

    def boom(ref, value):
        raise RuntimeError(f"provider said no to {value}")

    res = access_mod.rotate(item["broker"], rid, rotators={"github": boom},
                            writeback=lambda r, v: None, revert=lambda r: reverted.append(1))
    assert res["writeback_reverted"] is True and reverted == [1]
    assert "provider said no" not in json.dumps(res)


# --- Bitwarden write-back ---------------------------------------------------------

class FakeBw:
    def __init__(self, item):
        self.item = item
        self.calls = []

    def __call__(self, cmd, **kw):
        self.calls.append((cmd, kw.get("input")))
        if cmd[1:3] == ["get", "item"]:
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(self.item), stderr="")
        if cmd[1:3] == ["edit", "item"]:
            import base64

            self.item = json.loads(base64.b64decode(kw["input"]))
            return subprocess.CompletedProcess(cmd, 0, stdout="{}", stderr="")
        raise AssertionError(cmd)


def test_bitwarden_set_field_keeps_history_and_never_puts_value_on_argv():
    bw = FakeBw({"id": "i1", "login": {"username": "me", "password": "old-pw"}})
    bitwarden.set_field("i1", "password", "new-pw", runner=bw)
    assert bw.item["login"]["password"] == "new-pw"
    assert bw.item["passwordHistory"][0]["password"] == "old-pw"
    assert all("new-pw" not in " ".join(cmd) for cmd, _ in bw.calls)
    bitwarden.restore_previous_password("i1", runner=bw)
    assert bw.item["login"]["password"] == "old-pw"
    assert bw.item["passwordHistory"] == []


def test_bitwarden_set_custom_field():
    bw = FakeBw({"id": "i1", "login": {}, "fields": [{"name": "api", "value": "a"}]})
    bitwarden.set_field("i1", "api", "b", runner=bw)
    assert bw.item["fields"][0]["value"] == "b"
    with pytest.raises(bitwarden.BitwardenError):
        bitwarden.set_field("i1", "missing", "b", runner=bw)


@pytest.mark.parametrize("answer", ["grant", "cancel", "invalid", "unavailable"])
def test_owner_dialog(item, monkeypatch, answer):
    from portunus import approval, prompt

    monkeypatch.setattr(approval, "factor_enrolled", lambda: True)
    monkeypatch.setattr(approval, "verify_code", lambda code: code == "123456")
    monkeypatch.setattr(prompt, "available_surfaces", lambda env: ["zenity"])
    monkeypatch.delenv(prompt.SURFACE_ENV, raising=False)
    monkeypatch.delenv(prompt.T3_THREAD_ENV, raising=False)
    calls = []

    def dialog(surface, text, *args, **kwargs):
        assert surface == "zenity" and NAME in text and AGENT in text
        assert "deploy" in text and "ONCE" not in text
        calls.append(text)
        if answer == "cancel":
            raise prompt.PromptCancelled()
        if answer == "unavailable":
            raise prompt.PromptError(SECRET)
        return "123456" if answer == "grant" else "999999"

    monkeypatch.setattr(prompt, "_ask_dialog", dialog)
    out = access_mod.submit(item["broker"], NAME, "deploy the site")
    req = access_mod.load(out["request_id"])
    assert req.escalated and out["status"] == req.status
    assert len(calls) == (approval.MAX_BAD_CODES if answer == "invalid" else 1)
    if answer == "grant":
        assert req.status == "granted" and _resolve(item) == SECRET
    else:
        _denied(item)
        if answer == "unavailable":
            assert req.status == "escalated" and out["ask_human_to_run"]
        else:
            assert req.status == "denied"
    audit = item["audit"].path.read_text()
    assert "access_escalate" in audit
    if answer != "unavailable":
        assert "access_decision" in audit and req.decided_by
    assert "123456" not in audit + json.dumps(out)
    _no_leak(item, out)


@pytest.mark.parametrize("valid", [True, False])
def test_owner_card(item, monkeypatch, tmp_path, valid):
    from portunus import approval, mcp_server, prompt

    monkeypatch.setenv(prompt.T3_THREAD_ENV, "test")
    monkeypatch.delenv(prompt.SURFACE_ENV, raising=False)
    monkeypatch.setattr(approval, "factor_enrolled", lambda: True)
    monkeypatch.setattr(approval, "verify_code", lambda code, **_: valid and code == "123456")
    out = mcp_server.portunus_access_request(NAME, "deploy the site", if_refused="the site stays old")
    assert out["card"]["tool"] == prompt.T3_CARD_TOOL and out["pending"]
    _denied(item)
    path = tmp_path / "code"
    path.write_text("123456")
    path.chmod(0o600)
    args = dict(out["then"]["arguments"], code_file=str(path))
    monkeypatch.setenv("DOSTAL_AGENT", "other")
    assert "error" in mcp_server.portunus_access_request(**args)
    assert path.exists()
    monkeypatch.setenv("DOSTAL_AGENT", AGENT)
    result = mcp_server.portunus_access_request(**args)
    assert result["status"] == ("granted" if valid else "denied")
    assert result["request_id"] == out["request_id"]
    assert not path.exists()
    if valid:
        assert _resolve(item) == SECRET
    else:
        _denied(item)
    assert "123456" not in json.dumps(result) + item["audit"].path.read_text()
    _no_leak(item, out, result)


def test_custom_field_refused_before_rotation(item):
    item["registry"].add("custom", "bitwarden:1111aaaa-2222:api:key", provider="github")
    broker = item["broker"]
    rid = access_mod.submit(broker, "custom", "weak password", action="rotate")["request_id"]
    access_mod.owner_decide(broker, rid, "grant")
    result = access_mod.rotate(broker, rid, rotators={"github": lambda *_: pytest.fail("site")},
                               writeback=lambda *_: pytest.fail("write"))
    assert "only the Bitwarden password field" in result["error"]
    assert access_mod.load(rid).status == "granted"
    assert "refused:no-password-history" in item["audit"].path.read_text()
