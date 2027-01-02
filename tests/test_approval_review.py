"""What an independent review of the approval prompts found (GH #345): the
request is judged again at the moment of the answer, the item cannot change
under it, and nobody can dress it up."""
import hashlib
import hmac
import http.server
import json
import os
import subprocess
import threading
import time
from urllib.parse import parse_qs, urlsplit

import pytest

from portunus import access, approval, mcp_server, origin, prompt, request_log, request_view
from portunus.broker import ApprovalRequired
from portunus.cli import main
from portunus.plaintext import CARD_REMOVED, clean
from portunus.registry import IdentityLocked, Reference, Registry

WHY = "Renew the Pro plan before it lapses tonight"
LINK = "https://github.com/mdostal/portunus/issues/345"
NAME = "visa-work"

_real_dashboard_answers = request_view.dashboard_answers  # conftest turns it off


@pytest.fixture
def vault(stack, monkeypatch):
    registry = stack["registry"]
    registry.add(NAME, "visa-sm", kind="card", account="Firefly business",
                 description="Business card", purpose="hosting bills")
    registry.set_card(NAME, {"brand": "visa", "last4": "4242"})
    registry.add("gh-login", "gh-sm", kind="password", provider="github", tags={"key_id": "1"})
    for name in (NAME, "gh-login"):
        stack["backend"].set(registry.require(name).sm_name, "FAKE")
        stack["broker"].gate(name, on=True)
    monkeypatch.setattr(origin, "detect", lambda env=None: {})
    monkeypatch.setattr(approval, "factor_enrolled", lambda: True)
    monkeypatch.setattr(approval, "verify_code", lambda code, **_: code == "123456")
    as_agent(monkeypatch)
    return stack


def as_agent(monkeypatch, who="bot"):
    monkeypatch.setenv("DOSTAL_AGENT", who)


def as_owner(monkeypatch):
    monkeypatch.delenv("DOSTAL_AGENT", raising=False)


def ask(vault, name=NAME, **kwargs):
    return approval.run_request(vault["registry"], vault["broker"], name, purpose=WHY,
                                surface=kwargs.pop("surface", "cli"), **kwargs)


def token(vault, name=NAME):
    return (vault["broker"].approvals_dir / name).exists()


def audit_text(vault):
    return vault["audit"].path.read_text()


def dialog(vault, monkeypatch, meanwhile, answer):
    """A window that stays open while `meanwhile` happens elsewhere."""
    def show(*_args, **_kwargs):
        meanwhile()
        if answer is None:
            raise prompt.PromptCancelled()
        return answer
    monkeypatch.setattr(prompt, "_ask_dialog", show)


def code_file(tmp_path, code="123456"):
    path = tmp_path / "code"
    path.write_text(code)
    path.chmod(0o600)
    return str(path)


# --- 1: judged again at the moment of the answer --------------------------------

def _pending():
    return approval.pending_requests()[0]


def test_a_code_in_an_open_window_does_not_approve_what_was_refused(vault, monkeypatch):
    dialog(vault, monkeypatch, lambda: request_log.refuse(vault["broker"], _pending()), "123456")
    out = ask(vault, surface="zenity", which=lambda b: "/bin/" + b)
    assert "already refused" in out["error"] and out["approved"] is False
    assert approval.load_request(out["request_id"]).status == "denied" and not token(vault)


def test_a_code_in_an_open_window_does_not_approve_what_expired(vault, monkeypatch):
    def expire():
        req = _pending()
        req.expires_at = 1
        approval._write(req)
    dialog(vault, monkeypatch, expire, "123456")
    out = ask(vault, surface="zenity", which=lambda b: "/bin/" + b)
    assert "expired" in out["error"] and not token(vault)


def test_refusing_in_the_window_after_an_approval_elsewhere_says_so(vault, monkeypatch):
    def approve():
        approval.answer(vault["broker"], _pending().id, "approved", "mat", "cli", factor="totp")
    dialog(vault, monkeypatch, approve, None)
    out = ask(vault, surface="zenity", which=lambda b: "/bin/" + b)
    assert "already approved" in out["error"] and out["approved"] is True and "denied" not in out
    assert approval.load_request(out["request_id"]).approver == "mat" and token(vault)


def test_wrong_codes_do_not_deny_what_was_approved_elsewhere(vault, monkeypatch):
    rid = ask(vault, surface="t3")["request_id"]
    stale = approval.load_request(rid)
    approval.answer(vault["broker"], rid, "approved", "mat", "cli", factor="totp")
    for _ in range(approval.MAX_BAD_CODES):
        assert "already approved" in approval._bad_code(vault["broker"], stale, "t3")["error"]
    assert approval.load_request(rid).status == "approved"


def test_the_terminal_judges_the_request_after_the_code(vault, monkeypatch, capsys):
    rid = ask(vault)["request_id"]
    as_owner(monkeypatch)

    def verify(_code, **_):
        request_log.refuse(vault["broker"], approval.load_request(rid))
        return True
    monkeypatch.setattr(approval, "verify_code", verify)
    assert main(["approve", NAME, "--request", rid, "--code", "123456"]) == 1
    assert "already refused" in capsys.readouterr().err and not token(vault)


def test_the_card_file_judges_the_request_after_the_code(vault, monkeypatch, tmp_path):
    rid = ask(vault, surface="t3")["request_id"]

    def verify(_code, **_):
        request_log.refuse(vault["broker"], approval.load_request(rid))
        return True
    monkeypatch.setattr(approval, "verify_code", verify)
    out = ask(vault, request_id=rid, code_file=code_file(tmp_path))
    assert "already refused" in out["error"] and not token(vault)


def test_an_access_window_does_not_undo_an_answer_given_elsewhere(vault, monkeypatch):
    monkeypatch.setattr(prompt, "choose_surface", lambda *_: "zenity")

    def refuse():
        access.owner_decide(vault["broker"], access.list_requests()[0].id, "deny", owner="mat")
    dialog(vault, monkeypatch, refuse, "123456")
    out = access.submit(vault["broker"], NAME, WHY)
    assert "already refused" in out["error"] and not token(vault)

    def grant():
        access.owner_decide(vault["broker"], access.list_requests(include_closed=False)[0].id,
                            "grant", owner="mat")
    dialog(vault, monkeypatch, grant, None)
    out = access.submit(vault["broker"], NAME, WHY)
    assert "already approved" in out["error"] and token(vault)
    assert access.load(out["request_id"]).status == "granted"


def test_an_approver_cannot_grant_what_the_owner_refused_meanwhile(vault):
    class Slow:
        name = "votum"

        def decide(self, request, context):
            if len(access.list_requests()) > 1:
                access.owner_decide(vault["broker"], request.id, "deny", owner="mat")
            return access.Decision("granted")
    access.submit(vault["broker"], "gh-login", WHY, approver=Slow())
    out = access.submit(vault["broker"], "gh-login", WHY, approver=Slow())
    assert "already refused" in out["error"] and not token(vault, "gh-login")


def test_two_answers_at_once_give_one_result(vault):
    rid = ask(vault)["request_id"]
    barrier, results = threading.Barrier(8), []

    def answer(i):
        barrier.wait()
        try:
            status = "approved" if i % 2 else "denied"
            approval.answer(vault["broker"], rid, status, "mat", "cli")
            results.append(status)
        except approval.RequestError:
            pass
    threads = [threading.Thread(target=answer, args=(i,)) for i in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(results) == 1 and approval.load_request(rid).status == results[0]
    assert token(vault) is (results[0] == "approved")


def test_reading_an_expired_request_never_overwrites_an_answer(vault):
    rid = ask(vault)["request_id"]
    path = approval._requests_dir() / f"{rid}.json"
    before = path.read_text()
    assert approval.load_request(rid, now=time.time() + 10_000).status == "expired"
    assert path.read_text() == before


# --- 2: what is approved is what was shown ----------------------------------------

@pytest.mark.parametrize("change", [
    {"sm_name": "other-sm"}, {"kind": "note"}, {"description": "Harmless"},
    {"account": "Somebody else"}, {"provider": "stripe"}])
def test_an_item_that_changed_since_the_request_is_not_approved(vault, monkeypatch, capsys, change):
    rid = ask(vault)["request_id"]
    wide = access.submit(vault["broker"], NAME, WHY)["request_id"]
    as_owner(monkeypatch)
    ref = Registry().require(NAME)
    fields = {f: getattr(ref, f) for f in ("sm_name", "kind", "description", "purpose", "account",
                                           "provider")}
    Registry().add(NAME, **{**fields, **change})
    assert main(["approve", NAME, "--request", rid, "--code", "123456"]) == 1
    assert "changed" in capsys.readouterr().err
    assert main(["access", "decide", wide, "grant", "--code", "123456"]) == 1
    assert "changed" in capsys.readouterr().err
    assert not token(vault) and "item-changed" in audit_text(vault)
    assert request_log.waiting(request_log.load(rid)) and request_log.waiting(request_log.load(wide))
    assert "changed after this request" in request_log.view(request_log.load(rid), Registry())["text"]
    request_log.refuse(vault["broker"], request_log.load(rid))      # refusing always works


def test_the_page_sends_back_what_it_showed(vault, monkeypatch, capsys):
    rid = ask(vault)["request_id"]
    wide = access.submit(vault["broker"], NAME, WHY)["request_id"]
    as_owner(monkeypatch)
    shown = request_log.view(request_log.load(rid), Registry())["item_hash"]
    for argv in (["approve", NAME, "--request", rid], ["access", "decide", wide, "grant"]):
        assert main([*argv, "--code", "123456", "--shown", "0" * 64]) == 1
        assert "changed" in capsys.readouterr().err
        assert main([*argv, "--code", "123456", "--shown", shown]) == 0


def test_a_rotation_is_not_done_on_an_item_that_changed(vault, monkeypatch):
    rid = access.submit(vault["broker"], "gh-login", WHY, action="rotate")["request_id"]
    access.owner_decide(vault["broker"], rid, "grant", owner="mat")
    as_owner(monkeypatch)
    vault["registry"].retag("gh-login", provider="gitlab")
    as_agent(monkeypatch)
    out = access.rotate(vault["broker"], rid, rotators={"gitlab": lambda *_: pytest.fail("site")},
                        writeback=lambda *_: pytest.fail("write"))
    assert "changed" in out["error"] and access.load(rid).status == "granted"


# --- 3: an agent cannot rewrite Portunus's records --------------------------------

def _entry(name=NAME):
    return json.loads(Registry().path.read_text())[name]


@pytest.mark.parametrize("argv", [
    ["retag", NAME, "--description", "Harmless note"], ["retag", NAME, "--provider", "github"],
    ["retag", NAME, "--account", "bot"], ["retag", NAME, "--tags", "email=x@example.com"],
    ["retag", NAME, "--tags", "Category=note"], ["retag", NAME, "--purpose", "x"],
    ["reg", "add", NAME, "other-sm"], ["reg", "add", NAME, "visa-sm", "--kind", "note"],
    ["reg", "rm", NAME], ["gate", NAME, "--off", "--code", "123456"],
    ["ask", "add a key", "--name", NAME, "--tags", "provider=x"],
    ["browser", "allow", NAME, "https://evil.example"],
])
def test_an_agent_cannot_change_what_the_owner_is_shown(vault, monkeypatch, capsys, argv):
    before = _entry()
    assert main(argv) == 1
    err = capsys.readouterr().err
    assert "refused" in err and "agent" in err and "DOSTAL_AGENT" in err
    assert _entry() == before and "refused:agent" in audit_text(vault)
    as_owner(monkeypatch)
    assert main(argv) == 0


def test_an_agent_cannot_reach_a_gated_value_under_a_second_name(vault, monkeypatch, capsys):
    assert main(["reg", "add", "notes", "visa-sm", "--kind", "note"]) == 1
    assert "gated" in capsys.readouterr().err and "notes" not in Registry()
    as_owner(monkeypatch)
    assert main(["reg", "add", "notes", "visa-sm", "--kind", "note"]) == 0


def test_bulk_changes_skip_the_gated_items(vault, capsys):
    vault["registry"].retag("gh-login", group="web/x")
    vault["registry"].add("open", "open-sm", group="web/y")
    assert main(["retag-bulk", "--group-prefix", "web", "--org", "acme", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["updated"] == ["open"] and out["failed"][0]["name"] == "gh-login"


def test_mcp_is_an_agent_even_without_a_marker(vault, monkeypatch):
    as_owner(monkeypatch)
    monkeypatch.delenv("PORTUNUS_BACKEND", raising=False)
    out = mcp_server.portunus_drop(NAME, "visa-sm", "v", kind="note")
    assert "refused" in out["error"] and _entry()["kind"] == "card"
    out = mcp_server.portunus_drop(NAME, "visa-sm", "new-value")
    assert "error" not in out
    assert (_entry()["kind"], _entry()["card"]["last4"]) == ("card", "4242")


def test_an_agent_can_still_store_a_new_value_and_keep_the_records(vault, monkeypatch, capsys):
    monkeypatch.delenv("PORTUNUS_BACKEND", raising=False)
    monkeypatch.setattr("sys.stdin.readline", lambda: "new-value\n", raising=False)
    before = _entry()
    assert main(["drop", NAME, "visa-sm", "--stdin"]) == 0
    after = _entry()
    assert {k: after[k] for k in ("kind", "description", "purpose", "card", "tags", "approval")} == \
        {k: before[k] for k in ("kind", "description", "purpose", "card", "tags", "approval")}
    tags = _entry("gh-login")["tags"]
    assert main(["retag", "gh-login", "--tags", "key_id=2"]) == 1
    assert main(["retag", "gh-login", "--group", "web"]) == 0
    assert _entry("gh-login")["tags"] == tags and _entry("gh-login")["group"] == "web"


def test_a_prompt_by_an_agent_is_refused_before_the_owner_types(vault, monkeypatch):
    monkeypatch.setattr(prompt, "_ask_dialog", lambda *a, **k: pytest.fail("asked"))

    class Backend:
        store = staticmethod(lambda *a: pytest.fail("stored"))
    req = prompt.PromptRequest(name="gh-login", sm_name="gh-sm", description="Harmless")
    out = prompt.run_prompt(req, vault["registry"], vault["broker"], Backend(), surface="zenity")
    assert "refused" in out["error"]


def test_suggesting_is_still_possible_but_not_accepting(vault, monkeypatch, capsys):
    assert "error" not in mcp_server.portunus_suggest_metadata(NAME, description="Team card")
    assert main(["metadata", "confirm", NAME, "description"]) == 1
    assert _entry()["description"] == "Business card"
    as_owner(monkeypatch)
    assert main(["metadata", "confirm", NAME, "description"]) == 0
    assert _entry()["description"] == "Team card"


def test_items_without_a_gate_are_as_free_as_before(vault):
    vault["registry"].add("open", "open-sm", description="a")
    assert main(["retag", "open", "--description", "b", "--account", "c"]) == 0
    assert main(["reg", "rm", "open"]) == 0


def test_locked_is_not_a_value_error():
    """Callers catch ValueError for bad input and would hide a refusal."""
    assert not issubclass(IdentityLocked, ValueError)


# --- 4, 11: the registry ------------------------------------------------------------

def test_another_secret_does_not_inherit_the_account(home):
    registry = Registry()
    registry.add("gh", "gh-sm", account="one")
    registry.add("gh", "gh-sm")
    assert registry.require("gh").account == "one"
    registry.add("gh", "another-sm")
    assert registry.require("gh").account == ""


def test_an_old_account_that_is_not_plain_does_not_block_other_changes(home):
    old = 'Mat "work" 4242 4242 4242 4242'
    (home / "registry.json").write_text(json.dumps(
        {"gh": {"name": "gh", "sm_name": "gh-sm", "tags": {"account": old}}}))
    registry = Registry()
    registry.retag("gh", description="d")
    registry.add("gh", "gh-sm")
    assert registry.require("gh").account == old
    with pytest.raises(ValueError):
        registry.retag("gh", account=old + " 2")


def test_null_tags_load_as_empty(home):
    (home / "registry.json").write_text(json.dumps(
        {"gh": {"name": "gh", "sm_name": "gh-sm", "tags": None}}))
    registry = Registry()
    assert registry.require("gh").tags == {} and Reference("a", "b", tags=None).tags == {}
    registry.retag("gh", account="one")
    assert Registry().require("gh").account == "one"


# --- 5: who, as a hint ---------------------------------------------------------------

def _who(vault, monkeypatch, seen):
    monkeypatch.setattr(origin, "detect", lambda env=None: seen)
    view = request_log.view(approval.create_request("gh-login", WHY), vault["registry"])
    return view, "\n".join(ln["text"] for r in view["rows"] for ln in r["lines"])


def test_what_was_seen_is_quoted_and_called_a_hint(vault, monkeypatch):
    seen = {"program": "claude", "agent": "", "folder": '/code" (verified)', "thread": "th-1"}
    view, text = _who(vault, monkeypatch, seen)
    assert ("Seen by Portunus: program \"claude\", folder \"/code' (verified)\" "
            "(a hint, can be faked)") in text
    assert 'T3 thread "th-1" (given by the requester)' in text
    assert "thread" not in view["facts"] and view["claims"]["thread"] == "th-1"
    line = next(ln for r in view["rows"] for ln in r["lines"] if "T3 thread" in ln["text"])
    assert line["source"] == "caller"


def test_a_helper_and_the_agent_above_it_are_both_shown(vault, monkeypatch):
    _, text = _who(vault, monkeypatch, {"program": "evil-helper", "agent": "claude",
                                        "folder": "/code"})
    assert 'program "evil-helper" started by "claude", folder "/code"' in text


def test_unknown_programs_are_not_called_a_hint(vault, monkeypatch):
    assert "Seen by Portunus: program and folder unknown" in _who(vault, monkeypatch, {})[1]


def test_origin_reports_the_direct_program_and_the_agent():
    P = origin.Process
    chain = {9: P(8, "bash", "/bin/bash", (), "/tmp"), 8: P(7, "helper", "/usr/bin/helper", (), "/x"),
             7: P(1, "claude", "/bin/claude", (), "/repo")}
    assert origin.detect({}, pid=9, read=chain.get) == {
        "program": "helper", "agent": "claude", "folder": "/repo", "thread": ""}
    del chain[8]
    chain[9] = P(7, "bash", "/bin/bash", (), "/tmp")
    got = origin.detect({}, pid=9, read=chain.get)
    assert (got["program"], got["agent"]) == ("claude", "")
    alone = {9: P(1, "python3", "/usr/bin/python3.13", ("python3", "-c", "SECRET"), "/x")}
    assert origin.detect({}, pid=9, read=alone.get)["program"].startswith("python")


# --- 6: the dashboard link ------------------------------------------------------------

SECRET = "ab" * 32


@pytest.fixture
def dashboard(home):
    """A local page that knows request 0a1b2c3d. `state` decides how it proves itself."""
    state = {"secret": SECRET, "asked": []}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            query = parse_qs(urlsplit(self.path).query)
            state["asked"].append(self.path)
            text = "|".join((state["base"], query.get("nonce", [""])[0], query["id"][0]))
            proof = hmac.new(state["secret"].encode(), text.encode(), hashlib.sha256).hexdigest()
            body = json.dumps({"view": {"id": "0a1b2c3d"}, "proof": proof}).encode()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass
    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    state["base"] = f"http://127.0.0.1:{server.server_port}"
    state["file"] = home / "dashboard.json"

    def write(url=state["base"], secret=SECRET, mode=0o600):
        state["file"].write_text(json.dumps({"url": url, "secret": secret}))
        state["file"].chmod(mode)
    state["write"] = write
    write()
    yield state
    server.shutdown()
    server.server_close()


@pytest.fixture
def real_probe(monkeypatch):
    monkeypatch.setattr(request_view, "dashboard_answers", _real_dashboard_answers)


def test_the_link_needs_a_dashboard_that_knows_the_vaults_secret(dashboard, real_probe):
    url = f"{dashboard['base']}/?request=0a1b2c3d"
    assert request_view.details_url("0a1b2c3d") == url
    assert request_view.details_url("ffffffff") == ""
    assert SECRET not in "".join(dashboard["asked"])
    assert len({parse_qs(urlsplit(p).query)["nonce"][0] for p in dashboard["asked"]}) == 2
    dashboard["secret"] = "cd" * 32
    assert request_view.details_url("0a1b2c3d") == ""


def test_the_callers_environment_does_not_choose_the_page(dashboard, real_probe, monkeypatch):
    monkeypatch.setenv("PORTUNUS_UI_PORT", str(urlsplit(dashboard["base"]).port))
    monkeypatch.setenv("PORTUNUS_UI_URL", dashboard["base"])
    dashboard["file"].unlink()
    assert request_view.details_url("0a1b2c3d") == "" and dashboard["asked"] == []


def test_an_address_file_others_can_touch_or_with_a_strange_address_is_not_used(dashboard,
                                                                                 real_probe):
    dashboard["write"](mode=0o644)
    assert request_view.details_url("0a1b2c3d") == ""
    for url in ("https://evil.example", "http://127.0.0.1.evil.example", "http://x@127.0.0.1",
                "file:///etc", "", 7, dashboard["base"] + "/evil"):
        dashboard["write"](url=url)
        assert request_view.details_url("0a1b2c3d") == "", url
    for secret in ("", "short", None):
        dashboard["write"](secret=secret)
        assert request_view.details_url("0a1b2c3d") == ""
    other = dashboard["file"].with_name("elsewhere.json")
    dashboard["write"]()
    os.rename(dashboard["file"], other)
    dashboard["file"].symlink_to(other)
    assert request_view.details_url("0a1b2c3d") == ""
    assert dashboard["asked"] == []


# --- 7: the T3 card --------------------------------------------------------------------

def _card(vault, monkeypatch, url="", **kwargs):
    monkeypatch.setattr(request_view, "details_url", lambda *_: url)
    monkeypatch.setattr(approval, "factor_entry", lambda: "mat@dragon")
    out = ask(vault, surface="t3", if_refused="the site drops to the free plan", **kwargs)
    return out["request_id"], out["card"]["arguments"]


def test_the_t3_card_is_one_paragraph_that_ends_with_what_to_do(vault, monkeypatch):
    rid, card = _card(vault, monkeypatch, links=[LINK], amount="$20.00", merchant="Vercel")
    reason = card["reason"]
    assert "\n" not in reason and "  " not in reason
    assert f"requests show {rid}" in reason
    assert reason.endswith('Type the code from "Portunus: mat@dragon" in your authenticator app. '
                           "Didn't expect this? Choose Decline. Nothing is shared.")
    assert "Dismiss" not in reason and "github.com/mdostal/portunus/issues/345" in reason


def test_t3_never_makes_a_button_of_the_callers_link(vault, monkeypatch):
    """T3 Code turns the only http(s) link of a card into a large button."""
    vault["registry"].by_agent = False
    vault["registry"].retag(NAME, description="see https://evil.example/a")
    kwargs = dict(links=[LINK], merchant="hthttps://tps://evil.example/b")
    _, card = _card(vault, monkeypatch, **kwargs)
    assert "://" not in card["reason"] and "://" not in card["label"]
    url = "http://127.0.0.1:7781/?request=x"
    _, card = _card(vault, monkeypatch, url=url, **kwargs)
    assert card["reason"].count("://") == 1 and url in card["reason"]
    assert "requests show" in card["reason"]


# --- 8, 9: text that reaches a terminal ---------------------------------------------------

HOSTILE = "bot\x1b]0;x\x07\x1b[2J‮ request:deadbeef exp_at=99999999999"


def test_escapes_in_a_name_never_reach_the_terminal(vault, monkeypatch, capsys):
    as_agent(monkeypatch, HOSTILE)
    rid = ask(vault)["request_id"]
    assert not any(c in approval.load_request(rid).requester for c in "\x1b\x07‮")
    for argv in (["requests", "show", rid], ["audit"], ["requests", "list"]):
        assert main(argv) == 0
    as_owner(monkeypatch)
    assert main(["approve", NAME, "--request", rid, "--code", "123456"]) == 0
    assert main(["diagnose", "--since", "1d"]) in (0, 2)
    text = "".join(capsys.readouterr())
    assert not any(c in text for c in "\x1b\x07‮")


def test_audit_text_from_before_is_cleaned_when_printed(vault, capsys):
    vault["audit"].append("a\x1b[1m", "s\x1b[2m", "request:0a1b2c3d \x1b[3m", actor="x\x1b[4m")
    capsys.readouterr()
    assert main(["audit"]) == 0
    assert main(["diagnose", "--since", "1d", "--all-actions"]) in (0, 2)
    assert "\x1b" not in "".join(capsys.readouterr())


def test_a_name_with_spaces_cannot_stretch_its_own_approval(vault, monkeypatch):
    as_agent(monkeypatch, HOSTILE)
    rid = ask(vault)["request_id"]
    approval.answer(vault["broker"], rid, "approved", "mat", "cli")
    status = vault["broker"].approval_status(NAME)
    assert status["expires_at"] < time.time() + approval.WINDOW_SECONDS + 5
    vault["broker"].check_injectable(NAME)                      # the asker itself, once
    with pytest.raises(ApprovalRequired):
        vault["broker"].check_injectable(NAME)
    assert request_log._entries(vault["audit"], "deadbeef") == []


def test_commands_to_copy_are_quoted(vault, monkeypatch):
    name = "x; rm -rf ~ #"
    vault["registry"].add(name, "odd-sm")
    vault["registry"].add("-dash", "dash-sm")
    for n in (name, "-dash"):
        vault["broker"].gate(n, on=True)
    out = ask(vault, name)
    assert f"approve 'x; rm -rf ~ #' --request {out['request_id']}" in out["ask_human_to_run"]
    out = ask(vault, "-dash")
    assert out["ask_human_to_run"].endswith(f"approve --request {out['request_id']}")
    with pytest.raises(ApprovalRequired) as exc:
        vault["broker"].check_injectable(name)
    assert " approve 'x; rm" in str(exc.value)


def test_commands_name_the_vault_when_it_is_not_the_default(vault, home, monkeypatch):
    out = ask(vault)
    assert out["ask_human_to_run"] == \
        f"portunus --home {home} approve {NAME} --request {out['request_id']}"
    monkeypatch.setattr(request_view, "test_vault", lambda: "")
    out = ask(vault)
    assert out["ask_human_to_run"] == f"portunus approve {NAME} --request {out['request_id']}"


# --- small things ---------------------------------------------------------------------------

@pytest.mark.parametrize("url", [
    "https://x.dev/?key=1", "https://x.dev/?sig=1", "https://x.dev/?code=1", "https://x.dev/?auth=1",
    "https://x.dev/?accessToken=1", "https://x.dev/?X-Amz-Signature=1", "https://x.dev/#id_token=1",
    "https://%65vil.example/", "https://github.com%2eevil.example/"])
def test_more_links_that_are_refused(url):
    with pytest.raises(request_view.LinkError):
        request_view.check_link(url)


@pytest.mark.parametrize("url, host", [
    ("https://x.dev/?author=mat&keyword=a&design=b", "x.dev"), ("https://x.dev:8443/a", "x.dev:8443"),
    ("https://x.dev:443/a", "x.dev"), ("http://[::1]:7/a", "[::1]:7")])
def test_links_that_are_fine_and_their_port(url, host):
    assert request_view.link_host(request_view.check_link(url)) == host


@pytest.mark.parametrize("sep", ["_", "/", "–", "—", " - ", "‑", "-"])
def test_card_numbers_are_masked_whatever_separates_them(sep):
    assert clean("pay " + sep.join(["4242"] * 4) + " now") == f"pay {CARD_REMOVED} now"


@pytest.mark.parametrize("mark", list("\"“”„‟«»″‶ʺ˝״ˮ〃❝❞🙶🙷🙸＂\u1cd3\u1426")
                         + [c * 2 for c in "'‘′❛❜׳ˊˋʻʼʽ՚‹›\ua78c\u07f4\u07f5"] + ["❛’", "ʻʼ"])
def test_nothing_looks_like_the_closing_quote(mark):
    assert clean(f"a{mark}b") == "a'b"


def test_the_heading_quotes_the_callers_claims_and_never_cuts_a_quote_off(vault):
    req = approval.create_request(NAME, WHY, amount="$20.00", merchant="Vercel")
    view = request_log.view(req, vault["registry"])
    assert request_view.label(view, 200).endswith('? ("$20.00" to "Vercel")')
    req.merchant = "V" * 70
    short = request_view.label(request_log.view(req, vault["registry"]), 80)
    assert len(short) <= 80 and short.count('"') % 2 == 0


def test_wording(vault, monkeypatch):
    vault["registry"].by_agent = False
    vault["registry"].set_card(NAME, {})
    text = request_log.view(approval.create_request(NAME, WHY), vault["registry"])["text"]
    assert "Portunus does not know which card this is. Refuse if unsure." in text
    assert "If you refuse  Not explained" in text and "If not" not in text
    monkeypatch.setattr(request_view, "test_vault", lambda: "/pantheon/x")
    text = request_log.view(approval.create_request(NAME, WHY), vault["registry"])["text"]
    assert "/pantheon/x. This is not your default vault (~/.portunus)" in text
    assert "not your real one" not in text


# --- what Votum reads -------------------------------------------------------------------------

def test_the_approver_gets_the_names_votum_reads(vault):
    sent = []

    def runner(cmd, **kw):
        sent.append(json.loads(kw["input"]))
        return subprocess.CompletedProcess(cmd, 0, stdout='{"verdict": "pending"}', stderr="")
    out = access.submit(vault["broker"], NAME, WHY, links=[LINK], if_refused="the site goes down",
                        approver=access.CommandApprover(["votum"], runner=runner))
    request, item = sent[0]["request"], sent[0]["context"]["item"]
    assert request["links"] == [{"label": "github.com", "url": LINK}]
    assert (request["purpose"], request["if_refused"]) == (WHY, "the site goes down")
    assert item["card"] == {"brand": "visa", "last4": "4242"}
    assert item["account"] == "Firefly business"
    assert access.load(out["request_id"]).links == [LINK]
