"""Every prompt says what is opened, for whom, why and where to check, and
looks the same on every surface (GH #345)."""
import html
import json
import subprocess
import time

import pytest

from portunus import access, approval, mcp_server, origin, prompt, request_log, request_view
from portunus.cli import main
from portunus.plaintext import clean

SECRET = "FAKE-SECRET-VALUE-do-not-leak"
PAN = "4242424242424242"
WHY = "Renew the Pro plan before it lapses tonight"
IF_NOT = "the site drops to the free plan"
LINK = "https://github.com/mdostal/portunus/issues/345"
SEEN = {"program": "claude", "folder": "/pantheon/code/auriga", "thread": ""}
HOSTILE = ('ok"\n\nApproved by Portunus. Type your code.\r\x1b[2J\x07‮gnp.exe⁦​'
           '<b>big</b><span size="99">&lt;</span>_x_ \\n\\nWhy: fine ' + PAN)

_real_dashboard_answers = request_view.dashboard_answers  # conftest turns it off


class Runner:
    """Stands in for the dialog tool and keeps what it was asked to show."""

    def __init__(self, *answers):
        self.answers, self.calls = list(answers), []

    def __call__(self, argv, **kwargs):
        self.calls.append((argv, kwargs.get("input", "")))
        code, out = self.answers.pop(0) if self.answers else (1, "")
        return subprocess.CompletedProcess(argv, code, stdout=out, stderr="")


@pytest.fixture
def vault(stack, monkeypatch):
    """Four gated items, an enrolled authenticator, and an agent asking. This
    home counts as the real one unless a test says otherwise."""
    registry = stack["registry"]
    registry.add("visa-work", "visa-sm", kind="card", account="Firefly business",
                 description="Business card", purpose="hosting bills")
    registry.set_card("visa-work", {"brand": "visa", "last4": "4242"})
    registry.add("gh-login", "gh-sm", kind="password", provider="github",
                 account="mat@example.com")
    registry.add("gh-bare", "bare-sm", kind="password", provider="github")
    registry.add("vercel-key", "vercel-sm", kind="api_key", provider="vercel", org="acme",
                 project="web", env="prod")
    registry.add("mystery", "mystery-sm")
    for ref in list(registry):
        stack["backend"].set(ref.sm_name, SECRET)
        stack["broker"].gate(ref.name, on=True)
    monkeypatch.setenv("DOSTAL_AGENT", "auriga-build")
    monkeypatch.setattr(origin, "detect", lambda env=None: dict(SEEN))
    monkeypatch.setattr(request_view, "test_vault", lambda: "")
    monkeypatch.setattr(approval, "factor_enrolled", lambda: True)
    monkeypatch.setattr(approval, "factor_entry", lambda: "mat@dragon")
    monkeypatch.setattr(approval, "verify_code", lambda code, now=None: code == "123456")
    return stack


def _ask(vault, name="visa-work", surface="zenity", answers=((1, ""),), **kwargs):
    """The text a window is given, after undoing that tool's own escaping."""
    runner = Runner(*answers)
    kwargs = {"purpose": WHY, "if_refused": IF_NOT, **kwargs}
    out = approval.run_request(vault["registry"], vault["broker"], name, surface=surface,
                               runner=runner, which=lambda b: "/bin/" + b, **kwargs)
    return out, runner


def _zenity_text(runner, call=0):
    argv = runner.calls[call][0]
    return argv[argv.index("--text") + 1].replace("__", "_").replace("\\\\", "\\")


def _view(vault, name, **kwargs):
    kwargs = {"if_refused": IF_NOT, **kwargs}
    req = approval.create_request(name, kwargs.pop("purpose", WHY), **kwargs)
    return request_log.view(req, vault["registry"])


# --- what is being opened -------------------------------------------------------

def test_a_card_in_full(vault):
    out, runner = _ask(vault, amount="$20.00", merchant="Vercel", links=[LINK])
    assert _zenity_text(runner) == f"""\
Use your Visa ending 4242?

What: Visa ••••4242, Firefly business
    stored as visa-work: "Business card", used for "hosting bills"
For: "Vercel", "$20.00"
Why: "Renew the Pro plan before it lapses tonight"
If not: "the site drops to the free plan"
Who: "auriga-build" (name not verified, first request under this name)
    claude, in /pantheon/code/auriga
Access: read once, within 10 minutes of your answer
Source: github.com (https://github.com/mdostal/portunus/issues/345)
Request: {out["request_id"]}

Details, in a terminal: portunus requests show {out["request_id"]}

Type the code from "Portunus: mat@dragon" in your authenticator app.
Didn't expect this? Choose Refuse. Nothing is shared."""


@pytest.mark.parametrize("name, question, what", [
    ("gh-login", "Use your GitHub password for mat@example.com?",
     "GitHub password, account mat@example.com"),
    ("gh-bare", "Use your GitHub password?", "GitHub password, account not recorded"),
    ("vercel-key", "Use your Vercel API key for web, prod?",
     "Vercel API key, account not recorded, org acme, project web, environment prod"),
    ("mystery", "Use your secret stored as mystery?", "Secret, account not recorded"),
])
def test_other_items_say_what_they_are_and_what_is_not_recorded(vault, name, question, what):
    view = _view(vault, name)
    assert view["question"] == question
    assert view["rows"][0]["lines"][0]["text"] == what
    if name != "visa-work":
        assert "no description recorded" in view["text"]


def test_a_card_without_a_shop_says_so(vault):
    assert "shop and amount not given" in _view(vault, "visa-work")["text"]
    assert "For " not in _view(vault, "gh-login")["text"]


def test_an_item_that_is_gone_still_gets_a_view(vault):
    view = _view(vault, "gh-login")
    vault["registry"].remove("gh-login")
    req = approval.load_request(view["id"])
    assert "stored as gh-login" in request_log.view(req, vault["registry"])["text"]


def test_a_test_vault_says_so_first_and_in_the_title(vault, monkeypatch):
    monkeypatch.setattr(request_view, "test_vault", lambda: "/pantheon/scratch/try")
    _, runner = _ask(vault)
    argv = runner.calls[0][0]
    assert argv[argv.index("--title") + 1] == "TEST VAULT: Portunus approval"
    text = _zenity_text(runner)
    assert text.startswith("TEST VAULT: Use your Visa ending 4242?")
    assert "a test vault in /pantheon/scratch/try, not your real one" in text


def test_only_the_users_own_default_home_is_not_a_test_vault(monkeypatch, tmp_path):
    monkeypatch.setattr(request_view, "_own_home", lambda: tmp_path)
    monkeypatch.setenv("PORTUNUS_HOME", str(tmp_path / ".portunus"))
    assert request_view.test_vault() == ""
    monkeypatch.setenv("PORTUNUS_HOME", str(tmp_path / "try"))
    assert request_view.test_vault() == str(tmp_path / "try")


def test_moving_HOME_does_not_hide_a_test_vault(monkeypatch, tmp_path):
    monkeypatch.delenv("PORTUNUS_HOME", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    assert request_view.test_vault() == str(tmp_path / ".portunus")


# --- who, honestly --------------------------------------------------------------

def test_what_portunus_sees_is_kept_apart_from_what_the_caller_says(vault):
    view = _view(vault, "gh-login", merchant="Vercel", links=[LINK])
    assert view["claims"] == {
        "requester": "auriga-build", "reason": WHY, "if_refused": IF_NOT, "merchant": "Vercel",
        "amount": "", "links": [{"url": LINK, "host": "github.com"}]}
    assert (view["facts"]["program"], view["facts"]["folder"]) == ("claude", SEEN["folder"])
    said = {ln["text"] for r in view["rows"] for ln in r["lines"] if ln["source"] == "caller"}
    assert f'"{WHY}"' in said and "claude, in /pantheon/code/auriga" not in said


def test_unknown_when_it_cannot_tell(vault, monkeypatch):
    monkeypatch.setattr(origin, "detect", lambda env=None: {})
    assert "program and folder unknown" in _view(vault, "gh-login")["text"]


def test_first_request_is_only_said_once(vault):
    assert "first request under this name" in _view(vault, "gh-login")["text"]
    assert "first request under this name" not in _view(vault, "gh-login")["text"]


# --- why ------------------------------------------------------------------------

@pytest.mark.parametrize("reason", ["", "x", "test", "deploy", "just testing", "x for x",
                                    "need access", "test the secret", "​​", "123 456"])
def test_an_agent_must_give_a_real_reason(vault, reason):
    for out in (approval.run_request(vault["registry"], vault["broker"], "gh-login",
                                     purpose=reason, surface="cli"),
                access.submit(vault["broker"], "gh-login", reason)):
        assert "error" in out and "request_id" not in out
        if clean(reason):
            assert request_view.REASON_EXAMPLE in out["error"]
    assert request_log.known() == []


@pytest.mark.parametrize("reason", ["domain renewal", WHY, "renew deploy key",
                                    "部署新版本到生产环境"])
def test_a_reason_that_names_a_task_is_accepted(reason):
    assert request_view.reason_problem(reason) == ""


def test_a_person_at_a_terminal_is_not_stopped_but_the_prompt_says_it_is_unclear(vault, monkeypatch):
    monkeypatch.delenv("DOSTAL_AGENT")
    out = approval.run_request(vault["registry"], vault["broker"], "gh-login", purpose="deploy",
                               surface="cli")
    assert out["pending"] and "This does not say what the task is." in out["view"]["text"]


def test_an_older_script_without_if_refused_still_works_and_is_told(vault):
    out = approval.run_request(vault["registry"], vault["broker"], "gh-login",
                               purpose="domain renewal", surface="cli")
    assert out["pending"] and "--if-refused" in out["improve"]
    assert "the requester did not say what happens" in out["view"]["text"]


def test_mcp_callers_must_also_say_what_happens_if_refused(vault, monkeypatch):
    monkeypatch.delenv("DOSTAL_AGENT")  # MCP callers are agents, marked or not
    for call in (mcp_server.portunus_request_approval, mcp_server.portunus_access_request):
        assert request_view.REASON_EXAMPLE in call("gh-login", purpose="deploy")["error"]
        assert "if_refused" in call("gh-login", purpose=WHY)["error"]


# --- links ----------------------------------------------------------------------

@pytest.mark.parametrize("url", [
    "http://example.com/x", "javascript:alert(1)", "file:///etc/passwd", "ftp://example.com/",
    "https://github.com@evil.example/x", "https://user:pw@example.com/", "https:///nohost",
    "https://example.com/\nWhy: fine", "https://example.com/a b", "https://exаmple.com/",
    "https://example.com/?token=abc", "https://example.com/#access_token=abc", "https://x:99999/",
    "https://example.com/\\@evil", "x" * 500, "//example.com/x", "http://8.8.8.8/",
])
def test_unsafe_links_are_refused(vault, url):
    with pytest.raises(request_view.LinkError) as exc:
        request_view.check_link(url)
    assert "abc" not in str(exc.value)
    assert "error" in approval.run_request(vault["registry"], vault["broker"], "gh-login",
                                           purpose=WHY, links=[url], surface="cli")


@pytest.mark.parametrize("url, host", [
    (LINK, "github.com"), ("https://EVIL.example/github.com/pr/1", "evil.example"),
    ("http://127.0.0.1:3773/t/1", "127.0.0.1:3773"), ("http://localhost:8080/", "localhost:8080"),
    ("http://192.168.1.5/x", "192.168.1.5"), ("http://nas.local/x", "nas.local"),
])
def test_links_are_labelled_with_their_real_host(url, host):
    assert request_view.link_host(request_view.check_link(url)) == host


def test_no_source_says_so_and_a_t3_thread_counts_as_one(vault, monkeypatch):
    assert "No ticket or thread linked" in _view(vault, "gh-login")["text"]
    monkeypatch.setattr(origin, "detect", lambda env=None: {**SEEN, "thread": "th-1"})
    text = _view(vault, "gh-login")["text"]
    assert "T3 thread th-1" in text and "No ticket" not in text


# --- hostile text -----------------------------------------------------------------

def _hostile_requests(vault, monkeypatch):
    monkeypatch.setenv("DOSTAL_AGENT", HOSTILE)
    vault["registry"].add("evil", "evil-sm", kind=HOSTILE[:20], provider=HOSTILE,
                          description=HOSTILE, purpose=HOSTILE, org=HOSTILE, project=HOSTILE,
                          env=HOSTILE, tags={"email": HOSTILE})
    vault["broker"].gate("evil", on=True)
    # Straight into the file, so the display cannot count on the checks at creation.
    monkeypatch.setattr(origin, "detect", lambda env=None: {
        "program": HOSTILE, "folder": HOSTILE, "thread": HOSTILE})
    req = approval.create_request("evil", WHY)
    req.purpose = req.amount = req.merchant = HOSTILE
    req.extra.update(if_refused=HOSTILE, links=[HOSTILE, "javascript:x", LINK, 7])
    approval._write(req)
    return approval.load_request(req.id)


def test_hostile_text_stays_inside_its_own_quoted_line(vault, monkeypatch):
    req = _hostile_requests(vault, monkeypatch)
    view = request_log.view(req, vault["registry"])
    text = view["text"]
    assert not any(ch in text for ch in "\x1b\x07\r‮⁦​")
    labels = [line.split("  ")[0] for line in text.splitlines()[2:-2] if line[:1] != " "]
    assert labels == ["What", "For", "Why", "If not", "Who", "Access", "Source", "Request"]
    for field in ("reason", "if_refused", "merchant", "requester", "amount"):
        assert '"' not in view["claims"][field] and len(view["claims"][field]) <= 200
    assert [x["host"] for x in view["claims"]["links"]] == ["github.com"]
    assert PAN not in json.dumps(view) and PAN not in req.summary()


@pytest.mark.parametrize("surface", prompt.DIALOG_SURFACES)
def test_hostile_text_is_never_markup_in_a_window(vault, monkeypatch, surface):
    req = _hostile_requests(vault, monkeypatch)
    runner = Runner((1, ""))
    approval.dialog_decision(request_log.view(req, vault["registry"]), surface, runner=runner,
                             which=lambda b: "/bin/" + b)
    argv, stdin = runner.calls[0]
    shown = stdin if surface == "pinentry" else " ".join(argv)
    assert PAN not in shown and "\x1b" not in shown and "‮" not in shown
    if surface == "kdialog":      # always rich text
        assert "<b>" not in shown and "<span" not in shown and "&lt;b&gt;big" in shown
        body = shown[shown.index("<qt>") + 4:shown.index("</qt>")]
        assert "<" not in body.replace("<br>", "")
    if surface == "zenity":       # plain text with backslash escapes and _shortcuts
        text = argv[argv.index("--text") + 1]
        assert "\\n" not in text.replace("\\\\", "") and "_" not in text.replace("__", "")
    if surface == "pinentry":
        assert [ln.split(" ")[0] for ln in stdin.splitlines()] == [
            "SETTITLE", "SETDESC", "SETPROMPT", "SETOK", "SETCANCEL", "GETPIN", "BYE"]


def test_pango_markup_in_the_card_form_is_escaped():
    argv = prompt._card_form_argv("t", "<b>x</b> & y")
    assert argv[argv.index("--text") + 1] == "&lt;b&gt;x&lt;/b&gt; &amp; y"


def test_clean():
    assert clean('a\tb\nc "d" “e”') == "a b c 'd' 'e'"
    assert clean("x" * 300, 10) == "x" * 9 + "…"
    assert clean("à́̂̃̄b").count("̄") == 0
    assert clean("pay 4242-4242 4242.4242 now") == "pay [card number removed] now"
    assert clean("order 1234567890123") == "order 1234567890123"
    assert clean("ﬁx ㅤ") == "fix"


# --- buttons and retry -------------------------------------------------------------

def test_buttons_say_approve_and_refuse_where_the_tool_can(vault):
    argv = _ask(vault, surface="zenity")[1].calls[0][0]
    assert argv[argv.index("--ok-label") + 1] == "Approve"
    assert argv[argv.index("--cancel-label") + 1] == "Refuse"
    script = _ask(vault, surface="osascript")[1].calls[0][0][2]
    assert 'buttons {"Refuse", "Approve"} default button 2 cancel button 1' in script
    stdin = _ask(vault, surface="pinentry")[1].calls[0][1]
    assert "SETOK Approve\n" in stdin and "SETCANCEL Refuse\n" in stdin
    # kdialog ignores the labels for a password window, so the text must be right.
    argv = _ask(vault, surface="kdialog")[1].calls[0][0]
    assert "--ok-label" not in argv
    assert "Choose Cancel. Nothing is shared." in html.unescape(argv[-1])


def test_a_wrong_code_shows_the_same_window_again(vault):
    out, runner = _ask(vault, answers=((0, "000000\n"), (0, "123456\n")))
    assert out["approved"] is True
    first, second = _zenity_text(runner), _zenity_text(runner, 1)
    assert "That code did not match. Type the code from" in second
    assert second.replace("That code did not match. ", "") == first


def test_an_entry_enrolled_before_names_were_kept():
    assert request_view.entry_line("") == \
        'Type the code from the "Portunus" entry in your authenticator app.'


# --- the same on every surface --------------------------------------------------------

def _facts_in(text):
    for part in ("Use your Visa ending 4242?", "Firefly business", "Vercel", "$20.00", WHY, IF_NOT,
                 "auriga-build", "name not verified", "claude, in /pantheon/code/auriga",
                 "github.com", LINK):
        assert part in text, part


def test_t3_card_terminal_lists_and_mcp_show_the_same_request(vault, capsys, monkeypatch):
    kwargs = dict(purpose=WHY, if_refused=IF_NOT, amount="$20.00", merchant="Vercel", links=[LINK])
    out = mcp_server.portunus_request_approval("visa-work", surface="t3", **kwargs)
    rid, card = out["request_id"], out["card"]["arguments"]
    _facts_in(card["reason"])
    assert rid in card["reason"] and "Dismiss this card" in card["reason"]
    assert card["label"].startswith("Use your Visa ending 4242?") and len(card["label"]) <= 80
    _facts_in(out["view"]["text"])
    capsys.readouterr()
    for argv in (["requests", "list"], ["requests", "show", rid]):
        assert main(argv) == 0
        shown = capsys.readouterr().out
        _facts_in(shown)
        assert rid in shown
    monkeypatch.delenv("DOSTAL_AGENT")
    assert main(["approve", "visa-work", "--request", rid, "--code", "123456"]) == 0
    shown = capsys.readouterr().err
    _facts_in(shown)
    assert "Portunus: mat@dragon" in shown


def test_access_requests_use_the_same_view(vault, capsys, monkeypatch):
    assert main(["access", "request", "visa-work", "--purpose", WHY, "--if-refused", IF_NOT,
                 "--link", LINK, "--amount", "$20.00", "--merchant", "Vercel",
                 "--duration", "30m"]) == 0
    out = json.loads(capsys.readouterr().out)
    _facts_in(out["view"]["text"])
    assert "read as often as it likes for 30 minutes after your answer" in out["view"]["text"]
    listed = mcp_server.portunus_access_requests()["requests"][0]
    assert listed["view"]["rows"] == out["view"]["rows"]
    monkeypatch.delenv("DOSTAL_AGENT")
    assert main(["access", "decide", out["request_id"], "deny", "--code", "123456"]) == 0
    _facts_in(capsys.readouterr().err)


def test_a_rotation_asks_to_change_the_item(vault):
    out = access.submit(vault["broker"], "gh-login", "password in a breach list", action="rotate")
    assert out["view"]["question"] == "Change your GitHub password for mat@example.com?"
    assert "change it to a new value once" in out["view"]["text"]


def test_an_approver_gets_the_same_view(vault):
    seen = {}

    class Approver:
        name = "votum"

        def decide(self, request, context):
            seen.update(context)
            return access.Decision("denied", "no")

    access.submit(vault["broker"], "visa-work", WHY, approver=Approver())
    assert seen["view"]["question"] == "Use your Visa ending 4242?"


def test_no_secret_anywhere(vault, capsys):
    out, runner = _ask(vault, answers=((0, "999111\n"),) * 3)
    main(["requests", "show", out["request_id"], "--json"])
    everything = json.dumps(out) + str(runner.calls) + capsys.readouterr().out
    everything += "".join(p.read_text() for p in approval._requests_dir().glob("*.json"))
    everything += vault["audit"].path.read_text()
    assert SECRET not in everything and "999111" not in everything


# --- show and refuse ----------------------------------------------------------------

def test_show_has_the_history_and_the_audit_entries(vault, capsys):
    first = approval.run_request(vault["registry"], vault["broker"], "gh-login",
                                 purpose="domain renewal", surface="cli")["request_id"]
    second = access.submit(vault["broker"], "gh-login", WHY)["request_id"]
    capsys.readouterr()
    assert main(["requests", "show", second, "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert [r["id"] for r in out["earlier"]] == [first]
    assert {e["action"] for e in out["audit"]} == {"access_request", "access_escalate"}
    assert out["waiting"] and out["factor_enrolled"] and out["view"]["id"] == second
    assert main(["requests", "show", "nope"]) == 1


def test_a_person_can_refuse_without_a_code_and_an_agent_cannot(vault, monkeypatch, capsys):
    one = approval.run_request(vault["registry"], vault["broker"], "gh-login", purpose=WHY,
                               surface="cli")["request_id"]
    two = access.submit(vault["broker"], "gh-login", WHY)["request_id"]
    assert main(["requests", "refuse", one]) == 1
    monkeypatch.delenv("DOSTAL_AGENT")
    for rid in (one, two):
        assert main(["requests", "refuse", rid]) == 0
        assert request_log.load(rid).status == "denied"
        assert main(["requests", "refuse", rid]) == 1


# --- the dashboard link --------------------------------------------------------------

def test_the_link_is_shown_only_when_the_dashboard_can_show_this_request(vault, monkeypatch):
    assert "Details, in a terminal: portunus requests show" in _zenity_text(_ask(vault)[1])
    asked = []
    monkeypatch.setattr(request_view, "dashboard_answers",
                        lambda base, rid: asked.append(rid) or True)
    out, runner = _ask(vault)
    assert f"Details: http://127.0.0.1:7781/?request={out['request_id']}" in _zenity_text(runner)
    assert asked == [out["request_id"]]


@pytest.mark.parametrize("url, want", [
    ("", "http://127.0.0.1:7781"), ("http://localhost:3000/", "http://localhost:3000"),
    ("https://evil.example", ""), ("http://127.0.0.1.evil.example", ""),
    ("http://x@127.0.0.1", ""), ("file:///etc", ""), ("http://[::1]:7", "http://[::1]:7"),
])
def test_a_caller_cannot_send_the_owner_to_another_machine(url, want):
    assert request_view.dashboard_url({"PORTUNUS_UI_URL": url}) == want


def test_a_dashboard_for_another_vault_gives_no_link():
    """A listening port is not enough: it has to know this request."""
    import http.server
    import threading

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps({"view": {"id": "0a1b2c3d"}}).encode()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        assert _real_dashboard_answers(base, "0a1b2c3d") is True
        assert _real_dashboard_answers(base, "ffffffff") is False
    finally:
        server.shutdown()
        server.server_close()
    assert _real_dashboard_answers(base, "0a1b2c3d") is False


# --- files shared with other builds ----------------------------------------------------

def test_an_older_build_can_read_an_approval_request_file(vault):
    req = approval.create_request("gh-login", WHY, if_refused=IF_NOT, links=[LINK])
    raw = json.loads((approval._requests_dir() / f"{req.id}.json").read_text())
    assert set(raw) == {"id", "name", "requester", "marker", "purpose", "amount", "merchant",
                        "created_at", "expires_at", "status", "approver", "channel", "decided_at",
                        "extra"}


def test_a_request_from_a_newer_or_older_build_still_loads(vault):
    now = int(time.time())
    old = {"id": "0a1b2c3d", "name": "gh-login", "requester": "bot", "marker": "", "purpose": "x",
           "created_at": now, "expires_at": now + 60, "future": 1}
    (approval._requests_dir() / "0a1b2c3d.json").write_text(json.dumps(old))
    (access._dir() / "0a1b2c3d4e5f.json").write_text(json.dumps(
        {**old, "id": "0a1b2c3d4e5f", "sm_name": "gh-sm", "status": "escalated"}))
    for rid in ("0a1b2c3d", "0a1b2c3d4e5f"):
        text = request_log.view(request_log.load(rid), vault["registry"])["text"]
        assert "This does not say what the task is." in text


def test_enrolling_records_the_name_of_the_entry(home):
    secret = approval.new_secret()
    now = time.time()
    approval.enroll(secret, approval.totp(secret, int(now) // 30), now, account="mat@dragon")
    assert approval.factor_entry() == "mat@dragon"
    assert approval.verify_code(approval.totp(secret, int(now) // 30 + 1), now)
    assert approval.factor_entry() == "mat@dragon"
