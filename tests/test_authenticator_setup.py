"""Authenticator setup that works on a computer (GH #362): optional, a QR
code on the terminal or a one-time local page, and the key never kept."""
import http.client
import sys
import threading
import time

import pytest

from portunus import approval, cli, qr, setup_page
from portunus.audit import AuditChain
from portunus.cli import main

SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
GROUPED = "JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP"


class Tty:
    def isatty(self):
        return True


@pytest.fixture
def owner(home, monkeypatch):
    """The owner at their own terminal, with a known key so tests can look for it."""
    monkeypatch.delenv("PORTUNUS_BACKEND", raising=False)
    monkeypatch.setattr(sys, "stdin", Tty())
    monkeypatch.setattr(cli, "_private_screen", lambda: True)
    monkeypatch.setattr(approval, "new_secret", lambda: SECRET)
    return home


def answers(monkeypatch, *said):
    """Each prompt takes the next answer; an exception is raised instead."""
    queue = list(said)

    def ask(_prompt=""):
        item = queue.pop(0)
        if isinstance(item, BaseException) or (isinstance(item, type)
                                                and issubclass(item, BaseException)):
            raise item
        return item() if callable(item) else item
    monkeypatch.setattr("getpass.getpass", ask)
    return queue


def code_now():
    return approval.totp(SECRET, int(time.time()) // approval.TOTP_STEP)


def nothing_kept(home):
    """No file and no audit entry anywhere holds the key."""
    for path in home.rglob("*"):
        if path.is_file():
            text = path.read_bytes()
            assert SECRET.encode() not in text and GROUPED.encode() not in text, path


def results():
    return [e["result"] for e in AuditChain().entries() if e["action"] == "approval-enroll"]


def test_it_says_it_is_optional_and_skip_switches_nothing_on(owner, monkeypatch, capsys):
    answers(monkeypatch, "skip")
    assert main(["approval", "enroll"]) == 0
    cap = capsys.readouterr()
    assert "optional" in cap.out and "passkey enroll-code" in cap.out
    assert "nothing was switched on" in cap.out
    assert SECRET not in cap.out and GROUPED not in cap.out
    assert approval.factor_enrolled() is False
    assert results() == ["skipped"]


def test_ctrl_c_at_the_first_question_is_a_skip(owner, monkeypatch, capsys):
    answers(monkeypatch, KeyboardInterrupt)
    assert main(["approval", "enroll"]) == 0
    assert approval.factor_enrolled() is False


def test_the_key_is_shown_grouped_on_the_other_screen_with_a_qr_code(owner, monkeypatch,
                                                                     capsys):
    monkeypatch.setattr(qr, "can_draw", lambda *a, **k: "")
    answers(monkeypatch, "", code_now)
    assert main(["approval", "enroll"]) == 0
    cap = capsys.readouterr()
    on, off = cap.out.index(cli._ALT_ON), cap.out.index(cli._ALT_OFF)
    assert on < cap.out.index(GROUPED) < off      # only on the screen that goes away
    assert on < cap.out.index("\x1b[30;107m") < off
    assert "1Password" in cap.out and "otpauth://" not in cap.out
    assert "enrolled" in cap.out[off:]
    assert SECRET not in cap.err and GROUPED not in cap.err
    assert approval.factor_enrolled() is True
    assert results() == ["enrolled:totp"]
    nothing_kept(owner)


def test_without_a_qr_code_it_says_why_and_offers_the_page(owner, monkeypatch, capsys):
    monkeypatch.setattr(qr, "can_draw", lambda *a, **k: "this terminal cannot draw it")
    served = []
    monkeypatch.setattr(cli, "_serve_setup_page", lambda uri, secret: served.append(uri))
    answers(monkeypatch, "", "page", code_now)
    assert main(["approval", "enroll"]) == 0
    out = capsys.readouterr().out
    assert "this terminal cannot draw it" in out and "Type page" in out
    assert "\x1b[30;107m" not in out
    assert served and served[0].startswith("otpauth://totp/")


def test_the_key_never_goes_into_a_pipe_or_a_file(owner, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_private_screen", lambda: False)
    answers(monkeypatch, "")
    assert main(["approval", "enroll"]) == 1
    cap = capsys.readouterr()
    assert "terminal screen" in cap.err
    assert SECRET not in cap.out + cap.err and GROUPED not in cap.out + cap.err
    assert approval.factor_enrolled() is False
    assert results() == ["refused:not_a_screen"]


def test_stopping_halfway_leaves_nothing_and_starting_again_works(owner, monkeypatch, capsys):
    answers(monkeypatch, "", KeyboardInterrupt)
    assert main(["approval", "enroll"]) == 1
    out = capsys.readouterr().out
    assert out.rindex(cli._ALT_OFF) > out.index(GROUPED)    # the screen was given back
    assert "nothing was switched on" in out
    assert approval.factor_enrolled() is False
    assert not (owner / "approval-factor.json").exists()
    assert not (owner / "approval-factor.enc.json").exists()
    nothing_kept(owner)
    answers(monkeypatch, "", "skip")
    assert main(["approval", "enroll"]) == 0
    assert approval.factor_enrolled() is False
    answers(monkeypatch, "", code_now)
    assert main(["approval", "enroll"]) == 0
    assert approval.factor_enrolled() is True
    assert results() == ["stopped", "skipped", "enrolled:totp"]


def test_a_wrong_code_can_be_typed_again(owner, monkeypatch, capsys):
    answers(monkeypatch, "", "000000x", code_now)
    assert main(["approval", "enroll"]) == 0
    assert approval.factor_enrolled() is True


def test_three_wrong_codes_end_it_with_nothing_on(owner, monkeypatch, capsys):
    answers(monkeypatch, "", "000000x", "000000x", "000000x")
    assert main(["approval", "enroll"]) == 1
    assert "nothing was switched on" in capsys.readouterr().err
    assert approval.factor_enrolled() is False
    assert results() == ["failed"]


def test_an_agent_is_refused_before_anything_is_shown(owner, monkeypatch, capsys):
    monkeypatch.setenv("CLAUDECODE", "1")
    answers(monkeypatch)
    assert main(["approval", "enroll"]) == 1
    cap = capsys.readouterr()
    assert SECRET not in cap.out + cap.err and "optional" not in cap.out


# --- the one-time page ------------------------------------------------------------

URI = approval.provisioning_uri(SECRET, "tester@host")


@pytest.fixture
def page():
    events = []
    made = setup_page.SetupPage(URI, SECRET, seconds=30, on_event=events.append)
    made.events = events
    runner = threading.Thread(target=made.run, daemon=True)
    runner.start()
    yield made
    made.close()
    runner.join(5)


def fetch(page, method="GET", path=None, host=None):
    conn = http.client.HTTPConnection("127.0.0.1", page.port, timeout=5)
    conn.putrequest(method, path if path is not None else page.url.split(str(page.port), 1)[1],
                    skip_host=True)
    conn.putheader("Host", host or f"127.0.0.1:{page.port}")
    conn.putheader("Content-Length", "0")
    conn.endheaders()
    resp = conn.getresponse()
    body = resp.read().decode()
    conn.close()
    return resp, body


def test_the_page_listens_on_this_computer_only(page):
    assert page.url.startswith(f"http://127.0.0.1:{page.port}/")
    assert len(page.url.rsplit("/", 1)[1]) == 32


def test_opening_the_page_shows_nothing_secret(page):
    for _ in range(2):      # a browser fetching it ahead of time uses nothing up
        resp, body = fetch(page)
        assert resp.status == 200
        assert SECRET not in body and GROUPED not in body and "otpauth" not in body
        assert "isUserVerifyingPlatformAuthenticatorAvailable" in body
    assert page.outcome == ""


def test_the_key_is_shown_once_with_headers_that_keep_it_out_of_caches(page):
    resp, body = fetch(page, "POST")
    assert resp.status == 200 and GROUPED in body and "image/svg+xml;base64," in body
    assert resp.getheader("Cache-Control") == "no-store"
    assert resp.getheader("Referrer-Policy") == "no-referrer"
    csp = resp.getheader("Content-Security-Policy")
    assert "default-src 'none'" in csp and "frame-ancestors 'none'" in csp
    for _ in range(50):
        if page.outcome:
            break
        time.sleep(0.05)
    assert page.outcome == "shown" and page.events
    with pytest.raises(OSError):
        fetch(page, "POST")


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_a_wrong_path_or_host_gets_nothing(page, method):
    resp, body = fetch(page, method, path="/" + "0" * 32)
    assert resp.status == 404 and GROUPED not in body
    resp, body = fetch(page, method, host="evil.example:80")
    assert resp.status == 404 and GROUPED not in body
    assert page.outcome == ""


def test_the_page_logs_nothing(page, capfd):
    fetch(page)
    fetch(page, "POST")
    cap = capfd.readouterr()
    assert page.url.rsplit("/", 1)[1] not in cap.out + cap.err
    assert SECRET not in cap.out + cap.err


def test_the_page_times_out():
    made = setup_page.SetupPage(URI, SECRET, seconds=0)
    assert made.run() == "expired"
