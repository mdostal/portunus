"""PANT-851: the audit seq never resets when .clock is lost, and a corrupt
log line is reported by verify() -- never raised."""
import pytest

from portunus import AuditChain, Broker, Registry
from portunus.audit import verify_entries
from portunus.broker import ApprovalRequired
from portunus.cli import main


def _three(a):
    for s in ("x", "y", "z"):
        a.append("resolve", f"demo-{s}", "ok")


@pytest.mark.parametrize("clock_state", ["missing", "garbage", "empty", "rolled-back"])
def test_seq_recovers_from_log_when_clock_is_lost(home, clock_state):
    a = AuditChain()
    _three(a)
    if clock_state == "missing":
        a.clock_path.unlink()
    elif clock_state == "garbage":
        a.clock_path.write_text("not-a-number")
    elif clock_state == "empty":
        a.clock_path.write_text("")
    else:
        a.clock_path.write_text("1")

    e = AuditChain().append("resolve", "demo-w", "ok")

    assert e["seq"] == 4
    assert a.clock_path.read_text() == "4"  # .clock rewritten
    assert [x["seq"] for x in a.entries()] == [1, 2, 3, 4]
    assert a.verify() is True


def test_seq_still_starts_at_one_on_an_empty_log(home):
    assert AuditChain().append("resolve", "demo-x", "ok")["seq"] == 1


def test_seq_recovery_skips_corrupt_lines(home):
    a = AuditChain()
    _three(a)
    with a.path.open("a") as fh:
        fh.write("{not json\n")
    a.clock_path.unlink()
    assert a.append("resolve", "demo-w", "ok")["seq"] == 4


def test_corrupt_line_makes_verify_false_not_raise(home):
    a = AuditChain()
    _three(a)
    lines = a.path.read_text().splitlines()
    lines[1] = lines[1][:20]  # truncate line 2 mid-JSON
    a.path.write_text("\n".join(lines) + "\n")

    assert a.verify() is False
    result = a.check()
    assert result["ok"] is False
    assert result["line"] == 2
    assert "unparseable" in result["reason"]
    assert result["entries"] == 1
    assert [e["seq"] for e in a.entries()] == [1, 3]  # entries() skips, doesn't raise


@pytest.mark.parametrize("bad", ['[1,2]', '"str"', '{"seq":1}', '{"seq":1,"actor":"a","task":"",'
                                 '"action":"r","secret":"s","result":"ok","prev":null}'])
def test_malformed_entry_is_reported_not_raised(home, bad):
    a = AuditChain()
    a.append("resolve", "demo-x", "ok")
    with a.path.open("a") as fh:
        fh.write(bad + "\n")
    result = a.check()
    # PANT-4943 added signature counts; the chain verdict keys are unchanged.
    core = {k: result[k] for k in ("ok", "entries", "line", "reason")}
    assert core == {"ok": False, "entries": 1, "line": 2, "reason": result["reason"]}
    assert result["reason"]


def test_verify_entries_never_raises_on_malformed_entries():
    assert verify_entries([{"seq": 1}]) is False
    assert verify_entries(["nope"]) is False
    assert verify_entries([]) is True


def test_tamper_reports_the_modified_line(home):
    a = AuditChain()
    _three(a)
    lines = a.path.read_text().splitlines()
    lines[2] = lines[2].replace('"result":"ok"', '"result":"denied"')
    a.path.write_text("\n".join(lines) + "\n")
    result = a.check()
    assert (result["ok"], result["line"]) == (False, 3)
    assert "hash mismatch" in result["reason"]


def test_cli_verify_names_the_corrupt_line_and_exits_nonzero(home, capsys):
    a = AuditChain()
    _three(a)
    lines = a.path.read_text().splitlines()
    lines[1] = "garbage"
    a.path.write_text("\n".join(lines) + "\n")

    rc = main(["verify"])
    out = capsys.readouterr().out
    assert rc == 2
    assert "BROKEN at line 2" in out


def test_cli_verify_intact(home, capsys):
    _three(AuditChain())
    assert main(["verify"]) == 0
    assert "INTACT (3 entries)" in capsys.readouterr().out


def test_cli_audit_listing_survives_a_corrupt_line(home, capsys):
    a = AuditChain()
    _three(a)
    with a.path.open("a") as fh:
        fh.write("garbage\n")
    assert main(["audit"]) == 0


def _gated_broker():
    reg = Registry()
    reg.add("x", "demo-x", scope="shared", kind="anthropic")
    b = Broker(reg, AuditChain())
    b.gate("x", on=True)
    return b


def test_clock_now_recovers_from_log_when_clock_is_deleted(home):
    b = _gated_broker()
    _three(b.audit)
    before = b._clock_now()
    b.audit.clock_path.unlink()
    assert b._clock_now() == before


def test_expired_approval_stays_expired_when_clock_is_deleted(home):
    """Previously _clock_now() fell back to 0 with .clock gone, which
    resurrected every expired approval (exp >= 0)."""
    b = _gated_broker()
    b.approve("x", ttl=1)
    _three(b.audit)  # advance the clock past the approval's expiry
    b.audit.clock_path.unlink()
    with pytest.raises(ApprovalRequired):
        b.check_injectable("x")


def test_live_approval_stays_live_when_clock_is_deleted(home):
    b = _gated_broker()
    b.approve("x", ttl=100)
    b.audit.clock_path.unlink()
    assert b.check_injectable("x").sm_name == "demo-x"


# --- PANT-1612: append reads the log's tail, never the whole log ----------
def test_append_chains_correctly_across_tail_block_boundaries(home, monkeypatch):
    """A tiny read block forces every line to straddle blocks."""
    import portunus.audit as audit_mod
    monkeypatch.setattr(audit_mod, "_TAIL_BLOCK", 7)
    a = AuditChain()
    for i in range(25):
        a.append("resolve", f"demo-{i}", "ok")
    a.clock_path.unlink()
    assert a.append("resolve", "demo-last", "ok")["seq"] == 26
    assert a.verify() is True


def test_append_skips_trailing_unhashed_and_cut_lines(home):
    a = AuditChain()
    _three(a)
    with a.path.open("a") as fh:
        fh.write('{"seq":7}\n{"seq":3,"actor":"a","act')  # unhashed, then a cut write
    a.clock_path.unlink()
    e = a.append("resolve", "demo-w", "ok")
    assert e["seq"] == 8  # the unhashed line's seq still counts
    assert e["prev"] == a.entries()[2]["h"]  # chained to the last hashed entry


def test_append_does_not_parse_the_whole_log(home, monkeypatch):
    """Before PANT-1612 every append parsed every line (14 s per inject on a
    ~1M-entry log). Now it parses only the tail."""
    import portunus.audit as audit_mod
    a = AuditChain()
    for i in range(200):
        a.append("resolve", f"demo-{i}", "ok")
    parsed = []
    real = audit_mod._parse_raw
    monkeypatch.setattr(audit_mod, "_parse_raw", lambda raw: parsed.append(raw) or real(raw))
    a.append("resolve", "demo-x", "ok")
    assert len([r for r in parsed if r.strip()]) == 1
    assert a.verify() is True


# --- PANT-1429: non-monotonic seq regression + audit reseal -----------------
def test_writers_with_different_clock_files_share_lock_and_keep_monotonic_seq(home):
    """Two writers sharing one audit.log with separate .clock files previously
    derived different lock files and could race to emit duplicate/non-monotonic
    seqs. Both must serialize on the log's lock and keep seq strictly increasing."""
    import threading

    log_path = home / "audit.log"
    w1 = AuditChain(path=log_path, clock_path=home / ".clock.a")
    w2 = AuditChain(path=log_path, clock_path=home / ".clock.b")
    assert w1.lock_path == w2.lock_path == home / ".clock.lock"

    errors = []

    def worker(writer, label):
        try:
            for i in range(15):
                writer.append("resolve", f"demo-{label}-{i}", "ok")
        except Exception as exc:
            errors.append(exc)

    t1 = threading.Thread(target=worker, args=(w1, "a"))
    t2 = threading.Thread(target=worker, args=(w2, "b"))
    t1.start()
    t2.start()
    t1.join()
    t2.join()

    assert not errors
    entries = w1.entries()
    seqs = [e["seq"] for e in entries]
    assert seqs == list(range(1, 31))
    assert w1.verify() is True


def test_reseal_repairs_broken_non_monotonic_chain_and_archives_old_log(home, capsys):
    """PANT-1429: reseal archives the broken log untouched, anchors the new
    chain to the old tail hash, and restores both audit_chain and audit_clock
    in `portunus health`."""
    import json
    from portunus.health import run_health

    a = AuditChain()
    _three(a)
    # Inject a non-monotonic seq + broken prev (simulating a pre-fix race)
    lines = a.path.read_text().splitlines()
    dup = json.loads(lines[1])  # seq 2 repeated after seq 3
    with a.path.open("a") as fh:
        fh.write(json.dumps(dup, separators=(",", ":")) + "\n")
    original_bytes = a.path.read_bytes()
    old_tail_hash = dup["h"]

    before = {c["name"]: c for c in run_health()["checks"]}
    assert before["audit_chain"]["ok"] is False
    assert before["audit_clock"]["ok"] is False
    assert "not strictly increasing" in before["audit_clock"]["detail"]

    rc = main(["audit", "reseal", "--reason", "archive pre-fix race", "--json"])
    assert rc == 0
    info = json.loads(capsys.readouterr().out)

    archive = home / info["archive"].split("/")[-1]
    assert archive.exists()
    assert archive.read_bytes() == original_bytes  # original log kept verbatim
    assert (archive.stat().st_mode & 0o777) == 0o600

    entry = info["entry"]
    assert entry["action"] == "reseal"
    assert entry["prev"] == old_tail_hash
    assert entry["seq"] == 4
    assert "reason=archive pre-fix race" in entry["result"]
    assert archive.name in entry["result"]

    # Subsequent appends chain cleanly onto the reseal entry
    nxt = AuditChain().append("resolve", "demo-after", "ok")
    assert nxt["seq"] == 5
    assert nxt["prev"] == entry["h"]
    assert AuditChain().verify() is True
    assert main(["verify"]) == 0
    assert "INTACT (2 entries)" in capsys.readouterr().out

    after = {c["name"]: c for c in run_health()["checks"]}
    assert after["audit_chain"]["ok"] is True
    assert after["audit_clock"]["ok"] is True


def test_reseal_tamper_is_still_detected(home):
    a = AuditChain()
    _three(a)
    a.reseal(reason="test")
    tampered = a.path.read_text().replace("reason=test", "reason=forged")
    a.path.write_text(tampered)
    assert a.verify() is False


def test_reseal_never_overwrites_existing_archive(home, monkeypatch):
    import portunus.audit as audit_mod

    monkeypatch.setattr(audit_mod, "_now", lambda: 1700000000.0)
    a = AuditChain()
    _three(a)
    r1 = a.reseal(reason="first")
    r2 = a.reseal(reason="second")
    assert r1["archive"] != r2["archive"]
    assert r2["archive"].endswith(".1")

