"""PANT-3756: a full disk or a crash mid-append must not damage the audit
log. A failed write is cut back, a half line left by a crash does not
swallow the next entry, and every append is fsynced before it returns."""
import errno
import os

import pytest

import portunus.audit as audit_mod
from portunus import AuditChain


def _three(a):
    for s in ("x", "y", "z"):
        a.append("resolve", f"demo-{s}", "ok")


def test_failed_write_is_cut_back_and_the_log_stays_intact(home, monkeypatch):
    a = AuditChain()
    _three(a)
    before = a.path.read_bytes()
    real_write = os.write

    def half_then_full(fd, data):
        real_write(fd, bytes(data[: len(data) // 2]))
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(audit_mod.os, "write", half_then_full)
    with pytest.raises(OSError):
        a.append("passkey_verify", "person:alice", "ok")
    monkeypatch.setattr(audit_mod.os, "write", real_write)

    assert a.path.read_bytes() == before
    e = a.append("passkey_verify", "person:alice", "ok")
    assert a.entries()[-1] == e
    assert a.verify() is True


def test_half_line_on_disk_does_not_swallow_the_next_entry(home):
    a = AuditChain()
    _three(a)
    with a.path.open("a") as fh:
        fh.write('{"seq":4,"actor":"a","act')  # a crash cut this write short
    e = a.append("passkey_verify", "person:alice", "ok")

    # The new entry is readable on its own line and chains to the last good one.
    assert a.entries()[-1] == e
    assert e["prev"] == a.entries()[2]["h"]
    # The half line is kept as evidence and still reported, not silently dropped.
    result = a.check()
    assert result["ok"] is False
    assert result["line"] == 4
    assert a.path.read_bytes().endswith(b"\n")


def test_append_is_fsynced(home, monkeypatch):
    a = AuditChain()
    synced = []
    real_fsync = os.fsync

    def spy(fd):
        synced.append(os.fstat(fd).st_ino)
        real_fsync(fd)

    monkeypatch.setattr(audit_mod.os, "fsync", spy)
    a.append("resolve", "demo-x", "ok")
    assert a.path.stat().st_ino in synced


def test_reseal_entry_is_written_the_same_way(home, monkeypatch):
    a = AuditChain()
    _three(a)
    calls = []
    real = AuditChain._write_line
    monkeypatch.setattr(AuditChain, "_write_line",
                        lambda self, line: calls.append(line) or real(self, line))
    info = a.reseal(reason="test")
    assert len(calls) == 1
    assert a.entries() == [info["entry"]]
    assert a.verify() is True
