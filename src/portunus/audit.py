"""Tamper-evident audit chain.

Every access decision (resolve / grant / gate / approve / deny) appends one
line whose SHA-256 covers the previous line's hash plus this event. Any edit
or deletion breaks the chain, which ``verify()`` detects. Ported from the
hash-chain in ``bin/secrets``.

A monotonic counter (a file in the state home) supplies ``seq`` so the chain
is deterministic and testable without a wall clock. ``seq`` stays the
ordering authority (approval TTLs tick on it); each entry also carries a
wall-clock ``ts`` (epoch seconds) so the log can be queried by time window
(``portunus audit --since``, ``portunus diagnose``). ``ts`` is covered by the
hash. Entries written before ``ts`` existed simply lack it and still verify.

Each entry is also signed (PANT-4943): ``kid`` names an HMAC key in the
state home's ``keys`` dir and ``sig`` is HMAC-SHA256 over the same bytes
``h`` hashes. The chain alone only proves the log is self-consistent -- a
writer can edit an entry and recompute every later ``h`` -- the signature
needs the key. ``kid``/``sig`` are outside the hashed body, so entries written
before signing existed keep verifying; see ``audit_keys``.

Crucially: an audit entry records the *reference name* and *SM name* only —
never a secret value.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, List, Optional, Tuple

from .audit_keys import KID_RE, AuditKeys, entry_sig
from .filelock import flock_path
from .paths import home



class AuditChain:
    def __init__(self, path: Optional[Path] = None, clock_path: Optional[Path] = None):
        base = home()
        self.path = Path(path) if path else base / "audit.log"
        self.clock_path = Path(clock_path) if clock_path else base / ".clock"
        # Key the lock off the audit log's directory (`.clock.lock` in the
        # default home) so two writers sharing one audit.log with different
        # clock_path files still serialize against the same lock.
        self.lock_path = self.path.parent / ".clock.lock"
        self.keys_dir = self.path.parent / "keys"
        if not self.path.exists():
            self.path.touch()
            os.chmod(self.path, 0o600)

    @contextmanager
    def _locked(self):
        """Serializes append() across processes/threads sharing this audit
        log -- append() does a read-modify-write on the sequence counter
        AND reads the prior entry's hash before writing its own, so the
        whole operation must be atomic, not just the counter increment.
        Confirmed via a real reproduction (two concurrent `portunus
        resolve` calls) that an unlocked version of this can race and
        produce a duplicate seq, breaking the hash chain -- shared
        filelock.flock_path primitive Registry._locked() also uses."""
        with flock_path(self.lock_path):
            yield

    def _read_clock(self) -> Optional[int]:
        """The counter file's value, or None when missing/unparsable."""
        try:
            return int(self.clock_path.read_text().strip())
        except (OSError, ValueError):
            return None

    def _scan(self) -> Tuple[int, str]:
        """(highest seq, hash of the last entry that carries one), read from
        the END of the log backwards, stopping at the first entry with a hash.

        Every append() and every approval-clock read calls this, so it must
        not grow with the log: a full pass parsed every line, and on a
        long-lived install (about 1M entries) that cost ~2-5 s per call and
        14 s per `portunus inject`, which appends three times (PANT-1612).
        Appends are serialized under the lock, so the log's seqs only ever
        increase and the last hashed entry carries the highest one; ``.clock``
        is still the counter, this is only its recovery floor. Corrupt or
        unhashed trailing lines are skipped (their seqs still count), the same
        way the full pass skipped them -- check() reports them."""
        max_seq = 0
        try:
            fh = self.path.open("rb")
        except OSError:
            return max_seq, "genesis"
        with fh:
            pos = fh.seek(0, os.SEEK_END)
            head = b""  # bytes before the earliest newline read so far
            while pos > 0:
                step = min(_TAIL_BLOCK, pos)
                pos -= step
                fh.seek(pos)
                lines = (fh.read(step) + head).split(b"\n")
                # Until the start of the file, the first piece may be a cut line.
                head = lines.pop(0) if pos > 0 else b""
                for raw in reversed(lines):
                    entry = _parse_raw(raw)
                    if entry is None:
                        continue
                    seq = entry.get("seq")
                    if isinstance(seq, int) and not isinstance(seq, bool):
                        max_seq = max(max_seq, seq)
                    if isinstance(entry.get("h"), str):
                        return max_seq, entry["h"]
        return max_seq, "genesis"

    def current_seq(self, log_max_seq: Optional[int] = None) -> int:
        """The last issued seq. A missing, corrupt or rolled-back ``.clock``
        is recovered from the highest ``seq`` in the log, so the counter
        never goes backwards while the log has entries."""
        if log_max_seq is None:
            log_max_seq = self._scan()[0]
        return max(self._read_clock() or 0, log_max_seq)

    def _tick(self, log_max_seq: Optional[int] = None) -> int:
        nxt = self.current_seq(log_max_seq) + 1
        self.clock_path.write_text(str(nxt))
        os.chmod(self.clock_path, 0o600)
        return nxt

    def _last_hash(self) -> str:
        return self._scan()[1]

    def append(self, action: str, secret: str, result: str,
               actor: Optional[str] = None, task: Optional[str] = None) -> dict:
        """Append one audit event. `secret` is a reference/SM name, never a value."""
        actor = actor or os.environ.get("DOSTAL_AGENT") or os.environ.get("USER", "unknown")
        task = task if task is not None else os.environ.get("DOSTAL_TASK", "")
        with self._locked():
            max_seq, prev = self._scan()
            seq = self._tick(max_seq)
            # Fixed key order so verify() can recompute the body byte-for-byte.
            body = _body({"seq": seq, "ts": int(_now()), "actor": actor, "task": task,
                          "action": action, "secret": secret, "result": result,
                          "prev": prev})
            entry = self._seal(prev, body)
        return entry

    def _seal(self, prev: str, body: str) -> dict:
        """Hash, sign and durably write one entry; call with the lock held.

        Signing never blocks the append: when the key can't be created or
        read the entry is written unsigned, and once signing has begun
        ``check()`` reports that unsigned entry."""
        entry = json.loads(body)
        entry["h"] = hashlib.sha256((prev + body).encode()).hexdigest()
        keys = AuditKeys(self.keys_dir)
        try:
            active = keys.active_hmac()
        except OSError:
            active = None
        if active is not None:
            entry["kid"], key = active
            entry["sig"] = entry_sig(key, prev, body)
        self._write_line(json.dumps(entry, separators=(",", ":"), sort_keys=False))
        if active is not None:
            try:
                keys.mark_signed(entry["seq"])
            except OSError:
                pass
        return entry

    def _write_line(self, line: str) -> None:
        """Durably append one entry line; call with the lock held.

        A write that fails partway (disk full) is cut back to the size the log
        had before it, so it leaves no half line behind. A half line that is
        already there (a crash mid-write) is closed with a newline first, so
        the new entry stays readable on its own line instead of being glued
        onto it; the half line is kept and ``check()`` still reports it. The
        line is fsynced before returning, so a caller that sees success (a
        ``passkey verify`` that reports verified) has its entry on disk."""
        data = line.encode() + b"\n"
        fd = os.open(self.path, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            start = os.lseek(fd, 0, os.SEEK_END)
            if start > 0 and os.pread(fd, 1, start - 1) != b"\n":
                data = b"\n" + data
            try:
                view = memoryview(data)
                while view:
                    view = view[os.write(fd, view):]
                os.fsync(fd)
            except BaseException:
                try:
                    os.ftruncate(fd, start)
                    os.fsync(fd)
                except OSError:
                    pass  # the original failure is the one to report
                raise
        finally:
            os.close(fd)

    def entries(self) -> List[dict]:
        """Parseable entries in log order. Corrupt lines are skipped rather
        than raised; ``check()`` / ``verify()`` report them."""
        return [e for _, e, _ in _parse_lines(self.path) if e is not None]

    def check(self, signatures: bool = True) -> dict:
        """Structured chain verification that never raises:
        ``{"ok", "entries", "line", "reason"}`` where ``line`` is the
        1-based line number of the first bad line (None when intact).

        With ``signatures`` (the default) each entry's HMAC ``sig`` is checked
        too, when this state home has an audit key. The result also carries
        ``signatures`` (``checked`` / ``no-key`` / ``off``) and the
        ``signed`` / ``unsigned`` entry counts."""
        keys = None
        mode = "off"
        if signatures:
            candidate = AuditKeys(self.keys_dir)
            if candidate.has_hmac():
                keys, mode = candidate, "checked"
            else:
                mode = "no-key"
        return check_lines(_parse_lines(self.path), keys=keys, signatures=mode)

    def verify(self) -> bool:
        """Return True iff the hash chain (and any checkable signature) is intact."""
        return self.check()["ok"]

    def _archive_path(self) -> Path:
        stamp = datetime.fromtimestamp(_now(), tz=timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        base_name = f"{self.path.name}.archived.{stamp}"
        candidate = self.path.parent / base_name
        suffix = 1
        while candidate.exists():
            candidate = self.path.parent / f"{base_name}.{suffix}"
            suffix += 1
        return candidate

    def reseal(self, reason: str = "", actor: Optional[str] = None,
               task: Optional[str] = None) -> dict:
        """Archive the existing audit log without rewriting it in place, start
        a fresh chain anchored to the old log's tail hash, and record a
        ``reseal`` entry. Sequence numbers continue monotonically so approval
        TTLs and ``.clock`` stay consistent."""
        actor = actor or os.environ.get("DOSTAL_AGENT") or os.environ.get("USER", "unknown")
        task = task if task is not None else os.environ.get("DOSTAL_TASK", "")
        with self._locked():
            max_seq, old_tail = self._scan()
            old_entries = len(_parse_lines(self.path))
            archive = self._archive_path()
            if self.path.exists():
                os.replace(self.path, archive)
                os.chmod(archive, 0o600)
            else:
                archive.touch()
                os.chmod(archive, 0o600)
            self.path.touch()
            os.chmod(self.path, 0o600)

            seq = self._tick(max_seq)
            parts = [f"archived={archive.name}", f"old_tail={old_tail}", f"old_entries={old_entries}"]
            if reason:
                parts.append(f"reason={reason}")
            result_text = ";".join(parts)
            body = _body({"seq": seq, "ts": int(_now()), "actor": actor, "task": task,
                          "action": "reseal", "secret": self.path.name, "result": result_text,
                          "prev": old_tail})
            entry = self._seal(old_tail, body)
        return {
            "entry": entry,
            "archive": str(archive),
            "old_tail": old_tail,
            "old_entries": old_entries,
        }


_CHAIN_FIELDS = ("seq", "actor", "task", "action", "secret", "result", "prev")
# Hashed in this order when present. ``ts`` is absent on entries written
# before wall-clock timestamps existed, which then hash exactly as they always
# did; stripping or adding ``ts`` on an existing entry is a hash mismatch.
_HASHED_ORDER = ("seq", "ts", "actor", "task", "action", "secret", "result", "prev")


def _now() -> float:
    """Wall clock for ``ts`` -- a seam so tests can pin it."""
    return time.time()


def _body(entry: dict) -> str:
    return json.dumps({k: entry[k] for k in _HASHED_ORDER if k in entry},
                      separators=(",", ":"), sort_keys=False)

_Line = Tuple[int, Optional[dict], str]

# Bytes read per step when AuditChain._scan walks the log backwards.
_TAIL_BLOCK = 64 * 1024


def _parse_raw(raw: bytes) -> Optional[dict]:
    """One log line as a dict, or None when blank, unparseable or not an object."""
    raw = raw.strip()
    if not raw:
        return None
    try:
        entry = json.loads(raw)
    except ValueError:
        return None
    return entry if isinstance(entry, dict) else None


def _parse_lines(path: Path) -> List[_Line]:
    """(line number, parsed entry or None, parse error) per non-blank line."""
    out: List[_Line] = []
    try:
        with Path(path).open() as fh:
            for n, line in enumerate(fh, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except ValueError as exc:
                    out.append((n, None, f"unparseable JSON: {exc}"))
                    continue
                if not isinstance(entry, dict):
                    out.append((n, None, "entry is not a JSON object"))
                    continue
                out.append((n, entry, ""))
    except OSError:
        pass
    return out


def _entry_problem(entry: dict, prev: str) -> str:
    """Why `entry` does not chain onto `prev` ("" when it does)."""
    if not all(k in entry for k in _CHAIN_FIELDS) or not isinstance(entry["prev"], str):
        return "entry is missing chain fields"
    if entry["prev"] != prev:
        return "prev hash does not match the preceding entry"
    body = _body(entry)
    calc = hashlib.sha256((entry["prev"] + body).encode()).hexdigest()
    if calc != entry.get("h"):
        return "hash mismatch (entry was modified)"
    return ""


class _SigChecker:
    """Checks ``kid``/``sig`` on entries that already chain correctly."""

    def __init__(self, keys: AuditKeys):
        self.keys = keys
        self.since = keys.signed_since()
        self._cache: dict = {}

    def problem(self, entry: dict) -> str:
        kid, sig = entry.get("kid"), entry.get("sig")
        if kid is None and sig is None:
            seq = entry["seq"]
            if (self.since is not None and isinstance(seq, int)
                    and not isinstance(seq, bool) and seq >= self.since):
                return (f"unsigned entry after signing began at seq {self.since} "
                        "(signature stripped?)")
            return ""
        if not isinstance(kid, str) or not KID_RE.match(kid):
            return "malformed key id"
        if not isinstance(sig, str):
            return "malformed signature"
        if kid not in self._cache:
            self._cache[kid] = self.keys.hmac_key(kid)
        key = self._cache[kid]
        if key is None:
            return f"signed with unknown key id {kid}"
        if not hmac.compare_digest(entry_sig(key, entry["prev"], _body(entry)), sig):
            return "HMAC signature mismatch (entry rewritten without the key)"
        return ""


def check_lines(lines: Iterable[_Line], keys: Optional[AuditKeys] = None,
                signatures: str = "off") -> dict:
    """Walk (line number, entry, parse error) triples and report the first
    line that breaks the chain -- or, given ``keys``, whose HMAC signature
    does not check out. Never raises on malformed input."""
    prev, count, signed = "genesis", 0, 0
    sigs = _SigChecker(keys) if keys is not None else None

    def result(ok, line=None, reason=""):
        return {"ok": ok, "entries": count, "line": line, "reason": reason,
                "signatures": signatures, "signed": signed, "unsigned": count - signed}

    for n, entry, err in lines:
        if entry is None:
            return result(False, n, err)
        # A resealed log begins with a `reseal` entry whose `prev` anchors it
        # to the archived log's tail hash rather than "genesis".
        if (count == 0 and entry.get("action") == "reseal"
                and isinstance(entry.get("prev"), str) and entry["prev"]):
            prev = entry["prev"]
        problem = _entry_problem(entry, prev)
        if not problem and sigs is not None:
            problem = sigs.problem(entry)
        if problem:
            return result(False, n, problem)
        prev = entry["h"]
        count += 1
        if entry.get("sig") is not None:
            signed += 1
    return result(True)


def verify_entries(entries: List[dict]) -> bool:
    """Return True iff `entries` form an intact hash chain. A free function
    so `portunus health` can verify a log without constructing an
    AuditChain, whose constructor creates/chmods the state home."""
    return check_lines(
        (n, e if isinstance(e, dict) else None, "entry is not a JSON object")
        for n, e in enumerate(entries, start=1)
    )["ok"]
