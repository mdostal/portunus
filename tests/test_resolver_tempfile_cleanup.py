"""resolve_to_tempfile must not leave resolved values lying around in the
temp dir: a refused/failed resolve creates no file, a failed write removes
the file it made, the context manager removes its file on every exit, and
unclaimed files a caller never deleted are swept after a TTL -- touching
only this user's own resolve temp files, never anything else."""
import os
import stat
import tempfile
import time

import pytest

from portunus import UnknownReference
from portunus import resolver as resolver_mod
from portunus.broker import ApprovalRequired, NotInjectable

SECRET = "FAKE-TEST-VALUE-do-not-leak-0xBEEF"


def _register(stack, name="shared-anthropic", sm="demo-shared-anthropic"):
    stack["registry"].add(name, sm, scope="shared", kind="anthropic")
    stack["backend"].set(sm, SECRET)


def _portunus_files():
    d = tempfile.gettempdir()
    return sorted(n for n in os.listdir(d) if n.startswith("portunus-"))


def _make(name, age_seconds=0.0, mode=0o600, content="x"):
    path = os.path.join(tempfile.gettempdir(), name)
    with open(path, "w") as fh:
        fh.write(content)
    os.chmod(path, mode)
    if age_seconds:
        t = time.time() - age_seconds
        os.utime(path, (t, t))
    return path


# --- failure paths leave nothing behind --------------------------------------

def test_unknown_reference_creates_no_tempfile(stack):
    with pytest.raises(UnknownReference):
        stack["resolver"].resolve_to_tempfile("k={{secret:nope}}")
    assert _portunus_files() == []


def test_refused_reference_creates_no_tempfile(stack):
    _register(stack)
    stack["registry"].set_state("shared-anthropic", "dropped")
    with pytest.raises(NotInjectable):
        stack["resolver"].resolve_to_tempfile("k={{secret:shared-anthropic}}")
    assert _portunus_files() == []


def test_gated_reference_creates_no_tempfile(stack):
    _register(stack)
    stack["broker"].gate("shared-anthropic", on=True)
    with pytest.raises(ApprovalRequired):
        stack["resolver"].resolve_to_tempfile("k={{secret:shared-anthropic}}")
    assert _portunus_files() == []


def test_backend_failure_creates_no_tempfile(stack, monkeypatch):
    _register(stack)

    def boom(*a, **k):
        raise RuntimeError("backend down")

    monkeypatch.setattr(stack["resolver"], "_substitute", boom)
    with pytest.raises(RuntimeError):
        stack["resolver"].resolve_to_tempfile("k={{secret:shared-anthropic}}")
    assert _portunus_files() == []


def test_write_failure_removes_the_file_and_keeps_value_out_of_error(stack, monkeypatch):
    _register(stack)
    real_fdopen = os.fdopen

    class _FailingFile:
        def __init__(self, fh):
            self._fh = fh

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self._fh.close()
            return False

        def write(self, data):
            raise OSError("disk full")

    monkeypatch.setattr(resolver_mod.os, "fdopen", lambda fd, mode: _FailingFile(real_fdopen(fd, mode)))
    with pytest.raises(OSError) as excinfo:
        stack["resolver"].resolve_to_tempfile("k={{secret:shared-anthropic}}")
    assert SECRET not in str(excinfo.value)
    assert _portunus_files() == []


def test_fchmod_failure_removes_the_file(stack, monkeypatch):
    _register(stack)

    def bad_fchmod(fd, mode):
        raise OSError("nope")

    monkeypatch.setattr(resolver_mod.os, "fchmod", bad_fchmod)
    with pytest.raises(OSError):
        stack["resolver"].resolve_to_tempfile("k={{secret:shared-anthropic}}")
    assert _portunus_files() == []


# --- context manager -----------------------------------------------------------

def test_context_manager_removes_file_on_success(stack):
    _register(stack)
    with stack["resolver"].resolved_tempfile("k={{secret:shared-anthropic}}") as path:
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
        assert open(path).read() == f"k={SECRET}"
    assert not os.path.exists(path)
    assert _portunus_files() == []


def test_context_manager_removes_file_when_block_raises(stack):
    _register(stack)
    with pytest.raises(ValueError):
        with stack["resolver"].resolved_tempfile("k={{secret:shared-anthropic}}") as path:
            raise ValueError("caller blew up")
    assert not os.path.exists(path)
    assert _portunus_files() == []


def test_context_manager_tolerates_caller_deleting_early(stack):
    _register(stack)
    with stack["resolver"].resolved_tempfile("k={{secret:shared-anthropic}}") as path:
        os.unlink(path)
    assert _portunus_files() == []


# --- sweep of unclaimed files ---------------------------------------------------

def test_sweep_removes_stale_own_tempfiles_only():
    stale = _make("portunus-abcd1234", age_seconds=7200)
    fresh = _make("portunus-wxyz9876", age_seconds=10)
    other_prefix = _make("portunus-session-abcd1234", age_seconds=7200)
    too_long = _make("portunus-abcd12345", age_seconds=7200)
    not_ours = _make("other-abcd1234", age_seconds=7200)
    wrong_mode = _make("portunus-mode0644", age_seconds=7200, mode=0o644)

    removed = resolver_mod.sweep_stale_tempfiles(max_age_seconds=3600)

    assert removed == 1
    assert not os.path.exists(stale)
    for kept in (fresh, other_prefix, too_long, not_ours, wrong_mode):
        assert os.path.exists(kept), kept


def test_sweep_never_follows_or_removes_symlinks_or_dirs(tmp_path):
    target = tmp_path / "victim"
    target.write_text("keep me")
    d = tempfile.gettempdir()
    link = os.path.join(d, "portunus-link0001")
    os.symlink(target, link)
    old = time.time() - 7200
    os.utime(link, (old, old), follow_symlinks=False)
    os.mkdir(os.path.join(d, "portunus-dir00001"))

    assert resolver_mod.sweep_stale_tempfiles(max_age_seconds=3600) == 0
    assert os.path.islink(link)
    assert target.read_text() == "keep me"
    assert os.path.isdir(os.path.join(d, "portunus-dir00001"))


def test_sweep_skips_files_owned_by_someone_else(monkeypatch):
    stale = _make("portunus-abcd1234", age_seconds=7200)
    monkeypatch.setattr(resolver_mod.os, "getuid", lambda: os.stat(stale).st_uid + 1)
    assert resolver_mod.sweep_stale_tempfiles(max_age_seconds=3600) == 0
    assert os.path.exists(stale)


def test_sweep_never_reads_file_contents(monkeypatch):
    _make("portunus-abcd1234", age_seconds=7200)
    import builtins

    real_open = builtins.open

    def guarded_open(path, *a, **k):
        if os.path.basename(str(path)).startswith("portunus-"):
            pytest.fail("sweep opened a resolve temp file")
        return real_open(path, *a, **k)

    monkeypatch.setattr(builtins, "open", guarded_open)
    assert resolver_mod.sweep_stale_tempfiles(max_age_seconds=3600) == 1


def test_sweep_disabled_by_zero_ttl(monkeypatch):
    stale = _make("portunus-abcd1234", age_seconds=7200)
    monkeypatch.setenv("PORTUNUS_TEMPFILE_TTL_SECONDS", "0")
    assert resolver_mod.sweep_stale_tempfiles() == 0
    assert os.path.exists(stale)


def test_ttl_env_parsing(monkeypatch):
    assert resolver_mod.tempfile_ttl_seconds() == resolver_mod.DEFAULT_TEMPFILE_TTL_SECONDS
    monkeypatch.setenv("PORTUNUS_TEMPFILE_TTL_SECONDS", "120")
    assert resolver_mod.tempfile_ttl_seconds() == 120
    monkeypatch.setenv("PORTUNUS_TEMPFILE_TTL_SECONDS", "junk")
    assert resolver_mod.tempfile_ttl_seconds() == resolver_mod.DEFAULT_TEMPFILE_TTL_SECONDS


def test_repeated_resolves_without_cleanup_do_not_accumulate(stack, monkeypatch):
    """The reported leak: a caller resolves on a timer and never deletes. With
    the TTL, earlier files are swept by later calls, so only files younger
    than the TTL can exist at any time."""
    _register(stack)
    monkeypatch.setenv("PORTUNUS_TEMPFILE_TTL_SECONDS", "600")
    paths = []
    for _ in range(5):
        p = stack["resolver"].resolve_to_tempfile("k={{secret:shared-anthropic}}")
        # age it past the TTL, as if the next timer tick were 11 minutes later
        old = time.time() - 660
        os.utime(p, (old, old))
        paths.append(p)
    # each call swept the previous one; only the newest is left
    assert _portunus_files() == [os.path.basename(paths[-1])]


def test_fresh_tempfile_survives_the_sweep_for_its_caller(stack):
    _register(stack)
    first = stack["resolver"].resolve_to_tempfile("k={{secret:shared-anthropic}}")
    second = stack["resolver"].resolve_to_tempfile("k={{secret:shared-anthropic}}")
    assert os.path.exists(first) and os.path.exists(second)


def test_mcp_tool_returns_path_and_note_never_the_value(home, monkeypatch):
    from portunus import Registry
    from portunus import mcp_server
    Registry().add("x", "sm-x")
    monkeypatch.setenv("PORTUNUS_BACKEND", "mock")
    monkeypatch.setenv("PORTUNUS_MOCK_SM_X", SECRET)
    result = mcp_server.portunus_resolve_to_tempfile(name="x")
    assert set(result) == {"path", "note"}
    assert SECRET not in str(result)
    assert "delete" in result["note"]
    os.unlink(result["path"])


def test_mcp_server_startup_sweeps_stale_files(monkeypatch):
    from portunus import mcp_server
    stale = _make("portunus-abcd1234", age_seconds=7200)
    monkeypatch.setattr(mcp_server.mcp, "run", lambda: None)
    mcp_server.run_server()
    assert not os.path.exists(stale)
