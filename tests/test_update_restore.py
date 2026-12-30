"""Restore test for the shared updater contract. Secrets are not copied."""
import json
import os
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def _run(script: str, *args: str, env: dict) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(ROOT / "scripts" / script), *args],
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )


def test_snapshot_restores_data_and_not_a_secret_file(tmp_path: Path):
    home = tmp_path / "home"
    home.mkdir()
    (home / "update-data.json").write_text('{"keep":1}\n')
    (home / "vault.secret").write_text("do-not-copy\n")
    snap = tmp_path / "snap"
    env = {**os.environ, "PORTUNUS_HOME": str(home), "PORTUNUS_UPDATE_SNAPSHOT_TOKEN": "tok"}
    _run("snapshot", str(snap), env=env)
    assert json.loads((snap / "update-data.json").read_text()) == {"keep": 1}
    assert (snap / "token").read_text().strip() == "tok"
    assert not (snap / "vault.secret").exists()
    (home / "update-data.json").write_text('{"keep":0}\n')
    _run("restore", str(snap), env=env)
    assert json.loads((home / "update-data.json").read_text()) == {"keep": 1}
    assert (home / "restored-token").read_text().strip() == "tok"
    assert (home / "vault.secret").read_text() == "do-not-copy\n"
