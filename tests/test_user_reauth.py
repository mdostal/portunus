"""PANT-1434: probe a pinned gcloud user account, prompt once, fail closed."""
from types import SimpleNamespace

from portunus.backend import GcpReauthRequired, GcloudBackend, VaultBinding, save_vault_bindings
from portunus.health import run_health
import portunus.user_reauth as ur
import pytest


class _Runner:
    def __init__(self, returncode=0, stderr=""):
        self.calls = []
        self.returncode = returncode
        self.stderr = stderr

    def __call__(self, cmd, **kwargs):
        self.calls.append(list(cmd))
        return SimpleNamespace(returncode=self.returncode, stdout="token", stderr=self.stderr)


def test_reauth_detected_prompts_once_and_raises(home, gcloud_on_path, monkeypatch):
    prompts = []
    runner = _Runner(returncode=1, stderr="cannot prompt during non-interactive execution")
    binding = VaultBinding("demo", account="work@example.com")
    backend = GcloudBackend(bindings={"demo": binding}, runner=runner)
    monkeypatch.setattr(ur, "default_prompter", lambda account: prompts.append(account))

    with pytest.raises(GcpReauthRequired, match="waiting on human reauth for work@example.com"):
        backend.access("sm", project="demo")
    with pytest.raises(GcpReauthRequired, match="waiting on human reauth"):
        backend.access("sm", project="demo")

    assert prompts == ["work@example.com"]
    assert runner.calls[0][:3] == ["gcloud", "auth", "print-access-token"]
    assert "--account=work@example.com" in runner.calls[0]
    assert not any("secrets" in c for c in runner.calls)


def test_ok_probe_does_not_prompt(home, gcloud_on_path, monkeypatch):
    prompts = []
    runner = _Runner(returncode=0)
    binding = VaultBinding("demo", account="work@example.com")
    backend = GcloudBackend(bindings={"demo": binding}, runner=runner)
    monkeypatch.setattr(ur, "default_prompter", lambda account: prompts.append(account))

    backend.access("sm", project="demo")

    assert prompts == []
    assert any("secrets" in c for c in runner.calls)


def test_health_lists_user_account_state(home, monkeypatch):
    monkeypatch.setattr("portunus.health.shutil.which", lambda cmd: "/usr/bin/gcloud")
    save_vault_bindings({"demo": VaultBinding("demo", account="work@example.com")})
    runner = _Runner(returncode=1, stderr="reauthentication failed")
    result = run_health(runner=runner)
    check = next(c for c in result["checks"] if c["name"] == "gcp-user-accounts")
    assert check["ok"] is False
    assert "work@example.com: reauth-needed" in check["detail"]
    assert "last ok at never" in check["detail"]
