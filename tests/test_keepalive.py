"""PANT-1553: keep GCP-backed references live.

A `requested` reference whose GCP copy is readable is promoted to enabled
without a human; an expired sign-in raises ONE alert naming the account and
the fix; a report lists every requested/stale entry by host. No value ever
reaches stdout, stderr, the status file, the alert file or the audit log.
"""
import json
import subprocess
from types import SimpleNamespace

import pytest

from portunus import Registry
from portunus import keepalive
from portunus.backend import VaultBinding, load_vault_bindings, save_vault_bindings
from portunus.cli import _build, main

SECRET = "sk_test_SUPERSECRETVALUE123"
REAUTH_STDERR = (
    "ERROR: (gcloud.secrets.versions.access) There was a problem refreshing your current "
    "auth tokens: Reauthentication failed. cannot prompt during non-interactive execution."
)


class FakeGcloud:
    """Answers gcloud subprocess calls. `secrets` maps (project, sm_name) to a
    value; `reauth` is a set of accounts whose session expired."""

    def __init__(self, secrets=None, reauth=(), version="T1"):
        self.secrets = dict(secrets or {})
        self.reauth = set(reauth)
        self.version = version
        self.calls = []

    def __call__(self, cmd, capture_output=True, text=True, timeout=30, **kwargs):
        self.calls.append(cmd)
        account = next((c.split("=", 1)[1] for c in cmd if c.startswith("--account=")), "")
        project = next((c.split("=", 1)[1] for c in cmd if c.startswith("--project=")), "")
        secret = next((c.split("=", 1)[1] for c in cmd if c.startswith("--secret=")), "")
        if account in self.reauth:
            return SimpleNamespace(returncode=1, stdout="", stderr=REAUTH_STDERR)
        if (project, secret) not in self.secrets:
            return SimpleNamespace(
                returncode=1, stdout="",
                stderr=f"ERROR: NOT_FOUND: Secret [projects/{project}/secrets/{secret}] not found",
            )
        if "describe" in cmd:
            return SimpleNamespace(returncode=0, stdout=json.dumps({"createTime": self.version}), stderr="")
        return SimpleNamespace(returncode=0, stdout=self.secrets[(project, secret)], stderr="")


@pytest.fixture
def gcloud(monkeypatch, gcloud_on_path, home):
    fake = FakeGcloud()
    monkeypatch.setattr(subprocess, "run", fake)
    return fake


def _run(**kw):
    registry, audit, _broker, resolver = _build()
    alerts = []
    report = keepalive.run_keepalive(
        registry, resolver.backend_for, load_vault_bindings(), audit=audit,
        notifier=alerts.append, **kw,
    )
    return report, alerts


def _status(report, name):
    return next(e for e in report.entries if e.name == name).status


def _bind(project, sync_mode="cached", account="user@example.com"):
    bindings = load_vault_bindings()
    bindings[project] = VaultBinding(project, account=account, backend="gcp", sync_mode=sync_mode)
    save_vault_bindings(bindings)


def _no_value_anywhere(home):
    for path in home.iterdir():
        if path.is_file() and path.name != "vault.enc.json":
            assert SECRET not in path.read_text(errors="ignore"), path.name


def test_requested_with_readable_gcp_copy_is_promoted_without_a_human(gcloud, home):
    gcloud.secrets[("example-project", "social-engine-dev-clerk-secret-key")] = SECRET
    _bind("example-project", "cached")
    Registry().add("example-project-social-engine-dev-clerk-secret-key",
                   "social-engine-dev-clerk-secret-key", state="requested",
                   provider="gcp", project="example-project")

    report, alerts = _run()

    name = "example-project-social-engine-dev-clerk-secret-key"
    assert _status(report, name) == keepalive.PROMOTED
    assert Registry().get(name).state == "enabled"
    assert alerts == []
    # It resolves now -- from the sync-down cache.
    from portunus.localvault import LocalEncryptedBackend
    assert LocalEncryptedBackend().access("example-project:social-engine-dev-clerk-secret-key") == SECRET
    _no_value_anywhere(home)


def test_direct_mode_promotes_after_a_read_check_and_caches_nothing(gcloud, home):
    gcloud.secrets[("venues", "db-url")] = SECRET
    _bind("venues", "direct")
    Registry().add("venues-db-url", "db-url", state="requested", provider="gcp", project="venues")

    report, _ = _run()

    assert _status(report, "venues-db-url") == keepalive.PROMOTED
    assert Registry().get("venues-db-url").state == "enabled"
    assert not (home / "vault.enc.json").exists()


def test_dry_run_and_opt_out_report_but_never_promote(gcloud, home):
    gcloud.secrets[("p", "a")] = SECRET
    gcloud.secrets[("p", "b")] = SECRET
    _bind("p", "direct")
    reg = Registry()
    reg.add("p-a", "a", state="requested", provider="gcp", project="p")
    reg.add("p-b", "b", state="requested", provider="gcp", project="p",
            tags={"auto_promote": "false"})

    report, _ = _run(promote=False)
    assert _status(report, "p-a") == keepalive.AVAILABLE
    assert Registry().get("p-a").state == "requested"

    report, _ = _run()
    assert _status(report, "p-a") == keepalive.PROMOTED
    assert _status(report, "p-b") == keepalive.AVAILABLE
    assert Registry().get("p-b").state == "requested"


def test_missing_upstream_stays_requested(gcloud, home):
    _bind("p", "cached")
    Registry().add("p-gone", "gone", state="requested", provider="gcp", project="p")

    report, alerts = _run()

    assert _status(report, "p-gone") == keepalive.MISSING_UPSTREAM
    assert Registry().get("p-gone").state == "requested"
    assert alerts == []


def test_unbound_and_local_only_requested_entries_are_classified(gcloud, home):
    reg = Registry()
    reg.add("orch-key", "key", state="requested", provider="gcp", project="orchestration")
    reg.request("agent-ask", "agent-ask")

    report, _ = _run()

    assert _status(report, "orch-key") == keepalive.UNBOUND
    assert "portunus bindings set orchestration" in next(
        e for e in report.entries if e.name == "orch-key").detail
    assert _status(report, "agent-ask") == keepalive.NO_UPSTREAM
    assert gcloud.calls == []


def test_expired_sign_in_alerts_once_naming_account_and_fix(gcloud, home):
    gcloud.secrets[("example-project", "a")] = SECRET
    gcloud.secrets[("example-project", "b")] = SECRET
    gcloud.secrets[("game-library", "c")] = SECRET
    gcloud.reauth.add("user@example.com")
    _bind("example-project", "cached")
    _bind("game-library", "direct")
    reg = Registry()
    for name, sm, proj in (("example-project-a", "a", "example-project"), ("example-project-b", "b", "example-project"),
                           ("gl-c", "c", "game-library")):
        reg.add(name, sm, state="requested", provider="gcp", project=proj)

    report, alerts = _run()

    assert {e.status for e in report.entries} == {keepalive.UNREADABLE}
    assert all("auth-expired (user@example.com)" == e.detail for e in report.entries)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.account == "user@example.com"
    assert alert.projects == ["example-project", "game-library"]
    assert alert.fix == "gcloud auth login user@example.com --no-activate"
    assert "user@example.com" in alert.message() and alert.fix in alert.message()
    # One gcloud call per project, not per secret, once the credential is known dead.
    assert len(gcloud.calls) == 2
    assert Registry().get("example-project-a").state == "requested"

    # Still expired on the next timer tick: no second alert.
    report, alerts = _run()
    assert alerts == []
    assert [a.account for a in report.open_alerts] == ["user@example.com"]

    # Signed back in: entries promote, the alert clears, and a later expiry alerts again.
    gcloud.reauth.clear()
    report, alerts = _run()
    assert alerts == [] and report.cleared_alerts == ["user@example.com"]
    assert keepalive.load_alerts() == {}
    assert Registry().get("gl-c").state == "enabled"
    gcloud.reauth.add("user@example.com")
    _report, alerts = _run()
    assert len(alerts) == 1
    _no_value_anywhere(home)


def test_enabled_cached_entries_are_refreshed(gcloud, home):
    gcloud.secrets[("p", "a")] = SECRET
    _bind("p", "cached")
    Registry().add("p-a", "a", provider="gcp", project="p")

    report, _ = _run()
    assert _status(report, "p-a") == keepalive.SYNCED
    report, _ = _run()
    assert _status(report, "p-a") == keepalive.FRESH
    report, _ = _run(refresh=False)
    assert report.entries == []


def test_report_lists_requested_and_stale_entries_by_host(gcloud, home, monkeypatch):
    monkeypatch.setenv("PORTUNUS_HOST_NAME", "mac")
    gcloud.reauth.add("user@example.com")
    gcloud.secrets[("example-project", "a")] = SECRET
    _bind("example-project", "cached")
    reg = Registry()
    reg.add("example-project-a", "a", state="requested", provider="gcp", project="example-project")
    reg.add("shared-ok", "shared-ok")
    _run()

    peer = {"host": "example-host", "entries": [
        {"name": "shared-ok", "state": "requested"},
        {"name": "example-host-only", "state": "enabled"},
    ]}
    report = keepalive.build_host_report(Registry(), [peer])

    assert report["host"] == "mac"
    assert [e["name"] for e in report["attention"]] == ["example-project-a"]
    assert report["attention"][0]["status"] == keepalive.UNREADABLE
    assert report["open_alerts"][0]["account"] == "user@example.com"
    diff = report["hosts"]["example-host"]
    assert diff["missing_here"] == ["example-host-only"]
    assert diff["missing_there"] == ["example-project-a"]
    assert diff["enabled_here_not_there"] == ["shared-ok"]


def test_cli_run_and_report_print_metadata_only(gcloud, home, capsys, monkeypatch, tmp_path):
    monkeypatch.setenv("PORTUNUS_HOST_NAME", "mac")
    gcloud.secrets[("example-project", "social-engine-dev-clerk-publishable-key")] = SECRET
    _bind("example-project", "cached")
    Registry().add("example-project-social-engine-dev-clerk-publishable-key",
                   "social-engine-dev-clerk-publishable-key", state="requested",
                   provider="gcp", project="example-project")
    Registry().add("orch-key", "key", state="requested", provider="gcp", project="orchestration")

    assert main(["keepalive", "run"]) == 0
    out = capsys.readouterr()
    assert "promoted" in out.out and "unbound-project" in out.out
    assert SECRET not in out.out + out.err

    assert main(["keepalive", "run", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["host"] == "mac"

    peer = tmp_path / "example-host.json"
    peer.write_text(json.dumps({"host": "example-host", "entries": []}))
    assert main(["keepalive", "report", "--peer", str(peer)]) == 0
    out = capsys.readouterr().out
    assert "orch-key" in out
    assert "on mac, missing on example-host: example-project-social-engine-dev-clerk-publishable-key" in out
    assert SECRET not in out


def test_cli_run_exits_1_and_alerts_on_stderr_when_sign_in_expired(gcloud, home, capsys, monkeypatch):
    monkeypatch.setenv("PORTUNUS_NO_DESKTOP_NOTIFY", "1")
    gcloud.reauth.add("user@example.com")
    gcloud.secrets[("example-project", "a")] = SECRET
    _bind("example-project", "cached")
    Registry().add("example-project-a", "a", state="requested", provider="gcp", project="example-project")

    assert main(["keepalive", "run"]) == 1
    out = capsys.readouterr()
    assert out.err.count("ALERT") == 1
    assert "gcloud auth login user@example.com --no-activate" in out.err
    assert main(["keepalive", "run"]) == 1
    assert "ALERT:" not in capsys.readouterr().err


def test_expired_sign_in_is_not_hidden_by_the_stale_cache(gcloud, home):
    """An enabled cached-mode entry would otherwise keep serving its cached
    copy (stale-offline) while the sign-in is expired -- silently."""
    gcloud.secrets[("p", "a")] = SECRET
    _bind("p", "cached")
    Registry().add("p-a", "a", provider="gcp", project="p")
    _run()  # warms the cache

    gcloud.reauth.add("user@example.com")
    report, alerts = _run()

    assert _status(report, "p-a") == keepalive.UNREADABLE
    assert len(alerts) == 1 and alerts[0].account == "user@example.com"
