"""Multi-project GCP backend: per-project WIF credential binding (story 03)."""
import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace

from portunus import AuditChain, GCPWorkloadIdentityAuth, OIDCToken
from portunus.backend import GcloudBackend, VaultBinding, load_vault_bindings, save_vault_bindings


class StaticOIDC:
    def __init__(self, token="OIDC.JWT.TEST"):
        self.token = OIDCToken(
            token=token, issuer="https://issuer.example",
            subject="agent:demo-dev", audience="portunus", expires_at=0,
        )

    def get(self):
        return self.token


def _mocked_transport(access_token):
    return lambda url, data, headers, timeout: {"access_token": access_token, "expires_in": 900}


def test_gcp_project_binding_carries_account():
    b = VaultBinding("p", "aud", account="user@example.com")
    assert b.account == "user@example.com"


def test_gcp_project_binding_account_defaults_empty():
    b = VaultBinding("p", "aud")
    assert b.account == ""


def test_save_and_load_vault_bindings_round_trips_account(home):
    save_vault_bindings({"p": VaultBinding("p", "aud", account="user@example.com")})
    bindings = load_vault_bindings()
    assert bindings["p"].account == "user@example.com"


def test_legacy_bindings_file_without_account_key_still_loads(home):
    path = home / "gcp-bindings.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('{"p": {"wif_audience": "aud"}}')
    import os
    os.chmod(path, 0o600)
    bindings = load_vault_bindings()
    assert bindings["p"].wif_audience == "aud"
    assert bindings["p"].account == ""


def test_env_fallback_binding_has_empty_account(home, monkeypatch):
    monkeypatch.setenv("PORTUNUS_GCP_PROJECT", "demo-project-483920")
    bindings = load_vault_bindings()
    assert bindings["demo-project-483920"].account == ""


def test_load_vault_bindings_falls_back_to_env_when_no_file(home, monkeypatch):
    monkeypatch.setenv("PORTUNUS_GCP_PROJECT", "demo-project-483920")
    monkeypatch.setenv("PORTUNUS_GCP_WIF_AUDIENCE", "//iam.googleapis.com/projects/1/.../providers/p")
    bindings = load_vault_bindings()
    assert bindings["demo-project-483920"].project == "demo-project-483920"
    assert bindings["demo-project-483920"].wif_audience.startswith("//iam.googleapis.com")


def test_load_vault_bindings_reads_bindings_file(home):
    save_vault_bindings({
        "demo-project-483920": VaultBinding("demo-project-483920", "aud-a"),
        "firefly-events-inc": VaultBinding("firefly-events-inc", "aud-b"),
    })
    bindings = load_vault_bindings()
    assert bindings["demo-project-483920"].wif_audience == "aud-a"
    assert bindings["firefly-events-inc"].wif_audience == "aud-b"


def test_vault_bindings_file_is_0600(home):
    save_vault_bindings({"p": VaultBinding("p", "aud")})
    path = home / "vault-bindings.json"
    mode = stat.S_IMODE(os.stat(path).st_mode)
    assert mode == 0o600


def test_backend_uses_project_scoped_binding_over_default(home, monkeypatch, gcloud_on_path):
    observed = []

    def runner(cmd, capture_output, text, timeout):
        observed.append(cmd)
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")

    bindings = {
        "demo-project-483920": VaultBinding(
            "demo-project-483920",
            "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/p",
        ),
    }
    backend = GcloudBackend(
        bindings=bindings, runner=runner, audit=AuditChain(),
    )
    # Patch the internal provider's transport so mint() never hits the network.
    provider = backend._binding_providers["demo-project-483920"]
    provider.transport = _mocked_transport("GCP.TOKEN.A")
    provider.token_source = StaticOIDC()

    backend.access("demo-x", project="demo-project-483920")
    cmd = observed[0]
    assert "--project=demo-project-483920" in cmd
    assert any(arg.startswith("--access-token-file=") for arg in cmd)


def test_two_different_projects_in_same_process_use_own_bindings(home, monkeypatch, gcloud_on_path):
    observed = []

    def runner(cmd, capture_output, text, timeout):
        observed.append(cmd)
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")

    bindings = {
        "demo-project-483920": VaultBinding("demo-project-483920", "aud-personal"),
        "firefly-events-inc": VaultBinding("firefly-events-inc", "aud-firefly"),
    }
    backend = GcloudBackend(bindings=bindings, runner=runner, audit=AuditChain())
    for proj, token in (("demo-project-483920", "TOKEN.A"), ("firefly-events-inc", "TOKEN.B")):
        provider = backend._binding_providers[proj]
        provider.transport = _mocked_transport(token)
        provider.token_source = StaticOIDC()

    backend.access("secret-a", project="demo-project-483920")
    backend.access("secret-b", project="firefly-events-inc")

    assert "--project=demo-project-483920" in observed[0]
    assert "--project=firefly-events-inc" in observed[1]


def test_access_token_file_is_0600_and_deleted_even_on_failure(home, monkeypatch, gcloud_on_path):
    observed = {}

    def runner(cmd, capture_output, text, timeout):
        token_arg = next(arg for arg in cmd if arg.startswith("--access-token-file="))
        token_path = Path(token_arg.split("=", 1)[1])
        observed["path"] = token_path
        observed["mode"] = stat.S_IMODE(os.stat(token_path).st_mode)
        observed["text"] = token_path.read_text()
        return SimpleNamespace(returncode=1, stdout="", stderr="denied")

    auth = GCPWorkloadIdentityAuth(
        audience="aud", token_source=StaticOIDC(), audit=AuditChain(),
        transport=_mocked_transport("GCP.TOKEN.C"),
    )
    backend = GcloudBackend(project="p", credential_provider=auth, runner=runner)

    from portunus.backend import BackendError
    import pytest
    with pytest.raises(BackendError):
        backend.access("demo-x")

    assert observed["mode"] == 0o600
    assert observed["text"] == "GCP.TOKEN.C"
    assert not observed["path"].exists()


def test_access_passes_account_flag_when_binding_has_no_wif_audience(home, monkeypatch, gcloud_on_path):
    observed = []

    def runner(cmd, capture_output, text, timeout):
        observed.append(cmd)
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")

    bindings = {"demo": VaultBinding("demo", account="user@example.com")}
    backend = GcloudBackend(bindings=bindings, runner=runner, audit=AuditChain())
    backend.access("sm-x", project="demo")

    assert "--account=user@example.com" in observed[0]


def test_access_wif_and_account_are_mutually_exclusive(home, monkeypatch, gcloud_on_path):
    observed = []

    def runner(cmd, capture_output, text, timeout):
        observed.append(cmd)
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")

    bindings = {
        "demo": VaultBinding(
            "demo",
            wif_audience="//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/p",
            account="user@example.com",
        ),
    }
    backend = GcloudBackend(bindings=bindings, runner=runner, audit=AuditChain())
    provider = backend._binding_providers["demo"]
    provider.transport = _mocked_transport("GCP.TOKEN")
    provider.token_source = StaticOIDC()

    backend.access("sm-x", project="demo")

    cmd = observed[0]
    assert any(arg.startswith("--access-token-file=") for arg in cmd)
    assert not any(arg.startswith("--account=") for arg in cmd)


def test_access_no_binding_means_no_account_flag_unchanged_behavior(home, monkeypatch, gcloud_on_path):
    observed = []

    def runner(cmd, capture_output, text, timeout):
        observed.append(cmd)
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")

    backend = GcloudBackend(project="legacy-project", runner=runner)
    backend.access("sm-x")

    assert not any(arg.startswith("--account=") for arg in observed[0])


def test_access_passes_impersonate_service_account_flag_alongside_account(home, monkeypatch, gcloud_on_path):
    observed = []

    def runner(cmd, capture_output, text, timeout):
        observed.append(cmd)
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")

    bindings = {
        "demo": VaultBinding(
            "demo",
            account="user@example.com",
            impersonate_service_account="deployer@demo.iam.gserviceaccount.com",
        ),
    }
    backend = GcloudBackend(bindings=bindings, runner=runner, audit=AuditChain())
    backend.access("sm-x", project="demo")

    cmd = next(c for c in observed if "secrets" in c)
    assert "--account=user@example.com" in cmd
    assert "--impersonate-service-account=deployer@demo.iam.gserviceaccount.com" in cmd


def test_access_no_impersonate_flag_when_binding_omits_it(home, monkeypatch, gcloud_on_path):
    observed = []

    def runner(cmd, capture_output, text, timeout):
        observed.append(cmd)
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")

    bindings = {"demo": VaultBinding("demo", account="user@example.com")}
    backend = GcloudBackend(bindings=bindings, runner=runner, audit=AuditChain())
    backend.access("sm-x", project="demo")

    assert not any(arg.startswith("--impersonate-service-account=") for arg in observed[0])


def test_latest_version_also_passes_impersonate_service_account_flag(home, monkeypatch, gcloud_on_path):
    observed = []

    def runner(cmd, capture_output, text, timeout):
        observed.append(cmd)
        return SimpleNamespace(returncode=0, stdout="{}", stderr="")

    bindings = {
        "demo": VaultBinding(
            "demo",
            account="user@example.com",
            impersonate_service_account="deployer@demo.iam.gserviceaccount.com",
        ),
    }
    backend = GcloudBackend(bindings=bindings, runner=runner, audit=AuditChain())
    backend.latest_version("sm-x", project="demo")

    cmd = next(c for c in observed if "secrets" in c)
    assert "--impersonate-service-account=deployer@demo.iam.gserviceaccount.com" in cmd


def test_save_and_load_vault_bindings_round_trips_impersonate_service_account(home):
    save_vault_bindings({
        "p": VaultBinding("p", account="user@example.com", impersonate_service_account="deployer@demo.iam.gserviceaccount.com"),
    })
    bindings = load_vault_bindings()
    assert bindings["p"].impersonate_service_account == "deployer@demo.iam.gserviceaccount.com"


def test_legacy_bindings_file_without_impersonate_key_defaults_empty(home):
    path = home / "gcp-bindings.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('{"p": {"wif_audience": "aud", "account": "user@example.com"}}')
    import os
    os.chmod(path, 0o600)
    bindings = load_vault_bindings()
    assert bindings["p"].impersonate_service_account == ""


def test_two_accounts_in_same_process_each_use_own_account(home, monkeypatch, gcloud_on_path):
    observed = []

    def runner(cmd, capture_output, text, timeout):
        observed.append(cmd)
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")

    bindings = {
        "project-a": VaultBinding("project-a", account="a@example.com"),
        "project-b": VaultBinding("project-b", account="b@example.com"),
    }
    backend = GcloudBackend(bindings=bindings, runner=runner, audit=AuditChain())
    backend.access("secret-a", project="project-a")
    backend.access("secret-b", project="project-b")

    access = [c for c in observed if "secrets" in c]
    assert "--account=a@example.com" in access[0]
    assert "--account=b@example.com" in access[1]


def test_build_wires_bindings_into_gcloud_backend(home, monkeypatch):
    """cli._build() end-to-end: PORTUNUS_BACKEND=gcloud picks up gcp-bindings.json."""
    from portunus.cli import _build

    save_vault_bindings({"demo-project-483920": VaultBinding("demo-project-483920", "aud-x")})
    monkeypatch.setenv("PORTUNUS_BACKEND", "gcloud")
    _registry, _audit, _broker, resolver = _build()
    assert isinstance(resolver.backend, GcloudBackend)
    assert "demo-project-483920" in resolver.backend._binding_providers


def test_no_binding_and_no_credential_provider_falls_back_to_ambient_gcloud(home, monkeypatch, gcloud_on_path):
    observed = []

    def runner(cmd, capture_output, text, timeout):
        observed.append(cmd)
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")

    backend = GcloudBackend(project="legacy-project", runner=runner)
    backend.access("demo-x")
    cmd = observed[0]
    assert "--project=legacy-project" in cmd
    assert not any(arg.startswith("--access-token-file=") for arg in cmd)


def test_wif_binding_with_service_account_impersonates_in_process_not_via_gcloud(
    home, monkeypatch, gcloud_on_path,
):
    """PANT-1171: WIF + impersonate_service_account = keyless SA token via the
    IAM Credentials API; gcloud only ever sees --access-token-file, never
    --account / --impersonate-service-account (no human login involved)."""
    observed = []
    token_contents = []

    def runner(cmd, capture_output, text, timeout):
        observed.append(cmd)
        token_arg = next(a for a in cmd if a.startswith("--access-token-file="))
        token_contents.append(open(token_arg.split("=", 1)[1]).read())
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")

    def transport(url, data, headers, timeout):
        if "sts.googleapis.com" in url:
            return {"access_token": "FEDERATED", "expires_in": 3600}
        return {"accessToken": "SA.TOKEN", "expireTime": "2030-01-01T00:00:00Z"}

    bindings = {"example-project": VaultBinding(
        "example-project", wif_audience="aud", account="human@example.com",
        impersonate_service_account="portunus@example-project.iam.gserviceaccount.com",
    )}
    backend = GcloudBackend(bindings=bindings, runner=runner, audit=AuditChain())
    provider = backend._binding_providers["example-project"]
    assert provider.service_account == "portunus@example-project.iam.gserviceaccount.com"
    provider.transport = transport
    provider.token_source = StaticOIDC()

    backend.access("some-secret", project="example-project")
    cmd = observed[0]
    assert token_contents == ["SA.TOKEN"]
    assert not any(a.startswith("--account=") for a in cmd)
    assert not any(a.startswith("--impersonate-service-account=") for a in cmd)
