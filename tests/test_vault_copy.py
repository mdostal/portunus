"""Selective copies use synthetic secrets and isolated homes only."""
import json

import pytest

from portunus.cli import main
from portunus.localvault import LocalEncryptedBackend
from portunus.registry import Registry
from portunus.vault_copy import copy_references


@pytest.fixture
def vaults(home):
    source = home / "source"
    source.mkdir()
    registry = Registry(source / "registry.json")
    backend = LocalEncryptedBackend(source / "vault.enc.json", source / "master.key")
    for name in ("one", "two", "unselected"):
        registry.add(name, name, backend="local", tags={"key": name})
        backend.store(name, f"synthetic-{name}")
    return source, registry, backend


def value(name):
    return LocalEncryptedBackend().access(Registry().get(name).sm_name)


def test_copy_only_names_and_sync_changed_values(vaults, home, capsys):
    source, _, backend = vaults
    assert main(["vault", "copy", "--source", "dragon", "--source-home", str(source), "one", "two"]) == 0
    assert {r.name for r in Registry()} == {"one", "two"}
    assert Registry().get("one").tags["source"] == "vault:dragon"
    assert value("one") == "synthetic-one"
    before = Registry().get("two").sm_name
    backend.store("one", "synthetic-rotated")
    assert main(["vault", "sync", "--source", "dragon", "--source-home", str(source)]) == 0
    assert value("one") == "synthetic-rotated"
    assert Registry().get("two").sm_name == before
    assert "synthetic" not in capsys.readouterr().out
    assert "synthetic" not in (home / "registry.json").read_text()
    assert "synthetic" not in (home / "audit.log").read_text()


def test_here_never_overwritten_and_other_sources_ignored(vaults):
    source, _, backend = vaults
    copy_references(source, "dragon", ["one", "two"])
    Registry().retag("one", tags={"source": "here"})
    Registry().retag("two", tags={"source": "vault:other"})
    backend.store("one", "changed")
    backend.store("two", "changed")
    assert copy_references(source, "dragon", ["one"])["skipped"] == ["one"]
    assert copy_references(source, "dragon", sync=True)["updated"] == []
    assert value("one") == "synthetic-one"
    assert value("two") == "synthetic-two"


def test_missing_name_preflights_without_copying(vaults):
    source, _, _ = vaults
    with pytest.raises(ValueError, match="not found"):
        copy_references(source, "dragon", ["one", "missing"])
    assert list(Registry()) == []


def test_existing_copy_requires_sync(vaults):
    source, _, _ = vaults
    copy_references(source, "dragon", ["one"])
    with pytest.raises(ValueError, match="already exists"):
        copy_references(source, "other", ["one"])
    assert Registry().get("one").tags["source"] == "vault:dragon"


def test_alias_here_is_protected_and_metadata_retained(vaults):
    source, _, backend = vaults
    copy_references(source, "dragon", ["one"])
    ref = Registry().get("one")
    Registry().add("alias", ref.sm_name, backend="local", tags={"source": "here"})
    Registry().retag("one", description="local description")
    backend.store("one", "changed")
    copy_references(source, "dragon", sync=True)
    assert value("alias") == "synthetic-one"
    assert value("one") == "changed"
    assert Registry().get("one").description == "local description"


@pytest.mark.parametrize("state", ["locked", "revoked", "dropped", "requested", "used"])
def test_inactive_source_refused(vaults, state):
    source, registry, _ = vaults
    registry.add("one", "one", state=state, backend="local")
    with pytest.raises(ValueError, match="not enabled"):
        copy_references(source, "dragon", ["one"])


def test_remote_route_not_read_from_stale_local_value(vaults):
    source, registry, _ = vaults
    registry.add("one", "one", backend="gcp")
    with pytest.raises(ValueError, match="not stored locally"):
        copy_references(source, "dragon", ["one"])


def test_agent_refused_before_read(vaults, monkeypatch):
    source, _, _ = vaults
    monkeypatch.setenv("PORTUNUS_AGENT", "test")
    with pytest.raises(ValueError, match="owner"):
        copy_references(source, "dragon", ["one"])


def test_no_source_key_created(vaults):
    source, _, _ = vaults
    (source / "master.key").unlink()
    with pytest.raises(ValueError, match="master.key"):
        copy_references(source, "dragon", ["one"])
    assert not (source / "master.key").exists()


def test_corrupt_destination_is_not_replaced(vaults, home):
    source, _, _ = vaults
    (home / "registry.json").write_text("{broken")
    with pytest.raises(json.JSONDecodeError):
        copy_references(source, "dragon", ["one"])
    assert (home / "registry.json").read_text() == "{broken"


def test_no_implicit_all_or_self_copy(vaults, home):
    source, _, _ = vaults
    with pytest.raises(ValueError, match="at least one"):
        copy_references(source, "dragon")
    with pytest.raises(ValueError, match="different"):
        copy_references(home, "dragon", ["one"])


def test_source_legacy_binding_is_respected(vaults):
    source, registry, _ = vaults
    registry.add("one", "one", project="remote-project")
    (source / "gcp-bindings.json").write_text(json.dumps({"remote-project": {}}))
    with pytest.raises(ValueError, match="not stored locally"):
        copy_references(source, "dragon", ["one"])


def test_new_source_gate_does_not_release_value_into_ungated_copy(vaults):
    source, registry, backend = vaults
    copy_references(source, "dragon", ["one"])
    registry.add("one", "one", backend="local", approval="required")
    backend.store("one", "new-gated-value")
    with pytest.raises(ValueError, match="gate the destination"):
        copy_references(source, "dragon", sync=True)
    assert value("one") == "synthetic-one"


def test_initial_copy_preserves_gate(vaults):
    source, registry, _ = vaults
    registry.add("one", "one", backend="local", approval="required")
    copy_references(source, "dragon", ["one"])
    assert Registry().get("one").approval == "required"


def test_missing_destination_key_is_not_recreated(vaults, home):
    source, _, _ = vaults
    copy_references(source, "dragon", ["one"])
    (home / "master.key").unlink()
    with pytest.raises(ValueError, match="destination vault has no master.key"):
        copy_references(source, "dragon", sync=True)
    assert not (home / "master.key").exists()
