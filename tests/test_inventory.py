"""PANT-1675: cross-instance inventory export + merge.

One manifest per Portunus instance (metadata only); merging them answers
"which instance holds which credential, and what uses it?", keyed by
sm_name + provider, and flags a credential held only locally on one host
but consumed on another (the Codex/Gemini scp-and-drop case).
"""
import ast
import json
from pathlib import Path

import pytest

from portunus import Registry, inventory
from portunus.backend import VaultBinding, save_vault_bindings
from portunus.cli import main

SECRET = "sk_live_INVENTORYSECRET987"


def _export(home, capsys, host):
    assert main(["inventory", "export", "--json", "--host", host]) == 0
    return json.loads(capsys.readouterr().out)


def _mac(home, capsys, monkeypatch):
    """The operator's personal vault: Codex lives here, locally, and
    Heimdall on hive consumes it."""
    registry = Registry()
    registry.add("codex-dostal-oauth", "codex-dostal-oauth", provider="openai")
    registry.add_consumer("codex-dostal-oauth", "heimdall-probe", kind="service", host="hive.lan")
    registry.add("shared-gemini", "shared-gemini", provider="google", project="sites")
    registry.add_consumer("shared-gemini", "heimdall-probe", kind="service", host="hive")
    save_vault_bindings({"sites": VaultBinding(project="sites", backend="gcp")})
    return _export(home, capsys, "mac")


def test_export_is_metadata_only_bundle_with_host_and_backend(home, capsys, monkeypatch):

    m = _mac(home, capsys, monkeypatch)
    assert m["kind"] == inventory.MANIFEST_KIND
    assert m["host"] == "mac"
    assert m["format_version"] == 1  # the vault-access bundle format, extended
    by_name = {r["name"]: r for r in m["references"]}
    codex = by_name["codex-dostal-oauth"]
    assert codex["resolved_backend"] == "local"
    assert codex["backend_source"] == "global-fallback"
    assert codex["consumers"] == [{"name": "heimdall-probe", "kind": "service", "host": "hive.lan"}]
    assert codex["keepalive_status"] == "unchecked"
    assert by_name["shared-gemini"]["backend_source"] == "binding:sites"
    assert SECRET not in json.dumps(m)


def test_export_writes_file_and_audits(home, capsys, tmp_path):
    Registry().add("a", "a")
    out = tmp_path / "inv.json"
    assert main(["inventory", "export", "--out", str(out), "--host", "box"]) == 0
    assert "host box: 1 reference(s)" in capsys.readouterr().out
    assert inventory.load_manifest(out)["host"] == "box"


def test_merge_flags_local_only_credential_consumed_on_other_host(home, capsys, monkeypatch, tmp_path):
    mac = _mac(home, capsys, monkeypatch)
    # hive: a fresh vault that has neither credential.
    monkeypatch.setenv("PORTUNUS_HOME", str(tmp_path / "hive"))
    Registry().add("claude-code-oauth", "claude-code-oauth", provider="anthropic")
    Registry().add_consumer("claude-code-oauth", "multica-daemon", kind="daemon")
    hive = _export(home, capsys, "hive")

    merged = inventory.merge_manifests([mac, hive])
    assert [h["host"] for h in merged["hosts"]] == ["mac", "hive"]
    creds = {c["sm_name"]: c for c in merged["credentials"]}
    assert set(creds["codex-dostal-oauth"]["instances"]) == {"mac"}
    assert creds["claude-code-oauth"]["consumers"][0]["runs_on"] == "hive"  # host defaults to declaring instance
    # Only Codex warns: Gemini is held in GCP, so hive can bind to it.
    assert [(w["sm_name"], w["consumer_host"]) for w in merged["warnings"]] == [
        ("codex-dostal-oauth", "hive")]
    assert creds["shared-gemini"]["held_remotely"] is True


def test_merge_quiet_when_consumer_host_holds_a_copy(home, capsys, monkeypatch, tmp_path):
    mac = _mac(home, capsys, monkeypatch)
    monkeypatch.setenv("PORTUNUS_HOME", str(tmp_path / "hive"))
    # Same credential under another local name: identity is sm_name+provider.
    Registry().add("codex", "codex-dostal-oauth", provider="openai")
    hive = _export(home, capsys, "hive")
    merged = inventory.merge_manifests([mac, hive])
    codex = next(c for c in merged["credentials"] if c["sm_name"] == "codex-dostal-oauth")
    assert set(codex["instances"]) == {"mac", "hive"}
    assert codex["names"] == ["codex", "codex-dostal-oauth"]
    assert merged["warnings"] == []


def test_different_provider_is_a_different_credential(home, capsys, monkeypatch, tmp_path):
    Registry().add("k", "same-name", provider="openai")
    a = _export(home, capsys, "a")
    monkeypatch.setenv("PORTUNUS_HOME", str(tmp_path / "b"))
    Registry().add("k", "same-name", provider="stripe")
    b = _export(home, capsys, "b")
    merged = inventory.merge_manifests([a, b])
    assert len(merged["credentials"]) == 2


def test_duplicate_host_labels_rejected(home, capsys):
    Registry().add("a", "a")
    m = _export(home, capsys, "box")
    with pytest.raises(ValueError, match="share the host label"):
        inventory.merge_manifests([m, dict(m, host="BOX.local")])


def test_cli_merge_files_dir_and_self(home, capsys, monkeypatch, tmp_path):
    mac = _mac(home, capsys, monkeypatch)
    inv_dir = tmp_path / "inbox"
    inv_dir.mkdir()
    (inv_dir / "mac.json").write_text(json.dumps(mac))
    monkeypatch.setenv("PORTUNUS_HOME", str(tmp_path / "hive"))
    monkeypatch.setenv("PORTUNUS_HOST_NAME", "hive")
    Registry().add("claude-code-oauth", "claude-code-oauth", provider="anthropic")

    monkeypatch.setenv("PORTUNUS_INVENTORY_DIR", str(inv_dir))
    assert main(["inventory", "merge", "--self"]) == 0
    out = capsys.readouterr().out
    assert "credential" in out.splitlines()[0] and "hive" in out.splitlines()[0]
    assert "WARNING: codex-dostal-oauth is held only locally on mac" in out
    assert main(["inventory", "merge", "--self", "--strict", "--json"]) == 1
    merged = json.loads(capsys.readouterr().out)
    assert {h["host"] for h in merged["hosts"]} == {"hive", "mac"}

    assert main(["inventory", "merge", str(inv_dir / "mac.json"), "--json"]) == 0
    assert [h["host"] for h in json.loads(capsys.readouterr().out)["hosts"]] == ["mac"]


def test_cli_merge_errors(home, capsys, tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"format_version": 1, "references": []}))
    assert main(["inventory", "merge", str(bad)]) != 0
    assert "not a `portunus inventory export` manifest" in capsys.readouterr().err
    assert main(["inventory", "merge", "--dir", str(tmp_path / "empty")]) != 0
    assert "no manifests" in capsys.readouterr().err


def test_inventory_module_imports_no_value_path():
    src = Path(inventory.__file__).read_text()
    imported = {
        alias.name for node in ast.walk(ast.parse(src))
        if isinstance(node, ast.ImportFrom) for alias in node.names
    }
    for forbidden in ("LocalEncryptedBackend", "GcloudBackend", "SecretBackend", "Broker", "Resolver"):
        assert forbidden not in imported
