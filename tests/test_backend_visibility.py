import json

from portunus.backend import VaultBinding, save_vault_bindings
from portunus.cli import main
from portunus.localvault import LocalEncryptedBackend
from portunus.mcp_server import portunus_describe, portunus_list
from portunus.registry import Reference, Registry
from portunus.routing import BackendRoute, resolve_backend


def test_routing_sources_and_mock_bypass(monkeypatch):
    monkeypatch.delenv("PORTUNUS_BACKEND", raising=False)
    bindings = {"demo": VaultBinding(project="demo", backend="gcp", sync_mode="cached")}
    bound = Reference(name="bound", sm_name="sm-bound", project="demo")
    pinned = Reference(name="pinned", sm_name="sm-pinned", project="demo", backend="local")
    assert resolve_backend(pinned, bindings) == BackendRoute("local", "ref-override")
    assert resolve_backend(bound, bindings) == BackendRoute("gcp", "binding:demo")
    assert resolve_backend(bound, {}) == BackendRoute("local", "global-fallback")
    pinned.backend = "typo"
    assert resolve_backend(pinned, bindings) == BackendRoute("local", "global-fallback")
    pinned.backend = "local"
    monkeypatch.setenv("PORTUNUS_BACKEND", "gcloud")
    assert resolve_backend(bound, {}) == BackendRoute("gcp", "global-fallback")
    monkeypatch.setenv("PORTUNUS_BACKEND", "mock")
    assert resolve_backend(pinned, bindings) == BackendRoute("mock", "global-fallback")


def test_backend_visibility_without_accessing_values(home, monkeypatch, capsys):
    def fail_on_access(*args, **kwargs):
        raise AssertionError("metadata command attempted to access a value")

    monkeypatch.setattr(LocalEncryptedBackend, "access", fail_on_access)
    monkeypatch.delenv("PORTUNUS_BACKEND", raising=False)
    registry = Registry()
    registry.add("demo-vercel", "sm-demo-vercel", project="demo", provider="vercel", env="prod")
    registry.add("pinned", "sm-pinned", backend="local")

    for argv in (["reg", "show"], ["search", "demo-vercel"], ["tree"]):
        assert main(argv) == 0
        assert "local (global-fallback)" in capsys.readouterr().out

    for argv in (
        ["reg", "json", "--with-backend"],
        ["search", "demo-vercel", "--json"],
        ["tree", "--json"],
        ["ask", "--json", "the vercel secret for demo in prod"],
    ):
        assert main(argv) == 0
        data = json.loads(capsys.readouterr().out)
        if argv[0] == "tree":
            data = data["refs"]["demo-vercel"]
        elif argv[0] == "reg":
            data = data["demo-vercel"]
        elif argv[0] == "search":
            data = data[0]
        assert data["resolved_backend"] == "local"
        assert data["backend_source"] == "global-fallback"

    assert portunus_list("demo")[0]["backend_source"] == "global-fallback"
    assert portunus_describe("demo-vercel")["resolved_backend"] == "local"

    assert main(["bindings", "show"]) == 0
    assert "1 reference(s) use the global fallback" in capsys.readouterr().out

    for command in ("health", "doctor"):
        assert main([command]) == 0
        lines = capsys.readouterr().out.splitlines()
        assert lines[0] == f"portunus {command}: OK"
        warning = next(line for line in lines if "sm-path-shape" in line)
        assert "WARN" in warning and "demo-vercel" in warning
        assert "sm-demo-vercel" not in warning and "pinned" not in warning

    assert main(["health", "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "ok"
    check = next(check for check in result["checks"] if check["name"] == "sm-path-shape")
    assert check["ok"] and check["warning"]

    monkeypatch.setenv("PORTUNUS_BACKEND", "mock")
    assert main(["health"]) == 0
    assert "sm-path-shape" not in capsys.readouterr().out
    monkeypatch.delenv("PORTUNUS_BACKEND")

    save_vault_bindings({"demo": VaultBinding(project="demo", backend="gcp")})
    main(["health", "--json"])
    checks = json.loads(capsys.readouterr().out)["checks"]
    check = next(check for check in checks if check["name"] == "sm-path-shape")
    assert check["ok"] and not check.get("warning")
