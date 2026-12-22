"""portunus share (#331): manifest + plan (metadata only), GCP handover push
(idempotent, values on stdin only), verify by hash, revoke-self (dry run
default). GCP is a stateful fake gcloud runner; nothing touches the network
or a real vault -- every test runs in an isolated PORTUNUS_HOME."""
import ast
import inspect
import json
from types import SimpleNamespace

import pytest

from portunus import share as share_mod
from portunus import share_gcp
from portunus.backend import GcloudBackend
from portunus.cli import main
from portunus.localvault import LocalEncryptedBackend
from portunus.registry import Registry

DB = "acme-db-value-0xDEADBEEF"
STRIPE = "acme-stripe-value-0xCAFEF00D"
OTHER = "globex-analytics-value-0xBADC0DE"
VALUES = (DB, STRIPE, OTHER)
TARGET = "acme-target-project"


@pytest.fixture(autouse=True)
def _local_backend(monkeypatch):
    monkeypatch.delenv("PORTUNUS_BACKEND", raising=False)


# --- fake Secret Manager ---------------------------------------------------

class FakeSM:
    """Just enough `gcloud secrets ...` / `gcloud projects ...` to drive the
    share commands, with state. Records every call (argv + stdin)."""

    def __init__(self, project=TARGET, account="operator@example.com"):
        self.project = project
        self.account = account
        self.secrets = {}   # name -> {"versions": [value], "labels": {}, "iam": {role: set}}
        self.project_iam = {"roles/owner": {"user:owner@example.com"},
                            "roles/secretmanager.admin": {f"user:{account}"}}
        self.calls = []

    def _ok(self, out=""):
        return SimpleNamespace(returncode=0, stdout=out, stderr="")

    def _nf(self, name):
        return SimpleNamespace(returncode=1, stdout="",
                               stderr=f"NOT_FOUND: Secret [{name}] not found or has no versions.")

    def __call__(self, cmd, capture_output=True, text=True, timeout=None, input=None, env=None):
        self.calls.append({"cmd": list(cmd), "input": input})
        args = [a for a in cmd[1:] if not a.startswith("--account=")]
        flags = {a.split("=", 1)[0]: (a.split("=", 1)[1] if "=" in a else True)
                 for a in args if a.startswith("--")}
        pos = [a for a in args if not a.startswith("--")]
        if pos[:3] == ["config", "get-value", "account"]:
            return self._ok(self.account + "\n")
        if pos[:2] == ["projects", "get-iam-policy"]:
            return self._ok(json.dumps({"bindings": [
                {"role": r, "members": sorted(m)} for r, m in self.project_iam.items() if m]}))
        if pos[:2] == ["projects", "remove-iam-policy-binding"]:
            self.project_iam.get(flags["--role"], set()).discard(flags["--member"])
            return self._ok()
        assert pos[0] == "secrets", cmd
        if pos[1] == "versions":
            name = flags.get("--secret") or pos[3]
            sec = self.secrets.get(name)
            if pos[2] == "access":
                if not sec or not sec["versions"]:
                    return self._nf(name)
                return self._ok(sec["versions"][-1])
            if pos[2] == "add":
                if not sec:
                    return self._nf(name)
                sec["versions"].append(input)
                return self._ok(f"projects/1/secrets/{name}/versions/{len(sec['versions'])}\n")
        name = pos[2]
        sec = self.secrets.get(name)
        if pos[1] == "create":
            self.secrets[name] = {"versions": [input], "labels": {}, "iam": {}}
            return self._ok(f"projects/1/secrets/{name}\n")
        if sec is None:
            return self._nf(name)
        if pos[1] == "update":
            for pair in flags["--update-labels"].split(","):
                k, v = pair.split("=", 1)
                sec["labels"][k] = v
            return self._ok()
        if pos[1] == "add-iam-policy-binding":
            sec["iam"].setdefault(flags["--role"], set()).add(flags["--member"])
            return self._ok()
        if pos[1] == "remove-iam-policy-binding":
            sec["iam"].get(flags["--role"], set()).discard(flags["--member"])
            return self._ok()
        if pos[1] == "get-iam-policy":
            return self._ok(json.dumps({"bindings": [
                {"role": r, "members": sorted(m)} for r, m in sec["iam"].items() if m]}))
        raise AssertionError(f"unexpected gcloud call {cmd}")

    def writes(self):
        return [c for c in self.calls
                if "add" in c["cmd"] and "versions" in c["cmd"] or "create" in c["cmd"]]


@pytest.fixture
def fake_sm(monkeypatch, gcloud_on_path):
    sm = FakeSM()
    import portunus.cli as cli_mod

    def target(project, audit):
        return GcloudBackend(project=project, bindings={}, audit=audit, runner=sm)

    monkeypatch.setattr(cli_mod, "_share_target", target)
    return sm


# --- vault fixtures ----------------------------------------------------------

@pytest.fixture
def vault(home):
    """Three local references; the analytics one shares its value slot with
    another project's reference (the real-world hazard shape)."""
    reg = Registry()
    reg.add("acme-prod-db-url", "acme-prod-db-url", project="acme", env="prod", group="acme/db")
    reg.add("acme-stripe-key", "acme-stripe-key", project="acme", env="prod")
    reg.add("acme-analytics-key", "shared-analytics-slot", project="acme", env="prod")
    reg.add("globex-analytics-project-key", "shared-analytics-slot", project="globex")
    reg.add("acme-old-token", "acme-old-token", project="acme", state="revoked")
    lv = LocalEncryptedBackend()
    lv.store("acme-prod-db-url", DB)
    lv.store("acme-stripe-key", STRIPE)
    lv.store("shared-analytics-slot", OTHER)
    lv.store("acme-old-token", "old-token-value")
    return reg


def _manifest(home, secrets, share_id="acme-handover"):
    path = home / "manifest.json"
    path.write_text(json.dumps({"share_id": share_id, "secrets": secrets}))
    return str(path)


def _everything(home, captured):
    blob = captured.out + captured.err
    for p in home.rglob("*"):
        if p.is_file() and p.name not in ("vault.enc.json", "master.key"):
            try:
                blob += p.read_text()
            except UnicodeDecodeError:
                pass
    return blob


def _assert_no_values(text):
    for v in VALUES:
        assert v not in text


# --- manifest ----------------------------------------------------------------

def test_manifest_mapping_list_and_defaults(tmp_path):
    m = share_mod.parse_manifest({"share_id": "x", "secrets": {"a": "b", "c": None}})
    assert [(e.ref, e.export_name) for e in m.entries] == [("a", "b"), ("c", "c")]
    m = share_mod.parse_manifest({"secrets": ["a", {"ref": "c", "as": "d"}]},
                                 default_share_id="Acme Handover.v2")
    assert m.share_id == "acme-handover-v2"
    assert [(e.ref, e.export_name) for e in m.entries] == [("a", "a"), ("c", "d")]
    assert m.labels() == {"portunus-share": "acme-handover-v2", "managed-by": "portunus"}


@pytest.mark.parametrize("data", [
    [], {"secrets": {}}, {"secrets": "a"}, {"share_id": "Bad Id", "secrets": ["a"]},
    {"share_id": "ok", "secrets": [1]},
])
def test_manifest_rejects_bad_shapes(data):
    with pytest.raises(share_mod.ShareError):
        share_mod.parse_manifest(data, default_share_id="ok")


def test_manifest_rejects_duplicate_refs(tmp_path):
    p = tmp_path / "m.json"
    p.write_text('{"share_id": "s", "secrets": ["a", "a"]}')
    with pytest.raises(share_mod.ShareError, match="twice"):
        share_mod.load_manifest(p)


# --- plan --------------------------------------------------------------------

def test_plan_flags_shared_slot_missing_disabled_unknown_and_prints_no_value(vault, home, capsys):
    LocalEncryptedBackend().remove("acme-stripe-key")
    path = _manifest(home, {
        "acme-prod-db-url": "prod-database-url",
        "acme-stripe-key": None,
        "acme-analytics-key": "analytics-key",
        "acme-old-token": None,
        "acme-nope": None,
    })
    rc = main(["share", "plan", "--manifest", path])
    captured = capsys.readouterr()
    assert rc == 0
    out = captured.out
    assert "prod-database-url" in out
    assert "shared value slot `shared-analytics-slot`" in out
    assert "not selected: globex-analytics-project-key" in out
    assert "acme-stripe-key: no value in the local vault" in out
    assert "acme-old-token: state=revoked" in out
    assert "acme-nope: unknown reference" in out
    assert "4 blocked" in out
    _assert_no_values(_everything(home, captured))
    assert main(["share", "plan", "--manifest", path, "--strict"]) == 1


def test_plan_flags_shared_slot_inside_selection(vault, home, capsys):
    path = _manifest(home, {"acme-analytics-key": "a", "globex-analytics-project-key": "b"})
    assert main(["share", "plan", "--manifest", path, "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)["rows"]
    assert all(r["shared_slot"] for r in rows)
    assert "selected: globex-analytics-project-key" in rows[0]["issues"][0]


def test_plan_clean_selection_and_duplicate_export_names(vault, home, capsys):
    path = _manifest(home, {"acme-prod-db-url": "x", "acme-stripe-key": None})
    assert main(["share", "plan", "--manifest", path, "--strict"]) == 0
    assert "0 blocked" in capsys.readouterr().out
    path = _manifest(home, {"acme-prod-db-url": "same", "acme-stripe-key": "same"})
    assert main(["share", "plan", "--manifest", path, "--strict"]) == 1
    assert "export name used by more than one entry" in capsys.readouterr().out


def test_plan_remote_reference_value_is_unchecked(home, capsys):
    reg = Registry()
    reg.add("acme-remote", "acme-remote", project="acme", backend="gcp")
    path = _manifest(home, ["acme-remote"])
    assert main(["share", "plan", "--manifest", path, "--json"]) == 0
    row = json.loads(capsys.readouterr().out)["rows"][0]
    assert row["value"] == "unchecked (gcp)" and row["issues"] == []


def test_share_planning_module_never_imports_value_machinery():
    tree = ast.parse(inspect.getsource(share_mod))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            imported.add(node.module or "")
            imported.update(a.name for a in node.names)
        elif isinstance(node, ast.Import):
            imported.update(a.name for a in node.names)
    for banned in ("backend", "localvault", "resolver", "broker", "LocalEncryptedBackend",
                   "GcloudBackend", "Resolver", "Broker", "subprocess"):
        assert banned not in imported


# --- push --------------------------------------------------------------------

def test_push_creates_labels_grants_and_never_leaks(vault, home, fake_sm, capsys):
    path = _manifest(home, {"acme-prod-db-url": "prod-database-url", "acme-stripe-key": None})
    rc = main(["share", "push", "--manifest", path, "--gcp-project", TARGET, "--yes",
               "--grant-reader", "user:owner@example.com"])
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    sm = fake_sm.secrets
    assert sm["prod-database-url"]["versions"] == [DB]
    assert sm["acme-stripe-key"]["versions"] == [STRIPE]
    for sec in sm.values():
        assert sec["labels"] == {"portunus-share": "acme-handover", "managed-by": "portunus"}
        assert sec["iam"] == {"roles/secretmanager.secretAccessor": {"user:owner@example.com"}}
    assert "created" in captured.out
    for call in fake_sm.calls:
        assert all(v not in arg for v in VALUES for arg in call["cmd"])
        assert f"--project={TARGET}" in call["cmd"]
    _assert_no_values(_everything(home, captured))
    audit = (home / "audit.log").read_text()
    assert "share-push" in audit and "acme-handover:acme-target-project/prod-database-url:created" in audit


def test_push_is_idempotent_and_only_adds_a_version_on_change(vault, home, fake_sm, capsys):
    path = _manifest(home, {"acme-prod-db-url": "prod-database-url"})
    args = ["share", "push", "--manifest", path, "--gcp-project", TARGET, "--yes"]
    assert main(args) == 0
    writes_after_first = len(fake_sm.writes())
    assert main(args) == 0
    assert "unchanged" in capsys.readouterr().out
    assert fake_sm.secrets["prod-database-url"]["versions"] == [DB]
    assert len(fake_sm.writes()) == writes_after_first   # no write on the re-run
    LocalEncryptedBackend().store("acme-prod-db-url", DB + "-rotated")
    assert main(args) == 0
    out = capsys.readouterr().out
    assert "updated" in out and "projects/1/secrets/prod-database-url/versions/2" in out
    assert fake_sm.secrets["prod-database-url"]["versions"] == [DB, DB + "-rotated"]
    assert DB not in out


def test_push_refuses_shared_slot_unless_allowed(vault, home, fake_sm, capsys):
    path = _manifest(home, {"acme-analytics-key": "analytics-key"})
    args = ["share", "push", "--manifest", path, "--gcp-project", TARGET, "--yes"]
    assert main(args) == 1
    err = capsys.readouterr().err
    assert "shared value slot" in err and "--allow-shared-slots" in err
    assert fake_sm.calls == []
    assert main(args + ["--allow-shared-slots"]) == 0
    assert fake_sm.secrets["analytics-key"]["versions"] == [OTHER]


def test_push_refuses_blocked_entries_before_touching_gcp(vault, home, fake_sm, capsys):
    path = _manifest(home, {"acme-prod-db-url": None, "acme-old-token": None})
    assert main(["share", "push", "--manifest", path, "--gcp-project", TARGET, "--yes",
                 "--allow-shared-slots"]) == 1
    assert "state=revoked" in capsys.readouterr().err
    assert fake_sm.calls == []


def test_push_refused_under_agent_marker(vault, home, fake_sm, capsys, monkeypatch):
    monkeypatch.setenv("CLAUDECODE", "1")
    path = _manifest(home, {"acme-prod-db-url": None})
    assert main(["share", "push", "--manifest", path, "--gcp-project", TARGET, "--yes"]) == 1
    assert "inside an agent" in capsys.readouterr().err
    assert fake_sm.calls == []


def test_push_needs_confirmation_without_yes(vault, home, fake_sm, capsys, monkeypatch):
    path = _manifest(home, {"acme-prod-db-url": None})
    monkeypatch.setattr("sys.stdin", SimpleNamespace(isatty=lambda: False))
    assert main(["share", "push", "--manifest", path, "--gcp-project", TARGET]) == 1
    assert "confirm interactively" in capsys.readouterr().err
    assert fake_sm.calls == []
    monkeypatch.setattr("sys.stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr("builtins.input", lambda prompt: "wrong-project")
    assert main(["share", "push", "--manifest", path, "--gcp-project", TARGET]) == 1
    assert fake_sm.calls == []
    monkeypatch.setattr("builtins.input", lambda prompt: TARGET)
    assert main(["share", "push", "--manifest", path, "--gcp-project", TARGET]) == 0


def test_push_requires_totp_when_factor_enrolled(vault, home, fake_sm, capsys, monkeypatch):
    from portunus import approval
    monkeypatch.setattr(approval, "factor_enrolled", lambda: True)
    monkeypatch.setattr(approval, "verify_code", lambda code: code == "123456")
    path = _manifest(home, {"acme-prod-db-url": None})
    base = ["share", "push", "--manifest", path, "--gcp-project", TARGET, "--yes"]
    assert main(base + ["--code", "000000"]) == 1
    assert fake_sm.calls == []
    assert main(base + ["--code", "123456"]) == 0


def test_push_rejects_bad_reader_member(vault, home, fake_sm, capsys):
    path = _manifest(home, {"acme-prod-db-url": None})
    assert main(["share", "push", "--manifest", path, "--gcp-project", TARGET, "--yes",
                 "--grant-reader", "owner@example.com"]) == 1
    assert "invalid IAM member" in capsys.readouterr().err


def test_push_gated_reference_reports_error_without_value(vault, home, fake_sm, capsys):
    Registry().add("acme-stripe-key", "acme-stripe-key", project="acme", env="prod",
                   approval="required")
    path = _manifest(home, {"acme-prod-db-url": None, "acme-stripe-key": None})
    rc = main(["share", "push", "--manifest", path, "--gcp-project", TARGET, "--yes"])
    captured = capsys.readouterr()
    assert rc == 1
    assert "needs approval" in captured.out
    assert "acme-stripe-key" not in fake_sm.secrets
    assert fake_sm.secrets["acme-prod-db-url"]["versions"] == [DB]
    _assert_no_values(_everything(home, captured))


# --- verify ------------------------------------------------------------------

def test_verify_reports_match_differs_missing_by_hash_only(vault, home, fake_sm, capsys):
    path = _manifest(home, {"acme-prod-db-url": "prod-database-url", "acme-stripe-key": None})
    assert main(["share", "verify", "--manifest", path, "--gcp-project", TARGET]) == 1
    assert capsys.readouterr().out.count("missing") == 2
    main(["share", "push", "--manifest", path, "--gcp-project", TARGET, "--yes"])
    capsys.readouterr()
    assert main(["share", "verify", "--manifest", path, "--gcp-project", TARGET]) == 0
    capsys.readouterr()
    fake_sm.secrets["acme-stripe-key"]["versions"].append("tampered")
    assert main(["share", "verify", "--manifest", path, "--gcp-project", TARGET, "--json"]) == 1
    captured = capsys.readouterr()
    statuses = {r["export_name"]: r["status"] for r in json.loads(captured.out)}
    assert statuses == {"prod-database-url": "match", "acme-stripe-key": "differs"}
    _assert_no_values(_everything(home, captured))
    assert "tampered" not in captured.out


# --- revoke-self ---------------------------------------------------------------

def test_revoke_self_dry_run_then_apply(vault, home, fake_sm, capsys):
    path = _manifest(home, {"acme-prod-db-url": "prod-database-url"})
    main(["share", "push", "--manifest", path, "--gcp-project", TARGET, "--yes",
          "--grant-reader", "user:operator@example.com"])
    capsys.readouterr()
    assert main(["share", "revoke-self", "--manifest", path, "--gcp-project", TARGET]) == 0
    out = capsys.readouterr().out
    assert "dry run" in out
    assert "secret   prod-database-url  roles/secretmanager.secretAccessor" in out
    assert "roles/secretmanager.admin  user:operator@example.com  planned" in out
    assert "user:operator@example.com" in fake_sm.project_iam["roles/secretmanager.admin"]

    assert main(["share", "revoke-self", "--manifest", path, "--gcp-project", TARGET,
                 "--apply"]) == 0
    assert fake_sm.project_iam["roles/secretmanager.admin"] == set()
    assert fake_sm.secrets["prod-database-url"]["iam"]["roles/secretmanager.secretAccessor"] \
        == set()
    removes = [c["cmd"] for c in fake_sm.calls if "remove-iam-policy-binding" in c["cmd"]]
    assert removes[0][1:3] == ["secrets", "remove-iam-policy-binding"]   # secret level first
    assert removes[-1][1:3] == ["projects", "remove-iam-policy-binding"]
    assert "share-revoke-self" in (home / "audit.log").read_text()


def test_revoke_self_refuses_to_remove_the_last_owner(vault, home, fake_sm, capsys):
    fake_sm.project_iam["roles/owner"] = {"user:operator@example.com"}
    path = _manifest(home, ["acme-prod-db-url"])
    assert main(["share", "revoke-self", "--manifest", path, "--gcp-project", TARGET,
                 "--apply"]) == 1
    out = capsys.readouterr().out
    assert "no owner" in out
    assert fake_sm.project_iam["roles/owner"] == {"user:operator@example.com"}


def test_revoke_self_explicit_member(vault, home, fake_sm, capsys):
    path = _manifest(home, ["acme-prod-db-url"])
    assert main(["share", "revoke-self", "--manifest", path, "--gcp-project", TARGET,
                 "--member", "user:someone-else@example.com", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == []
    assert not any(c["cmd"][1:3] == ["config", "get-value"] for c in fake_sm.calls)


def test_operator_members_prefers_binding_identity():
    from portunus.backend import VaultBinding
    backend = GcloudBackend(bindings={TARGET: VaultBinding(
        TARGET, account="me@example.com",
        impersonate_service_account="sa@p.iam.gserviceaccount.com")}, runner=FakeSM())
    assert share_gcp.operator_members(backend, TARGET) == [
        "serviceAccount:sa@p.iam.gserviceaccount.com", "user:me@example.com"]


# --- structural: no MCP tool can push ------------------------------------------

def test_no_mcp_tool_or_ui_route_can_push_a_share():
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    mcp = (root / "src" / "portunus" / "mcp_server.py").read_text()
    assert "share_gcp" not in mcp and "cmd_share_push" not in mcp
    for route in (root / "ui").rglob("route.ts"):
        assert "share push" not in route.read_text()
