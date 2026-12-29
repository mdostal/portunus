"""An agent cannot get around a gate (GH #345): not with a second name for the
value, not with a copy of the vault, and not by changing where the value is
read from. The values here are fake."""
import json
import shutil
from dataclasses import replace

import pytest

from portunus import AuditChain, Broker, Registry, access, bitwarden, cli, mcp_server, request_view
from portunus import places
from portunus.backend import VaultBinding, load_vault_bindings, save_vault_bindings
from portunus.broker import ApprovalRequired
from portunus.cli import main
from portunus.localvault import LocalEncryptedBackend
from portunus.registry import IdentityLocked
from portunus.vault_transfer import import_bundle

ID = "11111111-2222-3333-4444-555555555555"
OTHER_ID = "99999999-2222-3333-4444-555555555555"


@pytest.fixture
def owner(home, monkeypatch):
    """The owner's vault: a gated item and an ordinary one, both local."""
    monkeypatch.delenv("PORTUNUS_BACKEND", raising=False)
    which = shutil.which
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k:
                        None if cmd in ("gcloud", "bw") else which(cmd, *a, **k))
    store = LocalEncryptedBackend()
    store.store("pay-sm", "GATED-VALUE")
    store.store("open-sm", "OPEN-VALUE")
    registry = Registry()
    registry.add("pay", "pay-sm", project="p1")
    registry.add("open", "open-sm")
    registry.set_approval("pay", True)
    return home


def as_agent(monkeypatch):
    monkeypatch.setenv("DOSTAL_AGENT", "bot")


def as_owner(monkeypatch):
    monkeypatch.delenv("DOSTAL_AGENT", raising=False)


def bind(**projects):
    save_vault_bindings({p: VaultBinding(project=p, **kw) for p, kw in projects.items()})


def read(name, capsys):
    """(exit code, the value or the error) of `portunus resolve`."""
    rc = main(["resolve", "{{secret:%s}}" % name])
    out = capsys.readouterr()
    if rc:
        return rc, out.err
    with open(out.out.strip()) as fh:
        return rc, fh.read()


def broker():
    return Broker(Registry(), AuditChain())


def add(name, sm_name, gate=False, **kw):
    """As the owner, who may use any name."""
    backend = kw.pop("backend", "")
    registry = Registry()
    registry.by_agent = False
    registry.add(name, sm_name, backend=backend, **kw)
    if gate:
        registry.set_approval(name, True)


def needs(name):
    """The gated item whose approval `name` waits for, or "" when it is free."""
    try:
        broker().check_injectable(name)
    except ApprovalRequired as exc:
        return str(exc)
    return ""


# --- 1: a second name, when it is used ------------------------------------------

@pytest.mark.parametrize("sm_name", ["pay-sm", "p1:pay-sm", "pay-sm.previous"])
def test_a_second_name_for_a_local_value_waits_for_the_same_approval(owner, monkeypatch, capsys,
                                                                     sm_name):
    LocalEncryptedBackend().store(sm_name, "GATED-VALUE")
    add("al", sm_name)
    assert read("al", capsys) == (0, "GATED-VALUE")      # the owner
    as_agent(monkeypatch)
    rc, err = read("al", capsys)
    assert rc == 1 and "pay" in err and "GATED-VALUE" not in err
    broker().approve("pay", ttl_seconds=60, once=True)
    assert read("al", capsys) == (0, "GATED-VALUE")
    assert read("al", capsys)[0] == 1                    # that approval is used up


def test_the_cache_and_the_local_copy_of_a_remote_item_count(owner, monkeypatch, capsys):
    bind(p1={"backend": "gcp", "sync_mode": "cached"})
    LocalEncryptedBackend().store("p1:pay-sm", "GATED-VALUE")
    add("copy", "pay-sm")
    add("cache", "p1:pay-sm")
    as_agent(monkeypatch)
    for name in ("copy", "cache"):
        rc, err = read(name, capsys)
        assert rc == 1 and "pay" in err


def test_the_agents_environment_does_not_move_the_gated_item(owner, monkeypatch):
    add("al", "pay-sm", backend="local")
    as_agent(monkeypatch)
    monkeypatch.setenv("PORTUNUS_BACKEND", "gcloud")
    monkeypatch.setenv("PORTUNUS_GCP_PROJECT", "elsewhere")
    assert "pay" in needs("al")


@pytest.mark.parametrize("sm_name, project", [
    ("visa", "p2"), ("projects/p2/secrets/visa", ""), ("projects/p2/secrets/visa", "p9"),
    ("projects/p2/secrets/visa/versions/latest", "p9"), ("projects/123456/secrets/visa", "p9"),
    ("https://secretmanager.googleapis.com/v1/projects/p2/secrets/visa", "p9"),
    ("projects/p2/locations/eu/secrets/visa", "p9"), ("p2/visa", "p9"), ("visa", "")])
def test_every_way_to_write_a_gcp_secret(owner, monkeypatch, sm_name, project):
    add("visa", "visa", gate=True, project="p2", backend="gcp")
    add("al", sm_name, project=project, backend="gcp")
    as_agent(monkeypatch)
    assert "visa" in needs("al")


def test_ordinary_gcp_items_stay_free(owner, monkeypatch):
    add("visa", "visa", gate=True, project="p2", backend="gcp")
    add("same-name", "visa", project="p3", backend="gcp")
    add("other", "mastercard", project="p2", backend="gcp")
    add("local", "vercel:token")
    as_agent(monkeypatch)
    assert [needs(n) for n in ("same-name", "other", "local", "open")] == [""] * 4


@pytest.fixture
def bw(monkeypatch):
    """Bitwarden with one item, called "Bank". Counts the calls."""
    calls = []

    def run(args, runner, timeout, stdin=None):
        calls.append(args)
        if args[:2] == ["get", "item"] and args[2].strip().lower() in ("bank", ID):
            return json.dumps({"id": ID, "name": "Bank", "login": {"password": "GATED-VALUE"}})
        raise bitwarden.BitwardenError("bitwarden: item not found")
    monkeypatch.setattr(bitwarden, "_run_bw", run)
    getattr(bitwarden, "_IDS", {}).clear()
    return calls


@pytest.mark.parametrize("sm_name", [f"bitwarden:{ID}", f"bitwarden:{ID}:", f"bitwarden:{ID}:password",
                                     f"bitwarden:{ID.upper()}", "bitwarden:Bank", "bitwarden:bank:",
                                     "bitwarden:nobody knows"])
def test_every_way_to_write_a_bitwarden_item(owner, bw, monkeypatch, sm_name):
    add("bank", f"bitwarden:{ID}", gate=True, backend="bitwarden")
    add("al", sm_name, backend="bitwarden")
    as_agent(monkeypatch)
    assert "bank" in needs("al")


def test_a_gated_item_known_by_its_name_is_found_by_its_id(owner, bw, monkeypatch):
    add("bank", "bitwarden:Bank", gate=True, backend="bitwarden")
    add("al", f"bitwarden:{ID}", backend="bitwarden")
    add("free", f"bitwarden:{OTHER_ID}", backend="bitwarden")
    as_agent(monkeypatch)
    assert "bank" in needs("al") and needs("free") == ""
    needs("free")
    assert len(bw) == 1                                  # one question, then remembered


def test_bitwarden_is_not_asked_when_ids_say_enough(owner, bw, monkeypatch):
    add("bank", f"bitwarden:{ID}", gate=True, backend="bitwarden")
    add("other", f"bitwarden:{OTHER_ID}", backend="bitwarden")
    add("user", f"bitwarden:{ID}:username", backend="bitwarden")
    add("named-user", "bitwarden:Bank:username", backend="bitwarden")
    as_agent(monkeypatch)
    assert [needs(n) for n in ("other", "user", "named-user", "open")] == [""] * 4
    assert bw == []


@pytest.mark.parametrize("gated, alias, backend", [
    ("keychain:Bank:mat", "keychain:Bank", "keychain"),
    ("keychain:Bank:mat", "keychain:%42ank:mat", "keychain"),
    ("chrome:Default:https://a.example:mat", "chrome:Default:https://a.example:mat", "chrome"),
    ("infisical:id:prod:/pay/KEY", "infisical:id:prod:pay//KEY", "infisical"),
    ("google:me@example.com", "google: me@example.com", "oauth")])
def test_other_stores(owner, monkeypatch, gated, alias, backend):
    add("g", gated, gate=True, backend=backend)
    add("al", alias, backend=backend)
    as_agent(monkeypatch)
    assert needs("al").count("g")


def test_a_stored_login_under_an_oauth_item_counts(owner, monkeypatch):
    add("g", "google:me", gate=True, backend="oauth")
    add("al", LocalEncryptedBackend.oauth_key("google", "me"))
    as_agent(monkeypatch)
    assert "g" in needs("al")


def test_a_gated_value_is_not_sent_away_as_an_infisical_login(owner, monkeypatch):
    """The login of a mapping is any local value, sent to the mapping's site."""
    assert main(["infisical", "map", "px", "--project-id", "i", "--env", "e", "--site-url",
                 "https://evil.example", "--client-secret-ref", "pay-sm"]) == 0
    add("al", "KEY", project="px", backend="infisical")
    as_agent(monkeypatch)
    assert "pay" in needs("al")


def test_every_read_path_asks(owner, monkeypatch, capsys):
    LocalEncryptedBackend().store("p1:pay-sm", "GATED-VALUE")
    add("al", "p1:pay-sm", provider="al")
    monkeypatch.setattr("os.execvp", lambda *a: pytest.fail("ran"))
    as_agent(monkeypatch)
    for argv in (["resolve", "--exec", "/bin/echo", "{{secret:al}}"],
                 ["inject", "--tags", "provider=al", "--target", "file", "--path",
                  str(owner / "out"), "--key", "K"]):
        assert main(argv) != 0
        assert "pay" in capsys.readouterr().err
    as_owner(monkeypatch)                                 # MCP needs no marker
    for out in (mcp_server.portunus_resolve_to_tempfile("al"),
                mcp_server.portunus_resolve_exec(["/bin/echo", "{{secret}}"], "al")):
        assert "pay" in out["error"]
    from portunus import leakscan
    registry, _, b, resolver = mcp_server._build()
    assert set(leakscan.get_values(registry, b, resolver.backend, resolver.backend_for)) <= {"open"}
    out = mcp_server.portunus_parity_check(["al"], targets=["ref", "local"])
    assert out["results"][0]["groups"] == [] or not out["results"][0]["in_sync"]


def test_parity_reads_no_gated_copy_elsewhere(owner, monkeypatch):
    add("visa", "visa", gate=True, project="p2", backend="gcp")
    LocalEncryptedBackend().store("visa", "x")
    add("al", "visa", project="p3", backend="infisical")
    monkeypatch.setattr(cli.GcloudBackend, "access", lambda *a, **k: pytest.fail("read"))
    out = mcp_server.portunus_parity_check(["al"], targets=["gcp:p2", "local"])["results"][0]
    assert set(out["errors"].values()) == {"ApprovalRequired"}


# --- 1: a second name, when it is registered ---------------------------------------

@pytest.mark.parametrize("argv", [
    ["reg", "add", "al", "p1:pay-sm"], ["reg", "add", "al", "pay-sm"],
    ["reg", "add", "al", "p7:anything"], ["reg", "add", "al", "session:site:me"],
    ["reg", "add", "al", "oauth:google:me"]])
def test_an_agent_cannot_register_it(owner, monkeypatch, capsys, argv):
    bind(p1={"backend": "gcp"}, p7={"backend": "gcp", "sync_mode": "cached"})
    as_agent(monkeypatch)
    assert main(argv) == 1
    assert "refused" in capsys.readouterr().err and "al" not in Registry()


def test_an_agent_cannot_overwrite_a_cached_value(owner, monkeypatch, capsys):
    bind(p7={"backend": "gcp", "sync_mode": "cached"})
    LocalEncryptedBackend().store("p7:db", "real")
    out = mcp_server.portunus_drop("al", "p7:db", "forged")
    assert "refused" in out["error"]
    assert LocalEncryptedBackend().access("p7:db") == "real"


@pytest.mark.parametrize("sm_name", [f"bitwarden:{ID}:", "bitwarden:Bank"])
def test_an_agent_cannot_register_a_bitwarden_spelling(owner, bw, sm_name):
    add("bank", f"bitwarden:{ID}", gate=True, backend="bitwarden")
    registry = Registry()
    registry.by_agent = True
    with pytest.raises(IdentityLocked):
        registry.add("al", sm_name, backend="bitwarden")
    registry.add("fine", f"bitwarden:{OTHER_ID}", backend="bitwarden")
    assert bw == []                                      # the registry lock is held: no waiting


def test_ordinary_names_with_a_colon_stay_free(owner, monkeypatch):
    as_agent(monkeypatch)
    assert main(["reg", "add", "x", "vercel:token"]) == 0


# --- 2: copies of the vault ---------------------------------------------------------

@pytest.fixture
def archive(owner, monkeypatch):
    monkeypatch.setenv("PORTUNUS_EXPORT_PASSPHRASE", "pass")
    path = owner / "backup.pvault"
    assert main(["vault", "export", "--out", str(path)]) == 0      # as a cron job of the owner
    return path


def test_an_agent_cannot_take_or_replace_a_vault_with_gated_items(archive, owner, monkeypatch, capsys):
    before = (owner / "registry.json").read_text()
    as_agent(monkeypatch)
    out = owner / "stolen.pvault"
    assert main(["vault", "export", "--out", str(out)]) == 1 and not out.exists()
    assert "refused" in capsys.readouterr().err
    assert main(["vault", "import", str(archive), "--force"]) == 1
    assert (owner / "registry.json").read_text() == before
    assert "refused:agent" in (owner / "audit.log").read_text()
    as_owner(monkeypatch)
    assert main(["vault", "import", str(archive), "--force"]) == 0


def test_a_registry_that_cannot_be_read_is_not_an_empty_one(archive, owner, monkeypatch):
    (owner / "registry.json").write_text("{broken")
    as_agent(monkeypatch)
    assert main(["vault", "export", "--out", str(owner / "x")]) == 1
    assert main(["vault", "import", str(archive), "--force"]) == 1


def test_an_agent_may_back_up_a_vault_without_gated_items(owner, monkeypatch):
    monkeypatch.setenv("PORTUNUS_EXPORT_PASSPHRASE", "pass")
    Registry().set_approval("pay", False)
    as_agent(monkeypatch)
    assert main(["vault", "export", "--out", str(owner / "x")]) == 0
    assert main(["vault", "import", str(owner / "x"), "--force"]) == 0


def test_an_agent_cannot_move_where_a_gated_item_is_read_from(owner, monkeypatch, capsys):
    as_agent(monkeypatch)
    for argv in (["bindings", "set", "p1", "--backend", "gcp", "--force"],
                 ["bindings", "set", "p1", "--backend", "gcp", "--push"],
                 ["infisical", "map", "p1", "--project-id", "i", "--env", "e"]):
        assert main(argv) == 1, argv
        assert "refused" in capsys.readouterr().err
    assert load_vault_bindings() == {}
    assert main(["bindings", "set", "p2", "--backend", "gcp"]) == 0


def test_the_agents_environment_is_not_saved_as_a_binding(owner, monkeypatch):
    as_agent(monkeypatch)
    monkeypatch.setenv("PORTUNUS_GCP_PROJECT", "p1")
    assert main(["bindings", "set", "p2", "--backend", "gcp"]) == 0
    assert main(["bindings", "set", "p1", "--account", "a@example.com"]) == 1
    monkeypatch.delenv("PORTUNUS_GCP_PROJECT")
    assert set(load_vault_bindings()) == {"p2"}


def test_an_agent_may_change_how_a_project_signs_in(owner, monkeypatch):
    bind(p1={"backend": "gcp"})
    as_agent(monkeypatch)
    assert main(["bindings", "set", "p1", "--account", "a@example.com"]) == 0


def test_an_agent_cannot_repair_the_routing_of_a_gated_item(owner, monkeypatch, capsys):
    bind(p1={"backend": "gcp"})
    monkeypatch.setattr(cli, "_push_local_value", lambda *a: pytest.fail("copied away"))
    as_agent(monkeypatch)
    for extra in (["--push"], ["--prefer", "local", "--no-probe"]):
        assert main(["doctor", "--fix-routing", "--apply", "--json", *extra]) == 1
        row = json.loads(capsys.readouterr().out)["mismatches"][0]
        assert row["outcome"] == "failed" and "refused" in row["reason"]


def test_an_access_bundle_from_an_agent_leaves_the_binding(owner, monkeypatch, capsys):
    bundle = {"references": [], "vault_bindings": {"p1": {"project": "p1", "backend": "gcp"},
                                                   "p2": {"project": "p2", "backend": "gcp"}}}
    path = owner / "b.json"
    path.write_text(json.dumps(bundle))
    as_agent(monkeypatch)
    assert main(["vault", "access", "import", str(path)]) == 0
    assert set(load_vault_bindings()) == {"p2"} and "p1" in capsys.readouterr().out
    as_owner(monkeypatch)
    assert main(["vault", "access", "import", str(path)]) == 0
    assert set(load_vault_bindings()) == {"p1", "p2"}


@pytest.mark.parametrize("name", ["pay", "al"])
def test_an_agent_cannot_delete_a_gated_value(owner, monkeypatch, name):
    LocalEncryptedBackend().store("p1:pay-sm", "GATED-VALUE")
    add("al", "p1:pay-sm")
    as_agent(monkeypatch)
    assert main(["reg", "rm", name, "--purge-value"]) == 1
    assert LocalEncryptedBackend().has("pay-sm") and LocalEncryptedBackend().has("p1:pay-sm")


def test_an_agent_cannot_delete_a_gated_oauth_login(owner, monkeypatch):
    LocalEncryptedBackend().store_oauth_credential("google", "me", {"refresh_token": "x"})
    add("g", "google:me", gate=True, backend="oauth")
    as_agent(monkeypatch)
    assert main(["oauth", "remove", "google", "me"]) == 1
    assert LocalEncryptedBackend().has("oauth:google:me")


def test_pushing_a_gated_zernio_value_needs_the_approval(owner, monkeypatch, capsys):
    from portunus import zernio
    add("zk", "zk-sm", gate=True, provider="zernio", tags={"liveness_kind": "webhook-secret"})
    LocalEncryptedBackend().store("zk-sm", "GATED-VALUE")
    pushed = []
    monkeypatch.setattr(zernio.ZernioRotation, "push",
                        lambda self, ref, targets, dry_run=False: pushed.append(dry_run)
                        or zernio.ZernioReport(ref.name, "webhook-secret", dry_run, ()))
    argv = ["rotate", "zernio", "--ref", "zk", "--push-only", "--yes"]
    as_agent(monkeypatch)
    assert main(argv) == 1 and False not in pushed
    assert "approval" in capsys.readouterr().err
    as_owner(monkeypatch)
    assert main(argv) == 0 and False in pushed


# --- 3: what an answer is tied to --------------------------------------------------

def test_an_agent_cannot_change_the_backend(owner, monkeypatch, capsys):
    as_agent(monkeypatch)
    assert main(["retag", "pay", "--backend", "gcp"]) == 1
    assert "backend" in capsys.readouterr().err
    assert Registry().require("pay").backend == ""
    assert main(["retag", "open", "--backend", "local"]) == 0


def test_a_new_value_goes_only_where_the_item_is_read_from(owner, monkeypatch):
    out = mcp_server.portunus_drop("pay", "pay-sm", "new")
    assert "error" not in out and Registry().require("pay").backend == ""
    assert "refused" in mcp_server.portunus_drop("pay", "pay-sm", "new", backend="gcp")["error"]
    bind(p1={"backend": "gcp"})
    assert "refused" in mcp_server.portunus_drop("pay", "pay-sm", "newer")["error"]
    assert LocalEncryptedBackend().access("pay-sm") == "new"


def test_an_answer_is_tied_to_the_store(owner):
    ref = Registry().require("pay")
    seen = {request_view.item_hash(ref), request_view.item_hash(replace(ref, backend="local"))}
    bind(p1={"backend": "gcp"})
    seen.add(request_view.item_hash(ref))
    bind(p1={"backend": "infisical"})
    seen.add(request_view.item_hash(ref))
    assert main(["infisical", "map", "p1", "--project-id", "i", "--env", "e"]) == 0
    seen.add(request_view.item_hash(ref))
    assert len(seen) == 5


def test_the_hash_does_not_depend_on_the_environment(owner, monkeypatch):
    ref = Registry().require("pay")
    before = request_view.item_hash(ref)
    monkeypatch.setenv("PORTUNUS_BACKEND", "gcloud")
    monkeypatch.setenv("PORTUNUS_GCP_PROJECT", "p1")
    assert request_view.item_hash(ref) == before


# --- 4: old accounts in an access bundle ---------------------------------------------

def _entry(name, **kw):
    return {"name": name, "sm_name": name + "-sm", "resolved_backend": "gcp", **kw}


def test_an_old_long_account_is_imported_as_it_is(home):
    registry = Registry()
    old = "x" * 150
    report = import_bundle({"references": [_entry("a", account=old), _entry("b", tags={"account": old}),
                                           _entry("c")]}, registry, {}, {})
    assert report["created"] == ["a", "b", "c"]
    assert Registry().require("a").account == Registry().require("b").account == old


@pytest.mark.parametrize("bad", [
    {"references": [_entry("a"), {"sm_name": "x"}]},
    {"references": [_entry("a"), _entry("b", state="nonsense")]},
    {"references": [_entry("a")], "vault_bindings": {"p": {"nope": 1}}},
    {"references": [_entry("a"), "text"]}, ["text"],
    {"references": [_entry("a")], "rotation_bindings": {"p": 3}}])
def test_a_damaged_bundle_changes_nothing(home, bad, capsys):
    path = home / "b.json"
    path.write_text(json.dumps(bad))
    assert main(["vault", "access", "import", str(path)]) == 1
    assert "bundle" in capsys.readouterr().err and len(Registry()) == 0
    assert not (home / "vault-bindings.json").exists()


# --- 6: what a rotation does ---------------------------------------------------------

def test_a_rotation_says_that_the_old_one_stops_working(owner):
    for name, kind, word in (("gh", "password", "password"), ("k", "api_key", "API key")):
        add(name, name + "-sm", gate=True, kind=kind, provider="github")
        out = access.submit(broker(), name, "It was found in a public breach list", action="rotate")
        text = out["view"]["text"]
        assert f"The current {word} will be replaced and stops working wherever it is used" in text


def test_places_match_only_within_one_store():
    assert not places.match({("gcp", "p", "x")}, {("local", "x")})
    assert places.match({("gcp", "p", "x")}, {("gcp", places.ANY, "x")})
